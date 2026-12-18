//! Privacidade, escopo privado, segredo de justiça e visibilidade.
//!
//! Espelha o necessário de `lib/office/access-control.mjs`,
//! `lib/office/monitoring-scope.mjs` e da visibilidade de
//! `lib/office/role-catalog.mjs` do Senda para o núcleo de domínio:
//!
//! - registro com `scope == "private"` (ou com dono declarado em
//!   `privateOwnerUserId`/`ownerUserId`) é visível **somente ao dono** — nem
//!   gestor do escritório enxerga o particular alheio;
//! - registro suprimido da captura (`captureSuppressed`) ou alias de fusão
//!   (`mergedInto`) não é visível pelo fluxo comum;
//! - vínculo com processo particular bloqueia o acesso de terceiros aos
//!   registros dependentes;
//! - segredo de justiça mascara nomes/partes e dados sensíveis na exibição
//!   (ver [`mask_secret_value`]), sem alterar o registro persistido.
//!
//! Contadores de pendência respeitam o escopo: publicação particular só
//! conta para o dono e nunca vira falta/pendência para outros usuários
//! (ver [`pending_publications_for`]).

use crate::calendar::{date_only_end_of_day_brt_ms, parse_iso_timestamp_ms};
use crate::cnj::clean_cnj;
use crate::entities::{
    CalculoSalvo, Compromisso, Contato, LancamentoFinanceiro, Processo, Publicacao, Tarefa,
};
use crate::error::Result;
use crate::roles::{
    TeamRef, UserAccess, PERM_AGENDA_READ_ALL, PERM_CLIENTS_READ_ALL, PERM_CRM_READ_ALL,
    PERM_FINANCE_READ, PERM_FINANCE_WRITE, PERM_OFFICE_MANAGE, PERM_PROCESSES_READ_ALL,
    PERM_PUBLICATIONS_READ_ALL, PERM_TASKS_READ_ALL,
};
use crate::state::AppState;
use serde_json::{Map, Value};

/// Texto exibido no lugar de nomes/dados sob segredo de justiça.
pub const SEGREDO_PLACEHOLDER: &str = "••• segredo de justiça •••";

/// Chaves JSON cujos valores são mascarados sob segredo de justiça.
///
/// O mascaramento de registros usa também uma lista de metadados seguros
/// (número do processo, datas, status, fonte, evento): qualquer outro texto
/// em um registro secreto é substituído por [`SEGREDO_PLACEHOLDER`].
pub const SECRET_MASK_KEYS: [&str; 53] = [
    "client",
    "clientName",
    "contactName",
    "partyName",
    "parties",
    "judicialParties",
    "opposingParty",
    "clientContactId",
    "contactId",
    "lawyers",
    "publicationLawyers",
    "lawyer",
    "plaintiff",
    "defendant",
    "author",
    "responsible",
    "representatives",
    "participants",
    "involved",
    "name",
    "nome",
    "displayName",
    "email",
    "phone",
    "mobile",
    "document",
    "cpf",
    "cnpj",
    "address",
    "title",
    "text",
    "description",
    "notes",
    "rawHtml",
    "fullText",
    "workNotes",
    "treatmentNote",
    "lastMovement",
    "subject",
    "detail",
    "complement",
    "metadata",
    "summary",
    "context",
    "tags",
    "origin",
    "entities",
    "label",
    "identifier",
    "movements",
    "linkedWorkActions",
    "documentType",
    "sourceDocumentId",
];

/// Partição de escopo de um registro: `"office"` ou `"private:<dono>"`.
pub fn scope_partition(
    scope: Option<&str>,
    private_owner: Option<&str>,
    owner: Option<&str>,
) -> String {
    if is_private_scope(scope, private_owner, owner) {
        match first_non_empty(&[private_owner, owner]) {
            Some(donor) => format!("private:{donor}"),
            None => "private:".to_string(),
        }
    } else {
        "office".to_string()
    }
}

fn first_non_empty<'a>(values: &[Option<&'a str>]) -> Option<&'a str> {
    values
        .iter()
        .flatten()
        .find(|s| !s.trim().is_empty())
        .map(|s| s.trim())
}

/// Verdadeiro quando o registro é particular: escopo `private` declarado
/// ou dono informado (mesma regra conservadora adotada no ATRIUM: qualquer
/// dono declarado torna o registro particular e visível só ao dono, sem
/// confundir `restricted`/segredo com privacidade de dono).
pub fn is_private_scope(
    scope: Option<&str>,
    private_owner: Option<&str>,
    owner: Option<&str>,
) -> bool {
    scope
        .map(|s| s.trim().eq_ignore_ascii_case("private"))
        .unwrap_or(false)
        || first_non_empty(&[private_owner, owner]).is_some()
}

/// Dono efetivo do registro particular, quando houver.
pub fn private_owner_of(private_owner: Option<&str>, owner: Option<&str>) -> Option<String> {
    first_non_empty(&[private_owner, owner]).map(str::to_string)
}

/// O dono informado corresponde ao usuário (por id ou nome de usuário)?
pub fn owner_matches(owner: Option<&str>, user: &UserAccess) -> bool {
    let Some(owner) = first_non_empty(&[owner]) else {
        return false;
    };
    owner == user.identity()
        || (!user.username.is_empty() && owner == user.username)
        || (!user.user_id.is_empty() && owner == user.user_id)
}

/// Verdadeiro quando o escopo particular pertence ao usuário.
pub fn is_owned_by(
    scope: Option<&str>,
    private_owner: Option<&str>,
    owner: Option<&str>,
    user: &UserAccess,
) -> bool {
    if !is_private_scope(scope, private_owner, owner) {
        return false;
    }
    owner_matches(private_owner.or(owner), user)
}

/// Verdadeiro quando o registro particular pertence ao usuário, usando a
/// ordem do Senda para o dono: `privateOwnerUserId` → `ownerUserId` →
/// `createdByUserId`. O criador só vale como dono quando não há dono
/// particular declarado; nunca o sobrescreve.
fn private_owner_matches(
    scope: Option<&str>,
    private_owner: Option<&str>,
    owner: Option<&str>,
    creator: Option<&str>,
    user: &UserAccess,
) -> bool {
    if !is_private_scope(scope, private_owner, owner) {
        return false;
    }
    owner_matches(first_non_empty(&[private_owner, owner, creator]), user)
}

/// Localiza o processo vinculado a um registro dependente, por id ou
/// número (com ou sem pontuação), como `processForRecord` do Senda.
///
/// Regras do índice: id explícito é encontrado inclusive em registro
/// suprimido (o chamador decide bloquear); chaves de número ignoram
/// registros suprimidos e processo do escritório vence registro privado
/// com o mesmo número CNJ.
pub fn process_for_record<'a>(
    processes: &'a [Processo],
    process_id: Option<&str>,
    process_number: &str,
) -> Option<&'a Processo> {
    let id = process_id.map(str::trim).filter(|s| !s.is_empty());
    if let Some(id) = id {
        if let Some(process) = processes.iter().find(|p| p.id.trim() == id) {
            return Some(process);
        }
    }
    let number = process_number.trim();
    let digits = clean_cnj(number);
    let matches_number = |p: &Processo| -> bool {
        if p.capture_suppressed {
            return false;
        }
        let candidate = p.number.trim();
        let candidate_digits = clean_cnj(candidate);
        (!number.is_empty() && candidate == number)
            || (!digits.is_empty() && candidate_digits == digits)
    };
    let candidates: Vec<&Processo> = processes.iter().filter(|p| matches_number(p)).collect();
    candidates
        .iter()
        .find(|p| {
            !is_private_scope(
                p.scope.as_deref(),
                p.private_owner_user_id.as_deref(),
                p.owner_user_id.as_deref(),
            )
        })
        .copied()
        .or_else(|| candidates.first().copied())
}

fn process_for_values<'a>(
    processes: &'a [Processo],
    pairs: &[(Option<&str>, &str)],
) -> Option<&'a Processo> {
    for (id, number) in pairs {
        if let Some(found) = process_for_record(processes, *id, number) {
            return Some(found);
        }
    }
    None
}

fn value_str<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a str> {
    value
        .and_then(|v| v.get(key))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn map_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn grant_expiry_ms(grant: &crate::entities::AccessGrant) -> Option<i64> {
    if let Some(ms) = grant.expires_at_ms {
        return Some(ms);
    }
    let raw = grant.expires_at.as_deref()?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(number) = raw.parse::<i64>() {
        return (number > 0).then_some(number);
    }
    if raw.len() == 10 && crate::calendar::is_valid_date_only(raw) {
        return date_only_end_of_day_brt_ms(raw);
    }
    parse_iso_timestamp_ms(raw)
}

fn grant_valid(grant: &crate::entities::AccessGrant, user: &UserAccess, now_ms: i64) -> bool {
    let Some(uid) = grant.user_id.as_deref().map(str::trim) else {
        return false;
    };
    if uid != user.identity() && uid != user.username && uid != user.user_id {
        return false;
    }
    match grant_expiry_ms(grant) {
        Some(expiry) => expiry > now_ms,
        // Texto de expiração inválido nunca autoriza (fail-closed).
        None => grant
            .expires_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none(),
    }
}

/// Acesso a um processo (espelho de `canAccessProcess`).
///
/// `now_ms` é o instante atual em milissegundos informado pela camada de
/// servidor (o núcleo não lê o relógio do sistema); concessões vencidas não
/// autorizam.
pub fn can_access_process(
    user: &UserAccess,
    process: &Processo,
    teams: &[TeamRef],
    now_ms: i64,
) -> bool {
    if process.capture_suppressed {
        return false;
    }
    if is_private_scope(
        process.scope.as_deref(),
        process.private_owner_user_id.as_deref(),
        process.owner_user_id.as_deref(),
    ) {
        return is_owned_by(
            process.scope.as_deref(),
            process.private_owner_user_id.as_deref(),
            process.owner_user_id.as_deref(),
            user,
        );
    }
    if user.has_permission(PERM_OFFICE_MANAGE) || user.has_permission(PERM_PROCESSES_READ_ALL) {
        return true;
    }
    if let (Some(pw), Some(uw)) = (&process.workspace_id, &user.workspace_id) {
        if !pw.is_empty() && !uw.is_empty() && pw != uw {
            return false;
        }
    }
    let ids = [user.user_id.as_str(), user.username.as_str()];
    if process
        .responsible_user_ids
        .iter()
        .any(|r| ids.iter().any(|id| !id.is_empty() && r.trim() == *id))
    {
        return true;
    }
    if !process.assigned_team_ids.is_empty() {
        let assigned: std::collections::HashSet<&str> = process
            .assigned_team_ids
            .iter()
            .map(String::as_str)
            .collect();
        if teams
            .iter()
            .any(|t| assigned.contains(t.id.as_str()) && t.contains(user))
        {
            return true;
        }
    }
    process
        .access_grants
        .iter()
        .any(|g| grant_valid(g, user, now_ms))
}

/// Bloqueio por processo particular vinculado: se o processo existe e é
/// particular de outro dono, o registro dependente fica inacessível.
fn blocked_by_private_process(user: &UserAccess, process: Option<&Processo>) -> bool {
    match process {
        Some(p)
            if is_private_scope(
                p.scope.as_deref(),
                p.private_owner_user_id.as_deref(),
                p.owner_user_id.as_deref(),
            ) =>
        {
            !is_owned_by(
                p.scope.as_deref(),
                p.private_owner_user_id.as_deref(),
                p.owner_user_id.as_deref(),
                user,
            )
        }
        _ => false,
    }
}

/// Acesso a uma publicação (espelho de `canAccessPublication`).
///
/// Publicação particular pertence somente ao dono; alias de fusão e registro
/// suprimido não são visíveis pelo fluxo comum.
pub fn can_access_publication(
    user: &UserAccess,
    publication: &Publicacao,
    processes: &[Processo],
    teams: &[TeamRef],
    now_ms: i64,
) -> bool {
    if publication.capture_suppressed || publication.is_alias() {
        return false;
    }
    let private = is_private_scope(
        publication.scope.as_deref(),
        publication.private_owner_user_id.as_deref(),
        publication.owner_user_id.as_deref(),
    );
    let owned_private = is_owned_by(
        publication.scope.as_deref(),
        publication.private_owner_user_id.as_deref(),
        publication.owner_user_id.as_deref(),
        user,
    );
    if private && !owned_private {
        return false;
    }
    let process = process_for_record(
        processes,
        publication.process_id.as_deref(),
        &publication.process,
    );
    if blocked_by_private_process(user, process) {
        return false;
    }
    if owned_private {
        return true;
    }
    match process {
        Some(p) => can_access_process(user, p, teams, now_ms),
        None => {
            user.has_permission(PERM_PUBLICATIONS_READ_ALL)
                || user.has_permission(PERM_OFFICE_MANAGE)
        }
    }
}

/// Acesso a uma tarefa (espelho de `canAccessTask`).
pub fn can_access_task(
    user: &UserAccess,
    task: &Tarefa,
    processes: &[Processo],
    teams: &[TeamRef],
    now_ms: i64,
) -> bool {
    if task.capture_suppressed {
        return false;
    }
    if is_private_scope(
        task.scope.as_deref(),
        task.private_owner_user_id.as_deref(),
        task.owner_user_id.as_deref(),
    ) {
        return is_owned_by(
            task.scope.as_deref(),
            task.private_owner_user_id.as_deref(),
            task.owner_user_id.as_deref(),
            user,
        );
    }
    let process = process_for_record(processes, task.process_id.as_deref(), &task.process);
    if blocked_by_private_process(user, process) {
        return false;
    }
    if let Some(p) = process {
        return can_access_process(user, p, teams, now_ms);
    }
    if user.has_permission(PERM_TASKS_READ_ALL) || user.has_permission(PERM_OFFICE_MANAGE) {
        return true;
    }
    let identity = user.identity();
    task.assignee_user_id
        .as_deref()
        .is_some_and(|id| id == identity || id == user.username)
        || task
            .follower_user_ids
            .iter()
            .any(|f| f == identity || f == &user.username)
}

/// Acesso a um contato (espelho reduzido de `canAccessContact`).
pub fn can_access_contact(
    user: &UserAccess,
    contact: &Contato,
    processes: &[Processo],
    teams: &[TeamRef],
    now_ms: i64,
) -> bool {
    if contact.capture_suppressed {
        return false;
    }
    let private = is_private_scope(
        contact.scope.as_deref(),
        contact.private_owner_user_id.as_deref(),
        contact.owner_user_id.as_deref(),
    );
    let owned_private = is_owned_by(
        contact.scope.as_deref(),
        contact.private_owner_user_id.as_deref(),
        contact.owner_user_id.as_deref(),
        user,
    );
    if private && !owned_private {
        return false;
    }
    let extra_process = contact
        .extra
        .get("process")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut linked: Option<&Processo> = process_for_record(processes, None, extra_process);
    if linked.is_none() {
        for number in &contact.related_process_numbers {
            linked = process_for_record(processes, None, number);
            if linked.is_some() {
                break;
            }
        }
    }
    if let Some(p) = linked {
        if blocked_by_private_process(user, Some(p)) {
            return false;
        }
    }
    if private && owned_private {
        return true;
    }
    if user.has_permission(PERM_CLIENTS_READ_ALL)
        || user.has_permission(PERM_CRM_READ_ALL)
        || user.has_permission(PERM_OFFICE_MANAGE)
    {
        return true;
    }
    if owner_matches(contact.owner_user_id.as_deref(), user) {
        return true;
    }
    match linked {
        Some(p) => can_access_process(user, p, teams, now_ms),
        None => false,
    }
}

/// Acesso a um compromisso de agenda (espelho reduzido de `canAccessAgenda`).
pub fn can_access_agenda(
    user: &UserAccess,
    event: &Compromisso,
    processes: &[Processo],
    teams: &[TeamRef],
    now_ms: i64,
) -> bool {
    if event.capture_suppressed {
        return false;
    }
    let private = is_private_scope(
        event.scope.as_deref(),
        event.private_owner_user_id.as_deref(),
        event.owner_user_id.as_deref(),
    );
    let owned_private = is_owned_by(
        event.scope.as_deref(),
        event.private_owner_user_id.as_deref(),
        event.owner_user_id.as_deref(),
        user,
    );
    if private && !owned_private {
        return false;
    }
    let process = process_for_record(processes, event.process_id.as_deref(), &event.process);
    if let Some(p) = process {
        if is_private_scope(
            p.scope.as_deref(),
            p.private_owner_user_id.as_deref(),
            p.owner_user_id.as_deref(),
        ) {
            return is_owned_by(
                p.scope.as_deref(),
                p.private_owner_user_id.as_deref(),
                p.owner_user_id.as_deref(),
                user,
            );
        }
    }
    if private && owned_private {
        return true;
    }
    if user.has_permission(PERM_AGENDA_READ_ALL) || user.has_permission(PERM_OFFICE_MANAGE) {
        return true;
    }
    if owner_matches(event.owner_user_id.as_deref(), user) {
        return true;
    }
    if owner_matches(
        event.extra.get("assigneeUserId").and_then(Value::as_str),
        user,
    ) {
        return true;
    }
    if event
        .extra
        .get("followerUserIds")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .any(|id| owner_matches(Some(id), user))
        })
    {
        return true;
    }
    match process {
        Some(p) => can_access_process(user, p, teams, now_ms),
        None => false,
    }
}

/// O usuário pode gerenciar o financeiro (ler ou administrar)?
pub fn can_manage_finance(user: &UserAccess) -> bool {
    user.has_permission(PERM_FINANCE_READ)
        || user.has_permission(PERM_FINANCE_WRITE)
        || user.has_permission(PERM_OFFICE_MANAGE)
}

/// O usuário pode escrever lançamentos financeiros?
///
/// O bloqueio por plano (`financeBlockedByPlan`) nega a escrita mesmo que o
/// usuário possua `finance.write`/`office.manage`.
pub fn can_write_financial(user: &UserAccess) -> bool {
    if user.finance_blocked_by_plan {
        return false;
    }
    user.has_permission(PERM_FINANCE_WRITE) || user.has_permission(PERM_OFFICE_MANAGE)
}

/// Acesso a um lançamento financeiro (espelho de `canAccessFinancialEntry`).
pub fn can_access_financial_entry(
    user: &UserAccess,
    entry: &LancamentoFinanceiro,
    processes: &[Processo],
    teams: &[TeamRef],
    now_ms: i64,
) -> bool {
    if entry.capture_suppressed {
        return false;
    }
    let process_number = entry
        .extra
        .get("process")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let process_number = if process_number.is_empty() {
        entry
            .extra
            .get("processNumber")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
    } else {
        process_number
    };
    let process_id = entry
        .process_id
        .as_deref()
        .or_else(|| entry.extra.get("processId").and_then(Value::as_str));
    let process = process_for_record(processes, process_id, process_number);
    if let Some(p) = process {
        if is_private_scope(
            p.scope.as_deref(),
            p.private_owner_user_id.as_deref(),
            p.owner_user_id.as_deref(),
        ) {
            return is_owned_by(
                p.scope.as_deref(),
                p.private_owner_user_id.as_deref(),
                p.owner_user_id.as_deref(),
                user,
            );
        }
    }
    if is_private_scope(
        entry.scope.as_deref(),
        entry.private_owner_user_id.as_deref(),
        entry.owner_user_id.as_deref(),
    ) {
        return private_owner_matches(
            entry.scope.as_deref(),
            entry.private_owner_user_id.as_deref(),
            entry.owner_user_id.as_deref(),
            entry.created_by_user_id.as_deref(),
            user,
        );
    }
    if can_manage_finance(user) {
        return true;
    }
    match process {
        Some(p) => can_access_process(user, p, teams, now_ms),
        None => owner_matches(entry.created_by_user_id.as_deref(), user),
    }
}

/// Acesso a um cálculo salvo (espelho reduzido de `canAccessCalculation`).
pub fn can_access_calculation(
    user: &UserAccess,
    calc: &CalculoSalvo,
    processes: &[Processo],
    teams: &[TeamRef],
    now_ms: i64,
) -> bool {
    if calc.capture_suppressed {
        return false;
    }
    if is_private_scope(
        calc.scope.as_deref(),
        calc.private_owner_user_id.as_deref(),
        calc.owner_user_id.as_deref(),
    ) {
        return private_owner_matches(
            calc.scope.as_deref(),
            calc.private_owner_user_id.as_deref(),
            calc.owner_user_id.as_deref(),
            calc.created_by_user_id.as_deref(),
            user,
        );
    }
    let process_number = map_str(&calc.extra, "process").unwrap_or("");
    let process_number = if process_number.is_empty() {
        map_str(&calc.extra, "processNumber").unwrap_or("")
    } else {
        process_number
    };
    let process_id = map_str(&calc.extra, "processId");
    let input_id = value_str(Some(&calc.entrada), "processId");
    let input_number = value_str(Some(&calc.entrada), "process").unwrap_or("");
    let input_number = if input_number.is_empty() {
        value_str(Some(&calc.entrada), "processNumber").unwrap_or("")
    } else {
        input_number
    };
    let process = process_for_values(
        processes,
        &[(process_id, process_number), (input_id, input_number)],
    );
    if let Some(p) = process {
        if is_private_scope(
            p.scope.as_deref(),
            p.private_owner_user_id.as_deref(),
            p.owner_user_id.as_deref(),
        ) {
            return is_owned_by(
                p.scope.as_deref(),
                p.private_owner_user_id.as_deref(),
                p.owner_user_id.as_deref(),
                user,
            );
        }
        return can_access_process(user, p, teams, now_ms);
    }
    if user.has_permission(PERM_OFFICE_MANAGE)
        || user.has_permission(PERM_PROCESSES_READ_ALL)
        || user.has_permission(PERM_FINANCE_READ)
    {
        return true;
    }
    if owner_matches(calc.created_by_user_id.as_deref(), user) {
        return true;
    }
    if let Some(actor) = calc.created_by.as_deref().map(str::trim) {
        if !actor.is_empty() {
            return actor == user.display_name.as_deref().unwrap_or("") || actor == user.username;
        }
    }
    true
}

/// Publicações pendentes de triagem visíveis ao usuário.
///
/// Publicação particular de outro dono nunca entra na contagem: é
/// invisível para terceiros e não se torna pendência deles. Aliases de
/// fusão, registros suprimidos e publicações que o usuário não pode acessar
/// também ficam fora.
pub fn pending_publications_for(
    state: &AppState,
    user: &UserAccess,
    teams: &[TeamRef],
    now_ms: i64,
) -> usize {
    state
        .intimations
        .iter()
        .filter(|p| p.treatment_status.is_pending())
        .filter(|p| can_access_publication(user, p, &state.processes, teams, now_ms))
        .count()
}

/// Verdadeiro quando o mapa de extensões sinaliza segredo de justiça.
pub fn extra_is_secret(extra: &Map<String, Value>) -> bool {
    for key in [
        "secrecy",
        "restricted",
        "segredoJustica",
        "secretJustice",
        "secret",
        "segredo",
        "isSecret",
    ] {
        if extra.get(key).is_some_and(|v| v.as_bool() == Some(true)) {
            return true;
        }
    }
    if let Some(meta) = extra.get("domicilioMeta").and_then(Value::as_object) {
        if meta
            .get("segredoJustica")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return true;
        }
        if meta
            .get("nivelSigilo")
            .and_then(Value::as_f64)
            .is_some_and(|n| n > 0.0)
        {
            return true;
        }
    }
    false
}

/// Segredo de justiça de um processo (tipado ou nas extensões).
pub fn process_is_secret(process: &Processo) -> bool {
    process.secrecy || process.restricted || extra_is_secret(&process.extra)
}

/// Segredo de justiça de uma publicação (tipado ou nas extensões).
pub fn publication_is_secret(publication: &Publicacao) -> bool {
    publication.restricted || publication.secrecy || extra_is_secret(&publication.extra)
}

fn key_is_sensitive(key: &str) -> bool {
    SECRET_MASK_KEYS.contains(&key)
}

fn is_safe_metadata_key(key: &str) -> bool {
    matches!(
        key,
        "id" | "externalId"
            | "process"
            | "processNumber"
            | "number"
            | "processId"
            | "court"
            | "date"
            | "publishedAt"
            | "disponibilizadoEm"
            | "sourceReportedAt"
            | "sourceCollectedAt"
            | "createdAt"
            | "updatedAt"
            | "status"
            | "treatmentStatus"
            | "type"
            | "source"
            | "event"
            | "scope"
            | "role"
            | "uf"
            | "secret"
            | "secrecy"
            | "restricted"
            | "originNumbers"
            | "deadline"
            | "fatalDeadline"
            | "deadlineSource"
            | "sourceReportedDeadlineAt"
            | "sourceReportedDeadlineSource"
            | "dataFinalCiencia"
            | "noticeDeadlineAt"
            | "treatmentStartedAt"
            | "treatedAt"
            | "discardedAt"
            | "treatmentSource"
            | "treatmentTaskId"
            | "taskId"
            | "intimationId"
            | "intimationKey"
            | "sourceIntimationId"
            | "publicationId"
            | "ownerType"
            | "active"
            | "unread"
    )
}

fn mask_object(map: &Map<String, Value>, force: bool) -> Value {
    let mut out = Map::with_capacity(map.len());
    for (key, item) in map {
        if key_is_sensitive(key) || (force && !is_safe_metadata_key(key)) {
            out.insert(key.clone(), mask_inner(item, true));
        } else {
            out.insert(key.clone(), mask_inner(item, false));
        }
    }
    Value::Object(out)
}

fn mask_inner(value: &Value, force: bool) -> Value {
    match value {
        Value::Object(map) => mask_object(map, force),
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| mask_inner(item, force)).collect())
        }
        Value::String(text) => {
            if force && !text.trim().is_empty() {
                Value::String(SEGREDO_PLACEHOLDER.to_string())
            } else {
                value.clone()
            }
        }
        other => other.clone(),
    }
}

/// Mascara nomes/partes e dados sensíveis de um valor JSON sob segredo de
/// justiça.
///
/// No topo do registro (objeto ou array), qualquer texto fora da allowlist de
/// metadados seguros ([`is_safe_metadata_key`]) ou em chave sensível
/// ([`SECRET_MASK_KEYS`]) é substituído por [`SEGREDO_PLACEHOLDER`]. O número
/// do processo, datas, status, fonte e evento permanecem visíveis, como na
/// leitura do Senda; metadados documentais (`metadata`, `summary`, `context`,
/// `tags`, `origin`, `entities[].label/identifier`), notas de tratamento,
/// andamentos e partes são mascarados. A máscara é uma cópia: nunca altera o
/// registro persistido.
pub fn mask_secret_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => mask_object(map, true),
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| mask_inner(item, true)).collect())
        }
        Value::String(text) if !text.trim().is_empty() => {
            Value::String(SEGREDO_PLACEHOLDER.to_string())
        }
        other => other.clone(),
    }
}

/// Cópia mascarada de um processo sob segredo de justiça.
/// `Err` somente em falha de serialização interna (não deve ocorrer).
pub fn mask_process_secret(process: &Processo) -> Result<Processo> {
    if !process_is_secret(process) {
        return Ok(process.clone());
    }
    let value = serde_json::to_value(process)?;
    let masked = mask_secret_value(&value);
    Ok(serde_json::from_value(masked)?)
}

/// Cópia mascarada de uma publicação sob segredo de justiça.
pub fn mask_publication_secret(publication: &Publicacao) -> Result<Publicacao> {
    if !publication_is_secret(publication) {
        return Ok(publication.clone());
    }
    let value = serde_json::to_value(publication)?;
    let masked = mask_secret_value(&value);
    Ok(serde_json::from_value(masked)?)
}
