//! Resolução oficial de responsáveis de tarefa por membro do escritório.
//!
//! Portado de `lib/tasks/task-assignees.mjs` do Senda: mesma normalização,
//! mesma semântica determinística e sem dependências externas.
//!
//! Regras principais:
//! - membros com `status === "inactive"` são ignorados no índice;
//! - nome ambíguo (presente em mais de um membro ativo) resulta em `None`,
//!   nunca inventando vínculo;
//! - `assigneeUserId` válido tem precedência sobre `responsible`; se apontar
//!   para id desconhecido ou inativo, tenta-se resolver por `responsible`;
//! - `followerUserIds` preserva ids válidos primeiro e depois resolve
//!   `responsibles` (array ou texto separado por `,`/`;`), sem duplicar o
//!   responsável principal e com teto de [`MAX_TASK_FOLLOWERS`].

use crate::entities::Tarefa;
use crate::text::strip_accents_lowercase;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Limite padrão de ids retornados por [`resolve_member_id_list`].
pub const DEFAULT_MEMBER_ID_LIST_CAP: usize = 10;
/// Limite máximo de seguidores em [`resolve_task_assignees`].
pub const MAX_TASK_FOLLOWERS: usize = 20;

#[derive(Debug, Clone, Copy)]
enum NameEntry<'a> {
    Unique(usize, &'a Value),
    Ambiguous,
}

/// Índice determinístico de membros ativos por id e por chave normalizada.
#[derive(Debug, Clone)]
pub struct MemberIndex<'a> {
    by_id: BTreeMap<String, &'a Value>,
    by_name: BTreeMap<String, NameEntry<'a>>,
}

impl<'a> MemberIndex<'a> {
    /// Busca membro ativo pelo identificador exato (`id` ou fallback `username`).
    pub fn get_by_id(&self, id: &str) -> Option<&'a Value> {
        let key = id.trim();
        if key.is_empty() {
            None
        } else {
            self.by_id.get(key).copied()
        }
    }

    /// Busca membro ativo pela chave normalizada (`displayName`, `username` ou
    /// `email`). Retorna `None` quando ausente ou ambíguo.
    pub fn get_by_name(&self, name: &str) -> Option<&'a Value> {
        let key = normalize_member_key(name);
        if key.is_empty() {
            return None;
        }
        match self.by_name.get(&key) {
            Some(NameEntry::Unique(_, member)) => Some(*member),
            _ => None,
        }
    }

    /// Indica se a chave normalizada corresponde a mais de um membro ativo.
    pub fn is_ambiguous(&self, name: &str) -> bool {
        let key = normalize_member_key(name);
        !key.is_empty() && matches!(self.by_name.get(&key), Some(NameEntry::Ambiguous))
    }

    /// Quantidade de membros ativos indexados por id.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Indica se não há membros ativos indexados.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

/// Resultado da resolução de responsável principal e seguidores de uma tarefa.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedTaskAssignees {
    /// Identificador do membro responsável principal, ou `None` quando não
    /// houver vínculo inequívoco com membro ativo.
    pub assignee_user_id: Option<String>,
    /// Identificadores únicos de seguidores ativos (sem incluir o principal).
    pub follower_user_ids: Vec<String>,
}

fn js_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

fn value_to_str(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(items) => items.iter().map(value_to_str).collect::<Vec<_>>().join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

fn js_truthy_str(value: &Value) -> String {
    if js_truthy(Some(value)) {
        value_to_str(value)
    } else {
        String::new()
    }
}

fn js_or_string(first: Option<&Value>, second: Option<&Value>) -> String {
    if js_truthy(first) {
        first.map(value_to_str).unwrap_or_default()
    } else if js_truthy(second) {
        second.map(value_to_str).unwrap_or_default()
    } else {
        String::new()
    }
}

/// Normaliza nome/login/e-mail para comparação: remove acentos (incluindo
/// marcas combinantes NFD U+0300–U+036F), baixa caixa (compatível com pt-BR)
/// e aplica `trim`.
pub fn normalize_member_key(value: &str) -> String {
    strip_accents_lowercase(value).trim().to_string()
}

/// Divide uma lista textual de responsáveis separada por `,` ou `;`.
pub fn split_member_names(raw: &str) -> Vec<String> {
    raw.split([',', ';']).map(str::to_string).collect()
}

fn names_from_value(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items.iter().map(js_truthy_str).collect(),
        Some(other) if js_truthy(Some(other)) => split_member_names(&value_to_str(other)),
        _ => Vec::new(),
    }
}

fn member_candidates(member: &Value) -> Vec<String> {
    let Some(map) = member.as_object() else {
        return Vec::new();
    };
    ["displayName", "username", "email"]
        .into_iter()
        .filter_map(|field| map.get(field).map(js_truthy_str))
        .map(|raw| normalize_member_key(&raw))
        .filter(|key| !key.is_empty())
        .collect()
}

/// Retorna o identificador estável do membro (`id` ou fallback `username`),
/// com `trim`, ou `None` quando vazio.
pub fn member_id_of(member: &Value) -> Option<String> {
    let map = member.as_object()?;
    let raw = js_or_string(map.get("id"), map.get("username"));
    let clean = raw.trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

/// Constrói o índice determinístico de membros ativos (`status != "inactive"`).
pub fn build_member_index<'a>(members: &'a [Value]) -> MemberIndex<'a> {
    let mut by_id: BTreeMap<String, &'a Value> = BTreeMap::new();
    let mut by_name: BTreeMap<String, NameEntry<'a>> = BTreeMap::new();
    for (idx, member) in members.iter().enumerate() {
        let Some(map) = member.as_object() else {
            continue;
        };
        if map.get("status").and_then(Value::as_str) == Some("inactive") {
            continue;
        }
        let id = js_or_string(map.get("id"), map.get("username"))
            .trim()
            .to_string();
        if id.is_empty() {
            continue;
        }
        by_id.entry(id).or_insert(member);
        for key in member_candidates(member) {
            match by_name.get(&key) {
                Some(NameEntry::Unique(existing_idx, _)) if *existing_idx != idx => {
                    by_name.insert(key, NameEntry::Ambiguous);
                }
                None => {
                    by_name.insert(key, NameEntry::Unique(idx, member));
                }
                _ => {}
            }
        }
    }
    MemberIndex { by_id, by_name }
}

/// Encontra exatamente um membro ativo correspondente ao nome/login/e-mail.
/// Retorna `None` para vazio, inativo, ausente ou ambíguo.
pub fn match_member_by_name<'a>(members: &'a [Value], name: &str) -> Option<&'a Value> {
    let key = normalize_member_key(name);
    if key.is_empty() {
        return None;
    }
    let index = build_member_index(members);
    index.get_by_name(&key)
}

/// Conjunto de chaves (brutas com `trim` e normalizadas) associadas ao membro.
pub fn member_keys(member: &Value) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let Some(map) = member.as_object() else {
        return keys;
    };
    for field in ["id", "username", "displayName", "email"] {
        let Some(val) = map.get(field) else {
            continue;
        };
        if !js_truthy(Some(val)) {
            continue;
        }
        let raw = value_to_str(val);
        let clean = raw.trim();
        if !clean.is_empty() {
            keys.insert(clean.to_string());
        }
        let normalized = normalize_member_key(&raw);
        if !normalized.is_empty() {
            keys.insert(normalized);
        }
    }
    keys
}

/// Indica se um item atribuído a `ids` e/ou `names` é visível ao membro `me`.
///
/// Espelha `itemVisibleToMember` do Senda:
/// - sem `me` (ou `null`), retorna `true`;
/// - se `ids` contém algum identificador não vazio, decide exclusivamente por
///   `ids` (nunca faz fallback para `names`);
/// - sem `ids`, se `names` também for vazio retorna `true`, caso contrário
///   exige correspondência normalizada.
pub fn item_visible_to_member(me: Option<&Value>, ids: &[String], names: &[String]) -> bool {
    let Some(me) = me else {
        return true;
    };
    if me.is_null() || matches!(me, Value::Bool(false)) {
        return true;
    }
    let keys = member_keys(me);
    let clean_ids: Vec<&str> = ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if clean_ids.iter().any(|id| keys.contains(*id)) {
        return true;
    }
    if !clean_ids.is_empty() {
        return false;
    }
    let clean_names: Vec<String> = names
        .iter()
        .map(|s| normalize_member_key(s))
        .filter(|s| !s.is_empty())
        .collect();
    if clean_names.is_empty() {
        return true;
    }
    clean_names.iter().any(|name| keys.contains(name))
}

/// Variante de [`item_visible_to_member`] que aceita valores JSON brutos
/// (`names` pode ser array ou string separada por `,`/`;`).
pub fn item_visible_to_member_values(
    me: Option<&Value>,
    ids: Option<&Value>,
    names: Option<&Value>,
) -> bool {
    let parsed_ids: Vec<String> = match ids {
        Some(Value::Array(items)) => items.iter().map(js_truthy_str).collect(),
        _ => Vec::new(),
    };
    let parsed_names = names_from_value(names);
    item_visible_to_member(me, &parsed_ids, &parsed_names)
}

/// Resolve uma lista de nomes (array ou string separada por `,`/`;`) em ids
/// únicos de membros ativos, até `cap` itens. Nomes ambíguos, inativos ou
/// desconhecidos são descartados.
pub fn resolve_member_id_list(names: &Value, members: &[Value], cap: usize) -> Vec<String> {
    let index = build_member_index(members);
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    for name in names_from_value(Some(names)) {
        let Some(member) = index.get_by_name(&name) else {
            continue;
        };
        let Some(id) = member_id_of(member) else {
            continue;
        };
        if ids.len() >= cap || !seen.insert(id.clone()) {
            continue;
        }
        ids.push(id);
    }
    ids
}

fn resolve_assignees_parts(
    raw_assignee_user_id: Option<&str>,
    raw_responsible: Option<&str>,
    follower_ids: &[String],
    responsible_names: &[String],
    members: &[Value],
) -> ResolvedTaskAssignees {
    let index = build_member_index(members);
    let mut assignee: Option<&Value> = None;
    if let Some(raw_id) = raw_assignee_user_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        assignee = index.get_by_id(raw_id);
    }
    if assignee.is_none() {
        if let Some(name) = raw_responsible {
            assignee = index.get_by_name(name);
        }
    }
    let assignee_user_id = assignee.and_then(member_id_of);

    let mut followers: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    if let Some(ref id) = assignee_user_id {
        seen.insert(id.clone());
    }
    let mut push_id = |raw_id: &str| {
        let clean = raw_id.trim();
        if clean.is_empty()
            || seen.contains(clean)
            || index.get_by_id(clean).is_none()
            || followers.len() >= MAX_TASK_FOLLOWERS
        {
            return;
        }
        seen.insert(clean.to_string());
        followers.push(clean.to_string());
    };

    for id in follower_ids {
        push_id(id);
    }
    for name in responsible_names {
        if let Some(member) = index.get_by_name(name) {
            if let Some(id) = member_id_of(member) {
                push_id(&id);
            }
        }
    }
    ResolvedTaskAssignees {
        assignee_user_id,
        follower_user_ids: followers,
    }
}

/// Resolve `assigneeUserId` e `followerUserIds` de uma tarefa em JSON contra
/// a lista de membros do escritório. Nunca inventa vínculo.
pub fn resolve_task_assignees(task: &Value, members: &[Value]) -> ResolvedTaskAssignees {
    let Some(map) = task.as_object() else {
        return ResolvedTaskAssignees::default();
    };
    let raw_assignee = map
        .get("assigneeUserId")
        .filter(|v| js_truthy(Some(v)))
        .map(value_to_str);
    let raw_responsible = map
        .get("responsible")
        .filter(|v| js_truthy(Some(v)))
        .map(value_to_str);
    let follower_ids: Vec<String> = match map.get("followerUserIds") {
        Some(Value::Array(items)) => items.iter().map(js_truthy_str).collect(),
        _ => Vec::new(),
    };
    let responsible_names = names_from_value(map.get("responsibles"));
    resolve_assignees_parts(
        raw_assignee.as_deref(),
        raw_responsible.as_deref(),
        &follower_ids,
        &responsible_names,
        members,
    )
}

/// Variante tipada de [`resolve_task_assignees`] sobre [`Tarefa`].
pub fn resolve_task_assignees_for_task(task: &Tarefa, members: &[Value]) -> ResolvedTaskAssignees {
    resolve_assignees_parts(
        task.assignee_user_id.as_deref(),
        task.responsible.as_deref(),
        &task.follower_user_ids,
        &task.responsibles,
        members,
    )
}
