//! Formas de vínculo de um registro com processo ou contato.
//!
//! Fonte única: a projeção usa [`object_links`] para decidir o que cada pessoa
//! vê, e a exclusão de cadastro usa [`count_links`] e [`unlink_all`] para
//! contar, avisar e desfazer exatamente os mesmos vínculos.

use crate::cnj::clean_cnj;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// Listas de processos relacionados, por identificador ou número.
pub const RELATED_PROCESS_FIELDS: [&str; 2] = ["relatedProcessNumbers", "linkedProcessIds"];

/// Coleções de histórico: registram o que aconteceu e não são desvinculadas.
pub(crate) const HISTORY_COLLECTIONS: [&str; 3] =
    ["audit", "migrationHistory", "contactMergeHistory"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Process,
    Contact,
}

/// Onde o vínculo está escrito no registro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkSlot {
    /// Par `ownerType`/`ownerId`.
    Owner,
    Field(&'static str),
    /// Item de uma das [`RELATED_PROCESS_FIELDS`].
    ListItem(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordLink<'a> {
    pub slot: LinkSlot,
    pub value: &'a str,
    /// O valor também pode ser o número do processo.
    pub accepts_number: bool,
    /// Vínculo explícito: se o destino não existe, o registro fica oculto.
    pub required: bool,
}

fn text<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Vínculos escritos diretamente no objeto (sem olhar `entrada`).
pub fn object_links(obj: &Value, kind: LinkKind) -> Vec<RecordLink<'_>> {
    let (owner_type, prefix, fields): (&str, &str, &[(&'static str, bool, bool)]) = match kind {
        LinkKind::Process => (
            "process",
            "process:",
            &[
                ("processId", true, true),
                ("process", true, false),
                ("processNumber", true, false),
            ],
        ),
        LinkKind::Contact => (
            "contact",
            "contact:",
            &[("contactId", false, true), ("clientContactId", false, true)],
        ),
    };
    let mut out = Vec::new();
    if let (Some(declared), Some(value)) = (text(obj, "ownerType"), text(obj, "ownerId")) {
        if declared.eq_ignore_ascii_case(owner_type) {
            out.push(RecordLink {
                slot: LinkSlot::Owner,
                value,
                accepts_number: false,
                required: true,
            });
        }
    }
    for (field, accepts_number, required) in fields {
        if let Some(value) = text(obj, field) {
            out.push(RecordLink {
                slot: LinkSlot::Field(field),
                value,
                accepts_number: *accepts_number,
                required: *required,
            });
        }
    }
    if let Some(value) = text(obj, "linkId").and_then(|link| link.strip_prefix(prefix)) {
        out.push(RecordLink {
            slot: LinkSlot::Field("linkId"),
            value,
            accepts_number: false,
            required: true,
        });
    }
    out
}

/// Processo ou contato procurado nos vínculos de outros registros.
#[derive(Debug, Clone)]
pub struct LinkTarget {
    kind: LinkKind,
    ids: BTreeSet<String>,
    numbers: BTreeSet<String>,
    /// Nome do contato: processos antigos só guardam o nome do cliente.
    name: String,
}

fn key(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn number_keys(record: &Value) -> BTreeSet<String> {
    ["number", "processNumber"]
        .iter()
        .filter_map(|field| text(record, field))
        .flat_map(|raw| [key(raw), clean_cnj(raw)])
        .filter(|value| !value.is_empty())
        .collect()
}

fn names_contact_by_id(record: &Value) -> bool {
    [Some(record), record.get("entrada")]
        .into_iter()
        .flatten()
        .any(|obj| {
            !object_links(obj, LinkKind::Contact).is_empty() || text(obj, "clientId").is_some()
        })
}

fn records<'a>(state: &'a Value, name: &str) -> &'a [Value] {
    state
        .get(name)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

impl LinkTarget {
    /// Número repetido em outro processo não identifica este: só o id vale.
    pub fn process(state: &Value, process: &Value) -> Self {
        let ids: BTreeSet<String> = ["id", "processId"]
            .iter()
            .filter_map(|field| text(process, field))
            .map(key)
            .collect();
        let mut numbers = number_keys(process);
        for other in records(state, "processes") {
            if text(other, "id").is_some_and(|id| !ids.contains(&key(id))) {
                let taken = number_keys(other);
                numbers.retain(|number| !taken.contains(number));
            }
        }
        Self {
            kind: LinkKind::Process,
            ids,
            numbers,
            name: String::new(),
        }
    }

    /// Nome repetido em outro contato não identifica este: só o id vale.
    pub fn contact(state: &Value, contact: &Value) -> Self {
        let id = text(contact, "id").map(key);
        let name = text(contact, "name")
            .map(str::to_lowercase)
            .unwrap_or_default();
        let shared = records(state, "contacts").iter().any(|other| {
            text(other, "id").map(key) != id
                && text(other, "name").is_some_and(|value| value.to_lowercase() == name)
        });
        Self {
            kind: LinkKind::Contact,
            ids: id.into_iter().collect(),
            numbers: BTreeSet::new(),
            name: if shared { String::new() } else { name },
        }
    }

    /// Ignora o nome: ele é texto do processo e não some com o contato.
    pub(crate) fn without_name(mut self) -> Self {
        self.name.clear();
        self
    }

    fn own_collection(&self) -> &'static str {
        match self.kind {
            LinkKind::Process => "processes",
            LinkKind::Contact => "contacts",
        }
    }

    fn matches(&self, value: &str, accepts_number: bool) -> bool {
        self.ids.contains(&key(value))
            || (accepts_number
                && (self.numbers.contains(&key(value)) || self.numbers.contains(&clean_cnj(value))))
    }

    fn slots_in(&self, collection: &str, obj: &Value) -> Vec<LinkSlot> {
        let mut out: Vec<LinkSlot> = object_links(obj, self.kind)
            .into_iter()
            .filter(|link| self.matches(link.value, link.accepts_number))
            .map(|link| link.slot)
            .collect();
        match self.kind {
            LinkKind::Process => {
                for field in RELATED_PROCESS_FIELDS {
                    let related = obj.get(field).and_then(Value::as_array);
                    if related
                        .into_iter()
                        .flatten()
                        .any(|item| item.as_str().is_some_and(|value| self.matches(value, true)))
                    {
                        out.push(LinkSlot::ListItem(field));
                    }
                }
            }
            LinkKind::Contact => {
                // `clientId` vem de bases antigas; a projeção não o usa.
                if text(obj, "clientId").is_some_and(|value| self.matches(value, false)) {
                    out.push(LinkSlot::Field("clientId"));
                }
                if collection == "processes"
                    && !self.name.is_empty()
                    && !names_contact_by_id(obj)
                    && text(obj, "client").is_some_and(|name| name.to_lowercase() == self.name)
                {
                    out.push(LinkSlot::Field("client"));
                }
            }
        }
        out
    }

    /// Desfaz os vínculos do registro com o alvo. Devolve se havia algum.
    pub fn unlink(&self, collection: &str, record: &mut Value) -> bool {
        if !self.is_linked(collection, record) {
            return false;
        }
        self.remove_from(collection, record);
        if let Some(entrada) = record.get_mut("entrada") {
            self.remove_from("entrada", entrada);
        }
        true
    }

    fn is_linked(&self, collection: &str, record: &Value) -> bool {
        if collection == self.own_collection()
            && text(record, "id").is_some_and(|id| self.ids.contains(&key(id)))
        {
            return false;
        }
        !self.slots_in(collection, record).is_empty()
            || record
                .get("entrada")
                .is_some_and(|entrada| !self.slots_in("entrada", entrada).is_empty())
    }

    fn remove_from(&self, collection: &str, obj: &mut Value) {
        let slots = self.slots_in(collection, obj);
        let Some(map) = obj.as_object_mut() else {
            return;
        };
        for slot in slots {
            match slot {
                LinkSlot::Owner => {
                    map.remove("ownerType");
                    map.remove("ownerId");
                }
                LinkSlot::Field(field) => {
                    map.remove(field);
                }
                LinkSlot::ListItem(field) => self.remove_items(map, field),
            }
        }
    }

    fn remove_items(&self, map: &mut Map<String, Value>, field: &str) {
        if let Some(Value::Array(items)) = map.get_mut(field) {
            items.retain(|item| !item.as_str().is_some_and(|value| self.matches(value, true)));
        }
    }
}

/// Quantos registros do estado apontam para o alvo, por qualquer forma.
pub fn count_links(state: &Value, target: &LinkTarget) -> usize {
    state
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| !HISTORY_COLLECTIONS.contains(&name.as_str()))
        .filter_map(|(name, value)| Some((name, value.as_array()?)))
        .map(|(name, items)| {
            items
                .iter()
                .filter(|item| target.is_linked(name, item))
                .count()
        })
        .sum()
}

/// Desfaz os mesmos vínculos que [`count_links`] conta. Devolve quantos registros mudaram.
pub fn unlink_all(state: &mut Value, target: &LinkTarget) -> usize {
    let mut changed = 0;
    for (name, value) in state.as_object_mut().into_iter().flatten() {
        if HISTORY_COLLECTIONS.contains(&name.as_str()) {
            continue;
        }
        for item in value.as_array_mut().into_iter().flatten() {
            changed += usize::from(target.unlink(name, item));
        }
    }
    changed
}

/// Quantos processos o próprio registro cita, por qualquer forma.
pub fn process_link_count(record: &Value) -> usize {
    let listed: usize = RELATED_PROCESS_FIELDS
        .iter()
        .filter_map(|field| record.get(*field).and_then(Value::as_array))
        .map(Vec::len)
        .sum();
    object_links(record, LinkKind::Process).len() + listed
}
