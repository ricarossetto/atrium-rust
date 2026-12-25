//! Cadastros de contato, processo e lançamento financeiro.
//!
//! Validação de formulário e mutação do JSON do schema 12. A interface só
//! prepara o pedido; o servidor decide permissão, privacidade e revisão.

use crate::model::{format_brl, parse_reais_to_cents, ContactRole};
use serde_json::{json, Map, Value};

/// Rascunho do formulário de contato.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactDraft {
    pub id: Option<String>,
    pub name: String,
    pub role: ContactRole,
    pub document: String,
    pub phone: String,
    pub email: String,
    pub city: String,
    pub state: String,
    pub address: String,
    pub notes: String,
    pub private_scope: bool,
}

impl Default for ContactDraft {
    fn default() -> Self {
        Self {
            id: None,
            name: String::new(),
            role: ContactRole::Cliente,
            document: String::new(),
            phone: String::new(),
            email: String::new(),
            city: String::new(),
            state: String::new(),
            address: String::new(),
            notes: String::new(),
            private_scope: false,
        }
    }
}

/// Rascunho do formulário de processo.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessDraft {
    pub id: Option<String>,
    pub number: String,
    pub no_number_reason: String,
    pub client: String,
    pub contact_id: String,
    pub opposing: String,
    pub court: String,
    pub area: String,
    pub action_type: String,
    pub notes: String,
    pub secrecy: bool,
    pub private_scope: bool,
}

/// Tipo de lançamento aceito no formulário.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinanceKind {
    Despesa,
    Parcela,
    Recebimento,
}

impl FinanceKind {
    pub const ALL: [FinanceKind; 3] = [
        FinanceKind::Despesa,
        FinanceKind::Parcela,
        FinanceKind::Recebimento,
    ];

    pub fn key(self) -> &'static str {
        match self {
            FinanceKind::Despesa => "despesa",
            FinanceKind::Parcela => "parcela",
            FinanceKind::Recebimento => "recebimento",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            FinanceKind::Despesa => "Despesa",
            FinanceKind::Parcela => "Parcela",
            FinanceKind::Recebimento => "Recebimento",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.key() == value)
    }

    pub fn collection(self) -> &'static str {
        match self {
            FinanceKind::Despesa => "expenses",
            FinanceKind::Parcela => "feeInstallments",
            FinanceKind::Recebimento => "receipts",
        }
    }

    pub fn default_status(self) -> &'static str {
        match self {
            FinanceKind::Despesa | FinanceKind::Parcela => "pendente",
            FinanceKind::Recebimento => "recebido",
        }
    }

    pub fn statuses(self) -> &'static [&'static str] {
        match self {
            FinanceKind::Despesa => &["pendente", "pago", "reembolsado"],
            FinanceKind::Parcela => &["pendente", "pago"],
            FinanceKind::Recebimento => &["recebido", "estornado"],
        }
    }
}

/// Filtro da lista financeira, refletido na URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FinanceFilter {
    #[default]
    All,
    Despesa,
    Parcela,
    Recebimento,
}

impl FinanceFilter {
    pub fn key(self) -> &'static str {
        match self {
            FinanceFilter::All => "all",
            FinanceFilter::Despesa => "despesa",
            FinanceFilter::Parcela => "parcela",
            FinanceFilter::Recebimento => "recebimento",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        match value {
            "all" => Some(FinanceFilter::All),
            "despesa" => Some(FinanceFilter::Despesa),
            "parcela" => Some(FinanceFilter::Parcela),
            "recebimento" => Some(FinanceFilter::Recebimento),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            FinanceFilter::All => "Todos",
            FinanceFilter::Despesa => "Despesas",
            FinanceFilter::Parcela => "Parcelas",
            FinanceFilter::Recebimento => "Recebimentos",
        }
    }
}

/// Rascunho do formulário financeiro. O valor digitado permanece texto até a
/// conversão para centavos inteiros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinanceDraft {
    pub id: Option<String>,
    pub kind: FinanceKind,
    pub owner: String,
    pub amount_text: String,
    pub description: String,
    pub date: String,
    pub status: String,
    pub notes: String,
    pub private_scope: bool,
}

impl Default for FinanceDraft {
    fn default() -> Self {
        Self {
            id: None,
            kind: FinanceKind::Despesa,
            owner: "office".to_string(),
            amount_text: String::new(),
            description: String::new(),
            date: String::new(),
            status: FinanceKind::Despesa.default_status().to_string(),
            notes: String::new(),
            private_scope: false,
        }
    }
}

/// Teto de valor aceito na tela e no servidor: R$ 999.999.999,99.
pub const MAX_AMOUNT_CENTS: i64 = 99_999_999_999;

/// Lançamento já projetado para a lista.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinanceEntry {
    pub id: String,
    pub kind: FinanceKind,
    pub owner: String,
    pub owner_label: String,
    pub description: String,
    pub amount_cents: i64,
    pub amount_ok: bool,
    pub status: String,
    pub date: String,
    pub notes: String,
    pub private_scope: bool,
}

impl FinanceEntry {
    pub fn amount_label(&self) -> String {
        if self.amount_ok {
            format_brl(self.amount_cents)
        } else {
            "Valor ilegível".to_string()
        }
    }

    pub fn status_label(&self) -> &'static str {
        match self.status.as_str() {
            "pendente" => "Pendente",
            "pago" => "Pago",
            "reembolsado" => "Reembolsado",
            "recebido" => "Recebido",
            "estornado" => "Estornado",
            _ => "Situação não informada",
        }
    }
}

/// Confere o formulário de contato. Devolve a primeira mensagem em português.
pub fn validate_contact(
    draft: &ContactDraft,
    previous_document: Option<&str>,
) -> Result<(), String> {
    if draft.name.trim().is_empty() {
        return Err("Informe o nome.".to_string());
    }
    if draft.name.trim().chars().count() > 200 {
        return Err("O nome está longo demais.".to_string());
    }
    if !draft.email.trim().is_empty() && !looks_like_email(draft.email.trim()) {
        return Err("Confira o e-mail.".to_string());
    }
    if !draft.phone.trim().is_empty() && !looks_like_phone(draft.phone.trim()) {
        return Err("Confira o telefone.".to_string());
    }
    let document = draft.document.trim();
    if !document.is_empty() {
        let unchanged = previous_document
            .map(|prev| normalize_document(prev) == normalize_document(document))
            .unwrap_or(false);
        if !unchanged && !document_is_valid(document) {
            return Err("Documento inválido. Confira os dígitos do CPF ou CNPJ.".to_string());
        }
    }
    if draft.notes.chars().count() > 2_000 {
        return Err("As anotações estão longas demais.".to_string());
    }
    Ok(())
}

/// Confere o formulário de processo.
pub fn validate_process(
    draft: &ProcessDraft,
    existing_numbers: &[(String, String)],
) -> Result<(), String> {
    if draft.client.trim().is_empty() {
        return Err("Informe o cliente.".to_string());
    }
    let client = normalize_party(&draft.client);
    let opposing = normalize_party(&draft.opposing);
    if !client.is_empty() && client == opposing {
        return Err("A parte contrária não pode ser igual ao cliente.".to_string());
    }
    let digits = digits_only(&draft.number);
    if digits.is_empty() && draft.no_number_reason.trim().is_empty() {
        return Err("Processo sem número: informe o motivo.".to_string());
    }
    if digits.len() == 20 {
        if !cnj_is_valid(&digits) {
            return Err("O dígito verificador do número CNJ não confere.".to_string());
        }
        let current_id = draft.id.as_deref().unwrap_or("");
        if existing_numbers
            .iter()
            .any(|(id, number)| id != current_id && digits_only(number) == digits)
        {
            return Err("Este número CNJ já está cadastrado.".to_string());
        }
    }
    Ok(())
}

/// Confere o formulário financeiro e devolve o valor em centavos.
pub fn validate_finance(draft: &FinanceDraft) -> Result<i64, String> {
    let cents = parse_reais_to_cents(draft.amount_text.trim())
        .ok_or_else(|| "Informe um valor válido.".to_string())?;
    if cents < 0 {
        return Err("O valor não pode ser negativo.".to_string());
    }
    if cents > MAX_AMOUNT_CENTS {
        return Err("O valor ultrapassa o limite permitido.".to_string());
    }
    if draft.kind == FinanceKind::Despesa && draft.description.trim().is_empty() {
        return Err("Descreva a despesa.".to_string());
    }
    if draft.kind == FinanceKind::Parcela && draft.date.trim().is_empty() {
        return Err("Informe o vencimento da parcela.".to_string());
    }
    if !draft.date.trim().is_empty() && !is_date_only(draft.date.trim()) {
        return Err("Informe a data como ano-mês-dia.".to_string());
    }
    if !draft.kind.statuses().contains(&draft.status.as_str()) {
        return Err("Escolha uma situação compatível com o tipo.".to_string());
    }
    if draft.owner == "office" && draft.kind != FinanceKind::Despesa {
        return Err("Sem vínculo, só é possível lançar despesa.".to_string());
    }
    if draft.owner.trim().is_empty() {
        return Err("Escolha o escritório, um processo ou um contato.".to_string());
    }
    if draft.notes.chars().count() > 2_000 {
        return Err("As observações estão longas demais.".to_string());
    }
    Ok(cents)
}

/// Inclui ou atualiza um contato no JSON do estado.
pub fn upsert_contact(
    state: &mut Value,
    draft: &ContactDraft,
    id: &str,
    owner_user_id: Option<&str>,
    now_iso: &str,
) -> Result<(), String> {
    let previous = find_record(state, "contacts", draft.id.as_deref().unwrap_or(id))
        .and_then(|item| item.get("document"))
        .and_then(Value::as_str)
        .map(str::to_string);
    validate_contact(draft, previous.as_deref())?;
    if draft.id.is_none() && find_record(state, "contacts", id).is_some() {
        return Err("Este identificador já existe.".to_string());
    }
    let mut record = find_record(state, "contacts", draft.id.as_deref().unwrap_or(""))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let map = record
        .as_object_mut()
        .ok_or_else(|| "Não foi possível gravar o contato.".to_string())?;
    map.insert("id".into(), json!(id));
    map.insert("name".into(), json!(draft.name.trim()));
    map.insert("contactRole".into(), json!(draft.role.key()));
    map.insert("type".into(), json!(draft.role.key()));
    set_optional(map, "document", draft.document.trim());
    set_optional(map, "phone", draft.phone.trim());
    set_optional(map, "email", draft.email.trim());
    set_optional(map, "city", draft.city.trim());
    set_optional(map, "state", draft.state.trim());
    set_optional(map, "address", draft.address.trim());
    set_optional(map, "notes", draft.notes.trim());
    apply_scope(map, draft.private_scope, owner_user_id);
    map.insert("updatedAt".into(), json!(now_iso));
    if draft.id.is_none() {
        map.insert(
            "registeredAt".into(),
            json!(&now_iso[..now_iso.len().min(10)]),
        );
        map.remove("archivedAt");
        map.remove("archived");
    }
    upsert_in_collection(state, "contacts", id, record)
}

/// Arquiva o contato, preservando vínculos.
pub fn archive_contact(state: &mut Value, id: &str, now_iso: &str) -> Result<(), String> {
    let Some(record) = find_record_mut(state, "contacts", id) else {
        return Err("Contato não encontrado.".to_string());
    };
    let map = record
        .as_object_mut()
        .ok_or_else(|| "Contato inválido.".to_string())?;
    map.insert("archivedAt".into(), json!(now_iso));
    Ok(())
}

/// Remove o contato quando não há vínculo.
pub fn delete_contact(state: &mut Value, id: &str) -> Result<(), String> {
    if contact_has_links(state, id) {
        return Err("Este contato tem vínculos. Arquive em vez de excluir.".to_string());
    }
    remove_from_collection(state, "contacts", id)
}

/// Verdadeiro quando processo, tarefa, publicação, documento ou lançamento cita o contato.
pub fn contact_has_links(state: &Value, id: &str) -> bool {
    let Some(contact) = find_record(state, "contacts", id) else {
        return false;
    };
    if nested_finance_present(contact) {
        return true;
    }
    let contact_name = text_field(contact, "name");
    collection(state, "processes").iter().any(|item| {
        field_eq(item, "contactId", id)
            || field_eq(item, "clientId", id)
            || (!contact_name.is_empty() && field_eq(item, "client", &contact_name))
    }) || collection(state, "tasks")
        .iter()
        .any(|item| field_eq(item, "contactId", id) || field_eq(item, "clientId", id))
        || collection(state, "intimations")
            .iter()
            .chain(collection(state, "publications").iter())
            .any(|item| field_eq(item, "contactId", id))
        || collection(state, "documents")
            .iter()
            .any(|item| field_eq(item, "contactId", id))
}

/// Inclui ou atualiza um processo.
pub fn upsert_process(
    state: &mut Value,
    draft: &ProcessDraft,
    id: &str,
    owner_user_id: Option<&str>,
    now_iso: &str,
) -> Result<(), String> {
    let existing: Vec<(String, String)> = collection(state, "processes")
        .iter()
        .filter_map(|item| {
            Some((
                item.get("id")?.as_str()?.to_string(),
                item.get("number")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ))
        })
        .collect();
    validate_process(draft, &existing)?;
    if draft.id.is_none() && find_record(state, "processes", id).is_some() {
        return Err("Este identificador já existe.".to_string());
    }
    let mut record = find_record(state, "processes", draft.id.as_deref().unwrap_or(""))
        .cloned()
        .unwrap_or_else(|| json!({ "movements": [] }));
    let map = record
        .as_object_mut()
        .ok_or_else(|| "Não foi possível gravar o processo.".to_string())?;
    let digits = digits_only(&draft.number);
    let stored_number = if digits.len() == 20 {
        format_cnj(&digits)
    } else {
        draft.number.trim().to_string()
    };
    map.insert("id".into(), json!(id));
    set_optional(map, "number", &stored_number);
    if digits.is_empty() {
        map.insert(
            "noNumberReason".into(),
            json!(draft.no_number_reason.trim()),
        );
    } else {
        map.remove("noNumberReason");
    }
    map.insert("client".into(), json!(draft.client.trim()));
    let contact_id = resolve_contact_id(state, draft);
    set_optional(map, "contactId", &contact_id);
    set_optional(map, "opposingParty", draft.opposing.trim());
    set_optional(map, "court", draft.court.trim());
    set_optional(map, "actionType", draft.action_type.trim());
    set_optional(map, "area", draft.area.trim());
    set_optional(map, "notes", draft.notes.trim());
    map.insert("secrecy".into(), json!(draft.secrecy));
    apply_scope(map, draft.private_scope, owner_user_id);
    map.insert("updatedAt".into(), json!(now_iso));
    if draft.id.is_none() {
        map.insert(
            "registeredAt".into(),
            json!(&now_iso[..now_iso.len().min(10)]),
        );
    }
    upsert_in_collection(state, "processes", id, record)
}

/// Resume o que está ligado ao processo, para o aviso de exclusão.
pub fn process_link_summary(state: &Value, id: &str) -> String {
    let Some(process) = find_record(state, "processes", id) else {
        return String::new();
    };
    let number = text_field(process, "number");
    let mut parts = Vec::new();
    let finance = nested_finance_count(process);
    if finance > 0 {
        parts.push(format!("{finance} lançamento(s) financeiro(s)"));
    }
    let linked = count_process_links(state, id, &number);
    if linked > 0 {
        parts.push(format!("{linked} registro(s) vinculado(s)"));
    }
    if parts.is_empty() {
        "Nenhum vínculo encontrado. A exclusão remove só o processo.".to_string()
    } else {
        format!(
            "Este processo tem {}. Os lançamentos serão preservados e os demais vínculos serão desfeitos.",
            parts.join(" e ")
        )
    }
}

/// Remove o processo, preserva lançamentos e desfaz todas as formas de vínculo.
pub fn delete_process(state: &mut Value, id: &str) -> Result<(), String> {
    let Some(process) = find_record(state, "processes", id).cloned() else {
        return Err("Registro não encontrado.".to_string());
    };
    let number = text_field(&process, "number");
    unlink_process_references(state, id, &number);
    preserve_nested_finance(state, &process)?;
    unlink_process_references(state, id, &number);
    remove_from_collection(state, "processes", id)?;
    Ok(())
}

/// Lista lançamentos visíveis no JSON já projetado pelo servidor.
pub fn list_finance_entries(state: &Value) -> Vec<FinanceEntry> {
    let mut out = Vec::new();
    for item in collection(state, "officeExpenses") {
        if let Some(entry) = finance_from_item(item, FinanceKind::Despesa, "office", "Escritório")
        {
            out.push(entry);
        }
    }
    for process in collection(state, "processes") {
        let owner = process
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if owner.is_empty() {
            continue;
        }
        let label = process_label(process);
        push_nested(&mut out, process, &owner, &label);
    }
    for contact in collection(state, "contacts") {
        let owner_id = contact
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if owner_id.is_empty() {
            continue;
        }
        let label = contact
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Contato")
            .to_string();
        push_nested(&mut out, contact, &format!("contact:{owner_id}"), &label);
    }
    out
}

/// Inclui ou atualiza despesa, parcela ou recebimento.
pub fn upsert_finance(
    state: &mut Value,
    draft: &FinanceDraft,
    id: &str,
    owner_user_id: Option<&str>,
    now_iso: &str,
) -> Result<(), String> {
    let cents = validate_finance(draft)?;
    if draft.id.is_none() && finance_id_exists(state, id) {
        return Err("Este identificador já existe.".to_string());
    }
    let previous = draft
        .id
        .as_deref()
        .and_then(|existing_id| find_finance_entry(state, existing_id).cloned());
    if let Some(existing_id) = draft.id.as_deref() {
        remove_finance_entry(state, existing_id)?;
    }
    let mut entry = previous
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    entry.insert("id".into(), json!(id));
    entry.insert(
        "description".into(),
        json!(if draft.description.trim().is_empty() {
            draft.kind.label()
        } else {
            draft.description.trim()
        }),
    );
    entry.insert("amount".into(), cents_to_amount_json(cents));
    entry.insert("status".into(), json!(draft.status));
    if draft.kind == FinanceKind::Parcela {
        set_optional(&mut entry, "dueDate", draft.date.trim());
        if draft.status == "pago" {
            set_optional(&mut entry, "paidAt", draft.date.trim());
        }
    } else {
        set_optional(&mut entry, "date", draft.date.trim());
    }
    set_optional(&mut entry, "notes", draft.notes.trim());
    apply_scope(&mut entry, draft.private_scope, owner_user_id);
    entry.insert("updatedAt".into(), json!(now_iso));
    if draft.id.is_none() || !entry.contains_key("createdAt") {
        entry.insert("createdAt".into(), json!(now_iso));
    }
    let record = Value::Object(entry);
    if draft.owner == "office" {
        return push_office_expense(state, record);
    }
    if let Some(contact_id) = draft.owner.strip_prefix("contact:") {
        return push_nested_entry(
            state,
            "contacts",
            contact_id,
            draft.kind.collection(),
            record,
        );
    }
    push_nested_entry(
        state,
        "processes",
        &draft.owner,
        draft.kind.collection(),
        record,
    )
}

/// Remove o lançamento pelo identificador, em qualquer coleção financeira.
pub fn delete_finance(state: &mut Value, id: &str) -> Result<(), String> {
    remove_finance_entry(state, id)
}

/// Converte centavos inteiros no texto decimal de reais, sem ponto flutuante.
pub fn cents_to_amount_json(cents: i64) -> Value {
    Value::String(cents_to_reais_text(cents))
}

fn cents_to_reais_text(cents: i64) -> String {
    let sign_cents = cents.unsigned_abs();
    let reais = sign_cents / 100;
    let frac = sign_cents % 100;
    if cents < 0 {
        if frac == 0 {
            format!("-{reais}")
        } else {
            format!("-{reais}.{frac:02}")
        }
    } else if frac == 0 {
        reais.to_string()
    } else {
        format!("{reais}.{frac:02}")
    }
}

/// Lê o valor gravado e devolve centavos inteiros. Aceita texto novo e número antigo.
pub fn amount_value_to_cents(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => parse_stored_reais(&number.to_string()),
        Value::String(text) => parse_stored_reais(text),
        _ => None,
    }
}

fn parse_stored_reais(raw: &str) -> Option<i64> {
    let text = raw.trim();
    if text.is_empty() || text.contains(['e', 'E']) {
        return None;
    }
    parse_reais_to_cents(text).or_else(|| parse_plain_decimal_cents(text))
}

fn parse_plain_decimal_cents(text: &str) -> Option<i64> {
    let negative = text.starts_with('-');
    let body = text.strip_prefix('-').unwrap_or(text);
    let (reais_text, frac_text) = match body.split_once('.') {
        Some((reais, frac))
            if (1..=2).contains(&frac.len()) && frac.chars().all(|ch| ch.is_ascii_digit()) =>
        {
            (reais, frac)
        }
        None => (body, ""),
        _ => return None,
    };
    if reais_text.is_empty() || !reais_text.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let reais: i64 = reais_text.parse().ok()?;
    let mut frac = frac_text.to_string();
    while frac.len() < 2 {
        frac.push('0');
    }
    let centavos: i64 = if frac.is_empty() {
        0
    } else {
        frac.parse().ok()?
    };
    let cents = reais.checked_mul(100)?.checked_add(centavos)?;
    Some(if negative { -cents } else { cents })
}

pub fn contact_draft_from_state(state: &Value, id: &str) -> Option<ContactDraft> {
    let item = find_record(state, "contacts", id)?;
    Some(ContactDraft {
        id: Some(id.to_string()),
        name: text_field(item, "name"),
        role: ContactRole::from_senda(&first_text(item, &["contactRole", "type", "role"])),
        document: text_field(item, "document"),
        phone: first_text(item, &["phone", "telephone"]),
        email: text_field(item, "email"),
        city: text_field(item, "city"),
        state: text_field(item, "state"),
        address: text_field(item, "address"),
        notes: first_text(item, &["notes", "note"]),
        private_scope: item.get("scope").and_then(Value::as_str) == Some("private"),
    })
}

pub fn process_draft_from_state(state: &Value, id: &str) -> Option<ProcessDraft> {
    let item = find_record(state, "processes", id)?;
    Some(ProcessDraft {
        id: Some(id.to_string()),
        number: text_field(item, "number"),
        no_number_reason: text_field(item, "noNumberReason"),
        client: text_field(item, "client"),
        contact_id: first_text(item, &["contactId", "clientId"]),
        opposing: first_text(item, &["opposingParty", "opposing"]),
        court: text_field(item, "court"),
        area: text_field(item, "area"),
        action_type: first_text(item, &["actionType", "subject"]),
        notes: text_field(item, "notes"),
        secrecy: item
            .get("secrecy")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        private_scope: item.get("scope").and_then(Value::as_str) == Some("private"),
    })
}

pub fn finance_draft_from_entry(entry: &FinanceEntry) -> FinanceDraft {
    FinanceDraft {
        id: Some(entry.id.clone()),
        kind: entry.kind,
        owner: entry.owner.clone(),
        amount_text: cents_to_input(entry.amount_cents),
        description: entry.description.clone(),
        date: entry.date.clone(),
        status: entry.status.clone(),
        notes: entry.notes.clone(),
        private_scope: entry.private_scope,
    }
}

fn cents_to_input(cents: i64) -> String {
    let abs = cents.unsigned_abs();
    format!("{},{:02}", abs / 100, abs % 100)
}

fn push_nested(out: &mut Vec<FinanceEntry>, owner: &Value, owner_key: &str, label: &str) {
    for (kind, collection_name) in [
        (FinanceKind::Despesa, "expenses"),
        (FinanceKind::Parcela, "feeInstallments"),
        (FinanceKind::Recebimento, "receipts"),
    ] {
        if let Some(Value::Array(items)) = owner.get(collection_name) {
            for item in items {
                if let Some(entry) = finance_from_item(item, kind, owner_key, label) {
                    out.push(entry);
                }
            }
        }
    }
}

fn finance_from_item(
    item: &Value,
    kind: FinanceKind,
    owner: &str,
    owner_label: &str,
) -> Option<FinanceEntry> {
    let id = item.get("id")?.as_str()?.trim();
    if id.is_empty() {
        return None;
    }
    let parsed_amount = item.get("amount").and_then(amount_value_to_cents);
    let amount_ok = parsed_amount.is_some();
    let amount_cents = parsed_amount.unwrap_or(0);
    let date = first_text(item, &["date", "dueDate"]);
    Some(FinanceEntry {
        id: id.to_string(),
        kind,
        owner: owner.to_string(),
        owner_label: owner_label.to_string(),
        description: first_text(item, &["description", "title"]),
        amount_cents,
        amount_ok,
        status: {
            let status = text_field(item, "status");
            if status.is_empty() {
                kind.default_status().to_string()
            } else {
                status
            }
        },
        date,
        notes: text_field(item, "notes"),
        private_scope: item.get("scope").and_then(Value::as_str) == Some("private"),
    })
}

fn process_label(process: &Value) -> String {
    let number = text_field(process, "number");
    let client = text_field(process, "client");
    if !number.is_empty() && !client.is_empty() {
        format!("{number} {client}")
    } else if !number.is_empty() {
        number
    } else if !client.is_empty() {
        client
    } else {
        "Processo".to_string()
    }
}

fn nested_finance_present(contact: &Value) -> bool {
    ["expenses", "feeInstallments", "receipts"]
        .iter()
        .any(|key| {
            contact
                .get(*key)
                .and_then(Value::as_array)
                .is_some_and(|items| !items.is_empty())
        })
}

fn push_office_expense(state: &mut Value, record: Value) -> Result<(), String> {
    let map = state
        .as_object_mut()
        .ok_or_else(|| "Estado inválido.".to_string())?;
    match map.get_mut("officeExpenses") {
        Some(Value::Array(items)) => items.push(record),
        Some(_) => return Err("Lista de despesas inválida.".to_string()),
        None => {
            map.insert("officeExpenses".into(), Value::Array(vec![record]));
        }
    }
    Ok(())
}

fn push_nested_entry(
    state: &mut Value,
    collection_name: &str,
    owner_id: &str,
    nested: &str,
    record: Value,
) -> Result<(), String> {
    let Some(owner) = find_record_mut(state, collection_name, owner_id) else {
        return Err("Vínculo não encontrado.".to_string());
    };
    let map = owner
        .as_object_mut()
        .ok_or_else(|| "Vínculo inválido.".to_string())?;
    match map.get_mut(nested) {
        Some(Value::Array(items)) => items.push(record),
        Some(_) => return Err("Lista financeira inválida.".to_string()),
        None => {
            map.insert(nested.to_string(), Value::Array(vec![record]));
        }
    }
    Ok(())
}

fn remove_finance_entry(state: &mut Value, id: &str) -> Result<(), String> {
    if remove_from_collection(state, "officeExpenses", id).is_ok() {
        return Ok(());
    }
    for collection_name in ["processes", "contacts"] {
        if let Some(Value::Array(owners)) = state.get_mut(collection_name) {
            for owner in owners {
                for nested in ["expenses", "feeInstallments", "receipts"] {
                    if let Some(Value::Array(items)) = owner.get_mut(nested) {
                        let before = items.len();
                        items.retain(|item| item.get("id").and_then(Value::as_str) != Some(id));
                        if items.len() != before {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
    Err("Lançamento não encontrado.".to_string())
}

fn upsert_in_collection(
    state: &mut Value,
    collection_name: &str,
    id: &str,
    record: Value,
) -> Result<(), String> {
    let map = state
        .as_object_mut()
        .ok_or_else(|| "Estado inválido.".to_string())?;
    match map.get_mut(collection_name) {
        Some(Value::Array(items)) => {
            if let Some(existing) = items
                .iter_mut()
                .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
            {
                *existing = record;
            } else {
                items.push(record);
            }
            Ok(())
        }
        Some(_) => Err("Coleção inválida.".to_string()),
        None => {
            map.insert(collection_name.to_string(), Value::Array(vec![record]));
            Ok(())
        }
    }
}

fn remove_from_collection(
    state: &mut Value,
    collection_name: &str,
    id: &str,
) -> Result<(), String> {
    let Some(Value::Array(items)) = state.get_mut(collection_name) else {
        return Err("Registro não encontrado.".to_string());
    };
    let before = items.len();
    items.retain(|item| item.get("id").and_then(Value::as_str) != Some(id));
    if items.len() == before {
        Err("Registro não encontrado.".to_string())
    } else {
        Ok(())
    }
}

fn find_record<'a>(state: &'a Value, collection_name: &str, id: &str) -> Option<&'a Value> {
    if id.is_empty() {
        return None;
    }
    collection(state, collection_name)
        .iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
}

fn find_record_mut<'a>(
    state: &'a mut Value,
    collection_name: &str,
    id: &str,
) -> Option<&'a mut Value> {
    let Value::Array(items) = state.get_mut(collection_name)? else {
        return None;
    };
    items
        .iter_mut()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
}

fn collection<'a>(state: &'a Value, name: &str) -> &'a [Value] {
    state
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn apply_scope(map: &mut Map<String, Value>, private_scope: bool, owner_user_id: Option<&str>) {
    if private_scope {
        map.insert("scope".into(), json!("private"));
        if let Some(owner) = owner_user_id.filter(|value| !value.is_empty()) {
            map.insert("privateOwnerUserId".into(), json!(owner));
        }
    } else {
        map.insert("scope".into(), json!("office"));
        map.remove("privateOwnerUserId");
    }
}

fn set_optional(map: &mut Map<String, Value>, key: &str, value: &str) {
    if value.is_empty() {
        map.remove(key);
    } else {
        map.insert(key.to_string(), json!(value));
    }
}

fn field_eq(item: &Value, key: &str, expected: &str) -> bool {
    item.get(key).and_then(Value::as_str) == Some(expected)
}

fn text_field(item: &Value, key: &str) -> String {
    item.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string()
}

fn first_text(item: &Value, keys: &[&str]) -> String {
    keys.iter()
        .map(|key| text_field(item, key))
        .find(|value| !value.is_empty())
        .unwrap_or_default()
}

fn looks_like_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

fn looks_like_phone(value: &str) -> bool {
    let digits = digits_only(value);
    (8..=13).contains(&digits.len())
}

fn document_is_valid(value: &str) -> bool {
    let normalized = normalize_document(value);
    if normalized.len() == 11 && normalized.chars().all(|ch| ch.is_ascii_digit()) {
        return cpf_is_valid(&normalized);
    }
    if normalized.len() == 14 {
        return cnpj_is_valid(&normalized);
    }
    false
}

fn cpf_is_valid(digits: &str) -> bool {
    if digits
        .chars()
        .all(|ch| ch == digits.chars().next().unwrap_or(' '))
    {
        return false;
    }
    let nums: Vec<u32> = digits.chars().filter_map(|ch| ch.to_digit(10)).collect();
    if nums.len() != 11 {
        return false;
    }
    let d1 = cpf_digit(&nums[..9], 10);
    let d2 = cpf_digit(&nums[..10], 11);
    nums[9] == d1 && nums[10] == d2
}

fn cpf_digit(nums: &[u32], start_weight: u32) -> u32 {
    let sum: u32 = nums
        .iter()
        .enumerate()
        .map(|(index, digit)| digit * (start_weight - index as u32))
        .sum();
    let rem = sum % 11;
    if rem < 2 {
        0
    } else {
        11 - rem
    }
}

fn cnpj_is_valid(value: &str) -> bool {
    if value
        .chars()
        .all(|ch| ch == value.chars().next().unwrap_or(' '))
    {
        return false;
    }
    if value.len() != 14 || !value.chars().rev().take(2).all(|ch| ch.is_ascii_digit()) {
        return false;
    }
    let d1 = cnpj_digit(&value[..12], &[5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]);
    let d2 = cnpj_digit(
        &format!("{}{d1}", &value[..12]),
        &[6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2],
    );
    value.as_bytes()[12] == b'0' + d1 as u8 && value.as_bytes()[13] == b'0' + d2 as u8
}

fn cnpj_digit(value: &str, weights: &[u32]) -> u32 {
    let sum: u32 = value
        .chars()
        .zip(weights.iter())
        .map(|(ch, weight)| {
            let digit = if ch.is_ascii_digit() {
                ch.to_digit(10).unwrap_or(0)
            } else {
                (ch as u32).saturating_sub(48)
            };
            digit * weight
        })
        .sum();
    let rem = sum % 11;
    if rem < 2 {
        0
    } else {
        11 - rem
    }
}

fn cnj_is_valid(digits: &str) -> bool {
    if digits.len() != 20 || digits.chars().all(|ch| ch == '0') {
        return false;
    }
    let mut base = String::with_capacity(18);
    base.push_str(&digits[0..7]);
    base.push_str(&digits[9..20]);
    let mut rem: u32 = 0;
    for ch in base.chars() {
        let Some(digit) = ch.to_digit(10) else {
            return false;
        };
        rem = (rem * 10 + digit) % 97;
    }
    let dd = 98u32.saturating_sub(rem * 100 % 97);
    format!("{dd:02}") == digits[7..9]
}

fn format_cnj(digits: &str) -> String {
    format!(
        "{}-{}.{}.{}.{}.{}",
        &digits[0..7],
        &digits[7..9],
        &digits[9..13],
        &digits[13..14],
        &digits[14..16],
        &digits[16..20]
    )
}

fn digits_only(value: &str) -> String {
    value.chars().filter(|ch| ch.is_ascii_digit()).collect()
}

fn normalize_document(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_uppercase())
        .collect()
}

fn normalize_party(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn is_date_only(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return false;
    }
    let year: i32 = value[0..4].parse().unwrap_or(0);
    let month: u32 = value[5..7].parse().unwrap_or(0);
    let day: u32 = value[8..10].parse().unwrap_or(0);
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    day <= days_in_month(year, month)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

fn resolve_contact_id(state: &Value, draft: &ProcessDraft) -> String {
    let chosen = draft.contact_id.trim();
    if !chosen.is_empty() && find_record(state, "contacts", chosen).is_some() {
        return chosen.to_string();
    }
    let name = draft.client.trim();
    if name.is_empty() {
        return String::new();
    }
    let matches: Vec<&str> = collection(state, "contacts")
        .iter()
        .filter(|item| text_field(item, "name") == name)
        .filter_map(|item| item.get("id").and_then(Value::as_str))
        .collect();
    if matches.len() == 1 {
        matches[0].to_string()
    } else {
        String::new()
    }
}

fn nested_finance_count(record: &Value) -> usize {
    ["expenses", "feeInstallments", "receipts"]
        .iter()
        .map(|key| {
            record
                .get(*key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0)
        })
        .sum()
}

fn count_process_links(state: &Value, id: &str, number: &str) -> usize {
    let mut count = 0;
    for collection_name in [
        "tasks",
        "intimations",
        "publications",
        "documents",
        "agenda",
        "contacts",
    ] {
        for item in collection(state, collection_name) {
            if process_ref_matches(item, id, number) {
                count += 1;
            }
        }
    }
    count
}

fn process_ref_matches(item: &Value, id: &str, number: &str) -> bool {
    field_eq(item, "processId", id)
        || field_eq(item, "process", id)
        || (!number.is_empty()
            && (field_eq(item, "process", number) || field_eq(item, "processNumber", number)))
        || (field_eq(item, "ownerType", "process") && field_eq(item, "ownerId", id))
}

fn preserve_nested_finance(state: &mut Value, process: &Value) -> Result<(), String> {
    for nested in ["expenses", "feeInstallments", "receipts"] {
        let Some(items) = process.get(nested).and_then(Value::as_array) else {
            continue;
        };
        for item in items {
            let mut kept = item.clone();
            if let Some(map) = kept.as_object_mut() {
                map.remove("processId");
                if !map.contains_key("status") {
                    map.insert("status".into(), json!("pendente"));
                }
                if map
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                {
                    map.insert("description".into(), json!("Lançamento preservado"));
                }
            }
            push_office_expense(state, kept)?;
        }
    }
    Ok(())
}

fn unlink_process_references(state: &mut Value, id: &str, number: &str) {
    for collection_name in [
        "tasks",
        "intimations",
        "publications",
        "documents",
        "agenda",
        "contacts",
        "officeExpenses",
        "financialEntries",
    ] {
        if let Some(Value::Array(items)) = state.get_mut(collection_name) {
            for item in items {
                unlink_process_fields(item, id, number);
            }
        }
    }
}

fn unlink_process_fields(item: &mut Value, id: &str, number: &str) {
    let Some(map) = item.as_object_mut() else {
        return;
    };
    if map.get("processId").and_then(Value::as_str) == Some(id) {
        map.remove("processId");
    }
    if map.get("ownerType").and_then(Value::as_str) == Some("process")
        && map.get("ownerId").and_then(Value::as_str) == Some(id)
    {
        map.remove("ownerType");
        map.remove("ownerId");
    }
    for key in ["process", "processNumber"] {
        let current = map.get(key).and_then(Value::as_str).unwrap_or("");
        if current == id || (!number.is_empty() && current == number) {
            map.remove(key);
        }
    }
    for key in ["relatedProcessNumbers", "linkedProcessIds"] {
        if let Some(Value::Array(values)) = map.get_mut(key) {
            values.retain(|value| {
                let text = value.as_str().unwrap_or("");
                text != id && (number.is_empty() || text != number)
            });
        }
    }
}

fn finance_id_exists(state: &Value, id: &str) -> bool {
    find_finance_entry(state, id).is_some()
}

fn find_finance_entry<'a>(state: &'a Value, id: &str) -> Option<&'a Value> {
    if let Some(found) = find_record(state, "officeExpenses", id) {
        return Some(found);
    }
    if let Some(found) = find_record(state, "financialEntries", id) {
        return Some(found);
    }
    for collection_name in ["processes", "contacts"] {
        for owner in collection(state, collection_name) {
            for nested in ["expenses", "feeInstallments", "receipts"] {
                if let Some(items) = owner.get(nested).and_then(Value::as_array) {
                    if let Some(found) = items
                        .iter()
                        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
                    {
                        return Some(found);
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contato_exige_nome_e_documento_valido() {
        let mut draft = ContactDraft {
            name: "Cliente Teste".into(),
            document: "390.533.447-05".into(),
            email: "teste@example.test".into(),
            phone: "51999990000".into(),
            ..ContactDraft::default()
        };
        assert!(validate_contact(&draft, None).is_ok());
        draft.document = "111.111.111-11".into();
        assert!(validate_contact(&draft, None).is_err());
        draft.name.clear();
        draft.document.clear();
        assert_eq!(
            validate_contact(&draft, None).unwrap_err(),
            "Informe o nome."
        );
    }

    #[test]
    fn processo_sem_numero_pede_motivo_e_recusa_partes_iguais() {
        let mut draft = ProcessDraft {
            client: "Cliente Teste".into(),
            opposing: "Cliente Teste".into(),
            ..ProcessDraft::default()
        };
        assert!(validate_process(&draft, &[]).is_err());
        draft.opposing = "Parte Contraria Teste".into();
        assert_eq!(
            validate_process(&draft, &[]).unwrap_err(),
            "Processo sem número: informe o motivo."
        );
        draft.no_number_reason = "Ainda nao distribuido".into();
        assert!(validate_process(&draft, &[]).is_ok());
    }

    #[test]
    fn financeiro_converte_reais_em_centavos_inteiros() {
        let draft = FinanceDraft {
            amount_text: "1.234,56".into(),
            description: "Preparo sintetico".into(),
            date: "2026-12-24".into(),
            ..FinanceDraft::default()
        };
        assert_eq!(validate_finance(&draft).unwrap(), 123_456);
        assert_eq!(cents_to_amount_json(123_456), json!("1234.56"));
        assert!(!cents_to_amount_json(123_456).is_f64());
        assert_eq!(amount_value_to_cents(&json!(1234.56)), Some(123_456));
        assert_eq!(amount_value_to_cents(&json!(50)), Some(5_000));
    }

    #[test]
    fn contato_com_vinculo_nao_e_excluido() {
        let mut state = json!({
            "contacts": [{ "id": "c-1", "name": "Cliente Teste" }],
            "processes": [{ "id": "p-1", "client": "Cliente Teste", "contactId": "c-1" }]
        });
        assert!(contact_has_links(&state, "c-1"));
        let nome_apenas = json!({
            "contacts": [{ "id": "c-1", "name": "Cliente Teste" }],
            "processes": [{ "id": "p-legado", "client": "Cliente Teste" }]
        });
        assert!(contact_has_links(&nome_apenas, "c-1"));
        assert!(delete_contact(&mut state, "c-1").is_err());
        archive_contact(&mut state, "c-1", "2026-12-24T12:00:00Z").unwrap();
        assert_eq!(state["contacts"][0]["archivedAt"], "2026-12-24T12:00:00Z");
    }

    #[test]
    fn lancamento_de_despesa_grava_centavos_como_reais() {
        let mut state = json!({ "officeExpenses": [] });
        let draft = FinanceDraft {
            amount_text: "50,00".into(),
            description: "Custas sinteticas".into(),
            date: "2026-12-24".into(),
            ..FinanceDraft::default()
        };
        upsert_finance(
            &mut state,
            &draft,
            "fin-1",
            Some("u-1"),
            "2026-12-24T12:00:00Z",
        )
        .unwrap();
        assert_eq!(state["officeExpenses"][0]["amount"], json!("50"));
        let listed = list_finance_entries(&state);
        assert_eq!(listed[0].amount_cents, 5_000);
        delete_finance(&mut state, "fin-1").unwrap();
        assert!(state["officeExpenses"].as_array().unwrap().is_empty());

        let decimal = FinanceDraft {
            amount_text: "1.234,56".into(),
            description: "Custas sinteticas".into(),
            date: "2026-12-24".into(),
            ..FinanceDraft::default()
        };
        assert_eq!(validate_finance(&decimal).unwrap(), 123_456);
        let enorme = FinanceDraft {
            amount_text: "10000000000,00".into(),
            description: "Valor alto".into(),
            date: "2026-12-24".into(),
            ..FinanceDraft::default()
        };
        assert!(validate_finance(&enorme).is_err());
        let data_ruim = FinanceDraft {
            amount_text: "10,00".into(),
            description: "Custas sinteticas".into(),
            date: "2026-02-30".into(),
            ..FinanceDraft::default()
        };
        assert!(validate_finance(&data_ruim).is_err());
    }
}
