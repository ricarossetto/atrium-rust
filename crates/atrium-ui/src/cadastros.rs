//! Cadastros de contato, processo e lançamento financeiro.
//!
//! Validação de formulário e mutação do JSON do schema 12. A interface só
//! prepara o pedido; o servidor decide permissão, privacidade e revisão.

use crate::model::{format_brl, parse_reais_to_cents, ContactRole};
use atrium_core::calendar::is_valid_date_only;
use atrium_core::cnj::{clean_cnj, format_cnj, is_valid_cnj};
use atrium_core::item_ids::same_id;
use atrium_core::links::{count_links, process_link_count, unlink_all, LinkTarget};
use atrium_core::record_rules::{finance_amount_cents, form_note_id, MAX_FINANCE_AMOUNT_CENTS};
use serde_json::{json, Map, Value};

/// Erro de formulário: o campo que a pessoa precisa corrigir e a mensagem.
/// `field` vazio indica falha que não é de um campo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    pub field: &'static str,
    pub message: String,
}

impl FieldError {
    pub fn general(message: impl Into<String>) -> Self {
        Self {
            field: "",
            message: message.into(),
        }
    }
}

impl From<String> for FieldError {
    fn from(message: String) -> Self {
        Self::general(message)
    }
}

impl From<&str> for FieldError {
    fn from(message: &str) -> Self {
        Self::general(message)
    }
}

pub type FormResult<T = ()> = Result<T, FieldError>;

/// Rascunho de cadastro visto como lista de campos. As chaves são os `id` dos
/// controles na tela, para que erro, conflito e foco apontem o mesmo lugar.
pub trait Draft: Clone {
    /// Campos editáveis e seus rótulos, na ordem do formulário.
    const FIELDS: &'static [(&'static str, &'static str)];

    fn id(&self) -> Option<&str>;
    fn get(&self, field: &str) -> String;
    fn set(&mut self, field: &str, value: &str);
    /// Todos os textos, para apagar da memória ao fechar.
    fn texts(&mut self) -> Vec<&mut String>;
    /// Rascunho que o formulário mostraria para o registro atual.
    fn from_state(state: &Value, id: &str) -> Option<Self>;

    /// Texto do valor para a escolha de conflito.
    fn shown(&self, field: &str) -> String {
        self.get(field)
    }

    /// Verdadeiro para registro novo ou campo diferente do registro atual.
    fn changed(&self, current: Option<&Self>, field: &str) -> bool {
        current.is_none_or(|current| current.get(field) != self.get(field))
    }
}

/// Campo que a pessoa e outra pessoa mudaram ao mesmo tempo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldConflict {
    pub field: &'static str,
    pub label: &'static str,
    pub mine: String,
    pub mine_shown: String,
    pub theirs: String,
    pub theirs_shown: String,
    /// `Some(true)` mantém o valor digitado; `Some(false)` fica com o outro.
    pub keep_mine: Option<bool>,
}

/// Traz para o rascunho o que outra pessoa mudou desde `original`. Campo que
/// só um lado mudou é resolvido; o que os dois mudaram volta como conflito.
fn rebase<D: Draft>(
    draft: &mut D,
    original: &mut D,
    current: &D,
    state: &Value,
) -> Vec<FieldConflict> {
    let mut conflicts = Vec::new();
    for (field, label) in D::FIELDS {
        let (mine, base, theirs) = (draft.get(field), original.get(field), current.get(field));
        if theirs == base || theirs == mine {
            continue;
        }
        if mine == base {
            draft.set(field, &theirs);
            continue;
        }
        conflicts.push(FieldConflict {
            field,
            label,
            mine_shown: shown_value(draft, state, field),
            theirs_shown: shown_value(current, state, field),
            mine,
            theirs,
            keep_mine: None,
        });
    }
    *original = current.clone();
    conflicts
}

/// Põe o rascunho em dia com o estado atual antes de gravar. Falha enquanto
/// houver campo que os dois lados mudaram sem escolha da pessoa.
pub fn settle<D: Draft>(
    draft: &mut D,
    original: &mut Option<D>,
    conflicts: &mut Vec<FieldConflict>,
    state: &Value,
) -> FormResult {
    let Some(id) = draft.id() else {
        return Ok(());
    };
    let current = D::from_state(state, id).ok_or(GONE)?;
    let base = original.get_or_insert_with(|| current.clone());
    for conflict in rebase(draft, base, &current, state) {
        conflicts.retain(|old| old.field != conflict.field);
        conflicts.push(conflict);
    }
    match conflicts.iter().find(|item| item.keep_mine.is_none()) {
        Some(open) => Err(FieldError {
            field: open.field,
            message: "Outra pessoa mudou o mesmo campo. Escolha qual valor fica.".to_string(),
        }),
        None => Ok(()),
    }
}

/// Texto do campo para a escolha de conflito.
pub fn shown_value<D: Draft>(draft: &D, state: &Value, field: &str) -> String {
    link_name(state, field, &draft.get(field)).unwrap_or_else(|| draft.shown(field))
}

/// Verdadeiro se o registro (`contact`, `process` ou `finance`) existe.
pub fn record_exists(state: &Value, kind: &str, id: &str) -> bool {
    match kind {
        "contact" => find_record(state, "contacts", id).is_some(),
        "process" => find_record(state, "processes", id).is_some(),
        _ => FinanceDraft::from_state(state, id).is_some(),
    }
}

/// Nome de quem o campo de vínculo aponta, em vez do identificador.
fn link_name(state: &Value, field: &str, value: &str) -> Option<String> {
    let contact_name =
        |id: &str| find_record(state, "contacts", id).map(|contact| text_field(contact, "name"));
    match (field, value) {
        ("process-contact", id) => contact_name(id),
        ("finance-owner", "office") => Some("Escritório".to_string()),
        ("finance-owner", owner) => match owner.strip_prefix("contact:") {
            Some(id) => contact_name(id),
            None => find_record(state, "processes", owner).map(process_label),
        },
        _ => None,
    }
}

/// Regra de validação: o campo a marcar e os campos de que ela depende. Dado
/// antigo que a pessoa não mudou não impede salvar o resto.
fn check<D: Draft>(
    draft: &D,
    current: Option<&D>,
    failed: bool,
    depends: &[&'static str],
    message: &str,
) -> FormResult {
    if failed && depends.iter().any(|field| draft.changed(current, field)) {
        return Err(FieldError {
            field: depends[0],
            message: message.to_string(),
        });
    }
    Ok(())
}

fn flag(value: bool) -> String {
    value.to_string()
}

fn shown_flag(value: &str) -> String {
    if value == "true" { "Sim" } else { "Não" }.to_string()
}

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

impl Draft for ContactDraft {
    const FIELDS: &'static [(&'static str, &'static str)] = &[
        ("contact-name", "Nome"),
        ("contact-document", "CPF ou CNPJ"),
        ("contact-email", "E-mail"),
        ("contact-phone", "Telefone"),
        ("contact-city", "Cidade"),
        ("contact-state", "UF"),
        ("contact-address", "Endereço"),
        ("contact-role-draft", "Papel"),
        ("contact-notes", "Anotações"),
        ("contact-private", "Só eu vejo este contato"),
    ];

    fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    fn get(&self, field: &str) -> String {
        match field {
            "contact-name" => self.name.clone(),
            "contact-document" => self.document.clone(),
            "contact-email" => self.email.clone(),
            "contact-phone" => self.phone.clone(),
            "contact-city" => self.city.clone(),
            "contact-state" => self.state.clone(),
            "contact-address" => self.address.clone(),
            "contact-role-draft" => self.role.key().to_string(),
            "contact-notes" => self.notes.clone(),
            "contact-private" => flag(self.private_scope),
            _ => String::new(),
        }
    }

    fn set(&mut self, field: &str, value: &str) {
        match field {
            "contact-name" => self.name = value.into(),
            "contact-document" => self.document = value.into(),
            "contact-email" => self.email = value.into(),
            "contact-phone" => self.phone = value.into(),
            "contact-city" => self.city = value.into(),
            "contact-state" => self.state = value.into(),
            "contact-address" => self.address = value.into(),
            "contact-role-draft" => self.role = ContactRole::from_key(value).unwrap_or(self.role),
            "contact-notes" => self.notes = value.into(),
            "contact-private" => self.private_scope = value == "true",
            _ => {}
        }
    }

    fn texts(&mut self) -> Vec<&mut String> {
        vec![
            &mut self.name,
            &mut self.document,
            &mut self.phone,
            &mut self.email,
            &mut self.city,
            &mut self.state,
            &mut self.address,
            &mut self.notes,
        ]
    }

    fn from_state(state: &Value, id: &str) -> Option<Self> {
        contact_draft_from_state(state, id)
    }

    fn shown(&self, field: &str) -> String {
        match field {
            "contact-role-draft" => self.role.label().to_string(),
            "contact-private" => shown_flag(&self.get(field)),
            _ => self.get(field),
        }
    }
}

impl Draft for ProcessDraft {
    const FIELDS: &'static [(&'static str, &'static str)] = &[
        ("process-number", "Número"),
        (
            "process-no-number-reason",
            "Motivo se ainda não houver número",
        ),
        ("process-contact", "Contato"),
        ("process-client", "Cliente"),
        ("process-opposing", "Parte contrária"),
        ("process-court", "Órgão"),
        ("process-area", "Área"),
        ("process-action-type", "Tipo de ação"),
        ("process-notes", "Anotações"),
        ("process-secrecy", "Segredo de justiça"),
        ("process-private", "Só eu vejo este processo"),
    ];

    fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    fn get(&self, field: &str) -> String {
        match field {
            "process-number" => self.number.clone(),
            "process-no-number-reason" => self.no_number_reason.clone(),
            "process-contact" => self.contact_id.clone(),
            "process-client" => self.client.clone(),
            "process-opposing" => self.opposing.clone(),
            "process-court" => self.court.clone(),
            "process-area" => self.area.clone(),
            "process-action-type" => self.action_type.clone(),
            "process-notes" => self.notes.clone(),
            "process-secrecy" => flag(self.secrecy),
            "process-private" => flag(self.private_scope),
            _ => String::new(),
        }
    }

    fn set(&mut self, field: &str, value: &str) {
        match field {
            "process-number" => self.number = value.into(),
            "process-no-number-reason" => self.no_number_reason = value.into(),
            "process-contact" => self.contact_id = value.into(),
            "process-client" => self.client = value.into(),
            "process-opposing" => self.opposing = value.into(),
            "process-court" => self.court = value.into(),
            "process-area" => self.area = value.into(),
            "process-action-type" => self.action_type = value.into(),
            "process-notes" => self.notes = value.into(),
            "process-secrecy" => self.secrecy = value == "true",
            "process-private" => self.private_scope = value == "true",
            _ => {}
        }
    }

    fn texts(&mut self) -> Vec<&mut String> {
        vec![
            &mut self.number,
            &mut self.no_number_reason,
            &mut self.client,
            &mut self.contact_id,
            &mut self.opposing,
            &mut self.court,
            &mut self.area,
            &mut self.action_type,
            &mut self.notes,
        ]
    }

    fn from_state(state: &Value, id: &str) -> Option<Self> {
        process_draft_from_state(state, id)
    }

    fn shown(&self, field: &str) -> String {
        match field {
            "process-secrecy" | "process-private" => shown_flag(&self.get(field)),
            _ => self.get(field),
        }
    }
}

impl Draft for FinanceDraft {
    const FIELDS: &'static [(&'static str, &'static str)] = &[
        ("finance-kind", "Tipo"),
        ("finance-owner", "Vínculo"),
        ("finance-amount", "Valor"),
        ("finance-description", "Descrição"),
        ("finance-date", "Data"),
        ("finance-status", "Situação"),
        ("finance-notes", "Observações"),
        ("finance-private", "Só eu vejo este lançamento"),
    ];

    fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    fn get(&self, field: &str) -> String {
        match field {
            "finance-kind" => self.kind.key().to_string(),
            "finance-owner" => self.owner.clone(),
            "finance-amount" => self.amount_text.clone(),
            "finance-description" => self.description.clone(),
            "finance-date" => self.date.clone(),
            "finance-status" => self.status.clone(),
            "finance-notes" => self.notes.clone(),
            "finance-private" => flag(self.private_scope),
            _ => String::new(),
        }
    }

    fn set(&mut self, field: &str, value: &str) {
        match field {
            "finance-kind" => self.kind = FinanceKind::from_key(value).unwrap_or(self.kind),
            "finance-owner" => self.owner = value.into(),
            "finance-amount" => self.amount_text = value.into(),
            "finance-description" => self.description = value.into(),
            "finance-date" => self.date = value.into(),
            "finance-status" => self.status = value.into(),
            "finance-notes" => self.notes = value.into(),
            "finance-private" => self.private_scope = value == "true",
            _ => {}
        }
    }

    fn texts(&mut self) -> Vec<&mut String> {
        vec![
            &mut self.owner,
            &mut self.amount_text,
            &mut self.amount_original,
            &mut self.description,
            &mut self.date,
            &mut self.status,
            &mut self.notes,
        ]
    }

    fn from_state(state: &Value, id: &str) -> Option<Self> {
        list_finance_entries(state)
            .iter()
            .find(|entry| entry.id == id)
            .map(finance_draft_from_entry)
    }

    fn shown(&self, field: &str) -> String {
        match field {
            "finance-kind" => self.kind.label().to_string(),
            "finance-status" => status_label(&self.status),
            "finance-date" => crate::model::format_date_br(&self.date),
            "finance-private" => shown_flag(&self.get(field)),
            "finance-amount" if self.amount_text.is_empty() => self.amount_original.clone(),
            _ => self.get(field),
        }
    }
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

    pub fn date_key(self) -> &'static str {
        match self {
            FinanceKind::Parcela => "dueDate",
            FinanceKind::Despesa | FinanceKind::Recebimento => "date",
        }
    }

    fn other_date_key(self) -> &'static str {
        match self {
            FinanceKind::Parcela => "date",
            FinanceKind::Despesa | FinanceKind::Recebimento => "dueDate",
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
    /// Valor gravado que não pôde ser lido, mostrado para correção.
    pub amount_original: String,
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
            amount_original: String::new(),
            description: String::new(),
            date: String::new(),
            status: FinanceKind::Despesa.default_status().to_string(),
            notes: String::new(),
            private_scope: false,
        }
    }
}

/// Lançamento já projetado para a lista.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinanceEntry {
    pub id: String,
    pub kind: FinanceKind,
    pub owner: String,
    pub owner_label: String,
    pub description: String,
    /// `None` quando o valor gravado falta ou não pôde ser lido.
    pub amount_cents: Option<i64>,
    pub amount_original: String,
    pub status: String,
    pub date: String,
    pub notes: String,
    pub private_scope: bool,
}

impl FinanceEntry {
    pub fn amount_label(&self) -> String {
        match self.amount_cents {
            Some(cents) => format_brl(cents),
            None if self.amount_original.is_empty() => "Sem valor".to_string(),
            None => format!("Valor ilegível: {}", self.amount_original),
        }
    }
}

/// Situação para leitura. A que não é do formulário aparece como foi gravada.
pub fn status_label(status: &str) -> String {
    let text = status.trim().replace('_', " ");
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => "Situação não informada".to_string(),
    }
}

/// Confere o contato. `current` é o registro gravado; `None` ao criar.
pub fn validate_contact(draft: &ContactDraft, current: Option<&ContactDraft>) -> FormResult {
    let check =
        |failed, depends: &[&'static str], message| check(draft, current, failed, depends, message);
    let name = draft.name.trim();
    let email = draft.email.trim();
    let phone = draft.phone.trim();
    let document = draft.document.trim();
    check(name.is_empty(), &["contact-name"], "Informe o nome.")?;
    check(
        name.chars().count() > 200,
        &["contact-name"],
        "O nome está longo demais.",
    )?;
    check(
        !document.is_empty() && !document_is_valid(document),
        &["contact-document"],
        "Documento inválido. Confira os dígitos do CPF ou CNPJ.",
    )?;
    check(
        !email.is_empty() && !looks_like_email(email),
        &["contact-email"],
        "Confira o e-mail.",
    )?;
    check(
        !phone.is_empty() && !looks_like_phone(phone),
        &["contact-phone"],
        "Confira o telefone.",
    )?;
    check(
        draft.notes.chars().count() > 2_000,
        &["contact-notes"],
        "As anotações estão longas demais.",
    )
}

/// Confere o processo contra os outros já cadastrados em `state`.
pub fn validate_process(
    draft: &ProcessDraft,
    current: Option<&ProcessDraft>,
    state: &Value,
) -> FormResult {
    let check =
        |failed, depends: &[&'static str], message| check(draft, current, failed, depends, message);
    let digits = clean_cnj(&draft.number);
    check(
        digits.is_empty() && draft.no_number_reason.trim().is_empty(),
        &["process-no-number-reason", "process-number"],
        "Processo sem número: informe o motivo.",
    )?;
    if digits.len() == 20 {
        check(
            !is_valid_cnj(&digits),
            &["process-number"],
            "O dígito verificador do número CNJ não confere.",
        )?;
        let repeated = collection(state, "processes").iter().any(|item| {
            !draft.id().is_some_and(|id| has_id(item, id))
                && clean_cnj(&text_field(item, "number")) == digits
        });
        check(
            repeated,
            &["process-number"],
            "Este número CNJ já está cadastrado.",
        )?;
    }
    let client = normalize_party(&draft.client);
    check(client.is_empty(), &["process-client"], "Informe o cliente.")?;
    check(
        !client.is_empty() && client == normalize_party(&draft.opposing),
        &["process-opposing", "process-client"],
        "A parte contrária não pode ser igual ao cliente.",
    )
}

/// Confere o lançamento. Devolve os centavos quando a pessoa digitou o valor.
pub fn validate_finance(
    draft: &FinanceDraft,
    current: Option<&FinanceDraft>,
) -> FormResult<Option<i64>> {
    let check =
        |failed, depends: &[&'static str], message| check(draft, current, failed, depends, message);
    let amount = draft.amount_text.trim();
    let cents = parse_reais_to_cents(amount);
    let date = draft.date.trim();
    check(
        amount.starts_with('-'),
        &["finance-amount"],
        "O valor não pode ser negativo.",
    )?;
    check(
        cents.is_none(),
        &["finance-amount"],
        "Informe um valor válido.",
    )?;
    check(
        cents.is_some_and(|cents| cents > MAX_FINANCE_AMOUNT_CENTS),
        &["finance-amount"],
        "O valor ultrapassa o limite permitido.",
    )?;
    check(
        draft.owner.trim().is_empty(),
        &["finance-owner"],
        "Escolha o escritório, um processo ou um contato.",
    )?;
    check(
        draft.owner == "office" && draft.kind != FinanceKind::Despesa,
        &["finance-owner", "finance-kind"],
        "Sem vínculo, só é possível lançar despesa.",
    )?;
    check(
        draft.kind == FinanceKind::Despesa && draft.description.trim().is_empty(),
        &["finance-description", "finance-kind"],
        "Descreva a despesa.",
    )?;
    check(
        draft.kind == FinanceKind::Parcela && date.is_empty(),
        &["finance-date", "finance-kind"],
        "Informe o vencimento da parcela.",
    )?;
    check(
        !date.is_empty() && !is_valid_date_only(date),
        &["finance-date"],
        "Informe uma data válida.",
    )?;
    check(
        !draft.kind.statuses().contains(&draft.status.as_str()),
        &["finance-status", "finance-kind"],
        "Escolha uma situação compatível com o tipo.",
    )?;
    check(
        draft.notes.chars().count() > 2_000,
        &["finance-notes"],
        "As observações estão longas demais.",
    )?;
    Ok(cents.filter(|_| draft.changed(current, "finance-amount")))
}

/// Registro em edição: o objeto a gravar e o rascunho do que está gravado.
/// Cada cadastro escreve nele só os campos que mudaram.
struct Editing<D> {
    map: Map<String, Value>,
    current: Option<D>,
    now_iso: String,
}

impl<D: Draft> Editing<D> {
    fn open(
        found: Option<&Value>,
        current: Option<D>,
        draft: &D,
        now_iso: &str,
    ) -> FormResult<Self> {
        let map = match (draft.id(), found) {
            (None, None) => Map::new(),
            (None, Some(_)) => return Err("Este identificador já existe.".into()),
            (Some(_), Some(Value::Object(map))) if current.is_some() => map.clone(),
            (Some(_), _) => return Err(GONE.into()),
        };
        Ok(Self {
            map,
            current,
            now_iso: now_iso.to_string(),
        })
    }

    fn in_collection(
        state: &Value,
        collection_name: &str,
        draft: &D,
        id: &str,
        now_iso: &str,
    ) -> FormResult<Self> {
        let current = draft.id().and_then(|id| D::from_state(state, id));
        Self::open(
            find_record(state, collection_name, id),
            current,
            draft,
            now_iso,
        )
    }

    fn changed(&self, draft: &D, field: &str) -> bool {
        draft.changed(self.current.as_ref(), field)
    }

    /// Grava o texto do campo se ele mudou; vazio remove.
    fn text(&mut self, draft: &D, field: &str, key: &str) {
        if self.changed(draft, field) {
            set_optional(&mut self.map, key, draft.get(field).trim());
        }
    }

    /// O escopo só vai no envio quando a pessoa o mudou.
    fn scope(&mut self, draft: &D, field: &str, owner_user_id: Option<&str>) {
        if self.changed(draft, field) {
            let private = draft.get(field) == "true";
            apply_scope(&mut self.map, private, owner_user_id);
        }
    }

    fn finish(mut self, id: &str) -> Value {
        if self.current.is_none() {
            self.map.insert("id".into(), json!(id));
        }
        self.map.insert("updatedAt".into(), json!(self.now_iso));
        Value::Object(self.map)
    }
}

pub const GONE: &str = "Este registro foi excluído ou não está mais disponível para você.";

fn date_part(iso: &str) -> &str {
    iso.get(..10).unwrap_or(iso)
}

/// Inclui ou atualiza um contato no JSON do estado.
pub fn upsert_contact(
    state: &mut Value,
    draft: &ContactDraft,
    id: &str,
    owner_user_id: Option<&str>,
    now_iso: &str,
) -> FormResult {
    let mut edit = Editing::in_collection(state, "contacts", draft, id, now_iso)?;
    validate_contact(draft, edit.current.as_ref())?;
    for (field, key) in [
        ("contact-name", "name"),
        ("contact-document", "document"),
        ("contact-phone", "phone"),
        ("contact-email", "email"),
        ("contact-city", "city"),
        ("contact-state", "state"),
        ("contact-address", "address"),
    ] {
        edit.text(draft, field, key);
    }
    if !edit.map.get("notes").is_some_and(Value::is_array) {
        edit.text(draft, "contact-notes", "notes");
    } else if edit.changed(draft, "contact-notes") {
        set_form_note(&mut edit.map, id, draft.notes.trim());
    }
    if edit.changed(draft, "contact-role-draft") {
        edit.map
            .insert("contactRole".into(), json!(draft.role.key()));
        edit.map.insert("type".into(), json!(draft.role.key()));
    }
    edit.scope(draft, "contact-private", owner_user_id);
    if edit.current.is_none() {
        edit.map
            .insert("registeredAt".into(), json!(date_part(now_iso)));
    }
    let record = edit.finish(id);
    Ok(upsert_in_collection(state, "contacts", id, record)?)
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
    if contact_link_count(state, id) > 0 {
        return Err("Este contato tem vínculos. Arquive em vez de excluir.".to_string());
    }
    remove_from_collection(state, "contacts", id)
}

/// Registros ligados ao contato: os que apontam para ele, os lançamentos
/// guardados nele e os processos que ele mesmo relaciona.
pub fn contact_link_count(state: &Value, id: &str) -> usize {
    let Some(contact) = find_record(state, "contacts", id) else {
        return 0;
    };
    count_links(state, &LinkTarget::contact(state, contact))
        + nested_finance(contact).count()
        + process_link_count(contact)
}

/// Inclui ou atualiza um processo.
pub fn upsert_process(
    state: &mut Value,
    draft: &ProcessDraft,
    id: &str,
    owner_user_id: Option<&str>,
    now_iso: &str,
) -> FormResult {
    let mut edit = Editing::in_collection(state, "processes", draft, id, now_iso)?;
    validate_process(draft, edit.current.as_ref(), state)?;
    for (field, key) in [
        ("process-no-number-reason", "noNumberReason"),
        ("process-client", "client"),
        ("process-opposing", "opposingParty"),
        ("process-court", "court"),
        ("process-area", "area"),
        ("process-action-type", "actionType"),
    ] {
        edit.text(draft, field, key);
    }
    if edit.changed(draft, "process-notes") {
        set_form_note(&mut edit.map, id, draft.notes.trim());
    }
    if edit.changed(draft, "process-number") {
        let digits = clean_cnj(&draft.number);
        let number = if digits.len() == 20 {
            format_cnj(&digits)
        } else {
            draft.number.trim().to_string()
        };
        set_optional(&mut edit.map, "number", &number);
        if !digits.is_empty() {
            edit.map.remove("noNumberReason");
        }
    }
    let chosen = draft.contact_id.trim();
    let creating = edit.current.is_none();
    if edit.changed(draft, "process-contact") && !(creating && chosen.is_empty()) {
        set_optional(&mut edit.map, "contactId", chosen);
        edit.map.remove("clientId");
    } else if chosen.is_empty() && edit.changed(draft, "process-client") {
        set_optional(
            &mut edit.map,
            "contactId",
            &contact_named(state, &draft.client),
        );
    }
    if edit.changed(draft, "process-secrecy") {
        edit.map.insert("secrecy".into(), json!(draft.secrecy));
    }
    edit.scope(draft, "process-private", owner_user_id);
    if edit.current.is_none() {
        edit.map
            .insert("registeredAt".into(), json!(date_part(now_iso)));
        edit.map.insert("movements".into(), json!([]));
    }
    let record = edit.finish(id);
    Ok(upsert_in_collection(state, "processes", id, record)?)
}

/// Para onde vão os lançamentos do processo excluído. O contato do processo
/// aceita os três tipos; o escritório só recebe despesa. `None` recusa.
enum FinanceDestination {
    Contact(String),
    Office,
}

fn finance_destination(state: &Value, process: &Value) -> Option<FinanceDestination> {
    let contact_id = first_text(process, &["contactId", "clientId"]);
    if let Some(contact) = find_record(state, "contacts", &contact_id) {
        // Contato particular esconderia do escritório o lançamento do escritório.
        if !is_private(contact) || is_private(process) {
            return Some(FinanceDestination::Contact(contact_id));
        }
    }
    nested_finance(process)
        .all(|(kind, item)| {
            kind == FinanceKind::Despesa
                && !text_field(item, "id").is_empty()
                && (text_field(item, "status").is_empty()
                    || kind
                        .statuses()
                        .contains(&text_field(item, "status").as_str()))
        })
        .then_some(FinanceDestination::Office)
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn has_fee_contract(process: &Value) -> bool {
    [
        "feeAmount",
        "feeMonthly",
        "feePercentage",
        "requisitionAmount",
        "rpvAmount",
    ]
    .iter()
    .any(|field| match process.get(*field) {
        Some(Value::Number(number)) => number.as_f64().is_some_and(|value| value > 0.0),
        Some(Value::String(text)) => !text.trim().is_empty(),
        _ => false,
    })
}

/// O que acontece ao confirmar a exclusão. `Err` explica por que não dá.
pub fn process_delete_effect(state: &Value, id: &str) -> Result<String, String> {
    let process = find_record(state, "processes", id).ok_or(GONE)?;
    let finance = nested_finance(process).count();
    let linked = count_links(state, &LinkTarget::process(state, process));
    let mut parts = Vec::new();
    if finance > 0 {
        let destination = match finance_destination(state, process) {
            Some(FinanceDestination::Contact(contact_id)) => find_record(state, "contacts", &contact_id)
                .map(|contact| format!("para o contato {}", text_field(contact, "name")))
                .unwrap_or_default(),
            Some(FinanceDestination::Office) => "para o escritório".to_string(),
            None => {
                return Err("Este processo tem lançamentos que só podem ficar em processo ou contato. Vincule um contato ao processo ou mude o vínculo dos lançamentos antes de excluir.".to_string())
            }
        };
        parts.push(format!(
            "{} {destination}.",
            plural(finance, "lançamento vai", "lançamentos vão")
        ));
    }
    if linked > 0 {
        parts.push(format!(
            "{} {} sem processo.",
            plural(linked, "registro vinculado", "registros vinculados"),
            if linked == 1 { "fica" } else { "ficam" }
        ));
    }
    if has_fee_contract(process) {
        parts
            .push("Os honorários e valores registrados no processo também serão excluídos.".into());
    }
    if parts.is_empty() {
        parts.push("Nenhum registro vinculado.".into());
    }
    Ok(parts.join(" "))
}

/// Remove o processo, leva os lançamentos para o destino e desfaz os vínculos.
pub fn delete_process(state: &mut Value, id: &str) -> Result<(), String> {
    process_delete_effect(state, id)?;
    let process = find_record(state, "processes", id).cloned().ok_or(GONE)?;
    let target = LinkTarget::process(state, &process);
    if let Some(destination) = finance_destination(state, &process) {
        for (kind, item) in nested_finance(&process) {
            let mut record = item.clone();
            target.unlink("", &mut record);
            keep_privacy(&mut record, &process);
            match &destination {
                FinanceDestination::Contact(contact_id) => {
                    push_nested_entry(state, "contacts", contact_id, kind.collection(), record)?;
                }
                FinanceDestination::Office => {
                    fill_office_expense(&mut record);
                    push_office_expense(state, record)?;
                }
            }
        }
    }
    remove_from_collection(state, "processes", id)?;
    unlink_all(state, &target);
    Ok(())
}

/// O que era particular por estar em processo particular continua particular.
fn keep_privacy(entry: &mut Value, process: &Value) {
    if !is_private(process) || is_private(entry) {
        return;
    }
    if let Some(map) = entry.as_object_mut() {
        map.insert("scope".into(), json!("private"));
        for key in ["privateOwnerUserId", "ownerUserId"] {
            if let Some(owner) = process.get(key) {
                map.insert(key.into(), owner.clone());
            }
        }
    }
}

/// Campos que o escritório exige, com o que a lista já mostrava na falta deles.
fn fill_office_expense(entry: &mut Value) {
    let kind = FinanceKind::Despesa;
    let (no_status, no_description) = (
        text_field(entry, "status").is_empty(),
        text_field(entry, "description").is_empty(),
    );
    if let Some(map) = entry.as_object_mut() {
        map.entry("amount").or_insert(Value::Null);
        if no_status {
            map.insert("status".into(), json!(kind.default_status()));
        }
        if no_description {
            map.insert("description".into(), json!(kind.label()));
        }
    }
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

/// Lançamentos que a lista não consegue mostrar, por falta de identificador.
pub fn unreadable_finance_count(state: &Value) -> usize {
    let owners = collection(state, "processes")
        .iter()
        .chain(collection(state, "contacts"));
    let nested = owners.flat_map(nested_finance).map(|(_, item)| item);
    collection(state, "officeExpenses")
        .iter()
        .chain(nested)
        .filter(|item| text_field(item, "id").is_empty())
        .count()
}

/// Inclui ou atualiza despesa, parcela ou recebimento.
pub fn upsert_finance(
    state: &mut Value,
    draft: &FinanceDraft,
    id: &str,
    owner_user_id: Option<&str>,
    now_iso: &str,
) -> FormResult {
    let place = finance_place(state, id)?;
    let current = draft
        .id()
        .and_then(|id| FinanceDraft::from_state(state, id));
    let found = place.as_ref().map(|place| &place.record);
    let mut edit = Editing::open(found, current, draft, now_iso)?;
    let cents = validate_finance(draft, edit.current.as_ref())?;
    if edit.changed(draft, "finance-description") {
        let description = match draft.description.trim() {
            "" => draft.kind.label(),
            text => text,
        };
        edit.map.insert("description".into(), json!(description));
    }
    if let Some(cents) = cents {
        edit.map
            .insert("amount".into(), cents_to_amount_json(cents));
    }
    let kind_changed = edit.changed(draft, "finance-kind");
    if kind_changed || edit.changed(draft, "finance-status") {
        edit.map.insert("status".into(), json!(draft.status));
    }
    if kind_changed || edit.changed(draft, "finance-date") {
        edit.map.remove(draft.kind.other_date_key());
        set_optional(&mut edit.map, draft.kind.date_key(), draft.date.trim());
    }
    if kind_changed || edit.changed(draft, "finance-status") {
        let paid = draft.kind == FinanceKind::Parcela && draft.status == "pago";
        let paid_at = if paid { draft.date.trim() } else { "" };
        set_optional(&mut edit.map, "paidAt", paid_at);
    }
    edit.text(draft, "finance-notes", "notes");
    edit.scope(draft, "finance-private", owner_user_id);
    if edit.current.is_none() {
        edit.map.insert("createdAt".into(), json!(now_iso));
    }
    let moved = kind_changed || edit.changed(draft, "finance-owner");
    let record = edit.finish(id);
    if let (Some(place), false) = (&place, moved) {
        return Ok(place.replace(state, Some(record))?);
    }
    if let Some(place) = place {
        place.replace(state, None)?;
    }
    let nested = draft.kind.collection();
    let pushed = if draft.owner == "office" {
        push_office_expense(state, record)
    } else if let Some(contact_id) = draft.owner.strip_prefix("contact:") {
        push_nested_entry(state, "contacts", contact_id, nested, record)
    } else {
        push_nested_entry(state, "processes", &draft.owner, nested, record)
    };
    pushed.map_err(|message| FieldError {
        field: "finance-owner",
        message,
    })
}

/// O que sai ao confirmar a exclusão do lançamento.
pub fn finance_delete_effect(state: &Value, id: &str) -> Result<String, String> {
    let entries = list_finance_entries(state);
    let entry = entries.iter().find(|entry| entry.id == id).ok_or(GONE)?;
    let description = if entry.description.is_empty() {
        entry.kind.label()
    } else {
        &entry.description
    };
    Ok(format!(
        "{description}, {}, vínculo {}. O lançamento será excluído em definitivo.",
        entry.amount_label(),
        entry.owner_label
    ))
}

/// Remove o lançamento pelo identificador, em qualquer coleção financeira.
pub fn delete_finance(state: &mut Value, id: &str) -> Result<(), String> {
    finance_place(state, id)?.ok_or(GONE)?.replace(state, None)
}

/// Endereço de um lançamento no estado.
struct FinancePlace {
    /// Coleção e identificador de quem guarda; `None` é o escritório.
    owner: Option<(&'static str, String)>,
    list: &'static str,
    record: Value,
}

impl FinancePlace {
    /// Troca o registro no mesmo lugar, ou remove com `None`.
    fn replace(&self, state: &mut Value, record: Option<Value>) -> Result<(), String> {
        let holder = match &self.owner {
            Some((name, id)) => find_record_mut(state, name, id).ok_or(GONE)?,
            None => state,
        };
        let items = holder
            .get_mut(self.list)
            .and_then(Value::as_array_mut)
            .ok_or(GONE)?;
        let index = items
            .iter()
            .position(|item| *item == self.record)
            .ok_or(GONE)?;
        match record {
            Some(record) => items[index] = record,
            None => {
                items.remove(index);
            }
        }
        Ok(())
    }
}

/// Acha o lançamento. Identificador repetido é recusado: alterar o primeiro
/// que aparecesse poderia atingir o lançamento errado.
fn finance_place(state: &Value, id: &str) -> Result<Option<FinancePlace>, String> {
    // Exato: ids que só mudam na caixa podem estar em listas diferentes.
    let exact = |item: &&Value| item.get("id").and_then(Value::as_str) == Some(id);
    let mut places: Vec<FinancePlace> = collection(state, "officeExpenses")
        .iter()
        .filter(exact)
        .map(|item| FinancePlace {
            owner: None,
            list: "officeExpenses",
            record: item.clone(),
        })
        .collect();
    for name in ["processes", "contacts"] {
        for owner in collection(state, name) {
            places.extend(nested_finance(owner).filter(|(_, item)| exact(item)).map(
                |(kind, item)| FinancePlace {
                    owner: Some((name, text_field(owner, "id"))),
                    list: kind.collection(),
                    record: item.clone(),
                },
            ));
        }
    }
    if places.len() > 1 {
        return Err("Há mais de um lançamento com este identificador. Nada foi alterado.".into());
    }
    Ok(places.pop())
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

/// Lê o valor gravado em centavos. Número e texto decimal usam ponto; a vírgula
/// só aparece em texto antigo no formato brasileiro.
pub fn amount_value_to_cents(value: &Value) -> Option<i64> {
    finance_amount_cents(value).or_else(|| {
        value
            .as_str()
            .filter(|text| text.contains(','))
            .and_then(parse_reais_to_cents)
    })
}

/// Valor gravado que não pôde ser lido, como texto para a pessoa corrigir.
fn unreadable_amount(item: &Value) -> String {
    ["amount", "legacyAmount"]
        .iter()
        .filter_map(|key| item.get(*key))
        .map(|value| match value {
            Value::Null => String::new(),
            Value::String(text) => text.trim().to_string(),
            other => other.to_string(),
        })
        .find(|text| !text.is_empty())
        .unwrap_or_default()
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
        notes: match item.get("notes") {
            Some(Value::Array(_)) => form_note(item, id),
            _ => first_text(item, &["notes", "note"]),
        },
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
        notes: form_note(item, id),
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
        amount_text: entry.amount_cents.map(cents_to_input).unwrap_or_default(),
        amount_original: entry.amount_original.clone(),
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

/// Lançamentos guardados dentro de um processo ou contato, com o tipo.
fn nested_finance(owner: &Value) -> impl Iterator<Item = (FinanceKind, &Value)> {
    FinanceKind::ALL.into_iter().flat_map(move |kind| {
        collection(owner, kind.collection())
            .iter()
            .map(move |item| (kind, item))
    })
}

fn push_nested(out: &mut Vec<FinanceEntry>, owner: &Value, owner_key: &str, label: &str) {
    out.extend(
        nested_finance(owner)
            .filter_map(|(kind, item)| finance_from_item(item, kind, owner_key, label)),
    );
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
    let amount_cents = item.get("amount").and_then(amount_value_to_cents);
    let date = first_text(item, &[kind.date_key(), kind.other_date_key()]);
    Some(FinanceEntry {
        id: id.to_string(),
        kind,
        owner: owner.to_string(),
        owner_label: owner_label.to_string(),
        description: first_text(item, &["description", "title"]),
        amount_cents,
        amount_original: if amount_cents.is_some() {
            String::new()
        } else {
            unreadable_amount(item)
        },
        status: {
            let status = text_field(item, "status");
            if status.is_empty() {
                kind.default_status().to_string()
            } else {
                status
            }
        },
        // Data com hora aparece como dia; sem mudança, o original fica.
        date: date_part(&date).to_string(),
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

/// Acrescenta o lançamento. O que veio de outra lista ganha outro id se o dele
/// já existe nesta.
fn push_unique(items: &mut Vec<Value>, mut record: Value) {
    let mut id = text_field(&record, "id");
    while items.iter().any(|item| has_id(item, &id)) {
        id.push_str("-2");
        record["id"] = json!(id);
    }
    items.push(record);
}

fn push_office_expense(state: &mut Value, record: Value) -> Result<(), String> {
    let map = state
        .as_object_mut()
        .ok_or_else(|| "Estado inválido.".to_string())?;
    match map.get_mut("officeExpenses") {
        Some(Value::Array(items)) => push_unique(items, record),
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
        Some(Value::Array(items)) => push_unique(items, record),
        Some(_) => return Err("Lista financeira inválida.".to_string()),
        None => {
            map.insert(nested.to_string(), Value::Array(vec![record]));
        }
    }
    Ok(())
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
            if let Some(existing) = items.iter_mut().find(|item| has_id(item, id)) {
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
    items.retain(|item| !has_id(item, id));
    if items.len() == before {
        Err("Registro não encontrado.".to_string())
    } else {
        Ok(())
    }
}

/// Mesma comparação de id do servidor.
fn has_id(item: &Value, id: &str) -> bool {
    !id.trim().is_empty() && same_id(&text_field(item, "id"), id)
}

fn find_record<'a>(state: &'a Value, collection_name: &str, id: &str) -> Option<&'a Value> {
    if id.is_empty() {
        return None;
    }
    collection(state, collection_name)
        .iter()
        .find(|item| has_id(item, id))
}

fn find_record_mut<'a>(
    state: &'a mut Value,
    collection_name: &str,
    id: &str,
) -> Option<&'a mut Value> {
    let Value::Array(items) = state.get_mut(collection_name)? else {
        return None;
    };
    items.iter_mut().find(|item| has_id(item, id))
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

/// Anotação do formulário, guardada como um item da lista `notes` do processo.
fn form_note(record: &Value, id: &str) -> String {
    let note_id = form_note_id(id);
    collection(record, "notes")
        .iter()
        .find(|note| has_id(note, &note_id))
        .map(|note| text_field(note, "text"))
        .unwrap_or_default()
}

/// Grava só a anotação do formulário; as demais ficam como estão.
fn set_form_note(record: &mut Map<String, Value>, id: &str, text: &str) {
    let note_id = form_note_id(id);
    let entry = record.entry("notes").or_insert_with(|| json!([]));
    let Some(notes) = entry.as_array_mut() else {
        return;
    };
    let position = notes.iter().position(|note| has_id(note, &note_id));
    match position {
        Some(index) if text.is_empty() => {
            notes.remove(index);
        }
        Some(index) => notes[index]["text"] = json!(text),
        None if text.is_empty() => {}
        None => notes.push(json!({ "id": note_id, "text": text })),
    }
}

fn set_optional(map: &mut Map<String, Value>, key: &str, value: &str) {
    if value.is_empty() {
        map.remove(key);
    } else {
        map.insert(key.to_string(), json!(value));
    }
}

fn is_private(record: &Value) -> bool {
    text_field(record, "scope").eq_ignore_ascii_case("private")
        || ["privateOwnerUserId", "ownerUserId"]
            .iter()
            .any(|key| !text_field(record, key).is_empty())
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
    let digits = clean_cnj(value);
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

/// Identificador do contato com este nome, quando só há um.
fn contact_named(state: &Value, name: &str) -> String {
    let name = name.trim();
    let mut matches = collection(state, "contacts")
        .iter()
        .filter(|item| !name.is_empty() && text_field(item, "name") == name);
    match (matches.next(), matches.next()) {
        (Some(contact), None) => text_field(contact, "id"),
        _ => String::new(),
    }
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
            validate_contact(&draft, None).unwrap_err().message,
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
        assert!(validate_process(&draft, None, &json!({})).is_err());
        draft.opposing = "Parte Contraria Teste".into();
        assert_eq!(
            validate_process(&draft, None, &json!({}))
                .unwrap_err()
                .message,
            "Processo sem número: informe o motivo."
        );
        draft.no_number_reason = "Ainda nao distribuido".into();
        assert!(validate_process(&draft, None, &json!({})).is_ok());
    }

    #[test]
    fn financeiro_converte_reais_em_centavos_inteiros() {
        let draft = FinanceDraft {
            amount_text: "1.234,56".into(),
            description: "Preparo sintetico".into(),
            date: "2026-12-24".into(),
            ..FinanceDraft::default()
        };
        assert_eq!(validate_finance(&draft, None).unwrap(), Some(123_456));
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
        assert!(contact_link_count(&state, "c-1") > 0);
        let nome_apenas = json!({
            "contacts": [{ "id": "c-1", "name": "Cliente Teste" }],
            "processes": [{ "id": "p-legado", "client": "Cliente Teste" }]
        });
        assert!(contact_link_count(&nome_apenas, "c-1") > 0);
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
        assert_eq!(listed[0].amount_cents, Some(5_000));
        delete_finance(&mut state, "fin-1").unwrap();
        assert!(state["officeExpenses"].as_array().unwrap().is_empty());

        let decimal = FinanceDraft {
            amount_text: "1.234,56".into(),
            description: "Custas sinteticas".into(),
            date: "2026-12-24".into(),
            ..FinanceDraft::default()
        };
        assert_eq!(validate_finance(&decimal, None).unwrap(), Some(123_456));
        let enorme = FinanceDraft {
            amount_text: "10000000000,00".into(),
            description: "Valor alto".into(),
            date: "2026-12-24".into(),
            ..FinanceDraft::default()
        };
        assert!(validate_finance(&enorme, None).is_err());
        let data_ruim = FinanceDraft {
            amount_text: "10,00".into(),
            description: "Custas sinteticas".into(),
            date: "2026-02-30".into(),
            ..FinanceDraft::default()
        };
        assert!(validate_finance(&data_ruim, None).is_err());
    }
}
