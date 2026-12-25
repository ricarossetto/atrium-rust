//! Modelos de domínio da interface (escopo Basic) e dados sintéticos de
//! demonstração. Nenhum dado real é embutido no crate: os fixtures são
//! fictícios e identificáveis como teste.
//!
//! Os modelos usam texto próprio (`String`) para receber tanto a demonstração
//! quanto as coleções reais de `GET /api/state` (ver `api.rs`).
//!
//! Invariantes preservadas do Senda:
//! - leitura (`read`) de publicação é distinta do tratamento
//!   (`untreated`/`in_review`/`treated`/`discarded`);
//! - publicação particular só é visível ao dono e nunca vira pendência de
//!   terceiros;
//! - segredo de justiça mascara nomes;
//! - nenhum prazo é inferido de texto: datas são declaradas na origem.

/// Usuária sintética da demonstração.
pub const DEMO_USER: &str = "advogada.teste";
/// Nome sintético exibido no shell.
pub const DEMO_USER_NAME: &str = "Advogada Teste";
/// OAB sintética (não corresponde a nenhum registro real).
pub const DEMO_OAB: &str = "OAB/RS 000000";

/// Máximo de caracteres exibidos em resumos de texto curto.
pub const SUMMARY_MAX_CHARS: usize = 160;

/// Formata 20 dígitos CNJ como `0000000-00.0000.0.00.0000`.
/// Entrada sem máscara ou com máscara; saída vazia se não houver 20 dígitos.
pub fn format_cnj(raw: &str) -> String {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 20 {
        return String::new();
    }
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

/// Máscara exibida quando o processo corre em segredo de justiça.
pub const SECRET_LABEL: &str = "Segredo de justiça";

/// Corta texto em fronteira de caracteres, sem quebrar UTF-8.
pub fn truncate_chars(value: &str, max: usize) -> String {
    let mut out = String::new();
    for (count, ch) in value.chars().enumerate() {
        if count >= max {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

/// Primeiro texto não vazio entre os candidatos.
pub fn first_non_empty<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    values
        .into_iter()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .unwrap_or_default()
        .to_string()
}

fn part_date(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed
        .split(['T', ' '])
        .next()
        .unwrap_or(trimmed)
        .to_string()
}

fn part_time(value: &str) -> String {
    let trimmed = value.trim();
    let Some((_, rest)) = trimmed.split_once('T') else {
        return String::new();
    };
    rest.chars().take(5).collect()
}

/// Processo (autos) exibido na interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Process {
    pub id: String,
    /// Número CNJ somente com dígitos (20) ou número legado livre.
    pub number: String,
    pub court: String,
    pub client: String,
    pub opposing: String,
    pub secrecy: bool,
    pub area: String,
    pub action_type: String,
    /// Resumo do último movimento oficial declarado.
    pub last_movement: String,
    pub movements: Vec<String>,
    /// Todas as anotações visíveis, uma por linha.
    pub notes: String,
}

impl Process {
    /// Nome do cliente respeitando o segredo de justiça.
    pub fn display_client(&self) -> String {
        if self.secrecy {
            SECRET_LABEL.to_string()
        } else if self.client.trim().is_empty() {
            "Cliente não informado".to_string()
        } else {
            self.client.clone()
        }
    }

    /// Número formatado; em segredo, o número continua visível (o sigilo
    /// recai sobre nomes), mas o cliente é mascarado.
    pub fn display_number(&self) -> String {
        let formatted = format_cnj(&self.number);
        if !formatted.is_empty() {
            return formatted;
        }
        if self.number.trim().is_empty() {
            "Número não informado".to_string()
        } else {
            self.number.trim().to_string()
        }
    }

    /// Verdadeiro quando há número CNJ reconhecível.
    pub fn has_cnj_number(&self) -> bool {
        !format_cnj(&self.number).is_empty()
    }
}

/// Estado de tratamento de uma publicação (nunca confundir com leitura).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Treatment {
    #[default]
    Untreated,
    InReview,
    Treated,
    Discarded,
}

impl Treatment {
    pub fn label(self) -> &'static str {
        match self {
            Treatment::Untreated => "Não tratada",
            Treatment::InReview => "Em revisão",
            Treatment::Treated => "Tratada",
            Treatment::Discarded => "Descartada",
        }
    }

    /// Nome JSON do Senda (`untreated`, `in_review`, `treated`, `discarded`).
    pub fn as_senda_str(self) -> &'static str {
        match self {
            Treatment::Untreated => "untreated",
            Treatment::InReview => "in_review",
            Treatment::Treated => "treated",
            Treatment::Discarded => "discarded",
        }
    }

    /// Converte o nome JSON; valor desconhecido ou ausente vira `Untreated`
    /// (mesmo comportamento tolerante do Senda).
    pub fn from_senda_str(value: &str) -> Treatment {
        match value.trim().to_ascii_lowercase().as_str() {
            "in_review" | "in-review" | "em_revisao" | "review" => Treatment::InReview,
            "treated" | "tratada" => Treatment::Treated,
            "discarded" | "descartada" => Treatment::Discarded,
            _ => Treatment::Untreated,
        }
    }
}

/// Publicação / intimação exibida na interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Publication {
    pub id: String,
    pub court: String,
    pub process_number: String,
    pub client: String,
    pub summary: String,
    /// Data de disponibilização declarada pela fonte (AAAA-MM-DD).
    pub published_on: String,
    /// Leitura no ATRIUM. Distinta do tratamento e da ciência judicial.
    pub read: bool,
    pub treatment: Treatment,
    /// Particular: visível somente ao dono (`owner`).
    pub particular: bool,
    pub owner: String,
    pub secrecy: bool,
    /// Prazo declarado pela fonte oficial ou confirmado por pessoa (nunca
    /// inferido do texto). Exibido apenas como data declarada.
    pub deadline: Option<String>,
    /// Prazo fatal explícito (somente humano/fonte oficial).
    pub fatal_deadline: Option<String>,
}

impl Publication {
    /// Segredo de justiça mascara nomes; publicação particular é privada ao
    /// dono, mas o teor permanece legível para ele (a discrição é indicada por
    /// selo próprio na interface).
    pub fn display_client(&self) -> String {
        if self.secrecy {
            SECRET_LABEL.to_string()
        } else if self.client.trim().is_empty() {
            "Cliente não informado".to_string()
        } else {
            self.client.clone()
        }
    }

    pub fn format_process(&self) -> String {
        let formatted = format_cnj(&self.process_number);
        if !formatted.is_empty() {
            formatted
        } else if self.process_number.trim().is_empty() {
            "processo não informado".to_string()
        } else {
            self.process_number.trim().to_string()
        }
    }

    /// Prazo vigente declarado, se houver (nunca calculado a partir do texto).
    pub fn declared_deadline(&self) -> Option<&str> {
        self.fatal_deadline
            .as_deref()
            .or(self.deadline.as_deref())
            .filter(|value| !value.trim().is_empty())
    }
}

/// Coluna do Kanban de tarefas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TaskStatus {
    #[default]
    Pending,
    InProgress,
    Review,
    Done,
    Archived,
}

impl TaskStatus {
    pub fn label(self) -> &'static str {
        match self {
            TaskStatus::Pending => "Pendente",
            TaskStatus::InProgress => "Em andamento",
            TaskStatus::Review => "Em revisão",
            TaskStatus::Done => "Concluída",
            TaskStatus::Archived => "Arquivada",
        }
    }

    /// Título da coluna do Kanban.
    pub fn column_label(self) -> &'static str {
        match self {
            TaskStatus::Pending => "Pendentes",
            TaskStatus::Done => "Concluídas",
            TaskStatus::Archived => "Arquivadas",
            other => other.label(),
        }
    }

    pub fn all() -> [TaskStatus; 5] {
        [
            TaskStatus::Pending,
            TaskStatus::InProgress,
            TaskStatus::Review,
            TaskStatus::Done,
            TaskStatus::Archived,
        ]
    }

    /// Mapeia o texto livre de `status` do Senda para a coluna de exibição.
    /// É apenas apresentação; nenhuma regra de prazo é derivada daqui.
    pub fn from_senda(status: &str) -> TaskStatus {
        let normalized = status.trim().to_ascii_lowercase();
        if normalized.contains("arquiv") || normalized.contains("cancel") {
            TaskStatus::Archived
        } else if normalized.contains("revis") || normalized.contains("review") {
            TaskStatus::Review
        } else if normalized.contains("andamento")
            || normalized.contains("progress")
            || normalized.contains("execu")
        {
            TaskStatus::InProgress
        } else if normalized.contains("conclu")
            || normalized.contains("finaliz")
            || normalized.contains("done")
            || normalized.contains("feita")
        {
            TaskStatus::Done
        } else {
            TaskStatus::Pending
        }
    }
}

/// Prioridade declarada pela pessoa usuária (nunca inferida de prazo).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Priority {
    Low,
    #[default]
    Normal,
    High,
}

impl Priority {
    pub fn label(self) -> &'static str {
        match self {
            Priority::Low => "Baixa",
            Priority::Normal => "Normal",
            Priority::High => "Alta",
        }
    }

    pub fn from_senda(value: &str) -> Priority {
        match value.trim().to_ascii_lowercase().as_str() {
            "alta" | "high" | "urgente" | "critical" | "critica" => Priority::High,
            "baixa" | "low" => Priority::Low,
            _ => Priority::Normal,
        }
    }
}

/// Tarefa exibida na interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Task {
    pub id: String,
    pub title: String,
    pub client: String,
    pub due_on: String,
    pub priority: Priority,
    pub status: TaskStatus,
    pub fatal: bool,
    pub secrecy: bool,
}

impl Task {
    /// Verdadeiro quando a tarefa ainda exige atenção (não terminal).
    pub fn is_open(&self) -> bool {
        !matches!(self.status, TaskStatus::Done | TaskStatus::Archived)
    }

    /// Nome do cliente respeitando o segredo de justiça.
    pub fn display_client(&self) -> String {
        if self.secrecy {
            SECRET_LABEL.to_string()
        } else {
            self.client.clone()
        }
    }
}

/// Compromisso de agenda exibido na interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgendaEvent {
    pub id: String,
    pub title: String,
    /// AAAA-MM-DD (data declarada; nunca inferida de texto).
    pub date: String,
    pub time: String,
    pub kind: String,
    pub detail: String,
    pub secrecy: bool,
}

impl AgendaEvent {
    /// Título do compromisso respeitando o segredo de justiça.
    pub fn display_title(&self) -> String {
        if self.secrecy {
            SECRET_LABEL.to_string()
        } else {
            self.title.clone()
        }
    }

    /// Detalhe do compromisso respeitando o segredo de justiça.
    pub fn display_detail(&self) -> String {
        if self.secrecy {
            SECRET_LABEL.to_string()
        } else {
            self.detail.clone()
        }
    }
}

/// Papel do contato (mesmas categorias do Senda).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ContactRole {
    Cliente,
    Testemunha,
    Perito,
    Adverso,
    Correspondente,
    Preposto,
    #[default]
    Outro,
}

impl ContactRole {
    /// Ordem de exibição dos filtros.
    pub const ALL: [ContactRole; 7] = [
        ContactRole::Cliente,
        ContactRole::Testemunha,
        ContactRole::Perito,
        ContactRole::Adverso,
        ContactRole::Correspondente,
        ContactRole::Preposto,
        ContactRole::Outro,
    ];

    /// Chave usada em `data-value` e na URL.
    pub fn key(self) -> &'static str {
        match self {
            ContactRole::Cliente => "cliente",
            ContactRole::Testemunha => "testemunha",
            ContactRole::Perito => "perito",
            ContactRole::Adverso => "adverso",
            ContactRole::Correspondente => "correspondente",
            ContactRole::Preposto => "preposto",
            ContactRole::Outro => "outro",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.key() == value)
    }

    /// Rótulo do filtro de contatos.
    pub fn plural_label(self) -> &'static str {
        match self {
            ContactRole::Cliente => "Clientes",
            ContactRole::Testemunha => "Testemunhas",
            ContactRole::Perito => "Peritos",
            ContactRole::Adverso => "Adversos",
            ContactRole::Correspondente => "Correspondentes",
            ContactRole::Preposto => "Prepostos",
            ContactRole::Outro => "Outros",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ContactRole::Cliente => "Cliente",
            ContactRole::Testemunha => "Testemunha",
            ContactRole::Perito => "Perito judicial",
            ContactRole::Adverso => "Adverso",
            ContactRole::Correspondente => "Correspondente",
            ContactRole::Preposto => "Preposto",
            ContactRole::Outro => "Outro",
        }
    }

    /// Mapeia o tipo livre do Senda (`cliente`, `parte_contraria`, …).
    pub fn from_senda(value: &str) -> ContactRole {
        let normalized = value.trim().to_ascii_lowercase();
        if normalized.contains("client") {
            ContactRole::Cliente
        } else if normalized.contains("testemunha") || normalized.contains("witness") {
            ContactRole::Testemunha
        } else if normalized.contains("perito") || normalized.contains("expert") {
            ContactRole::Perito
        } else if normalized.contains("advers")
            || normalized.contains("contrari")
            || normalized.contains("parte")
        {
            ContactRole::Adverso
        } else if normalized.contains("correspond") {
            ContactRole::Correspondente
        } else if normalized.contains("preposto") {
            ContactRole::Preposto
        } else {
            ContactRole::Outro
        }
    }
}

/// Contato exibido na interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contact {
    pub id: String,
    pub name: String,
    pub role: ContactRole,
    pub email: String,
    pub phone: String,
    pub note: String,
    pub secrecy: bool,
}

impl Contact {
    /// Nome do contato respeitando o segredo de justiça.
    pub fn display_name(&self) -> String {
        if self.secrecy {
            SECRET_LABEL.to_string()
        } else {
            self.name.clone()
        }
    }

    /// E-mail do contato respeitando o segredo de justiça.
    pub fn display_email(&self) -> String {
        if self.secrecy {
            String::new()
        } else {
            self.email.clone()
        }
    }

    /// Telefone do contato respeitando o segredo de justiça.
    pub fn display_phone(&self) -> String {
        if self.secrecy {
            String::new()
        } else {
            format_phone_display(&self.phone)
        }
    }

    /// Observação do contato respeitando o segredo de justiça.
    pub fn display_note(&self) -> String {
        if self.secrecy {
            SECRET_LABEL.to_string()
        } else {
            self.note.clone()
        }
    }
}

/// Fonte/integração em modo somente leitura.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntegrationSource {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub status_label: String,
    /// Verdadeiro somente quando a fonte respondeu na sessão atual.
    pub healthy: bool,
    pub detail: String,
}

impl IntegrationSource {
    /// Verdadeiro só quando a fonte se declara fora do ar ou com falha.
    pub fn is_unavailable(&self) -> bool {
        !self.healthy
            && matches!(
                self.status_label.trim().to_lowercase().as_str(),
                "offline"
                    | "down"
                    | "error"
                    | "erro"
                    | "falha"
                    | "failed"
                    | "unavailable"
                    | "indisponível"
                    | "indisponivel"
                    | "disconnected"
                    | "desconectado"
            )
    }
}

/// Cálculo salvo no estado do backend (somente leitura nesta entrega).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SavedCalculation {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub status: String,
    pub created_at: String,
    /// Resumo textual declarado pelo registro (nunca recalculado no cliente).
    pub summary: String,
}

impl SavedCalculation {
    /// Título; sem ele, o tipo.
    pub fn label(&self) -> String {
        first_non_empty([self.title.as_str(), self.kind.as_str(), "Cálculo salvo"])
    }
}

/// Entrada de cálculo demonstrativo (valores em centavos, sem ponto flutuante).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalcInput {
    /// Valor principal em centavos (maior que zero).
    pub principal_cents: i64,
    /// Prazo em meses (declarado pela pessoa usuária).
    pub months: u32,
    /// Juros de mora ao mês em centésimos de por cento (ex.: 100 = 1,00%).
    pub monthly_rate_hundredths: i64,
    /// Multa em centésimos de por cento sobre o principal corrigido.
    pub fine_hundredths: i64,
    /// Honorários sucumbenciais em centésimos de por cento sobre o total.
    pub fees_hundredths: i64,
}

impl Default for CalcInput {
    fn default() -> Self {
        Self {
            principal_cents: 1_000_000,
            months: 12,
            monthly_rate_hundredths: 100,
            fine_hundredths: 200,
            fees_hundredths: 1000,
        }
    }
}

/// Linha da memória de cálculo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalcLine {
    pub label: &'static str,
    pub cents: i64,
}

/// Resultado resumido do cálculo demonstrativo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalcResult {
    pub lines: Vec<CalcLine>,
    pub total_cents: i64,
}

/// Erro de validação do formulário de cálculo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalcError(pub &'static str);

const CALC_OVERFLOW: &str = "Valores do cálculo excedem o limite suportado.";

fn percent_of(base_cents: i64, hundredths: i64) -> Option<i64> {
    if base_cents < 0 || hundredths < 0 {
        return None;
    }
    // Arredondamento metade para cima, somente com inteiros e sem overflow.
    let numerator = base_cents.checked_mul(hundredths)?.checked_add(5_000)?;
    Some(numerator / 10_000)
}

/// Calcula a simulação demonstrativa: principal corrigido por juros simples
/// declarados, multa e honorários. Não substitui cálculo oficial nem
/// consulta índices: é uma simulação didática com memória explícita.
pub fn calculate(input: CalcInput) -> Result<CalcResult, CalcError> {
    if input.principal_cents <= 0 {
        return Err(CalcError("Informe um valor principal maior que zero."));
    }
    if input.months == 0 || input.months > 600 {
        return Err(CalcError("Informe um prazo entre 1 e 600 meses."));
    }
    if input.monthly_rate_hundredths < 0 || input.fine_hundredths < 0 || input.fees_hundredths < 0 {
        return Err(CalcError("Taxas e percentuais não podem ser negativos."));
    }
    let total_rate = input
        .monthly_rate_hundredths
        .checked_mul(i64::from(input.months))
        .ok_or(CalcError(CALC_OVERFLOW))?;
    let interest = percent_of(input.principal_cents, total_rate).ok_or(CalcError(CALC_OVERFLOW))?;
    let corrected = input
        .principal_cents
        .checked_add(interest)
        .ok_or(CalcError(CALC_OVERFLOW))?;
    let fine = percent_of(corrected, input.fine_hundredths).ok_or(CalcError(CALC_OVERFLOW))?;
    let subtotal = corrected
        .checked_add(fine)
        .ok_or(CalcError(CALC_OVERFLOW))?;
    let fees = percent_of(subtotal, input.fees_hundredths).ok_or(CalcError(CALC_OVERFLOW))?;
    let total = subtotal.checked_add(fees).ok_or(CalcError(CALC_OVERFLOW))?;
    Ok(CalcResult {
        lines: vec![
            CalcLine {
                label: "Valor principal",
                cents: input.principal_cents,
            },
            CalcLine {
                label: "Juros de mora",
                cents: interest,
            },
            CalcLine {
                label: "Multa",
                cents: fine,
            },
            CalcLine {
                label: "Honorários",
                cents: fees,
            },
        ],
        total_cents: total,
    })
}

/// Formata telefone só para exibição. O valor gravado permanece o texto digitado.
pub fn format_phone_display(raw: &str) -> String {
    let digits: String = raw.chars().filter(|ch| ch.is_ascii_digit()).collect();
    match digits.len() {
        11 => format!("({}) {}-{}", &digits[0..2], &digits[2..7], &digits[7..11]),
        10 => format!("({}) {}-{}", &digits[0..2], &digits[2..6], &digits[6..10]),
        _ => raw.trim().to_string(),
    }
}

/// Formata centavos em real brasileiro: `R$ 1.234,56`.
pub fn format_brl(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.unsigned_abs();
    let reais = abs / 100;
    let centavos = abs % 100;
    let raw = reais.to_string();
    let mut grouped = String::new();
    for (index, ch) in raw.chars().enumerate() {
        if index > 0 && (raw.len() - index).is_multiple_of(3) {
            grouped.push('.');
        }
        grouped.push(ch);
    }
    format!("{sign}R$ {grouped},{centavos:02}")
}

/// Converte AAAA-MM-DD em DD/MM/AAAA para exibição; devolve o texto se falhar.
pub fn format_date_br(iso: &str) -> String {
    let date = part_date(iso);
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() == 3
        && parts[0].len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        format!("{}/{}/{}", parts[2], parts[1], parts[0])
    } else {
        iso.to_string()
    }
}

/// Converte AAAA-MM-DD (ou ISO com hora) em AAAA-MM-DD; devolve vazio se não
/// houver data reconhecível.
pub fn date_only(value: &str) -> String {
    let date = part_date(value);
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() == 3
        && parts[0].len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        date
    } else {
        String::new()
    }
}

/// Extrai HH:MM de um ISO 8601 completo, quando presente.
pub fn time_from_iso(value: &str) -> String {
    part_time(value)
}

/// Nome do mês em português do Brasil (1 = janeiro).
pub fn month_name_pt(month: &str) -> &'static str {
    match month {
        "01" => "janeiro",
        "02" => "fevereiro",
        "03" => "março",
        "04" => "abril",
        "05" => "maio",
        "06" => "junho",
        "07" => "julho",
        "08" => "agosto",
        "09" => "setembro",
        "10" => "outubro",
        "11" => "novembro",
        "12" => "dezembro",
        _ => "",
    }
}

/// Converte AAAA-MM[-DD] em "mês de ano" (ou "dia de mês de ano") em pt-BR;
/// devolve o texto original se não reconhecer o formato.
pub fn format_month_year_br(iso: &str) -> String {
    let parts: Vec<&str> = iso.split('-').collect();
    if parts.len() >= 2 {
        let month = month_name_pt(parts[1]);
        if !month.is_empty() {
            if let Some(day) = parts.get(2) {
                return format!("{day} de {month} de {}", parts[0]);
            }
            return format!("{month} de {}", parts[0]);
        }
    }
    iso.to_string()
}

fn is_digits_nonempty(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|ch| ch.is_ascii_digit())
}

fn valid_thousands_int(value: &str) -> bool {
    if !value.contains('.') {
        return is_digits_nonempty(value);
    }
    let parts: Vec<&str> = value.split('.').collect();
    let Some(first) = parts.first() else {
        return false;
    };
    if first.is_empty() || first.len() > 3 || !first.chars().all(|ch| ch.is_ascii_digit()) {
        return false;
    }
    parts
        .iter()
        .skip(1)
        .all(|part| part.len() == 3 && part.chars().all(|ch| ch.is_ascii_digit()))
}

fn parse_reais_digits(value: &str) -> Option<i64> {
    if value.is_empty() || !value.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok()
}

/// Converte valor em reais digitado (`R$ 1.234,56`, `1234.56`, `1.234` ou `1234`)
/// em centavos, sem ponto flutuante.
///
/// Entradas com letras/símbolos extras, centavos com mais de 2 dígitos
/// (`1,239`), separadores mal formados ou que estourem `i64` retornam `None`
/// (rejeição explícita, sem truncamento silencioso).
pub fn parse_reais_to_cents(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body = trimmed.strip_prefix("R$").map(str::trim).unwrap_or(trimmed);
    if body.is_empty()
        || !body
            .chars()
            .all(|ch| ch.is_ascii_digit() || ch == ',' || ch == '.')
        || !body.chars().any(|ch| ch.is_ascii_digit())
    {
        return None;
    }
    if body.matches(',').count() > 1 {
        return None;
    }
    if let Some((int_part, frac_part)) = body.split_once(',') {
        if frac_part.is_empty()
            || frac_part.len() > 2
            || !frac_part.chars().all(|ch| ch.is_ascii_digit())
            || !valid_thousands_int(int_part)
        {
            return None;
        }
        let reais = parse_reais_digits(&int_part.replace('.', ""))?;
        let mut frac = frac_part.to_string();
        while frac.len() < 2 {
            frac.push('0');
        }
        let centavos: i64 = frac.parse().ok()?;
        return reais.checked_mul(100)?.checked_add(centavos);
    }
    if body.contains('.') {
        let parts: Vec<&str> = body.split('.').collect();
        if parts.len() == 2
            && (1..=2).contains(&parts[1].len())
            && is_digits_nonempty(parts[0])
            && is_digits_nonempty(parts[1])
        {
            // Ponto decimal único com 1 ou 2 casas: 1234.56 / 1234.5.
            let reais = parse_reais_digits(parts[0])?;
            let mut frac = parts[1].to_string();
            if frac.len() == 1 {
                frac.push('0');
            }
            let centavos: i64 = frac.parse().ok()?;
            return reais.checked_mul(100)?.checked_add(centavos);
        }
        if valid_thousands_int(body) {
            // Pontos como separadores de milhar: 1.234 / 1.234.567.
            let reais = parse_reais_digits(&body.replace('.', ""))?;
            return reais.checked_mul(100);
        }
        return None;
    }
    parse_reais_digits(body)?.checked_mul(100)
}

/// Converte percentual digitado (`1,5` = 1,50%) em centésimos de por cento.
pub fn parse_percent_hundredths(raw: &str) -> Option<i64> {
    parse_reais_to_cents(raw)
}

/// Monta a entrada do cálculo a partir dos campos do formulário.
pub fn parse_calc_form(
    principal: &str,
    months: &str,
    monthly_rate: &str,
    fine: &str,
    fees: &str,
) -> Result<CalcInput, &'static str> {
    let principal_cents = parse_reais_to_cents(principal)
        .ok_or("Informe o valor principal em reais, ex.: 10.000,00.")?;
    let months: u32 = months
        .trim()
        .parse()
        .map_err(|_| "Informe o prazo em meses (número inteiro).")?;
    let monthly_rate_hundredths = parse_percent_hundredths(monthly_rate)
        .ok_or("Informe os juros mensais em %, ex.: 1,00.")?;
    let fine_hundredths =
        parse_percent_hundredths(fine).ok_or("Informe a multa em %, ex.: 2,00.")?;
    let fees_hundredths =
        parse_percent_hundredths(fees).ok_or("Informe os honorários em %, ex.: 10,00.")?;
    Ok(CalcInput {
        principal_cents,
        months,
        monthly_rate_hundredths,
        fine_hundredths,
        fees_hundredths,
    })
}

/// Formata percentual em centésimos de por cento como `1,00`.
pub fn format_percent_hundredths(hundredths: i64) -> String {
    let sign = if hundredths < 0 { "-" } else { "" };
    let abs = hundredths.unsigned_abs();
    format!("{sign}{},{:02}", abs / 100, abs % 100)
}

/// Coleção exibida pelas telas: demonstração sintética ou dados reais já
/// autorizados pelo backend (mesma forma de view model).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DemoData {
    pub processes: Vec<Process>,
    pub publications: Vec<Publication>,
    pub tasks: Vec<Task>,
    pub agenda: Vec<AgendaEvent>,
    pub contacts: Vec<Contact>,
    pub sources: Vec<IntegrationSource>,
    pub calculations: Vec<SavedCalculation>,
    pub unreadable: Unreadable,
}

/// Registros recebidos que não puderam ser lidos, por coleção.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unreadable {
    pub processes: usize,
    pub publications: usize,
    pub tasks: usize,
    pub agenda: usize,
    pub contacts: usize,
    pub sources: usize,
    pub calculations: usize,
}

impl DemoData {
    /// Retorna uma coleção completamente vazia (sem dados reais nem demo).
    pub fn empty() -> Self {
        Self::default()
    }
}

/// Dados sintéticos de demonstração (nenhum registro real).
pub fn demo_data() -> DemoData {
    DemoData {
        processes: vec![
            Process {
                id: "proc-1".to_string(),
                number: "00012345620268210001".to_string(),
                court: "Tribunal de Justiça do RS (demonstração)".to_string(),
                client: "Cliente Teste".to_string(),
                opposing: "Parte Contrária Teste".to_string(),
                secrecy: false,
                area: "Cível".to_string(),
                action_type: "Indenização".to_string(),
                last_movement: "Juntada de petição de demonstração".to_string(),
                movements: vec![
                    "12/06/2026 — Juntada de petição (demonstração)".to_string(),
                    "28/05/2026 — Despacho de demonstração".to_string(),
                ],
                notes: String::new(),
            },
            Process {
                id: "proc-2".to_string(),
                number: "10098765420268210502".to_string(),
                court: "Tribunal Regional do Trabalho da 4ª Região (demonstração)".to_string(),
                client: "Cliente Teste".to_string(),
                opposing: "Empregador Teste".to_string(),
                secrecy: false,
                area: "Trabalhista".to_string(),
                action_type: String::new(),
                last_movement: "Audiência de demonstração designada".to_string(),
                movements: vec!["03/06/2026 — Audiência designada (demonstração)".to_string()],
                notes: String::new(),
            },
            Process {
                id: "proc-3".to_string(),
                number: "20055555520268218000".to_string(),
                court: "Tribunal de Justiça do RS (demonstração)".to_string(),
                client: "Nome Protegido".to_string(),
                opposing: "Nome Protegido".to_string(),
                secrecy: true,
                area: "Família".to_string(),
                action_type: String::new(),
                last_movement: "Movimentação sob sigilo (demonstração)".to_string(),
                movements: vec!["01/06/2026 — Movimentação sob sigilo (demonstração)".to_string()],
                notes: String::new(),
            },
        ],
        publications: vec![
            Publication {
                id: "pub-1".to_string(),
                court: "TJRS — Comarca de Demonstração".to_string(),
                process_number: "00012345620268210001".to_string(),
                client: "Cliente Teste".to_string(),
                summary: "Intimação de demonstração para apresentação de contrarrazões."
                    .to_string(),
                published_on: "2026-06-16".to_string(),
                read: false,
                treatment: Treatment::Untreated,
                particular: false,
                owner: DEMO_USER.to_string(),
                secrecy: false,
                deadline: None,
                fatal_deadline: None,
            },
            Publication {
                id: "pub-2".to_string(),
                court: "TRT4 — Vara de Demonstração".to_string(),
                process_number: "10098765420268210502".to_string(),
                client: "Cliente Teste".to_string(),
                summary: "Notificação de demonstração sobre audiência designada.".to_string(),
                published_on: "2026-06-15".to_string(),
                read: true,
                treatment: Treatment::InReview,
                particular: false,
                owner: DEMO_USER.to_string(),
                secrecy: false,
                deadline: None,
                fatal_deadline: None,
            },
            Publication {
                id: "pub-3".to_string(),
                court: "Origem interna (demonstração)".to_string(),
                process_number: String::new(),
                client: "Cliente Teste".to_string(),
                summary: "Publicação particular de demonstração, visível só à pessoa dona."
                    .to_string(),
                published_on: "2026-06-14".to_string(),
                read: false,
                treatment: Treatment::Untreated,
                particular: true,
                owner: DEMO_USER.to_string(),
                secrecy: false,
                deadline: None,
                fatal_deadline: None,
            },
            Publication {
                id: "pub-4".to_string(),
                court: "Origem interna (demonstração)".to_string(),
                process_number: String::new(),
                client: "Outra Pessoa Teste".to_string(),
                summary: "Publicação particular de outra pessoa: nunca aparece para você."
                    .to_string(),
                published_on: "2026-06-14".to_string(),
                read: false,
                treatment: Treatment::Untreated,
                particular: true,
                owner: "outra.pessoa.teste".to_string(),
                secrecy: false,
                deadline: None,
                fatal_deadline: None,
            },
            Publication {
                id: "pub-5".to_string(),
                court: "TJRS — Vara de Família (demonstração)".to_string(),
                process_number: "20055555520268218000".to_string(),
                client: "Nome Protegido".to_string(),
                summary: "Decisão de demonstração sob segredo de justiça, com nomes mascarados."
                    .to_string(),
                published_on: "2026-06-13".to_string(),
                read: true,
                treatment: Treatment::Treated,
                particular: false,
                owner: DEMO_USER.to_string(),
                secrecy: true,
                deadline: None,
                fatal_deadline: None,
            },
        ],
        tasks: vec![
            Task {
                id: "task-1".to_string(),
                title: "Elaborar contrarrazões (demonstração)".to_string(),
                client: "Cliente Teste".to_string(),
                due_on: "2026-06-20".to_string(),
                priority: Priority::High,
                status: TaskStatus::Pending,
                fatal: false,
                secrecy: false,
            },
            Task {
                id: "task-2".to_string(),
                title: "Preparar audiência (demonstração)".to_string(),
                client: "Cliente Teste".to_string(),
                due_on: "2026-06-18".to_string(),
                priority: Priority::Normal,
                status: TaskStatus::InProgress,
                fatal: true,
                secrecy: false,
            },
            Task {
                id: "task-3".to_string(),
                title: "Conferir documentos (demonstração)".to_string(),
                client: "Cliente Teste".to_string(),
                due_on: "2026-06-10".to_string(),
                priority: Priority::Normal,
                status: TaskStatus::Review,
                fatal: false,
                secrecy: false,
            },
            Task {
                id: "task-4".to_string(),
                title: "Arquivar correspondência (demonstração)".to_string(),
                client: "Cliente Teste".to_string(),
                due_on: "2026-06-01".to_string(),
                priority: Priority::Low,
                status: TaskStatus::Done,
                fatal: false,
                secrecy: false,
            },
        ],
        agenda: vec![
            AgendaEvent {
                id: "ag-1".to_string(),
                title: "Audiência de demonstração".to_string(),
                date: "2026-06-18".to_string(),
                time: "14:00".to_string(),
                kind: "Audiência".to_string(),
                detail: "Comarca de Demonstração.".to_string(),
                secrecy: false,
            },
            AgendaEvent {
                id: "ag-2".to_string(),
                title: "Reunião com Cliente Teste (demonstração)".to_string(),
                date: "2026-06-19".to_string(),
                time: "10:30".to_string(),
                kind: "Compromisso".to_string(),
                detail: "Escritório de demonstração.".to_string(),
                secrecy: false,
            },
        ],
        contacts: vec![
            Contact {
                id: "ct-1".to_string(),
                name: "Cliente Teste".to_string(),
                role: ContactRole::Cliente,
                email: "cliente.teste@example.test".to_string(),
                phone: "(51) 90000-0001".to_string(),
                note: "Cliente de demonstração.".to_string(),
                secrecy: false,
            },
            Contact {
                id: "ct-2".to_string(),
                name: "Testemunha Teste".to_string(),
                role: ContactRole::Testemunha,
                email: "testemunha.teste@example.test".to_string(),
                phone: "(51) 90000-0002".to_string(),
                note: "Testemunha de demonstração.".to_string(),
                secrecy: false,
            },
            Contact {
                id: "ct-3".to_string(),
                name: "Perito Teste".to_string(),
                role: ContactRole::Perito,
                email: "perito.teste@example.test".to_string(),
                phone: "(51) 90000-0003".to_string(),
                note: "Perito de demonstração.".to_string(),
                secrecy: false,
            },
            Contact {
                id: "ct-4".to_string(),
                name: "Parte Adversa Teste".to_string(),
                role: ContactRole::Adverso,
                email: "adverso.teste@example.test".to_string(),
                phone: "(51) 90000-0004".to_string(),
                note: "Parte adversa de demonstração.".to_string(),
                secrecy: false,
            },
            Contact {
                id: "ct-5".to_string(),
                name: "Correspondente Teste".to_string(),
                role: ContactRole::Correspondente,
                email: "correspondente.teste@example.test".to_string(),
                phone: "(51) 90000-0005".to_string(),
                note: "Correspondente de demonstração em outra comarca.".to_string(),
                secrecy: false,
            },
        ],
        sources: vec![
            IntegrationSource {
                id: "src-djen".to_string(),
                name: "DJEN".to_string(),
                kind: "Publicações oficiais".to_string(),
                status_label: "Somente leitura".to_string(),
                healthy: false,
                detail: "Sem consulta externa na demonstração.".to_string(),
            },
            IntegrationSource {
                id: "src-datajud".to_string(),
                name: "DataJud".to_string(),
                kind: "Consulta processual".to_string(),
                status_label: "Somente leitura".to_string(),
                healthy: false,
                detail: "Sem consulta externa na demonstração.".to_string(),
            },
            IntegrationSource {
                id: "src-api".to_string(),
                name: "Servidor local".to_string(),
                kind: "Servidor".to_string(),
                status_label: "Verificando".to_string(),
                healthy: false,
                detail: String::new(),
            },
        ],
        calculations: Vec::new(),
        unreadable: Unreadable::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cnj_formata_e_rejeita_curto() {
        assert_eq!(
            format_cnj("00012345620268210001"),
            "0001234-56.2026.8.21.0001"
        );
        assert_eq!(format_cnj("123"), "");
        assert_eq!(
            format_cnj("0001234-56.2026.8.21.0001"),
            "0001234-56.2026.8.21.0001"
        );
    }

    #[test]
    fn segredo_mascara_cliente() {
        let data = demo_data();
        let secret = data.processes.iter().find(|p| p.secrecy).expect("fixture");
        assert_eq!(secret.display_client(), SECRET_LABEL);
    }

    #[test]
    fn calculo_com_memoria_e_validacao() {
        let result = calculate(CalcInput::default()).expect("válido");
        assert_eq!(result.lines.len(), 4);
        assert!(result.total_cents > result.lines[0].cents);
        assert_eq!(format_brl(123_456), "R$ 1.234,56");
        assert_eq!(format_brl(0), "R$ 0,00");
        let invalid = CalcInput {
            principal_cents: 0,
            ..CalcInput::default()
        };
        assert!(calculate(invalid).is_err());
    }

    #[test]
    fn fixture_particular_tem_outra_dona() {
        let data = demo_data();
        let hidden = data
            .publications
            .iter()
            .find(|p| p.owner != DEMO_USER)
            .expect("fixture");
        assert!(hidden.particular);
    }

    #[test]
    fn publicacao_secreta_mascara_cliente_mas_particular_nao() {
        let data = demo_data();
        let secret = data
            .publications
            .iter()
            .find(|p| p.secrecy)
            .expect("fixture");
        assert_eq!(secret.display_client(), SECRET_LABEL);
        let particular = data
            .publications
            .iter()
            .find(|p| p.particular && p.owner == DEMO_USER)
            .expect("fixture");
        assert_eq!(particular.display_client(), "Cliente Teste");
        assert_eq!(month_name_pt("06"), "junho");
        assert_eq!(format_month_year_br("2026-06-18"), "18 de junho de 2026");
        assert_eq!(format_month_year_br("2026-06"), "junho de 2026");
        assert_eq!(format_percent_hundredths(150), "1,50");
    }

    #[test]
    fn parse_de_valores_respeita_formatos() {
        assert_eq!(parse_reais_to_cents("10.000,00"), Some(1_000_000));
        assert_eq!(parse_reais_to_cents("R$ 10.000,00"), Some(1_000_000));
        assert_eq!(parse_reais_to_cents("1234.56"), Some(123_456));
        assert_eq!(parse_reais_to_cents("1.234"), Some(123_400));
        assert_eq!(parse_reais_to_cents("1.234.567"), Some(123_456_700));
        assert_eq!(parse_reais_to_cents("0,50"), Some(50));
        assert_eq!(parse_reais_to_cents("100"), Some(10_000));
        assert_eq!(parse_reais_to_cents(""), None);
        assert_eq!(parse_reais_to_cents("abc"), None);
        assert_eq!(parse_reais_to_cents("12abc"), None);
        assert_eq!(parse_reais_to_cents("1,239"), None);
        assert_eq!(parse_reais_to_cents("1,2,3"), None);
        assert_eq!(parse_reais_to_cents("1.23,45"), None);
        assert_eq!(parse_reais_to_cents("-10"), None);
        assert_eq!(parse_reais_to_cents("999999999999999999999"), None);
        assert_eq!(parse_percent_hundredths("1,5"), Some(150));
        assert_eq!(parse_percent_hundredths("1,50"), Some(150));
        let parsed =
            parse_calc_form("10.000,00", "12", "1,00", "2,00", "10,00").expect("formulário válido");
        assert_eq!(parsed.months, 12);
        assert!(parse_calc_form("", "12", "1,00", "2,00", "10,00").is_err());
        assert!(parse_calc_form("100", "x", "1,00", "2,00", "10,00").is_err());
    }

    #[test]
    fn calculo_rejeita_overflow_sem_envolver_ou_negativar() {
        let huge = CalcInput {
            principal_cents: i64::MAX,
            ..CalcInput::default()
        };
        assert!(calculate(huge).is_err());
        let huge_rate = CalcInput {
            monthly_rate_hundredths: i64::MAX,
            ..CalcInput::default()
        };
        assert!(calculate(huge_rate).is_err());
        let huge_fine = CalcInput {
            fine_hundredths: i64::MAX,
            ..CalcInput::default()
        };
        assert!(calculate(huge_fine).is_err());
    }

    #[test]
    fn status_e_tipos_legados_sao_mapeados_sem_perder_leitura_e_tratamento() {
        assert_eq!(Treatment::from_senda_str("in_review"), Treatment::InReview);
        assert_eq!(
            Treatment::from_senda_str("desconhecido"),
            Treatment::Untreated
        );
        assert_eq!(Treatment::Treated.as_senda_str(), "treated");
        assert_eq!(TaskStatus::from_senda("concluida"), TaskStatus::Done);
        assert_eq!(
            TaskStatus::from_senda("em_andamento"),
            TaskStatus::InProgress
        );
        assert_eq!(TaskStatus::from_senda("arquivada"), TaskStatus::Archived);
        assert_eq!(TaskStatus::from_senda("triagem"), TaskStatus::Pending);
        assert_eq!(Priority::from_senda("alta"), Priority::High);
        assert_eq!(
            ContactRole::from_senda("parte_contraria"),
            ContactRole::Adverso
        );
        assert_eq!(ContactRole::from_senda("cliente"), ContactRole::Cliente);
    }

    #[test]
    fn textos_sao_truncados_em_fronteira_de_caractere() {
        assert_eq!(truncate_chars("abcdef", 3), "abc…");
        assert_eq!(truncate_chars("ação", 4), "ação");
        assert_eq!(date_only("2026-06-18T14:30:00.000Z"), "2026-06-18");
        assert_eq!(date_only("18/06/2026"), "");
        assert_eq!(time_from_iso("2026-06-18T14:30:00.000Z"), "14:30");
        assert_eq!(first_non_empty(["", "  ", "x", "y"]), "x");
    }
}
