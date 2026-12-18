//! Modelos de domínio da interface (escopo Basic) e dados sintéticos de
//! demonstração. Nenhum dado real: todos os nomes, números e contatos são
//! fictícios e identificáveis como teste.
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

/// Processo (autos) da demonstração.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub id: &'static str,
    /// Número CNJ somente com dígitos (20).
    pub number: &'static str,
    pub court: &'static str,
    pub client: &'static str,
    pub opposing: &'static str,
    pub secrecy: bool,
    pub area: &'static str,
    /// Resumo do último movimento oficial declarado.
    pub last_movement: &'static str,
    pub movements: &'static [&'static str],
}

impl Process {
    /// Nome do cliente respeitando o segredo de justiça.
    pub fn display_client(&self) -> &str {
        if self.secrecy {
            SECRET_LABEL
        } else {
            self.client
        }
    }

    /// Número formatado; em segredo, o número continua visível (o sigilo
    /// recai sobre nomes), mas o cliente é mascarado.
    pub fn display_number(&self) -> String {
        let formatted = format_cnj(self.number);
        if formatted.is_empty() {
            "número não informado".to_string()
        } else {
            formatted
        }
    }
}

/// Estado de tratamento de uma publicação (nunca confundir com leitura).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Treatment {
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
}

/// Publicação da demonstração (DJEN sintética).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    pub id: &'static str,
    pub court: &'static str,
    pub process_number: &'static str,
    pub client: &'static str,
    pub summary: &'static str,
    /// Data de disponibilização declarada pela fonte (AAAA-MM-DD).
    pub published_on: &'static str,
    /// Leitura no ATRIUM. Distinta do tratamento e da ciência judicial.
    pub read: bool,
    pub treatment: Treatment,
    /// Particular: visível somente ao dono (`owner`).
    pub particular: bool,
    pub owner: &'static str,
    pub secrecy: bool,
}

impl Publication {
    /// Segredo de justiça mascara nomes; publicação particular é privada ao
    /// dono, mas o teor permanece legível para ele (a discrição é indicada por
    /// selo próprio na interface).
    pub fn display_client(&self) -> &str {
        if self.secrecy {
            SECRET_LABEL
        } else {
            self.client
        }
    }

    pub fn format_process(&self) -> String {
        let formatted = format_cnj(self.process_number);
        if formatted.is_empty() {
            "processo não informado".to_string()
        } else {
            formatted
        }
    }
}

/// Coluna do Kanban de tarefas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Pending,
    InProgress,
    Review,
    Done,
    Archived,
}

impl TaskStatus {
    pub fn label(self) -> &'static str {
        match self {
            TaskStatus::Pending => "Pendentes",
            TaskStatus::InProgress => "Em andamento",
            TaskStatus::Review => "Em revisão",
            TaskStatus::Done => "Concluídas",
            TaskStatus::Archived => "Arquivadas",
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
}

/// Prioridade declarada pela pessoa usuária (nunca inferida de prazo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    Low,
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
}

/// Tarefa da demonstração.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    pub id: &'static str,
    pub title: &'static str,
    pub client: &'static str,
    pub due_on: &'static str,
    pub priority: Priority,
    pub status: TaskStatus,
    pub fatal: bool,
}

/// Compromisso de agenda da demonstração.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgendaEvent {
    pub id: &'static str,
    pub title: &'static str,
    /// AAAA-MM-DD (data declarada; nunca inferida de texto).
    pub date: &'static str,
    pub time: &'static str,
    pub kind: &'static str,
    pub detail: &'static str,
}

/// Papel do contato (mesmas categorias do Senda).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactRole {
    Cliente,
    Testemunha,
    Perito,
    Adverso,
    Correspondente,
    Preposto,
    Outro,
}

impl ContactRole {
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
}

/// Contato da demonstração (e-mail `.test`, telefones fictícios).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub id: &'static str,
    pub name: &'static str,
    pub role: ContactRole,
    pub email: &'static str,
    pub phone: &'static str,
    pub note: &'static str,
}

/// Fonte/integração em modo somente leitura.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationSource {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: &'static str,
    pub status_label: &'static str,
    /// Verdadeiro somente quando a fonte respondeu na sessão atual.
    pub healthy: bool,
    pub detail: &'static str,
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
        return Err(CalcError(
            "Informe um prazo entre 1 e 600 meses, declarado por você.",
        ));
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
                label: "Juros de mora declarados",
                cents: interest,
            },
            CalcLine {
                label: "Multa declarada",
                cents: fine,
            },
            CalcLine {
                label: "Honorários declarados",
                cents: fees,
            },
        ],
        total_cents: total,
    })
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
    let parts: Vec<&str> = iso.split('-').collect();
    if parts.len() == 3 && parts.iter().all(|p| !p.is_empty()) {
        format!("{}/{}/{}", parts[2], parts[1], parts[0])
    } else {
        iso.to_string()
    }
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

/// Coleção sintética completa exibida no modo demonstração.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DemoData {
    pub processes: Vec<Process>,
    pub publications: Vec<Publication>,
    pub tasks: Vec<Task>,
    pub agenda: Vec<AgendaEvent>,
    pub contacts: Vec<Contact>,
    pub sources: Vec<IntegrationSource>,
}

/// Dados sintéticos de demonstração (nenhum registro real).
pub fn demo_data() -> DemoData {
    DemoData {
        processes: vec![
            Process {
                id: "proc-1",
                number: "00012345620268210001",
                court: "Tribunal de Justiça do RS (demonstração)",
                client: "Cliente Teste",
                opposing: "Parte Contrária Teste",
                secrecy: false,
                area: "Cível",
                last_movement: "Juntada de petição de demonstração",
                movements: &[
                    "12/06/2026 — Juntada de petição (demonstração)",
                    "28/05/2026 — Despacho de demonstração",
                ],
            },
            Process {
                id: "proc-2",
                number: "10098765420268210502",
                court: "Tribunal Regional do Trabalho da 4ª Região (demonstração)",
                client: "Cliente Teste",
                opposing: "Empregador Teste",
                secrecy: false,
                area: "Trabalhista",
                last_movement: "Audiência de demonstração designada",
                movements: &["03/06/2026 — Audiência designada (demonstração)"],
            },
            Process {
                id: "proc-3",
                number: "20055555520268218000",
                court: "Tribunal de Justiça do RS (demonstração)",
                client: "Nome Protegido",
                opposing: "Nome Protegido",
                secrecy: true,
                area: "Família",
                last_movement: "Movimentação sob sigilo (demonstração)",
                movements: &["01/06/2026 — Movimentação sob sigilo (demonstração)"],
            },
        ],
        publications: vec![
            Publication {
                id: "pub-1",
                court: "TJRS — Comarca de Demonstração",
                process_number: "00012345620268210001",
                client: "Cliente Teste",
                summary: "Intimação de demonstração para apresentação de contrarrazões.",
                published_on: "2026-06-16",
                read: false,
                treatment: Treatment::Untreated,
                particular: false,
                owner: DEMO_USER,
                secrecy: false,
            },
            Publication {
                id: "pub-2",
                court: "TRT4 — Vara de Demonstração",
                process_number: "10098765420268210502",
                client: "Cliente Teste",
                summary: "Notificação de demonstração sobre audiência designada.",
                published_on: "2026-06-15",
                read: true,
                treatment: Treatment::InReview,
                particular: false,
                owner: DEMO_USER,
                secrecy: false,
            },
            Publication {
                id: "pub-3",
                court: "Origem interna (demonstração)",
                process_number: "",
                client: "Cliente Teste",
                summary: "Publicação particular de demonstração, visível só à pessoa dona.",
                published_on: "2026-06-14",
                read: false,
                treatment: Treatment::Untreated,
                particular: true,
                owner: DEMO_USER,
                secrecy: false,
            },
            Publication {
                id: "pub-4",
                court: "Origem interna (demonstração)",
                process_number: "",
                client: "Outra Pessoa Teste",
                summary: "Publicação particular de outra pessoa: nunca aparece para você.",
                published_on: "2026-06-14",
                read: false,
                treatment: Treatment::Untreated,
                particular: true,
                owner: "outra.pessoa.teste",
                secrecy: false,
            },
            Publication {
                id: "pub-5",
                court: "TJRS — Vara de Família (demonstração)",
                process_number: "20055555520268218000",
                client: "Nome Protegido",
                summary: "Decisão de demonstração sob segredo de justiça, com nomes mascarados.",
                published_on: "2026-06-13",
                read: true,
                treatment: Treatment::Treated,
                particular: false,
                owner: DEMO_USER,
                secrecy: true,
            },
        ],
        tasks: vec![
            Task {
                id: "task-1",
                title: "Elaborar contrarrazões (demonstração)",
                client: "Cliente Teste",
                due_on: "2026-06-20",
                priority: Priority::High,
                status: TaskStatus::Pending,
                fatal: false,
            },
            Task {
                id: "task-2",
                title: "Preparar audiência (demonstração)",
                client: "Cliente Teste",
                due_on: "2026-06-18",
                priority: Priority::Normal,
                status: TaskStatus::InProgress,
                fatal: true,
            },
            Task {
                id: "task-3",
                title: "Conferir documentos (demonstração)",
                client: "Cliente Teste",
                due_on: "2026-06-10",
                priority: Priority::Normal,
                status: TaskStatus::Review,
                fatal: false,
            },
            Task {
                id: "task-4",
                title: "Arquivar correspondência (demonstração)",
                client: "Cliente Teste",
                due_on: "2026-06-01",
                priority: Priority::Low,
                status: TaskStatus::Done,
                fatal: false,
            },
        ],
        agenda: vec![
            AgendaEvent {
                id: "ag-1",
                title: "Audiência de demonstração",
                date: "2026-06-18",
                time: "14:00",
                kind: "Audiência",
                detail: "Comarca de Demonstração.",
            },
            AgendaEvent {
                id: "ag-2",
                title: "Reunião com Cliente Teste (demonstração)",
                date: "2026-06-19",
                time: "10:30",
                kind: "Compromisso",
                detail: "Escritório de demonstração.",
            },
        ],
        contacts: vec![
            Contact {
                id: "ct-1",
                name: "Cliente Teste",
                role: ContactRole::Cliente,
                email: "cliente.teste@example.test",
                phone: "(51) 90000-0001",
                note: "Cliente de demonstração.",
            },
            Contact {
                id: "ct-2",
                name: "Testemunha Teste",
                role: ContactRole::Testemunha,
                email: "testemunha.teste@example.test",
                phone: "(51) 90000-0002",
                note: "Testemunha de demonstração.",
            },
            Contact {
                id: "ct-3",
                name: "Perito Teste",
                role: ContactRole::Perito,
                email: "perito.teste@example.test",
                phone: "(51) 90000-0003",
                note: "Perito de demonstração.",
            },
            Contact {
                id: "ct-4",
                name: "Parte Adversa Teste",
                role: ContactRole::Adverso,
                email: "adverso.teste@example.test",
                phone: "(51) 90000-0004",
                note: "Parte adversa de demonstração.",
            },
            Contact {
                id: "ct-5",
                name: "Correspondente Teste",
                role: ContactRole::Correspondente,
                email: "correspondente.teste@example.test",
                phone: "(51) 90000-0005",
                note: "Correspondente de demonstração em outra comarca.",
            },
        ],
        sources: vec![
            IntegrationSource {
                id: "src-djen",
                name: "DJEN — Comunicações",
                kind: "Publicações oficiais",
                status_label: "Somente leitura",
                healthy: false,
                detail:
                    "No modo demonstração, nenhuma consulta externa é feita. O backend é a autoridade.",
            },
            IntegrationSource {
                id: "src-datajud",
                name: "DataJud — Metadados",
                kind: "Consulta processual",
                status_label: "Somente leitura",
                healthy: false,
                detail:
                    "No modo demonstração, nenhuma consulta externa é feita. O backend é a autoridade.",
            },
            IntegrationSource {
                id: "src-api",
                name: "API do ATRIUM",
                kind: "Backend local",
                status_label: "Verificando",
                healthy: false,
                detail: "A saúde da API é verificada em /api/health quando servida pelo backend.",
            },
        ],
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
}
