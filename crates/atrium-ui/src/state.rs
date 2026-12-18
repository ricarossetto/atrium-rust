//! Estado único da interface e transições (fluxo unidirecional).
//!
//! - Uma única árvore de estado (`App`); a renderização é função pura dele.
//! - Nenhuma regra de permissão, prazo ou persistência é duplicada aqui:
//!   visibilidade de publicação particular e autoridade de sessão/revisão
//!   pertencem ao backend. A filtragem de privacidade abaixo apenas reflete,
//!   na demonstração, o escopo que o servidor já aplicou.
//! - Falha de rede, erro e conflito 409 nunca são mascarados como sucesso.
//! - Dados operacionais desta entrega são sintéticos de demonstração; a
//!   sondagem do backend (`/api/health`, `/api/auth/status`, `/api/state`)
//!   registra o que o servidor respondeu sem fingir que dados locais são do
//!   servidor.

use crate::api::{ApiError, ApiInfo, StateSummary};
use crate::model::{
    calculate, demo_data, format_brl, format_percent_hundredths, parse_calc_form, AgendaEvent,
    CalcError, CalcInput, CalcResult, Contact, ContactRole, DemoData, Process, Publication, Task,
    TaskStatus, Treatment, DEMO_USER,
};

/// As 8 telas do escopo Basic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Dashboard,
    Processos,
    Publicacoes,
    Tarefas,
    Agenda,
    Contatos,
    Calculos,
    Integracoes,
}

impl Screen {
    pub fn label(self) -> &'static str {
        match self {
            Screen::Dashboard => "Dashboard",
            Screen::Processos => "Processos",
            Screen::Publicacoes => "Publicações",
            Screen::Tarefas => "Tarefas",
            Screen::Agenda => "Agenda",
            Screen::Contatos => "Contatos",
            Screen::Calculos => "Cálculos",
            Screen::Integracoes => "Integrações e fontes",
        }
    }

    /// Rota de caminho equivalente à do Senda (apresentação apenas).
    pub fn path(self) -> &'static str {
        match self {
            Screen::Dashboard => "/visao-geral",
            Screen::Processos => "/trabalho/processos",
            Screen::Publicacoes => "/trabalho/publicacoes",
            Screen::Tarefas => "/trabalho/tarefas",
            Screen::Agenda => "/trabalho/agenda",
            Screen::Contatos => "/relacionamento/contatos",
            Screen::Calculos => "/gestao/calculos",
            Screen::Integracoes => "/sistema/integracoes",
        }
    }

    /// Ícone do sprite próprio (index.html / assets/icons.svg).
    pub fn icon(self) -> &'static str {
        match self {
            Screen::Dashboard => "dashboard",
            Screen::Processos => "processes",
            Screen::Publicacoes => "publications",
            Screen::Tarefas => "tasks",
            Screen::Agenda => "agenda",
            Screen::Contatos => "contacts",
            Screen::Calculos => "calculations",
            Screen::Integracoes => "integrations",
        }
    }

    pub fn all() -> [Screen; 8] {
        [
            Screen::Dashboard,
            Screen::Processos,
            Screen::Publicacoes,
            Screen::Tarefas,
            Screen::Agenda,
            Screen::Contatos,
            Screen::Calculos,
            Screen::Integracoes,
        ]
    }
}

/// Tema visual local (preferência de apresentação, sem persistência de dados).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Light,
    Dark,
}

impl Theme {
    pub fn as_str(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }

    pub fn from_str_or_light(value: Option<&str>) -> Theme {
        match value {
            Some("dark") => Theme::Dark,
            _ => Theme::Light,
        }
    }

    pub fn toggled(self) -> Theme {
        match self {
            Theme::Light => Theme::Dark,
            Theme::Dark => Theme::Light,
        }
    }
}

/// Origem dos dados exibidos. Demonstração é sempre identificada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSource {
    Demo,
    Api,
}

impl DataSource {
    pub fn label(self) -> &'static str {
        match self {
            DataSource::Demo => "Demonstração (dados sintéticos)",
            DataSource::Api => "Backend (API)",
        }
    }
}

/// Estado de carregamento honesto. Nunca sucesso fictício.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadState {
    /// Verificação da API em curso no wasm.
    CheckingApi,
    /// Dados de demonstração em uso (API indisponível).
    DemoReady,
    /// Backend respondeu à sondagem; dados operacionais seguem sintéticos.
    ApiReady,
    /// Falha de rede/servidor ao carregar do backend.
    Error(String),
    /// Conflito de revisão (409): outra revisão venceu no servidor.
    Conflict(String),
    /// Backend ativo, porém sem sessão autenticada para `/api/state`.
    Unauthorized(String),
}

/// Filtro de tratamento/leitura das publicações.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationFilter {
    All,
    Untreated,
    InReview,
    Treated,
    Discarded,
    Unread,
}

impl PublicationFilter {
    pub fn label(self) -> &'static str {
        match self {
            PublicationFilter::All => "Todas",
            PublicationFilter::Untreated => "Não tratadas",
            PublicationFilter::InReview => "Em revisão",
            PublicationFilter::Treated => "Tratadas",
            PublicationFilter::Discarded => "Descartadas",
            PublicationFilter::Unread => "Não lidas",
        }
    }

    pub fn matches(self, item: &Publication) -> bool {
        match self {
            PublicationFilter::All => true,
            PublicationFilter::Unread => !item.read,
            PublicationFilter::Untreated => item.treatment == Treatment::Untreated,
            PublicationFilter::InReview => item.treatment == Treatment::InReview,
            PublicationFilter::Treated => item.treatment == Treatment::Treated,
            PublicationFilter::Discarded => item.treatment == Treatment::Discarded,
        }
    }
}

/// Modo de exibição de tarefas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskViewMode {
    List,
    Kanban,
}

/// Campos textuais do formulário de cálculo (preservados mesmo se inválidos).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalcForm {
    pub principal: String,
    pub months: String,
    pub monthly_rate: String,
    pub fine: String,
    pub fees: String,
}

impl CalcForm {
    pub fn from_input(input: CalcInput) -> Self {
        Self {
            principal: format_brl(input.principal_cents).replace("R$ ", ""),
            months: input.months.to_string(),
            monthly_rate: format_percent_hundredths(input.monthly_rate_hundredths),
            fine: format_percent_hundredths(input.fine_hundredths),
            fees: format_percent_hundredths(input.fees_hundredths),
        }
    }
}

impl Default for CalcForm {
    fn default() -> Self {
        Self::from_input(CalcInput::default())
    }
}

/// Estado completo da aplicação (único store da UI).
#[derive(Debug, Clone)]
pub struct App {
    pub screen: Screen,
    pub theme: Theme,
    pub density_basic: bool,
    pub data: DemoData,
    pub source: DataSource,
    pub load: LoadState,
    /// Sondagem somente leitura do backend (nunca usada como sucesso de gravação).
    pub api: ApiInfo,
    /// Aviso durável (nunca apenas toast transitório para erro/conflito).
    pub notice: Option<String>,
    pub sidebar_open: bool,
    pub process_query: String,
    pub selected_process: Option<&'static str>,
    pub publication_query: String,
    pub publication_filter: PublicationFilter,
    pub selected_publication: Option<&'static str>,
    pub task_query: String,
    pub task_mode: TaskViewMode,
    pub agenda_query: String,
    pub contact_query: String,
    pub contact_role: Option<ContactRole>,
    pub calc_input: CalcInput,
    pub calc_form: CalcForm,
    pub calc_result: Option<Result<CalcResult, CalcError>>,
    pub calculate_once: bool,
}

impl Default for App {
    fn default() -> Self {
        Self {
            screen: Screen::Dashboard,
            theme: Theme::Light,
            density_basic: true,
            data: demo_data(),
            source: DataSource::Demo,
            load: LoadState::DemoReady,
            api: ApiInfo::default(),
            notice: None,
            sidebar_open: false,
            process_query: String::new(),
            selected_process: Some("proc-1"),
            publication_query: String::new(),
            publication_filter: PublicationFilter::All,
            selected_publication: Some("pub-1"),
            task_query: String::new(),
            task_mode: TaskViewMode::List,
            agenda_query: String::new(),
            contact_query: String::new(),
            contact_role: None,
            calc_input: CalcInput::default(),
            calc_form: CalcForm::default(),
            calc_result: None,
            calculate_once: false,
        }
    }
}

fn normalize_query(value: &str) -> String {
    value.trim().to_lowercase()
}

fn matches_query(haystack: &str, needle: &str) -> bool {
    needle.is_empty() || haystack.to_lowercase().contains(needle)
}

fn digits_only(value: &str) -> String {
    value.chars().filter(char::is_ascii_digit).collect()
}

impl App {
    /// Navega para uma tela. Não altera dados nem dispara persistência.
    /// Fecha a navegação móvel quando estava aberta.
    pub fn navigate(&mut self, screen: Screen) {
        self.screen = screen;
        self.sidebar_open = false;
    }

    /// Abre/fecha o menu lateral no layout móvel (apresentação local).
    pub fn toggle_sidebar(&mut self) {
        self.sidebar_open = !self.sidebar_open;
    }

    pub fn close_sidebar(&mut self) {
        self.sidebar_open = false;
    }

    /// Alterna o tema local (claro/escuro), sem tocar em dados.
    pub fn toggle_theme(&mut self) {
        self.theme = self.theme.toggled();
    }

    /// Descarta o aviso durável exibido no banner (erros/409 em `load` ficam).
    pub fn dismiss_notice(&mut self) {
        self.notice = None;
    }

    // ----- Sondagem do backend (somente leitura, sem gravação) -----

    pub fn begin_api_check(&mut self) {
        self.load = LoadState::CheckingApi;
    }

    /// Backend não respondeu: mantém demonstração, identificando o motivo.
    pub fn api_fallback_demo(&mut self, reason: impl Into<String>) {
        self.source = DataSource::Demo;
        self.load = LoadState::DemoReady;
        self.api = ApiInfo {
            detail: Some(reason.into()),
            ..ApiInfo::default()
        };
    }

    pub fn api_health_recorded(&mut self, ok: bool) {
        self.api.health_ok = Some(ok);
        if ok {
            self.api.detail = None;
        }
    }

    /// Registra `storeStatus`/`storeIntegrity` declarados por `/api/health`
    /// para exibição honesta (sem inferir saúde a partir de `ok` isolado).
    pub fn api_health_details(
        &mut self,
        store_status: Option<String>,
        store_integrity: Option<String>,
    ) {
        self.api.store_status = store_status;
        self.api.store_integrity = store_integrity;
    }

    pub fn api_authenticated(&mut self) {
        self.api.authenticated = Some(true);
    }

    /// `/api/state` respondeu com envelope reconhecível. As telas operacionais
    /// desta entrega continuam exibindo dados sintéticos identificados.
    pub fn api_state_loaded(&mut self, summary: StateSummary) {
        let status = summary.normalized_status();
        let message = summary.message.clone();
        self.api.authenticated = Some(true);
        self.api.state = Some(summary);
        self.source = DataSource::Demo;
        match status.as_deref() {
            Some("RECOVERY_REQUIRED") | Some("RECOVERY") | Some("FUTURE_SCHEMA_ERROR") => {
                let label = status.as_deref().unwrap_or("estado indisponível");
                let message = message
                    .unwrap_or_else(|| "sem mensagem detalhada".to_string())
                    .trim_end_matches('.')
                    .to_string();
                let detail = format!(
                    "O backend respondeu /api/state com {label}: {message}. \
                     Nada foi sobrescrito; o backend é a autoridade."
                );
                self.api.detail = Some(detail.clone());
                self.load = LoadState::Error(detail);
            }
            _ => {
                self.api.detail = None;
                self.load = LoadState::ApiReady;
            }
        }
    }

    /// Backend ativo, mas sem sessão autenticada (401 em auth ou state).
    pub fn api_unauthenticated(&mut self, detail: impl Into<String>) {
        self.api.authenticated = Some(false);
        self.api.state = None;
        let detail = detail.into();
        self.api.detail = Some(detail.clone());
        self.load = LoadState::Unauthorized(detail);
    }

    /// Registra erro HTTP/transporte do backend sem presumir sucesso.
    pub fn apply_api_error(&mut self, error: &ApiError) {
        match error {
            ApiError::Conflict(detail) => self.report_conflict(detail),
            ApiError::Unauthorized => self.api_unauthenticated(error.message()),
            ApiError::Unavailable(_) | ApiError::Forbidden | ApiError::Server(_, _) => {
                self.report_error(&error.message());
            }
        }
    }

    /// Publicações visíveis para a pessoa usuária atual: particulares de
    /// terceiros nunca aparecem (o servidor é a autoridade; aqui apenas o
    /// reflexo da demonstração).
    pub fn visible_publications(&self) -> Vec<&Publication> {
        self.data
            .publications
            .iter()
            .filter(|item| !item.particular || item.owner == DEMO_USER)
            .collect()
    }

    pub fn filtered_processes(&self) -> Vec<&Process> {
        let query = normalize_query(&self.process_query);
        let query_digits = digits_only(&query);
        self.data
            .processes
            .iter()
            .filter(|item| {
                // Em segredo de justiça, somente o rótulo exibido é pesquisável:
                // o nome real não pode vazar por busca (nem por correspondência parcial).
                let displayed_client = item.display_client();
                matches_query(displayed_client, &query)
                    || matches_query(item.court, &query)
                    || matches_query(item.number, &query)
                    || matches_query(item.area, &query)
                    || (query_digits.len() >= 3 && item.number.contains(&query_digits))
            })
            .collect()
    }

    pub fn filtered_publications(&self) -> Vec<&Publication> {
        let query = normalize_query(&self.publication_query);
        let query_digits = digits_only(&query);
        let mut visible = self.visible_publications();
        visible.retain(|item| self.publication_filter.matches(item));
        visible.retain(|item| {
            let displayed_client = item.display_client();
            matches_query(item.summary, &query)
                || matches_query(item.court, &query)
                || matches_query(displayed_client, &query)
                || matches_query(item.process_number, &query)
                || (query_digits.len() >= 3 && item.process_number.contains(&query_digits))
        });
        visible
    }

    pub fn filtered_tasks(&self) -> Vec<&Task> {
        let query = normalize_query(&self.task_query);
        self.data
            .tasks
            .iter()
            .filter(|item| matches_query(item.title, &query) || matches_query(item.client, &query))
            .collect()
    }

    pub fn tasks_by_status(&self, status: TaskStatus) -> Vec<&Task> {
        self.filtered_tasks()
            .into_iter()
            .filter(|item| item.status == status)
            .collect()
    }

    pub fn filtered_agenda(&self) -> Vec<&AgendaEvent> {
        let query = normalize_query(&self.agenda_query);
        self.data
            .agenda
            .iter()
            .filter(|item| {
                matches_query(item.title, &query)
                    || matches_query(item.detail, &query)
                    || matches_query(item.kind, &query)
            })
            .collect()
    }

    /// Próximo compromisso declarado (ordem por data/hora), independente do
    /// filtro de busca da tela Agenda. Sem relógio do sistema no host.
    pub fn next_agenda_item(&self) -> Option<&AgendaEvent> {
        self.data
            .agenda
            .iter()
            .min_by(|a, b| a.date.cmp(b.date).then_with(|| a.time.cmp(b.time)))
    }

    pub fn filtered_contacts(&self) -> Vec<&Contact> {
        let query = normalize_query(&self.contact_query);
        self.data
            .contacts
            .iter()
            .filter(|item| self.contact_role.is_none_or(|role| item.role == role))
            .filter(|item| {
                matches_query(item.name, &query)
                    || matches_query(item.email, &query)
                    || matches_query(item.phone, &query)
            })
            .collect()
    }

    pub fn selected_process_item(&self) -> Option<&Process> {
        self.data
            .processes
            .iter()
            .find(|item| Some(item.id) == self.selected_process)
    }

    pub fn selected_publication_item(&self) -> Option<&Publication> {
        self.visible_publications()
            .into_iter()
            .find(|item| Some(item.id) == self.selected_publication)
    }

    /// Seleciona um processo pelo id estável da demonstração.
    pub fn select_process(&mut self, id: &str) -> bool {
        match self.data.processes.iter().find(|item| item.id == id) {
            Some(found) => {
                self.selected_process = Some(found.id);
                true
            }
            None => false,
        }
    }

    /// Seleciona uma publicação visível pelo id (particulares alheias recusam).
    pub fn select_publication(&mut self, id: &str) -> bool {
        match self
            .visible_publications()
            .into_iter()
            .find(|item| item.id == id)
        {
            Some(found) => {
                self.selected_publication = Some(found.id);
                true
            }
            None => false,
        }
    }

    /// Marca/desmarca leitura no ATRIUM. Leitura não altera o tratamento nem
    /// equivale a ciência judicial. Particulares de terceiros são ignoradas.
    pub fn set_read(&mut self, id: &str, read: bool) {
        let found = self
            .data
            .publications
            .iter_mut()
            .find(|item| item.id == id && (!item.particular || item.owner == DEMO_USER));
        if let Some(item) = found {
            item.read = read;
            self.notice = Some(
                if read {
                    "Marcação local de leitura aplicada na demonstração. Tratar não é ciência \
                     judicial; no servidor, a autoridade é o backend."
                } else {
                    "Publicação marcada como não lida na demonstração. A leitura é apenas um \
                     estado local; nenhuma gravação no servidor foi feita."
                }
                .to_string(),
            );
        }
    }

    /// Marca uma publicação como lida (atalho compatível).
    pub fn mark_read(&mut self, id: &str) {
        self.set_read(id, true);
    }

    pub fn mark_unread(&mut self, id: &str) {
        self.set_read(id, false);
    }

    /// Altera o tratamento. Nunca confirma sucesso de persistência: em modo
    /// demonstração registra o aviso durável correspondente.
    pub fn set_treatment(&mut self, id: &str, treatment: Treatment) {
        let found = self
            .data
            .publications
            .iter_mut()
            .find(|item| item.id == id && (!item.particular || item.owner == DEMO_USER));
        if let Some(item) = found {
            item.treatment = treatment;
            self.notice = Some(match self.source {
                DataSource::Demo => "Alteração local de demonstração. Nenhuma gravação no \
                     servidor foi feita; o backend é a autoridade."
                    .to_string(),
                DataSource::Api => format!(
                    "Tratamento atualizado localmente para {}: {}. A confirmação \
                     definitiva depende da resposta do servidor.",
                    item.id,
                    treatment.label()
                ),
            });
        }
    }

    /// Alterna o modo de exibição das tarefas (Lista/Kanban).
    pub fn set_task_mode(&mut self, mode: TaskViewMode) {
        self.task_mode = mode;
    }

    /// Move uma tarefa no Kanban (alternativa acessível por botões/menus;
    /// o arraste não é a única via).
    pub fn move_task(&mut self, id: &str, status: TaskStatus) {
        if let Some(item) = self.data.tasks.iter_mut().find(|item| item.id == id) {
            item.status = status;
            self.notice = Some(format!(
                "Tarefa movida para {} na demonstração. Sem gravação no servidor.",
                status.label()
            ));
        }
    }

    /// Preenche o formulário de cálculo a partir dos campos digitados, valida
    /// e calcula. Em erro de validação preserva o texto digitado e exibe a
    /// mensagem no resultado (nunca sucesso fictício).
    pub fn submit_calculation(
        &mut self,
        principal: &str,
        months: &str,
        monthly_rate: &str,
        fine: &str,
        fees: &str,
    ) {
        self.calc_form = CalcForm {
            principal: principal.to_string(),
            months: months.to_string(),
            monthly_rate: monthly_rate.to_string(),
            fine: fine.to_string(),
            fees: fees.to_string(),
        };
        self.calculate_once = true;
        match parse_calc_form(principal, months, monthly_rate, fine, fees) {
            Ok(input) => {
                self.calc_input = input;
                self.calc_result = Some(calculate(input));
                self.calc_form = CalcForm::from_input(input);
            }
            Err(message) => {
                self.calc_result = Some(Err(CalcError(message)));
            }
        }
    }

    /// Envia os valores atualmente no estado do formulário.
    pub fn submit_current_calc_form(&mut self) {
        let form = self.calc_form.clone();
        self.submit_calculation(
            &form.principal,
            &form.months,
            &form.monthly_rate,
            &form.fine,
            &form.fees,
        );
    }

    /// Executa o cálculo demonstrativo a partir da entrada já estruturada.
    pub fn run_calculation(&mut self) {
        self.calculate_once = true;
        self.calc_form = CalcForm::from_input(self.calc_input);
        self.calc_result = Some(calculate(self.calc_input));
    }

    /// Registra conflito 409 de forma durável (nunca sucesso fictício).
    /// O alerta de conflito é único e vive em `load`; não duplica em `notice`.
    pub fn report_conflict(&mut self, detail: &str) {
        self.load = LoadState::Conflict(detail.to_string());
    }

    /// Registra falha de carregamento de forma durável.
    pub fn report_error(&mut self, detail: &str) {
        self.load = LoadState::Error(detail.to_string());
    }

    /// Contadores do Dashboard derivados somente dos dados visíveis.
    pub fn untreated_count(&self) -> usize {
        self.visible_publications()
            .iter()
            .filter(|item| item.treatment == Treatment::Untreated)
            .count()
    }

    pub fn unread_count(&self) -> usize {
        self.visible_publications()
            .iter()
            .filter(|item| !item.read)
            .count()
    }

    pub fn open_task_count(&self) -> usize {
        self.data
            .tasks
            .iter()
            .filter(|item| item.status != TaskStatus::Done && item.status != TaskStatus::Archived)
            .count()
    }

    pub fn fatal_open_task_count(&self) -> usize {
        self.data
            .tasks
            .iter()
            .filter(|item| {
                item.fatal && item.status != TaskStatus::Done && item.status != TaskStatus::Archived
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Treatment;

    #[test]
    fn navegacao_e_tema_nao_alteram_dados() {
        let mut app = App::default();
        let before = app.data.clone();
        app.navigate(Screen::Processos);
        app.toggle_theme();
        assert_eq!(app.screen, Screen::Processos);
        assert_eq!(app.theme, Theme::Dark);
        assert_eq!(app.data, before);
        app.toggle_sidebar();
        assert!(app.sidebar_open);
        app.navigate(Screen::Agenda);
        assert!(!app.sidebar_open);
    }

    #[test]
    fn particular_de_terceiro_nunca_aparece() {
        let app = App::default();
        let visible = app.visible_publications();
        assert!(visible
            .iter()
            .all(|item| item.owner == DEMO_USER || !item.particular));
        assert!(visible.iter().any(|item| item.id == "pub-3"));
        assert!(!visible.iter().any(|item| item.id == "pub-4"));
        assert_eq!(app.unread_count() + 1, 3);
    }

    #[test]
    fn leitura_e_tratamento_sao_distintos() {
        let mut app = App::default();
        app.mark_read("pub-1");
        let item = app
            .data
            .publications
            .iter()
            .find(|p| p.id == "pub-1")
            .expect("fixture");
        assert!(item.read);
        assert_eq!(item.treatment, Treatment::Untreated);
        app.set_treatment("pub-1", Treatment::Treated);
        let item = app
            .data
            .publications
            .iter()
            .find(|p| p.id == "pub-1")
            .expect("fixture");
        assert_eq!(item.treatment, Treatment::Treated);
        assert!(app.notice.as_ref().expect("aviso").contains("demonstração"));
        app.mark_unread("pub-1");
        let item = app
            .data
            .publications
            .iter()
            .find(|p| p.id == "pub-1")
            .expect("fixture");
        assert!(!item.read);
    }

    #[test]
    fn publicacao_particular_alheia_nao_e_editavel_nem_pesquisavel() {
        let mut app = App::default();
        assert!(!app.select_publication("pub-4"));
        app.set_treatment("pub-4", Treatment::Treated);
        app.mark_read("pub-4");
        let hidden = app
            .data
            .publications
            .iter()
            .find(|p| p.id == "pub-4")
            .expect("fixture");
        assert_eq!(hidden.treatment, Treatment::Untreated);
        assert!(!hidden.read);
        app.publication_query = "Outra Pessoa".to_string();
        assert!(app.filtered_publications().is_empty());
    }

    #[test]
    fn busca_respeita_segredo_de_justica() {
        let mut app = App {
            publication_query: "Nome Protegido".to_string(),
            ..App::default()
        };
        assert!(app.filtered_publications().is_empty());
        app.publication_query = "segredo".to_string();
        assert_eq!(app.filtered_publications().len(), 1);
        app.process_query = "0001234".to_string();
        assert_eq!(app.filtered_processes().len(), 1);
    }

    #[test]
    fn busca_de_processos_nao_casa_nome_bruto_sob_segredo() {
        let mut app = App {
            process_query: "Nome Protegido".to_string(),
            ..App::default()
        };
        assert!(
            app.filtered_processes().is_empty(),
            "nome real mascarado não pode ser encontrado pela busca"
        );
        app.process_query = "nome".to_string();
        assert!(
            app.filtered_processes().is_empty(),
            "correspondência parcial do nome mascarado também não pode casar"
        );
        app.process_query = "Segredo de justiça".to_string();
        let found = app.filtered_processes();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "proc-3");
        assert_eq!(found[0].display_client(), "Segredo de justiça");
        for item in &found {
            assert_ne!(item.display_client(), "Nome Protegido");
        }
        // Número/órgão/área continuam pesquisáveis e não expõem o nome.
        app.process_query = "2005555".to_string();
        assert_eq!(app.filtered_processes().len(), 1);
        app.process_query = "Família".to_string();
        assert_eq!(app.filtered_processes().len(), 1);
    }

    #[test]
    fn dashboard_usa_proximo_compromisso_sem_filtro_da_agenda() {
        let app = App {
            agenda_query: "Reunião".to_string(),
            ..App::default()
        };
        assert_eq!(app.filtered_agenda().len(), 1);
        let next = app.next_agenda_item().expect("compromisso");
        assert_eq!(next.id, "ag-1");
        assert_eq!(next.date, "2026-06-18");
    }

    #[test]
    fn filtros_busca() {
        let mut app = App {
            process_query: "trabalhista".to_string(),
            ..App::default()
        };
        assert_eq!(app.filtered_processes().len(), 1);
        app.contact_role = Some(ContactRole::Perito);
        assert_eq!(app.filtered_contacts().len(), 1);
        app.contact_role = Some(ContactRole::Adverso);
        assert_eq!(app.filtered_contacts().len(), 1);
        app.publication_filter = PublicationFilter::Unread;
        assert!(app.filtered_publications().iter().all(|item| !item.read));
        app.publication_filter = PublicationFilter::Treated;
        assert!(app
            .filtered_publications()
            .iter()
            .all(|item| item.treatment == Treatment::Treated));
    }

    #[test]
    fn conflito_409_eh_duravel() {
        let mut app = App::default();
        app.report_conflict("revisão esperada defasada");
        assert!(matches!(app.load, LoadState::Conflict(_)));
        assert!(app.notice.is_none());
        app.navigate(Screen::Integracoes);
        assert!(matches!(app.load, LoadState::Conflict(_)));
    }

    #[test]
    fn kanban_move_tarefa() {
        let mut app = App::default();
        app.move_task("task-1", TaskStatus::InProgress);
        assert_eq!(app.tasks_by_status(TaskStatus::InProgress).len(), 2);
        app.set_task_mode(TaskViewMode::Kanban);
        assert_eq!(app.task_mode, TaskViewMode::Kanban);
    }

    #[test]
    fn calculo_valida_preserva_formulario_e_exibe_erro() {
        let mut app = App::default();
        app.submit_calculation("abc", "12", "1,00", "2,00", "10,00");
        assert_eq!(app.calc_form.principal, "abc");
        assert!(matches!(
            app.calc_result,
            Some(Err(CalcError(message))) if message.contains("valor principal")
        ));
        app.submit_calculation("10.000,00", "12", "1,00", "2,00", "10,00");
        let result = app.calc_result.as_ref().expect("resultado").as_ref();
        let Ok(result) = result else {
            panic!("esperava cálculo válido");
        };
        assert_eq!(result.lines.len(), 4);
        assert!(result.total_cents > result.lines[0].cents);
        assert_eq!(app.calc_form.principal, "10.000,00");
    }

    #[test]
    fn sondagem_da_api_nao_presume_sucesso() {
        let mut app = App::default();
        app.begin_api_check();
        assert_eq!(app.load, LoadState::CheckingApi);
        app.api_fallback_demo("fetch recusado");
        assert_eq!(app.load, LoadState::DemoReady);
        assert_eq!(app.source, DataSource::Demo);
        assert_eq!(app.api.detail.as_deref(), Some("fetch recusado"));
        assert!(!app.api.connected());

        app.api_health_recorded(true);
        app.api_health_details(Some("READY".to_string()), Some("ok".to_string()));
        app.api_authenticated();
        app.api_state_loaded(StateSummary {
            revision: Some("7".to_string()),
            schema_version: Some(12),
            processes: 2,
            ..StateSummary::default()
        });
        assert_eq!(app.load, LoadState::ApiReady);
        assert_eq!(app.source, DataSource::Demo);
        assert_eq!(app.api.state.as_ref().expect("resumo").processes, 2);
        assert_eq!(app.api.store_status.as_deref(), Some("READY"));

        app.api_state_loaded(StateSummary {
            state_status: Some("NEW_INSTALL".to_string()),
            message: Some("Instalação nova: ainda não há estado persistido.".to_string()),
            schema_version: Some(12),
            ..StateSummary::default()
        });
        assert_eq!(app.load, LoadState::ApiReady);
        assert!(app.api.state.as_ref().expect("resumo").is_new_install());

        app.api_state_loaded(StateSummary {
            state_status: Some("RECOVERY_REQUIRED".to_string()),
            message: Some("O ATRIUM encontrou um problema ao abrir os dados.".to_string()),
            ..StateSummary::default()
        });
        assert!(matches!(app.load, LoadState::Error(_)));
        assert!(app
            .api
            .detail
            .as_deref()
            .expect("detalhe")
            .contains("RECOVERY_REQUIRED"));
        assert!(!app.api.detail.as_deref().expect("detalhe").contains(".."));

        app.apply_api_error(&ApiError::Conflict("revisão 3 x 4".to_string()));
        assert!(matches!(app.load, LoadState::Conflict(_)));
        app.apply_api_error(&ApiError::Unauthorized);
        assert!(matches!(app.load, LoadState::Unauthorized(_)));
        app.apply_api_error(&ApiError::Server(500, "falha".to_string()));
        assert!(matches!(app.load, LoadState::Error(_)));
    }

    #[test]
    fn aviso_pode_ser_dispensado() {
        let mut app = App::default();
        app.mark_read("pub-1");
        assert!(app.notice.is_some());
        app.dismiss_notice();
        assert!(app.notice.is_none());
    }
}
