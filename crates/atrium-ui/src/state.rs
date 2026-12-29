//! Estado único da interface e transições (fluxo unidirecional).
//!
//! - Uma única árvore de estado (`App`); a renderização é função pura dele.
//! - Nenhuma regra de permissão, prazo ou persistência é duplicada aqui:
//!   visibilidade de publicação particular e autoridade de sessão/revisão
//!   pertencem ao backend. A filtragem de privacidade abaixo apenas reflete,
//!   na demonstração, o escopo que o servidor já aplicou; com dados reais do
//!   backend, nenhum item devolvido é escondido pelo cliente.
//! - Falha de rede, erro, 401/403/404/409/429 nunca são mascarados como sucesso.
//! - Sem backend disponível, as telas usam a demonstração sintética
//!   identificada; com `/api/state` disponível, usam os dados recebidos.
//! - Senhas, tokens CSRF e segredos existem apenas em memória: nunca em
//!   `localStorage`, log ou HTML re-renderizado.

use std::borrow::Cow;
use std::collections::HashSet;

use crate::api::{
    append_task_to_json, apply_publication_read_to_json, apply_publication_treatment_to_json,
    apply_task_status_to_json, ensure_state_object, if_match_header_value, is_route_unavailable,
    parse_state, scrub_string, AdminInviteItem, AdminUserItem, ApiError, ApiInfo, AuthStatus,
    AuthUser, BackupEntry, CalculationMemorialResponse, CalculationRunResponse, CnisImportResponse,
    CollectorDiagnoseResponse, CommunicationItem, CredentialAuditResponse, CredentialDraft,
    CredentialMetadata, DiagnoseDraft, DocumentItem, GlobalSearchResponse, JudicialJobItem,
    LoadedState, MfaEnrollChallenge, QrInspectResponse, QrTotpKind, SetupChallenge,
    StateSaveRequest, StateSaveResponse, StateSummary, StepUpResponse, SystemUpdateStatus,
    TrustedDeviceItem, WorkspaceItem, WorkspacesResponse, ADMIN_ASSIGNABLE_ROLES,
    CALCULATION_KINDS, DIAGNOSE_PORTALS, HEALTH_PROBLEM, STATE_SCHEMA_VERSION, STEP_UP_SCOPES,
};
use crate::cadastros::{
    archive_contact, contact_link_count, delete_contact, delete_finance, delete_process,
    list_finance_entries, record_exists, settle, shown_value, upsert_contact, upsert_finance,
    upsert_process, ContactDraft, Draft, FieldConflict, FieldError, FinanceDraft, FinanceEntry,
    FinanceFilter, FinanceKind, FormResult, ProcessDraft, GONE,
};
use crate::model::{
    calculate, demo_data, format_brl, format_percent_hundredths, parse_calc_form, AgendaEvent,
    CalcError, CalcInput, CalcResult, Contact, ContactRole, DemoData, Priority, Process,
    Publication, Task, TaskStatus, Treatment, DEMO_OAB, DEMO_USER, DEMO_USER_NAME,
};
use atrium_core::item_ids::same_id;
use serde_json::Value;

/// Telas da navegação principal, inclusive Financeiro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Dashboard,
    Processos,
    Publicacoes,
    Tarefas,
    Agenda,
    Contatos,
    Financeiro,
    Calculos,
    Integracoes,
    /// Entrada, cadastro do primeiro acesso, conta/MFA e recuperação (fora do escopo Basic).
    Acesso,
    /// Cofre de credenciais judiciais (administrativo).
    Credenciais,
}

impl Screen {
    pub fn label(self) -> &'static str {
        match self {
            Screen::Dashboard => "Visão geral",
            Screen::Processos => "Processos",
            Screen::Publicacoes => "Publicações",
            Screen::Tarefas => "Tarefas",
            Screen::Agenda => "Agenda",
            Screen::Contatos => "Contatos",
            Screen::Financeiro => "Financeiro",
            Screen::Calculos => "Cálculos",
            Screen::Integracoes => "Integrações e fontes",
            Screen::Acesso => "Acesso",
            Screen::Credenciais => "Credenciais judiciais",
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
            Screen::Financeiro => "finance",
            Screen::Calculos => "calculations",
            Screen::Integracoes => "integrations",
            Screen::Acesso => "login",
            Screen::Credenciais => "shield",
        }
    }

    /// Telas da navegação principal.
    pub fn all() -> [Screen; 9] {
        [
            Screen::Dashboard,
            Screen::Processos,
            Screen::Publicacoes,
            Screen::Tarefas,
            Screen::Agenda,
            Screen::Contatos,
            Screen::Financeiro,
            Screen::Calculos,
            Screen::Integracoes,
        ]
    }

    /// Telas administrativas/de sessão, fora do escopo Basic.
    pub fn extras() -> [Screen; 2] {
        [Screen::Acesso, Screen::Credenciais]
    }

    /// Slug estável usado em `data-screen` e nos deep-links `?screen=<slug>`.
    pub fn slug(self) -> &'static str {
        match self {
            Screen::Dashboard => "dashboard",
            Screen::Processos => "processos",
            Screen::Publicacoes => "publicacoes",
            Screen::Tarefas => "tarefas",
            Screen::Agenda => "agenda",
            Screen::Contatos => "contatos",
            Screen::Financeiro => "financeiro",
            Screen::Calculos => "calculos",
            Screen::Integracoes => "integracoes",
            Screen::Acesso => "acesso",
            Screen::Credenciais => "credenciais",
        }
    }

    /// Converte um slug exato em `Screen` (fail-closed: desconhecido retorna `None`).
    pub fn from_slug(slug: &str) -> Option<Self> {
        Self::all()
            .into_iter()
            .chain(Self::extras())
            .find(|screen| screen.slug() == slug)
    }
}

/// Deep-link SPA tipado para query string (`?screen=<slug>[&tab=<aba>][&filter=…]`).
///
/// Nunca carrega texto de busca, nome ou número de processo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeepLink {
    pub screen: Screen,
    pub account_tab: Option<AccountTab>,
    pub credentials_tab: Option<CredentialsTab>,
    pub processes_tab: Option<ProcessesTab>,
    pub publications_tab: Option<PublicationsTab>,
    pub integrations_tab: Option<IntegrationsTab>,
    pub publication_filter: Option<PublicationFilter>,
    pub task_mode: Option<TaskViewMode>,
    pub contact_role: Option<ContactRole>,
    pub finance_filter: Option<FinanceFilter>,
}

impl DeepLink {
    /// Link para a tela, sem aba nem filtro explícitos.
    pub fn new(screen: Screen) -> Self {
        Self {
            screen,
            account_tab: None,
            credentials_tab: None,
            processes_tab: None,
            publications_tab: None,
            integrations_tab: None,
            publication_filter: None,
            task_mode: None,
            contact_role: None,
            finance_filter: None,
        }
    }
}

/// Serializa uma tela (e aba de `Acesso`) em query string segura para `history.pushState`.
pub fn format_deep_link_query(screen: Screen, account_tab: AccountTab) -> String {
    if screen == Screen::Acesso {
        format!("?screen=acesso&tab={}", account_tab.key())
    } else {
        format!("?screen={}", screen.slug())
    }
}

/// Serializa uma tela (incluindo abas de `Acesso` e `Credenciais`) para `history.pushState`.
/// Mantém `?screen=credenciais` limpo para a aba padrão (`Vault`).
pub fn format_deep_link_query_full(
    screen: Screen,
    account_tab: AccountTab,
    credentials_tab: CredentialsTab,
) -> String {
    if screen == Screen::Credenciais && credentials_tab != CredentialsTab::Vault {
        format!("?screen=credenciais&tab={}", credentials_tab.key())
    } else {
        format_deep_link_query(screen, account_tab)
    }
}

/// Chave local da UI alternativa Beta. Default desligado: só existe quando o
/// valor é exatamente [`UI_MODE_BETA_VALUE`].
pub const UI_MODE_STORAGE_KEY: &str = "atrium_ui_mode";
/// Valor que ativa a UI alternativa Beta.
pub const UI_MODE_BETA_VALUE: &str = "beta";

/// Lê o parâmetro `ui` da URL: `?ui=beta` liga e `?ui=padrao` desliga.
/// Qualquer outro valor é ignorado (a UI padrão continua valendo).
pub fn parse_ui_beta_query(search: &str) -> Option<bool> {
    let raw = search.strip_prefix('?').unwrap_or(search);
    let mut mode = None;
    for pair in raw.split('&').filter(|pair| !pair.is_empty()) {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key == "ui" {
            match value {
                "beta" => mode = Some(true),
                "padrao" | "default" | "off" | "v2" => mode = Some(false),
                _ => {}
            }
        }
    }
    mode
}

/// Remove o parâmetro `ui` da query preservando os demais parâmetros e a
/// ordem original. Devolve `None` quando não há o que remover.
pub fn strip_ui_query_param(search: &str) -> Option<String> {
    let raw = search.strip_prefix('?').unwrap_or(search);
    let mut kept: Vec<&str> = Vec::new();
    let mut removed = false;
    for pair in raw.split('&').filter(|pair| !pair.is_empty()) {
        let key = pair.split_once('=').map_or(pair, |(key, _)| key);
        if key == "ui" {
            removed = true;
        } else {
            kept.push(pair);
        }
    }
    if !removed {
        return None;
    }
    if kept.is_empty() {
        Some(String::new())
    } else {
        Some(format!("?{}", kept.join("&")))
    }
}

/// Parse estritamente fail-closed de `window.location.search`.
/// Aceita apenas `?screen=<slug>` e, conforme a tela:
/// - `tab` em `acesso`, `credenciais`, `processos`, `publicacoes` e `integracoes`;
/// - `filter` em `publicacoes` (só na aba de publicações);
/// - `mode` em `tarefas`;
/// - `role` em `contatos`;
/// - `filter` em `financeiro`.
///
/// O parâmetro `ui` (preferência local da UI alternativa Beta) é conhecido e
/// ignorado na leitura do link direto, inclusive quando o `history.replaceState`
/// não pôde removê-lo da URL (origem opaca/`file://`). Os demais parâmetros
/// continuam estritos: valores desconhecidos, extras, duplicatas de rota e
/// caracteres de controle retornam `None`.
pub fn parse_deep_link(search: &str) -> Option<DeepLink> {
    let raw = search.strip_prefix('?').unwrap_or(search);
    if raw.is_empty() || raw.len() > 512 || raw.chars().any(char::is_control) {
        return None;
    }
    let (mut screen, mut tab, mut filter, mut mode, mut role) = (None, None, None, None, None);
    for pair in raw.split('&') {
        let (key, value) = pair.split_once('=')?;
        if key == "ui" {
            continue;
        }
        let slot = match key {
            "screen" => &mut screen,
            "tab" => &mut tab,
            "filter" => &mut filter,
            "mode" => &mut mode,
            "role" => &mut role,
            _ => return None,
        };
        if slot.replace(value).is_some() {
            return None;
        }
    }
    let screen = Screen::from_slug(screen?)?;
    let allowed_here =
        (filter.is_none() || screen == Screen::Publicacoes || screen == Screen::Financeiro)
            && (mode.is_none() || screen == Screen::Tarefas)
            && (role.is_none() || screen == Screen::Contatos);
    if !allowed_here {
        return None;
    }
    let mut link = DeepLink::new(screen);
    if let Some(value) = tab {
        match screen {
            Screen::Acesso => {
                link.account_tab = Some(exact_key(value, AccountTab::from_key, AccountTab::key)?);
            }
            Screen::Credenciais => {
                link.credentials_tab = Some(exact_key(
                    value,
                    CredentialsTab::from_key,
                    CredentialsTab::key,
                )?);
            }
            Screen::Processos => {
                link.processes_tab =
                    Some(exact_key(value, ProcessesTab::from_key, ProcessesTab::key)?);
            }
            Screen::Publicacoes => {
                link.publications_tab = Some(exact_key(
                    value,
                    PublicationsTab::from_key,
                    PublicationsTab::key,
                )?);
            }
            Screen::Integracoes => {
                link.integrations_tab = Some(exact_key(
                    value,
                    IntegrationsTab::from_key,
                    IntegrationsTab::key,
                )?);
            }
            _ => return None,
        }
    }
    if let Some(value) = filter {
        if link.publications_tab == Some(PublicationsTab::Communications) {
            return None;
        }
        if screen == Screen::Financeiro {
            link.finance_filter = Some(FinanceFilter::from_key(value)?);
        } else {
            link.publication_filter = Some(PublicationFilter::from_key(value)?);
        }
    }
    if let Some(value) = mode {
        link.task_mode = Some(TaskViewMode::from_key(value)?);
    }
    if let Some(value) = role {
        link.contact_role = Some(ContactRole::from_key(value)?);
    }
    Some(link)
}

/// Aceita na URL só a chave principal, nunca os sinônimos usados internamente.
fn exact_key<T: Copy>(
    value: &str,
    parse: impl Fn(&str) -> Option<T>,
    key: impl Fn(T) -> &'static str,
) -> Option<T> {
    parse(value).filter(|parsed| key(*parsed) == value)
}

/// Aba interna da tela `Credenciais` (preserva exatamente 10 variantes de `Screen`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CredentialsTab {
    #[default]
    Vault,
    Create,
    Diagnose,
    Audit,
}

impl CredentialsTab {
    pub fn key(self) -> &'static str {
        match self {
            CredentialsTab::Vault => "vault",
            CredentialsTab::Create => "create",
            CredentialsTab::Diagnose => "diagnose",
            CredentialsTab::Audit => "audit",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        match value.trim() {
            "vault" | "cofre" => Some(CredentialsTab::Vault),
            "create" | "novo" | "cadastro" => Some(CredentialsTab::Create),
            "diagnose" | "diagnostico" => Some(CredentialsTab::Diagnose),
            "audit" | "auditoria" => Some(CredentialsTab::Audit),
            _ => None,
        }
    }
}

/// Aba interna da tela `Acesso` (mantém `Screen` compatível com o contrato
/// público e com `atrium-qa`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AccountTab {
    #[default]
    Account,
    Admin,
    Backups,
}

impl AccountTab {
    pub fn key(self) -> &'static str {
        match self {
            AccountTab::Account => "account",
            AccountTab::Admin => "admin",
            AccountTab::Backups => "backups",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        match value.trim() {
            "account" | "conta" => Some(AccountTab::Account),
            "admin" | "administracao" => Some(AccountTab::Admin),
            "backups" => Some(AccountTab::Backups),
            _ => None,
        }
    }
}

/// Aba interna da tela `Processos` (preserva as 10 variantes de `Screen`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProcessesTab {
    #[default]
    Processes,
    Documents,
}

impl ProcessesTab {
    pub fn key(self) -> &'static str {
        match self {
            ProcessesTab::Processes => "processes",
            ProcessesTab::Documents => "documents",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        match value.trim() {
            "processes" | "processos" => Some(ProcessesTab::Processes),
            "documents" | "documentos" => Some(ProcessesTab::Documents),
            _ => None,
        }
    }
}

/// Aba interna da tela `Publicações` (preserva as 10 variantes de `Screen`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PublicationsTab {
    #[default]
    Publications,
    Communications,
}

impl PublicationsTab {
    pub fn key(self) -> &'static str {
        match self {
            PublicationsTab::Publications => "publications",
            PublicationsTab::Communications => "communications",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        match value.trim() {
            "publications" | "publicacoes" => Some(PublicationsTab::Publications),
            "communications" | "comunicacoes" => Some(PublicationsTab::Communications),
            _ => None,
        }
    }
}

/// Aba interna da tela `Integrações e fontes` (preserva as 10 variantes de `Screen`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IntegrationsTab {
    #[default]
    Sources,
    Jobs,
}

impl IntegrationsTab {
    pub fn key(self) -> &'static str {
        match self {
            IntegrationsTab::Sources => "sources",
            IntegrationsTab::Jobs => "jobs",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        match value.trim() {
            "sources" | "fontes" => Some(IntegrationsTab::Sources),
            "jobs" | "fila" => Some(IntegrationsTab::Jobs),
            _ => None,
        }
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

/// Estado de carregamento honesto. Nunca sucesso fictício.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadState {
    /// Verificação da API em curso no wasm.
    CheckingApi,
    /// Dados de demonstração em uso (API indisponível).
    DemoReady,
    /// Backend respondeu e as telas usam o estado autorizado por ele.
    ApiReady,
    /// Falha de rede/servidor ao carregar do backend.
    Error(String),
    /// Conflito de revisão (409): outra revisão venceu no servidor.
    Conflict(String),
    /// Backend ativo, porém sem sessão autenticada para `/api/state`.
    Unauthorized(String),
    /// Limite de tentativas (429), com a mensagem segura do backend.
    Throttled(String),
}

impl LoadState {
    /// Verdadeiro quando há uma falha durável exibida (nunca sucesso).
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            LoadState::Error(_)
                | LoadState::Conflict(_)
                | LoadState::Unauthorized(_)
                | LoadState::Throttled(_)
        )
    }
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
    /// Ordem de exibição dos filtros.
    pub const ALL: [PublicationFilter; 6] = [
        PublicationFilter::All,
        PublicationFilter::Untreated,
        PublicationFilter::InReview,
        PublicationFilter::Treated,
        PublicationFilter::Discarded,
        PublicationFilter::Unread,
    ];

    /// Chave usada em `data-value` e na URL.
    pub fn key(self) -> &'static str {
        match self {
            PublicationFilter::All => "all",
            PublicationFilter::Untreated => "untreated",
            PublicationFilter::InReview => "in-review",
            PublicationFilter::Treated => "treated",
            PublicationFilter::Discarded => "discarded",
            PublicationFilter::Unread => "unread",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|filter| filter.key() == value)
    }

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

impl TaskViewMode {
    /// Chave usada em `data-value` e na URL.
    pub fn key(self) -> &'static str {
        match self {
            TaskViewMode::List => "list",
            TaskViewMode::Kanban => "kanban",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        match value {
            "list" => Some(TaskViewMode::List),
            "kanban" => Some(TaskViewMode::Kanban),
            _ => None,
        }
    }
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

/// Etapa do formulário de acesso.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// Usuário e senha (com TOTP quando exigido).
    Login,
    /// Cadastro do primeiro responsável (instalação nova).
    Setup,
    /// Segunda etapa do primeiro acesso: código TOTP ou `skipMfa`.
    SetupVerify,
    /// Segunda etapa: código TOTP.
    Totp,
    /// Solicitação de redefinição de senha.
    Forgot,
    /// Definição da nova senha a partir do token recebido.
    Reset,
    /// Aceite de convite para criação de conta (`POST /api/auth/invite/accept`).
    InviteAccept,
}

impl AuthMode {
    pub fn label(self) -> &'static str {
        match self {
            AuthMode::Login => "Entrar",
            AuthMode::Setup => "Criar primeiro acesso",
            AuthMode::SetupVerify => "Ativar verificação em duas etapas",
            AuthMode::Totp => "Confirmar código",
            AuthMode::Forgot => "Recuperar senha",
            AuthMode::Reset => "Definir nova senha",
            AuthMode::InviteAccept => "Aceitar convite",
        }
    }

    /// Valor usado em `data-value` dos controles.
    pub fn key(self) -> &'static str {
        match self {
            AuthMode::Login => "login",
            AuthMode::Setup => "setup",
            AuthMode::SetupVerify => "setup-verify",
            AuthMode::Totp => "totp",
            AuthMode::Forgot => "forgot",
            AuthMode::Reset => "reset",
            AuthMode::InviteAccept => "invite-accept",
        }
    }
}

/// Campos do formulário de acesso.
///
/// `password`, `confirm_password`, `totp_code`, `new_password` e `reset_token`
/// Decisão pura e testável para o envio da etapa `SetupVerify`.
///
/// Mantém `skip_mfa = true` restrito ao clique explícito no botão
/// "Continuar sem 2FA", impedindo downgrade silencioso ao enviar código TOTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupVerifyAction {
    Send {
        setup_token: String,
        code: Option<String>,
        skip_mfa: bool,
    },
    Expired(&'static str),
    Failed(&'static str),
}

/// Preserva `PENDING_QR_TOTP` e a inspeção QR quando o erro de validação está em outro campo.
pub fn should_preserve_qr_on_credential_error(invalid_field: &str) -> bool {
    invalid_field != "credential-totp"
}

/// são sensíveis: nunca são re-renderizados no HTML, são limpos após o envio e
/// o `Debug` os redige.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuthForm {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub password: String,
    pub confirm_password: String,
    pub totp_code: String,
    pub oab: String,
    pub oab_uf: String,
    pub enable_monitoring: bool,
    pub identifier: String,
    pub reset_token: String,
    pub new_password: String,
    /// Token de bootstrap do setup (memória apenas; nunca re-renderizado).
    pub bootstrap_token: String,
    /// Código da segunda etapa do setup (memória apenas).
    pub setup_code: String,
    /// Concluir setup sem ativar TOTP (`skipMfa: true`).
    pub skip_mfa: bool,
    /// Confiar neste navegador no login (`trustBrowser: true`).
    pub trust_browser: bool,
    /// Token de convite para aceite (`POST /api/auth/invite/accept`; memória apenas).
    pub invite_token: String,
}

impl std::fmt::Debug for AuthForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthForm")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("email", &self.email)
            .field("password", &"[redigida]")
            .field("confirm_password", &"[redigida]")
            .field(
                "totp_code",
                &if self.totp_code.is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .field("oab", &self.oab)
            .field("oab_uf", &self.oab_uf)
            .field("enable_monitoring", &self.enable_monitoring)
            .field("identifier", &self.identifier)
            .field("reset_token", &"[redigido]")
            .field("new_password", &"[redigida]")
            .field(
                "bootstrap_token",
                &if self.bootstrap_token.is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .field(
                "setup_code",
                &if self.setup_code.is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .field("skip_mfa", &self.skip_mfa)
            .field("trust_browser", &self.trust_browser)
            .field("invite_token", &"[redigido]")
            .finish()
    }
}

impl AuthForm {
    /// Sobrescreve e limpa os campos sensíveis (o HTML nunca os reexibe).
    pub fn clear_secrets(&mut self) {
        scrub_string(&mut self.password);
        scrub_string(&mut self.confirm_password);
        scrub_string(&mut self.totp_code);
        scrub_string(&mut self.new_password);
        scrub_string(&mut self.reset_token);
        scrub_string(&mut self.bootstrap_token);
        scrub_string(&mut self.setup_code);
        scrub_string(&mut self.invite_token);
    }

    /// Limpa segredos e campos de identidade/perfil do formulário de acesso.
    pub fn clear_all(&mut self) {
        self.clear_secrets();
        scrub_string(&mut self.username);
        scrub_string(&mut self.display_name);
        scrub_string(&mut self.email);
        scrub_string(&mut self.oab);
        scrub_string(&mut self.oab_uf);
        scrub_string(&mut self.identifier);
        self.enable_monitoring = false;
        self.skip_mfa = false;
        self.trust_browser = false;
    }
}

/// Estado do carregamento do cofre judicial na interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CredentialsState {
    /// Ainda não consultado nesta visita.
    #[default]
    NotLoaded,
    Loading,
    Loaded(Vec<CredentialMetadata>),
    /// O servidor ainda não expõe o cofre (HTTP 404).
    Unavailable(String),
    /// Sem papel administrativo (403) ou sessão (401).
    Forbidden(String),
    Conflict(String),
    Throttled(String),
    Error(String),
}

impl CredentialsState {
    pub fn items(&self) -> &[CredentialMetadata] {
        match self {
            CredentialsState::Loaded(items) => items,
            _ => &[],
        }
    }
}

/// Rascunho do formulário de nova tarefa rápida (operacional ou demonstração).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDraft {
    pub title: String,
    pub client: String,
    pub due_on: String,
    pub priority: Priority,
    pub fatal: bool,
}

impl Default for TaskDraft {
    fn default() -> Self {
        Self {
            title: String::new(),
            client: String::new(),
            due_on: String::new(),
            priority: Priority::Normal,
            fatal: false,
        }
    }
}

impl TaskDraft {
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

const NO_FINANCE_WRITE: &str = "Você não pode alterar lançamentos financeiros.";

/// Snapshot local usado para reverter mutações otimistas se `POST /api/state` falhar.
#[derive(Debug, Clone)]
pub struct StateSnapshot {
    data: DemoData,
    raw_state: Option<Value>,
    state_summary: Option<StateSummary>,
    state_etag: Option<String>,
    selected_publication: Option<String>,
    task_draft: TaskDraft,
}

/// Plano pronto para envio em `POST /api/state` com `If-Match`/ETag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSaveRequestPlan {
    pub request: StateSaveRequest,
    pub if_match: Option<String>,
    pub next_raw_state: Value,
}

/// Estado do diagnóstico somente leitura dos coletores judiciais.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DiagnoseState {
    #[default]
    NotRun,
    Running,
    Ready(CollectorDiagnoseResponse),
    /// Rota ainda não habilitada no servidor (HTTP 404).
    Unavailable(String),
    Error(String),
}

/// Quem pode operar a tela administrativa de credenciais.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminGate {
    /// Sessão autenticada com papel administrativo.
    Allowed,
    /// Sem sessão: a tela é uma pré-visualização identificada da demonstração.
    DemoPreview,
    /// Sessão autenticada sem papel administrativo.
    Denied,
}

/// Token de step-up mantido exclusivamente em memória (uso único; `Debug` redige).
#[derive(Clone, PartialEq, Eq)]
pub struct StepUpGrant {
    pub token: String,
    pub scope: String,
    pub expires_at_ms: Option<u64>,
}

impl StepUpGrant {
    pub fn from_response(resp: StepUpResponse, requested_scope: &str) -> Self {
        let scope = if resp.scope.trim().is_empty() {
            requested_scope.trim().to_string()
        } else {
            resp.scope.trim().to_string()
        };
        Self {
            token: resp.step_up_token,
            scope,
            expires_at_ms: resp.expires_at_ms,
        }
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms
            .is_some_and(|expires_at_ms| now_ms >= expires_at_ms)
    }

    pub fn matches_scope(&self, scope: &str) -> bool {
        self.scope == scope.trim()
    }
}

impl StepUpGrant {
    /// Zera em memória o token e o escopo da concessão.
    pub(crate) fn scrub(&mut self) {
        scrub_string(&mut self.token);
        scrub_string(&mut self.scope);
        self.expires_at_ms = None;
    }
}

impl Drop for StepUpGrant {
    fn drop(&mut self) {
        self.scrub();
    }
}

impl std::fmt::Debug for StepUpGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepUpGrant")
            .field("token", &"[redigido]")
            .field("scope", &self.scope)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Estado genérico de coleção remota administrativa (404 honesto separado).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RemoteListState<T> {
    #[default]
    NotLoaded,
    Loading,
    Loaded(Vec<T>),
    Unavailable(String),
    Forbidden(String),
    Error(String),
}

impl<T> RemoteListState<T> {
    pub fn items(&self) -> &[T] {
        match self {
            RemoteListState::Loaded(items) => items,
            _ => &[],
        }
    }
}

/// Estado da importação de extrato CNIS no servidor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CnisImportState {
    #[default]
    Idle,
    Loading,
    Loaded(CnisImportResponse),
    Unavailable(String),
    Error(String),
}

/// Estado da execução de cálculo estruturado no servidor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CalcRunState {
    #[default]
    Idle,
    Running,
    Ready(CalculationRunResponse),
    Unavailable(String),
    Error(String),
}

/// Estado da geração de memorial HTML (`POST /api/calculations/memorial`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CalcMemorialState {
    #[default]
    Idle,
    Generating,
    Ready(CalculationMemorialResponse),
    Unavailable(String),
    Error(String),
}

/// Estado da inspeção de QR code `otpauth-migration://` / `otpauth://`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum QrInspectState {
    #[default]
    Idle,
    Inspecting,
    Ready(QrInspectResponse),
    Unavailable(String),
    Error(String),
}

/// Estado da trilha de auditoria do cofre judicial (`GET /api/judicial/credentials/audit`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CredentialAuditState {
    #[default]
    NotLoaded,
    Loading,
    Loaded(CredentialAuditResponse),
    Forbidden(String),
    Unavailable(String),
    Error(String),
}

/// Estado da busca global (`GET /api/search`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum GlobalSearchState {
    #[default]
    Idle,
    Loading,
    Loaded(GlobalSearchResponse),
    Unavailable(String),
    Error(String),
}

/// Rascunho para agendamento de job de coleta judicial (`POST /api/judicial/jobs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudicialJobDraft {
    pub portal: String,
    pub dry_run: bool,
    pub kind: String,
    pub credential_id: String,
    pub oab_number: String,
    pub oab_uf: String,
    pub cnj: String,
}

impl JudicialJobDraft {
    pub fn with_defaults() -> Self {
        Self {
            portal: DIAGNOSE_PORTALS[0].to_string(),
            dry_run: true,
            kind: "collect".to_string(),
            credential_id: String::new(),
            oab_number: String::new(),
            oab_uf: String::new(),
            cnj: String::new(),
        }
    }
}

impl Default for JudicialJobDraft {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Classificação de urgência de tarefa relativa a `App::today_iso`.
/// Usada para manter vencidas e "vence hoje" sempre no topo (desktop e celular).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaskUrgency {
    Overdue = 0,
    DueToday = 1,
    Upcoming = 2,
    NoDueDate = 3,
    Closed = 4,
}

/// Estado completo da aplicação (único store da UI).
///
/// `Debug` é redigido para os segredos de sessão (CSRF, códigos de recuperação
/// e campos sensíveis de [`AuthForm`]); o restante do estado é diagnóstico.
#[derive(Clone)]
pub struct App {
    pub screen: Screen,
    pub theme: Theme,
    pub density_basic: bool,
    /// UI alternativa Beta (acabamento F): opt-in explícito, default desligado.
    pub ui_beta: bool,
    pub today_iso: String,
    pub data: DemoData,
    pub source: DataSource,
    pub load: LoadState,
    /// Sondagem somente leitura do backend (nunca usada como sucesso de gravação).
    pub api: ApiInfo,
    /// Aviso durável (nunca apenas toast transitório para erro/conflito).
    pub notice: Option<String>,
    pub sidebar_open: bool,
    /// Em mobile (<= 639px), expande o campo de busca global sob demanda na topbar.
    pub mobile_search_open: bool,
    pub process_query: String,
    pub process_limit: usize,
    pub selected_process: Option<String>,
    pub publication_query: String,
    pub publication_limit: usize,
    pub publication_filter: PublicationFilter,
    pub selected_publication: Option<String>,
    pub task_query: String,
    pub task_limit: usize,
    pub task_mode: TaskViewMode,
    pub agenda_query: String,
    pub agenda_limit: usize,
    pub contact_query: String,
    pub contact_limit: usize,
    pub contact_role: Option<ContactRole>,
    pub selected_contact: Option<String>,
    pub finance_query: String,
    pub finance_limit: usize,
    pub finance_filter: FinanceFilter,
    pub finance_entries: Vec<FinanceEntry>,
    pub contact_draft: ContactDraft,
    pub process_draft: ProcessDraft,
    pub finance_draft: FinanceDraft,
    /// Registro como estava quando o formulário abriu, para saber o que mudou.
    pub contact_original: Option<ContactDraft>,
    pub process_original: Option<ProcessDraft>,
    pub finance_original: Option<FinanceDraft>,
    /// Campos que a pessoa e outra pessoa mudaram ao mesmo tempo.
    pub cadastro_conflicts: Vec<FieldConflict>,
    pub contact_form_open: bool,
    pub process_form_open: bool,
    pub finance_form_open: bool,
    pub cadastro_form_error: Option<FieldError>,
    pub pending_delete: Option<(String, String)>,
    pub calc_input: CalcInput,
    pub calc_form: CalcForm,
    pub calc_result: Option<Result<CalcResult, CalcError>>,
    pub calculate_once: bool,

    // ----- Sessão e acesso (somente memória) -----
    /// Contador monotônico incrementado em toda transição de login/logout/401
    /// para descartar respostas assíncronas tardias de sessões anteriores.
    pub auth_epoch: u64,
    /// `true` depois que `/api/auth/status` respondeu.
    pub auth_checked: bool,
    /// `true` quando já existe responsável configurado no servidor.
    pub auth_configured: Option<bool>,
    /// Perfil público da sessão atual (nunca inclui segredo).
    pub auth_user: Option<AuthUser>,
    /// O backend pediu segundo fator no login.
    pub auth_mfa_required: bool,
    /// Erro durável do formulário de acesso.
    pub auth_error: Option<String>,
    /// Aviso do formulário de acesso (ex.: códigos de recuperação gerados).
    pub auth_notice: Option<String>,
    /// Envio em curso.
    pub auth_busy: bool,
    /// Etapa exibida no formulário.
    pub auth_mode: AuthMode,
    /// Campos do formulário (sensíveis nunca são re-renderizados).
    pub auth_form: AuthForm,
    /// Token CSRF da sessão: memória apenas, nunca em localStorage.
    pub csrf_token: Option<String>,
    /// Códigos de recuperação exibidos uma única vez após o setup.
    pub recovery_codes: Vec<String>,
    /// Desafio da segunda etapa do setup (setupToken/segredo TOTP), somente memória.
    pub setup_challenge: Option<SetupChallenge>,
    /// `true` quando o servidor marcou este navegador como dispositivo confiável.
    pub auth_trusted_device: bool,
    /// Revogação do dispositivo confiável em curso.
    pub auth_revoke_busy: bool,
    /// Dispositivos confiáveis da própria conta.
    pub trusted_devices: RemoteListState<TrustedDeviceItem>,
    /// Revogação pela lista em curso.
    pub trusted_devices_busy: bool,
    pub trusted_devices_error: Option<String>,
    pub trusted_devices_notice: Option<String>,

    // ----- Persistência otimista de /api/state (memória apenas) -----
    pub raw_state: Option<Value>,
    pub state_etag: Option<String>,
    pub state_save_busy: bool,
    pub pending_state_snapshot: Option<StateSnapshot>,
    pub task_draft: TaskDraft,
    pub task_form_error: Option<String>,
    pub task_seq: u64,

    // ----- Cofre judicial -----
    pub credentials_tab: CredentialsTab,
    pub credentials: CredentialsState,
    pub credential_draft: CredentialDraft,
    pub credential_pfx_size_bytes: Option<usize>,
    pub credential_invalid_field: Option<&'static str>,
    pub credential_busy: bool,
    pub credential_error: Option<String>,
    pub credential_notice: Option<String>,
    /// Remoção em duas etapas (id aguardando confirmação).
    pub credential_pending_delete: Option<String>,
    /// Teste de código TOTP aberto para a credencial indicada.
    pub credential_pending_totp_verify: Option<String>,
    pub credential_totp_busy: bool,
    pub credential_totp_notice: Option<String>,
    pub credential_totp_error: Option<String>,
    /// QR de imagem devolvido pela API (data URL já validada).
    pub credential_qr: Option<String>,
    /// URI otpauth devolvida pela API (texto exibido uma vez).
    pub credential_otpauth: Option<String>,

    // ----- Diagnóstico somente leitura dos coletores -----
    pub diagnose_draft: DiagnoseDraft,
    pub diagnose_state: DiagnoseState,

    // ----- QR local na tela de credenciais (segredo fica em RefCell no wasm) -----
    pub credential_qr_loaded_kind: Option<QrTotpKind>,
    pub credential_qr_status: Option<String>,
    pub credential_qr_error: Option<String>,

    // ----- Gestão de Conta, MFA, Step-Up e Troca de Senha -----
    pub account_tab: AccountTab,
    pub mfa_enroll_challenge: Option<MfaEnrollChallenge>,
    pub mfa_busy: bool,
    pub mfa_error: Option<String>,
    pub mfa_notice: Option<String>,
    pub step_up_grant: Option<StepUpGrant>,
    pub step_up_modal_open: bool,
    pub step_up_modal_scope: String,
    pub step_up_modal_prompt: Option<String>,
    pub step_up_busy: bool,
    pub step_up_error: Option<String>,
    pub step_up_notice: Option<String>,
    pub password_change_busy: bool,
    pub password_change_error: Option<String>,
    pub password_change_notice: Option<String>,

    // ----- Administração de usuários, convites e titularidade -----
    pub admin_users: RemoteListState<AdminUserItem>,
    pub admin_invites: RemoteListState<AdminInviteItem>,
    pub admin_busy: bool,
    pub admin_error: Option<String>,
    pub admin_notice: Option<String>,
    pub invite_draft_email: String,
    pub invite_draft_role: String,
    /// Token exibido uma única vez ao criar convite; redigido em `Debug`.
    pub pending_invite_token: Option<String>,
    pub pending_invite_email: Option<String>,
    /// Confirmação explícita pendente para transferência de titularidade.
    pub pending_ownership_target: Option<String>,
    pub ownership_target_select: String,

    // ----- Painel de backup e restauração -----
    pub backups: RemoteListState<BackupEntry>,
    pub backups_busy: bool,
    pub backups_error: Option<String>,
    pub backups_notice: Option<String>,
    /// Restauração em confirmação dupla: primeiro seleciona `backup_pending_restore`,
    /// depois marca `backup_restore_confirmed`.
    pub backup_pending_restore: Option<String>,
    pub backup_restore_confirmed: bool,

    // ----- Atualizações do aplicativo -----
    pub system_updates: SystemUpdateLoadState,
    pub system_updates_busy: bool,
    pub system_updates_error: Option<String>,
    pub system_updates_notice: Option<String>,
    pub update_draft_auto: bool,
    pub update_draft_interval: u64,
    pub update_draft_channel: String,

    // ----- Importação CNIS e execução de cálculo no servidor -----
    pub cnis_file_name: Option<String>,
    pub cnis_file_format: Option<String>,
    pub cnis_state: CnisImportState,
    pub calc_run_kind: String,
    pub calc_run_payload: String,
    pub calc_run_state: CalcRunState,

    // ----- Onda 3B-3: abas internas, busca global, fila, comunicações, documentos e workspaces -----
    pub processes_tab: ProcessesTab,
    pub publications_tab: PublicationsTab,
    pub integrations_tab: IntegrationsTab,
    pub global_search_query: String,
    pub global_search_open: bool,
    pub global_search_state: GlobalSearchState,
    pub global_search_seq: u64,
    pub judicial_jobs: RemoteListState<JudicialJobItem>,
    pub judicial_job_draft: JudicialJobDraft,
    pub judicial_job_busy: bool,
    pub judicial_job_running_id: Option<String>,
    pub judicial_job_error: Option<String>,
    pub judicial_job_notice: Option<String>,
    pub communications: RemoteListState<CommunicationItem>,
    pub documents: RemoteListState<DocumentItem>,
    pub document_upload_name: Option<String>,
    pub document_upload_mime: String,
    pub document_upload_size: Option<usize>,
    pub document_upload_process_id: String,
    pub document_busy: bool,
    pub document_error: Option<String>,
    pub document_notice: Option<String>,
    pub document_pending_delete: Option<String>,
    pub workspaces: RemoteListState<WorkspaceItem>,
    pub active_workspace_id: Option<String>,

    // ----- Onda 5: Memorial HTML, seletor QR multi-conta, auditoria do cofre e deep-link -----
    pub calc_memorial_titulo: String,
    pub calc_memorial_processo: String,
    pub calc_memorial_interessado: String,
    pub calc_memorial_state: CalcMemorialState,
    pub qr_inspect_state: QrInspectState,
    pub selected_qr_account_index: Option<usize>,
    pub qr_inspect_seq: u64,
    pub credential_audit: CredentialAuditState,
    pub credential_audit_filter_action: String,
    pub credential_audit_filter_credential_id: String,
    pub pending_deep_link: Option<DeepLink>,
}

impl Default for App {
    fn default() -> Self {
        Self {
            screen: Screen::Dashboard,
            theme: Theme::Light,
            density_basic: true,
            ui_beta: false,
            today_iso: "2026-06-18".to_string(),
            data: demo_data(),
            source: DataSource::Demo,
            load: LoadState::DemoReady,
            api: ApiInfo::default(),
            notice: None,
            sidebar_open: false,
            mobile_search_open: false,
            process_query: String::new(),
            process_limit: DEFAULT_PAGE_LIMIT,
            selected_process: Some("proc-1".to_string()),
            publication_query: String::new(),
            publication_limit: DEFAULT_PAGE_LIMIT,
            publication_filter: PublicationFilter::All,
            selected_publication: Some("pub-1".to_string()),
            task_query: String::new(),
            task_limit: DEFAULT_PAGE_LIMIT,
            task_mode: TaskViewMode::List,
            agenda_query: String::new(),
            agenda_limit: DEFAULT_PAGE_LIMIT,
            contact_query: String::new(),
            contact_limit: DEFAULT_PAGE_LIMIT,
            contact_role: None,
            selected_contact: None,
            finance_query: String::new(),
            finance_limit: DEFAULT_PAGE_LIMIT,
            finance_filter: FinanceFilter::All,
            finance_entries: Vec::new(),
            contact_draft: ContactDraft::default(),
            process_draft: ProcessDraft::default(),
            finance_draft: FinanceDraft::default(),
            contact_original: None,
            process_original: None,
            finance_original: None,
            cadastro_conflicts: Vec::new(),
            contact_form_open: false,
            process_form_open: false,
            finance_form_open: false,
            cadastro_form_error: None,
            pending_delete: None,
            calc_input: CalcInput::default(),
            calc_form: CalcForm::default(),
            calc_result: None,
            calculate_once: false,
            auth_epoch: 0,
            auth_checked: false,
            auth_configured: None,
            auth_user: None,
            auth_mfa_required: false,
            auth_error: None,
            auth_notice: None,
            auth_busy: false,
            auth_mode: AuthMode::Login,
            auth_form: AuthForm::default(),
            csrf_token: None,
            recovery_codes: Vec::new(),
            setup_challenge: None,
            auth_trusted_device: false,
            trusted_devices: RemoteListState::default(),
            trusted_devices_busy: false,
            trusted_devices_error: None,
            trusted_devices_notice: None,
            auth_revoke_busy: false,
            raw_state: None,
            state_etag: None,
            state_save_busy: false,
            pending_state_snapshot: None,
            task_draft: TaskDraft::default(),
            task_form_error: None,
            task_seq: 1,
            credentials_tab: CredentialsTab::Vault,
            credentials: CredentialsState::default(),
            credential_draft: CredentialDraft::with_defaults(),
            credential_pfx_size_bytes: None,
            credential_invalid_field: None,
            credential_busy: false,
            credential_error: None,
            credential_notice: None,
            credential_pending_delete: None,
            credential_pending_totp_verify: None,
            credential_totp_busy: false,
            credential_totp_notice: None,
            credential_totp_error: None,
            credential_qr: None,
            credential_otpauth: None,
            diagnose_draft: DiagnoseDraft::with_defaults(),
            diagnose_state: DiagnoseState::default(),
            credential_qr_loaded_kind: None,
            credential_qr_status: None,
            credential_qr_error: None,
            account_tab: AccountTab::Account,
            mfa_enroll_challenge: None,
            mfa_busy: false,
            mfa_error: None,
            mfa_notice: None,
            step_up_grant: None,
            step_up_modal_open: false,
            step_up_modal_scope: STEP_UP_SCOPES[1].to_string(),
            step_up_modal_prompt: None,
            step_up_busy: false,
            step_up_error: None,
            step_up_notice: None,
            password_change_busy: false,
            password_change_error: None,
            password_change_notice: None,
            admin_users: RemoteListState::default(),
            admin_invites: RemoteListState::default(),
            admin_busy: false,
            admin_error: None,
            admin_notice: None,
            invite_draft_email: String::new(),
            invite_draft_role: ADMIN_ASSIGNABLE_ROLES[3].to_string(),
            pending_invite_token: None,
            pending_invite_email: None,
            pending_ownership_target: None,
            ownership_target_select: String::new(),
            backups: RemoteListState::default(),
            backups_busy: false,
            backups_error: None,
            backups_notice: None,
            backup_pending_restore: None,
            backup_restore_confirmed: false,
            system_updates: SystemUpdateLoadState::NotLoaded,
            system_updates_busy: false,
            system_updates_error: None,
            system_updates_notice: None,
            update_draft_auto: true,
            update_draft_interval: 360,
            update_draft_channel: "stable".to_string(),
            cnis_file_name: None,
            cnis_file_format: None,
            cnis_state: CnisImportState::default(),
            calc_run_kind: CALCULATION_KINDS[0].to_string(),
            calc_run_payload: "{}".to_string(),
            calc_run_state: CalcRunState::default(),
            processes_tab: ProcessesTab::Processes,
            publications_tab: PublicationsTab::Publications,
            integrations_tab: IntegrationsTab::Sources,
            global_search_query: String::new(),
            global_search_open: false,
            global_search_state: GlobalSearchState::default(),
            global_search_seq: 0,
            judicial_jobs: RemoteListState::default(),
            judicial_job_draft: JudicialJobDraft::with_defaults(),
            judicial_job_busy: false,
            judicial_job_running_id: None,
            judicial_job_error: None,
            judicial_job_notice: None,
            communications: RemoteListState::default(),
            documents: RemoteListState::default(),
            document_upload_name: None,
            document_upload_mime: String::new(),
            document_upload_size: None,
            document_upload_process_id: String::new(),
            document_busy: false,
            document_error: None,
            document_notice: None,
            document_pending_delete: None,
            workspaces: RemoteListState::default(),
            active_workspace_id: None,
            calc_memorial_titulo: String::new(),
            calc_memorial_processo: String::new(),
            calc_memorial_interessado: String::new(),
            calc_memorial_state: CalcMemorialState::default(),
            qr_inspect_state: QrInspectState::default(),
            selected_qr_account_index: None,
            qr_inspect_seq: 0,
            credential_audit: CredentialAuditState::default(),
            credential_audit_filter_action: String::new(),
            credential_audit_filter_credential_id: String::new(),
            pending_deep_link: None,
        }
    }
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("screen", &self.screen)
            .field("theme", &self.theme)
            .field("ui_beta", &self.ui_beta)
            .field("source", &self.source)
            .field("load", &self.load)
            .field("api", &self.api)
            .field("auth_epoch", &self.auth_epoch)
            .field("auth_checked", &self.auth_checked)
            .field("auth_configured", &self.auth_configured)
            .field("auth_user", &self.auth_user)
            .field("auth_mfa_required", &self.auth_mfa_required)
            .field("auth_error", &self.auth_error)
            .field("auth_busy", &self.auth_busy)
            .field("auth_mode", &self.auth_mode)
            .field("auth_form", &self.auth_form)
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "[redigido]"),
            )
            .field(
                "recovery_codes",
                &format!("[{} código(s) redigido(s)]", self.recovery_codes.len()),
            )
            .field("setup_challenge", &self.setup_challenge)
            .field("mfa_enroll_challenge", &self.mfa_enroll_challenge)
            .field("step_up_grant", &self.step_up_grant)
            .field("step_up_modal_open", &self.step_up_modal_open)
            .field("step_up_modal_scope", &self.step_up_modal_scope)
            .field("auth_trusted_device", &self.auth_trusted_device)
            .field("trusted_devices", &self.trusted_devices.items().len())
            .field("auth_revoke_busy", &self.auth_revoke_busy)
            .field("state_save_busy", &self.state_save_busy)
            .field("credentials_tab", &self.credentials_tab)
            .field("credentials", &self.credentials)
            .field("credential_qr_loaded_kind", &self.credential_qr_loaded_kind)
            .field("diagnose_state", &self.diagnose_state)
            .field("admin_users", &self.admin_users)
            .field("admin_invites", &self.admin_invites)
            .field(
                "pending_invite_token",
                &self.pending_invite_token.as_ref().map(|_| "[redigido]"),
            )
            .field("backups", &self.backups)
            .field("system_updates", &self.system_updates)
            .field("cnis_state", &self.cnis_state)
            .field("calc_run_kind", &self.calc_run_kind)
            .field("calc_run_state", &self.calc_run_state)
            .field("global_search_open", &self.global_search_open)
            .field("global_search_state", &self.global_search_state)
            .field("judicial_jobs", &self.judicial_jobs)
            .field("communications", &self.communications)
            .field("documents", &self.documents)
            .field("workspaces", &self.workspaces)
            .field("active_workspace_id", &self.active_workspace_id)
            .field("calc_memorial_state", &self.calc_memorial_state)
            .field("qr_inspect_state", &self.qr_inspect_state)
            .field("selected_qr_account_index", &self.selected_qr_account_index)
            .field("qr_inspect_seq", &self.qr_inspect_seq)
            .field("credential_audit", &self.credential_audit)
            .field("pending_deep_link", &self.pending_deep_link)
            .finish_non_exhaustive()
    }
}

/// Quantidade padrão de itens exibidos por página/coluna nas telas de listagem.
pub const DEFAULT_PAGE_LIMIT: usize = 50;

fn fold_latin_char(ch: char) -> char {
    match ch {
        'A'..='Z' => ch.to_ascii_lowercase(),
        'á' | 'à' | 'ã' | 'â' | 'ä' | 'Á' | 'À' | 'Ã' | 'Â' | 'Ä' => 'a',
        'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => 'i',
        'ó' | 'ò' | 'õ' | 'ô' | 'ö' | 'Ó' | 'Ò' | 'Õ' | 'Ô' | 'Ö' => 'o',
        'ú' | 'ù' | 'û' | 'ü' | 'Ú' | 'Ù' | 'Û' | 'Ü' => 'u',
        'ç' | 'Ç' => 'c',
        'ñ' | 'Ñ' => 'n',
        other if other.is_ascii() => other,
        other => other.to_lowercase().next().unwrap_or(other),
    }
}

fn demo_state_from_views(data: &DemoData) -> Value {
    let contacts: Vec<Value> = data
        .contacts
        .iter()
        .map(|contact| {
            serde_json::json!({
                "id": contact.id,
                "name": contact.name,
                "contactRole": contact.role.key(),
                "type": contact.role.key(),
                "email": contact.email,
                "phone": contact.phone,
                "notes": contact.note,
            })
        })
        .collect();
    let processes: Vec<Value> = data
        .processes
        .iter()
        .map(|process| {
            serde_json::json!({
                "id": process.id,
                "number": process.number,
                "client": process.client,
                "opposingParty": process.opposing,
                "court": process.court,
                "area": process.area,
                "actionType": process.action_type,
                "secrecy": process.secrecy,
            })
        })
        .collect();
    serde_json::json!({
        "schemaVersion": 12,
        "contacts": contacts,
        "processes": processes,
        "officeExpenses": [],
        "tasks": [],
        "intimations": [],
        "agenda": [],
    })
}

fn normalize_query(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        out.push(fold_latin_char(ch));
    }
    out
}

fn matches_query(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle.is_ascii() {
        let nb = needle.as_bytes();
        let hb = haystack.as_bytes();
        if nb.len() > hb.len() {
            return false;
        }
        return hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb));
    }
    let mut folded = String::with_capacity(haystack.len());
    for ch in haystack.chars() {
        folded.push(fold_latin_char(ch));
    }
    folded.contains(needle)
}

fn digits_only(value: &str) -> String {
    value.chars().filter(char::is_ascii_digit).collect()
}

impl App {
    /// Navega para uma tela. Não altera dados nem dispara persistência.
    /// Fecha a navegação móvel quando estava aberta.
    pub fn navigate(&mut self, screen: Screen) {
        if self.screen != screen {
            self.reset_list_limits();
        }
        self.screen = screen;
        if screen == Screen::Acesso {
            self.account_tab = AccountTab::Account;
        } else if screen == Screen::Credenciais {
            self.credentials_tab = CredentialsTab::Vault;
        }
        self.close_cadastro_forms();
        self.sidebar_open = false;
        self.mobile_search_open = false;
    }

    /// Abre a tela `Acesso` na aba desejada (Conta/MFA, Administração ou Backups).
    pub fn open_account_tab(&mut self, tab: AccountTab) {
        if self.screen != Screen::Acesso {
            self.reset_list_limits();
        }
        self.screen = Screen::Acesso;
        self.account_tab = tab;
        self.sidebar_open = false;
        self.mobile_search_open = false;
    }

    /// Abre a tela `Credenciais` na aba desejada (Cofre, Novo Cadastro, Diagnóstico ou Auditoria).
    pub fn open_credentials_tab(&mut self, tab: CredentialsTab) {
        if self.screen != Screen::Credenciais {
            self.reset_list_limits();
        }
        self.screen = Screen::Credenciais;
        self.credentials_tab = tab;
        self.sidebar_open = false;
        self.mobile_search_open = false;
    }

    /// Reseta os limites de paginação client-side de todas as telas de lista para 50.
    pub fn reset_list_limits(&mut self) {
        self.process_limit = DEFAULT_PAGE_LIMIT;
        self.publication_limit = DEFAULT_PAGE_LIMIT;
        self.task_limit = DEFAULT_PAGE_LIMIT;
        self.agenda_limit = DEFAULT_PAGE_LIMIT;
        self.contact_limit = DEFAULT_PAGE_LIMIT;
        self.finance_limit = DEFAULT_PAGE_LIMIT;
    }

    /// Reseta o limite de paginação de uma região específica para 50.
    pub fn reset_region_limit(&mut self, region: &str) {
        match region {
            "processes" => self.process_limit = DEFAULT_PAGE_LIMIT,
            "publications" => self.publication_limit = DEFAULT_PAGE_LIMIT,
            "tasks" => self.task_limit = DEFAULT_PAGE_LIMIT,
            "agenda" => self.agenda_limit = DEFAULT_PAGE_LIMIT,
            "contacts" => self.contact_limit = DEFAULT_PAGE_LIMIT,
            "finance" => self.finance_limit = DEFAULT_PAGE_LIMIT,
            _ => {}
        }
    }

    /// Incrementa em 50 o número de itens visíveis na lista informada.
    pub fn load_more(&mut self, region: &str) -> bool {
        match region {
            "processes" => {
                self.process_limit = self.process_limit.saturating_add(DEFAULT_PAGE_LIMIT);
                true
            }
            "publications" => {
                self.publication_limit = self.publication_limit.saturating_add(DEFAULT_PAGE_LIMIT);
                true
            }
            "tasks" => {
                self.task_limit = self.task_limit.saturating_add(DEFAULT_PAGE_LIMIT);
                true
            }
            "agenda" => {
                self.agenda_limit = self.agenda_limit.saturating_add(DEFAULT_PAGE_LIMIT);
                true
            }
            "contacts" => {
                self.contact_limit = self.contact_limit.saturating_add(DEFAULT_PAGE_LIMIT);
                true
            }
            "finance" => {
                self.finance_limit = self.finance_limit.saturating_add(DEFAULT_PAGE_LIMIT);
                true
            }
            _ => false,
        }
    }

    /// Alterna a exibição do campo de busca global no cabeçalho móvel.
    pub fn toggle_mobile_search(&mut self) {
        self.mobile_search_open = !self.mobile_search_open;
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

    /// Liga/desliga a UI alternativa Beta (preferência local, sem tocar em dados).
    pub fn toggle_ui_beta(&mut self) {
        self.ui_beta = !self.ui_beta;
    }

    /// Descarta o aviso durável exibido no banner (erros/409 em `load` ficam).
    pub fn dismiss_notice(&mut self) {
        self.notice = None;
    }

    // ----- Sessão e acesso -----

    pub fn is_authenticated(&self) -> bool {
        self.auth_user.is_some()
    }

    pub fn is_admin(&self) -> bool {
        self.auth_user.as_ref().is_some_and(AuthUser::is_admin)
    }

    /// Nome exibido no shell: sessão real ou identidade sintética da demo.
    pub fn displayed_user_name(&self) -> String {
        match &self.auth_user {
            Some(user) => user.label(),
            None => DEMO_USER_NAME.to_string(),
        }
    }

    /// OAB exibida no shell; ausente quando a conta não a informou.
    pub fn displayed_oab(&self) -> Option<String> {
        match &self.auth_user {
            Some(user) => user.oab_label(),
            None => Some(DEMO_OAB.to_string()),
        }
    }

    /// Gate da tela administrativa de credenciais.
    pub fn admin_gate(&self) -> AdminGate {
        match &self.auth_user {
            Some(user) if user.is_admin() => AdminGate::Allowed,
            Some(_) => AdminGate::Denied,
            None => AdminGate::DemoPreview,
        }
    }

    pub fn auth_mode_label(&self) -> &'static str {
        self.auth_mode.label()
    }

    pub fn begin_auth_check(&mut self) {
        self.auth_checked = false;
        self.auth_error = None;
    }

    /// Aplica `GET /api/auth/status` sem presumir sessão. Devolve `true`
    /// quando a troca/ausência de sessão limpou o estado da sessão anterior.
    pub fn apply_auth_status(&mut self, status: AuthStatus) -> bool {
        self.auth_checked = true;
        self.auth_configured = status.configured;
        self.auth_mfa_required = status.mfa_required.unwrap_or(false);
        let mut session_reset = false;
        if status.authenticated {
            if let Some(user) = status.user {
                let same_user = self
                    .auth_user
                    .as_ref()
                    .is_some_and(|current| current.id == user.id);
                if !same_user {
                    self.scrub_session_state();
                    session_reset = true;
                }
                self.auth_user = Some(user);
                self.auth_trusted_device = status.trusted_device.unwrap_or(false);
                self.auth_error = None;
                self.setup_challenge = None;
                if !matches!(
                    self.auth_mode,
                    AuthMode::Forgot | AuthMode::Reset | AuthMode::InviteAccept
                ) {
                    self.auth_mode = AuthMode::Login;
                }
                if let Some(csrf) = status.csrf_token {
                    self.csrf_token = Some(csrf);
                }
            } else {
                self.scrub_session_state();
                session_reset = true;
                self.auth_user = None;
                self.auth_trusted_device = false;
                self.auth_error =
                    Some("Não foi possível carregar seu perfil. Verifique a conexão.".to_string());
            }
        } else {
            let had_session = self.auth_user.is_some()
                || self.csrf_token.is_some()
                || !matches!(self.source, DataSource::Demo)
                || self.raw_state.is_some();
            if had_session {
                self.scrub_session_state();
                session_reset = true;
            }
            self.auth_user = None;
            self.csrf_token = None;
            self.auth_trusted_device = false;
            self.auth_revoke_busy = false;
            if !matches!(
                self.auth_mode,
                AuthMode::Totp
                    | AuthMode::SetupVerify
                    | AuthMode::Forgot
                    | AuthMode::Reset
                    | AuthMode::InviteAccept
            ) {
                self.auth_mode = if status.configured == Some(false) {
                    AuthMode::Setup
                } else {
                    AuthMode::Login
                };
            }
        }
        self.auth_busy = false;
        session_reset
    }

    /// Falha ao consultar o status de sessão (backend indisponível).
    pub fn auth_status_failed(&mut self, detail: impl Into<String>) {
        self.auth_checked = true;
        self.auth_busy = false;
        let detail = detail.into();
        self.auth_error = Some(detail.clone());
        self.api.detail = Some(detail);
    }

    pub fn begin_auth_submit(&mut self) {
        self.auth_busy = true;
        self.auth_error = None;
        self.auth_notice = None;
    }

    /// Zera cada código de recuperação em memória antes de esvaziar o vetor.
    fn clear_recovery_codes(&mut self) {
        for code in &mut self.recovery_codes {
            scrub_string(code);
        }
        self.recovery_codes.clear();
    }

    /// Limpa integralmente dados do escritório, buscas, rascunhos, cálculos,
    /// perfil e segredos de sessão em RAM, avançando `auth_epoch`.
    pub fn scrub_session_state(&mut self) {
        self.auth_epoch = self.auth_epoch.wrapping_add(1);
        self.data = DemoData::empty();
        self.source = DataSource::Demo;
        self.api.state = None;
        self.notice = None;
        self.sidebar_open = false;
        self.mobile_search_open = false;

        // Filtros de busca, paginação e seleções
        scrub_string(&mut self.process_query);
        scrub_string(&mut self.publication_query);
        scrub_string(&mut self.task_query);
        scrub_string(&mut self.agenda_query);
        scrub_string(&mut self.contact_query);
        scrub_string(&mut self.finance_query);
        self.finance_filter = FinanceFilter::All;
        self.finance_entries.clear();
        self.scrub_cadastro_drafts();
        self.contact_form_open = false;
        self.process_form_open = false;
        self.finance_form_open = false;
        self.cadastro_form_error = None;
        self.pending_delete = None;
        self.reset_list_limits();
        self.selected_process = None;
        self.selected_contact = None;
        self.selected_publication = None;
        self.publication_filter = PublicationFilter::All;
        self.contact_role = None;

        // Cálculos locais e remotos (CNIS / memorial)
        self.calc_input = CalcInput::default();
        self.calc_form = CalcForm::default();
        self.calc_result = None;
        self.calculate_once = false;
        self.cnis_file_name = None;
        self.cnis_file_format = None;
        self.cnis_state = CnisImportState::Idle;
        self.calc_run_kind = CALCULATION_KINDS[0].to_string();
        scrub_string(&mut self.calc_run_payload);
        self.calc_run_payload = "{}".to_string();
        self.calc_run_state = CalcRunState::Idle;
        scrub_string(&mut self.calc_memorial_titulo);
        scrub_string(&mut self.calc_memorial_processo);
        scrub_string(&mut self.calc_memorial_interessado);
        self.calc_memorial_state = CalcMemorialState::Idle;

        // Rascunho de tarefas e erros de formulário
        scrub_string(&mut self.task_draft.title);
        scrub_string(&mut self.task_draft.client);
        scrub_string(&mut self.task_draft.due_on);
        self.task_draft.reset();
        self.task_form_error = None;

        // Formulário de acesso e segredos de sessão
        self.auth_form.clear_all();
        if let Some(mut csrf) = self.csrf_token.take() {
            scrub_string(&mut csrf);
        }
        self.clear_recovery_codes();
        self.setup_challenge = None;
        self.trusted_devices = RemoteListState::NotLoaded;
        self.trusted_devices_busy = false;
        self.trusted_devices_error = None;
        self.trusted_devices_notice = None;

        // Cofre judicial e diagnóstico
        self.credentials_tab = CredentialsTab::Vault;
        self.credentials = CredentialsState::NotLoaded;
        self.credential_draft.reset();
        self.credential_pfx_size_bytes = None;
        self.credential_invalid_field = None;
        self.credential_busy = false;
        self.credential_error = None;
        self.credential_notice = None;
        self.credential_pending_delete = None;
        self.credential_pending_totp_verify = None;
        self.credential_totp_busy = false;
        self.credential_totp_notice = None;
        self.credential_totp_error = None;
        if let Some(mut qr) = self.credential_qr.take() {
            scrub_string(&mut qr);
        }
        if let Some(mut otp) = self.credential_otpauth.take() {
            scrub_string(&mut otp);
        }
        self.credential_qr_loaded_kind = None;
        self.credential_qr_status = None;
        self.credential_qr_error = None;
        self.diagnose_draft = DiagnoseDraft::with_defaults();
        self.diagnose_state = DiagnoseState::NotRun;

        // Conta, MFA, Step-Up e troca de senha
        self.account_tab = AccountTab::Account;
        self.mfa_enroll_challenge = None;
        self.mfa_busy = false;
        self.mfa_error = None;
        self.mfa_notice = None;
        self.step_up_grant = None;
        self.step_up_modal_open = false;
        self.step_up_modal_prompt = None;
        self.step_up_busy = false;
        self.step_up_error = None;
        self.step_up_notice = None;
        self.password_change_busy = false;
        self.password_change_error = None;
        self.password_change_notice = None;

        // Administração, convites, backups e atualizações
        self.admin_users = RemoteListState::NotLoaded;
        self.admin_invites = RemoteListState::NotLoaded;
        self.admin_busy = false;
        self.admin_error = None;
        self.admin_notice = None;
        scrub_string(&mut self.invite_draft_email);
        if let Some(mut token) = self.pending_invite_token.take() {
            scrub_string(&mut token);
        }
        self.pending_invite_email = None;
        self.pending_ownership_target = None;
        self.ownership_target_select.clear();
        self.backups = RemoteListState::NotLoaded;
        self.backups_busy = false;
        self.backups_error = None;
        self.backups_notice = None;
        self.backup_pending_restore = None;
        self.backup_restore_confirmed = false;
        self.system_updates = SystemUpdateLoadState::NotLoaded;
        self.system_updates_busy = false;
        self.system_updates_error = None;
        self.system_updates_notice = None;
        self.update_draft_auto = true;
        self.update_draft_interval = 360;
        self.update_draft_channel = "stable".to_string();

        // Abas internas, busca global, fila judicial, comunicações, documentos, QR, auditoria e workspaces
        self.processes_tab = ProcessesTab::Processes;
        self.publications_tab = PublicationsTab::Publications;
        self.integrations_tab = IntegrationsTab::Sources;
        scrub_string(&mut self.global_search_query);
        self.global_search_open = false;
        self.global_search_state = GlobalSearchState::Idle;
        self.global_search_seq = self.global_search_seq.wrapping_add(1);
        self.judicial_jobs = RemoteListState::NotLoaded;
        self.judicial_job_draft = JudicialJobDraft::with_defaults();
        self.judicial_job_busy = false;
        self.judicial_job_running_id = None;
        self.judicial_job_error = None;
        self.judicial_job_notice = None;
        self.communications = RemoteListState::NotLoaded;
        self.documents = RemoteListState::NotLoaded;
        self.document_upload_name = None;
        self.document_upload_size = None;
        self.document_upload_mime.clear();
        self.document_upload_process_id.clear();
        self.document_busy = false;
        self.document_error = None;
        self.document_notice = None;
        self.document_pending_delete = None;
        self.qr_inspect_state = QrInspectState::Idle;
        self.selected_qr_account_index = None;
        self.qr_inspect_seq = self.qr_inspect_seq.wrapping_add(1);
        self.credential_audit = CredentialAuditState::NotLoaded;
        scrub_string(&mut self.credential_audit_filter_action);
        scrub_string(&mut self.credential_audit_filter_credential_id);
        self.workspaces = RemoteListState::NotLoaded;
        self.active_workspace_id = None;
        self.raw_state = None;
        self.state_etag = None;
        self.state_save_busy = false;
        self.pending_state_snapshot = None;
    }

    /// Login/setup aceito: limpa qualquer resíduo de sessão anterior, avança
    /// `auth_epoch`, guarda perfil e CSRF apenas em memória e limpa todos os
    /// segredos do formulário.
    pub fn auth_signed_in(&mut self, user: AuthUser, csrf_token: Option<String>) {
        self.scrub_session_state();
        self.auth_user = Some(user);
        self.auth_configured = Some(true);
        self.csrf_token = csrf_token;
        self.auth_busy = false;
        self.auth_error = None;
        self.auth_notice = None;
        self.auth_mfa_required = false;
        self.auth_trusted_device = false;
        self.auth_revoke_busy = false;
        self.auth_mode = AuthMode::Login;
    }

    /// O servidor trocou a sessão deste usuário (MFA desativado ou senha nova):
    /// adota o CSRF novo em memória e descarta a prova de step-up, que estava
    /// vinculada à sessão anterior. Mantém `auth_epoch`: a identidade não mudou.
    pub fn session_rotated(&mut self, csrf_token: Option<String>) {
        let Some(csrf) = csrf_token.filter(|value| !value.trim().is_empty()) else {
            return;
        };
        if !self.is_authenticated() {
            return;
        }
        if let Some(mut previous) = self.csrf_token.replace(csrf) {
            scrub_string(&mut previous);
        }
        self.clear_step_up_token();
    }

    /// Atualiza o indicador de dispositivo confiável retornado pela sessão.
    pub fn set_trusted_device(&mut self, trusted: bool) {
        self.auth_trusted_device = self.is_authenticated() && trusted;
    }

    pub fn begin_revoke_trusted_device(&mut self) {
        self.auth_revoke_busy = true;
        self.auth_error = None;
        self.auth_notice = None;
    }

    /// A lista deve ser pedida: há sessão e ainda não houve carga.
    pub fn should_load_trusted_devices(&self) -> bool {
        self.is_authenticated() && matches!(self.trusted_devices, RemoteListState::NotLoaded)
    }

    pub fn trusted_devices_loading(&mut self) {
        self.trusted_devices = RemoteListState::Loading;
    }

    pub fn trusted_devices_loaded(&mut self, items: Vec<TrustedDeviceItem>) {
        if self.is_authenticated() {
            self.trusted_devices = RemoteListState::Loaded(items);
        }
    }

    pub fn trusted_devices_load_failed(&mut self, err: &ApiError) {
        if self.is_authenticated() {
            self.trusted_devices =
                map_remote_list_failure("Os dispositivos confiáveis não estão disponíveis", err);
        }
    }

    pub fn begin_trusted_devices_revoke(&mut self) {
        self.trusted_devices_busy = true;
        self.trusted_devices_error = None;
        self.trusted_devices_notice = None;
    }

    /// Revogação pela lista confirmada: `Some(id)` para um item, `None` para todos.
    pub fn trusted_devices_revoked(&mut self, id: Option<&str>) {
        self.trusted_devices_busy = false;
        if let RemoteListState::Loaded(items) = &mut self.trusted_devices {
            let removes = |item: &TrustedDeviceItem| id.is_none_or(|id| item.id == id);
            if items.iter().any(|item| item.is_current && removes(item)) {
                self.auth_trusted_device = false;
            }
            items.retain(|item| !removes(item));
        }
        if id.is_none() {
            self.auth_trusted_device = false;
        }
        self.trusted_devices_notice = Some(
            if id.is_some() {
                "Dispositivo revogado."
            } else {
                "Dispositivos confiáveis revogados."
            }
            .to_string(),
        );
    }

    pub fn trusted_devices_revoke_failed(&mut self, message: impl Into<String>) {
        self.trusted_devices_busy = false;
        self.trusted_devices_error = Some(message.into());
    }

    /// O servidor revogou todos os dispositivos da conta junto de outra operação.
    fn forget_trusted_devices(&mut self) {
        self.auth_trusted_device = false;
        self.trusted_devices = RemoteListState::Loaded(Vec::new());
        self.trusted_devices_error = None;
        self.trusted_devices_notice = None;
    }

    /// Revogação confirmada pelo servidor (`POST /api/auth/trusted-device/revoke`).
    pub fn trusted_device_revoked(&mut self, revoked: Option<bool>) {
        self.auth_revoke_busy = false;
        self.auth_trusted_device = false;
        if let RemoteListState::Loaded(items) = &mut self.trusted_devices {
            items.retain(|item| !item.is_current);
        }
        self.auth_notice = Some(if revoked == Some(false) {
            "Este navegador já não era confiável.".to_string()
        } else {
            "Dispositivo revogado.".to_string()
        });
    }

    /// Falha ao revogar o dispositivo confiável: preserva o indicador e exibe alerta.
    pub fn revoke_trusted_device_failed(&mut self, message: impl Into<String>) {
        self.auth_revoke_busy = false;
        self.auth_error = Some(message.into());
    }

    /// Sessão encerrada (logout ou 401): zera dados reais em RAM, limpa
    /// identidade, CSRF, filtros, formulários, cálculos e redireciona para
    /// `Screen::Acesso`.
    pub fn auth_signed_out(&mut self, detail: Option<String>) {
        self.scrub_session_state();
        self.auth_user = None;
        self.auth_mfa_required = false;
        self.auth_trusted_device = false;
        self.auth_revoke_busy = false;
        self.auth_busy = false;
        self.auth_mode = AuthMode::Login;
        self.auth_error = None;
        self.auth_notice = None;
        self.pending_deep_link = None;
        self.screen = Screen::Acesso;
        let load_detail = detail
            .clone()
            .unwrap_or_else(|| "Sessão encerrada.".to_string());
        self.load = LoadState::Unauthorized(load_detail);
        if let Some(detail) = detail {
            self.auth_notice = Some(detail);
        }
    }

    /// Primeira etapa aceita: guarda o desafio somente em memória, limpa a
    /// senha e o token de bootstrap do formulário e abre a confirmação.
    pub fn auth_setup_challenge(&mut self, challenge: SetupChallenge) {
        self.auth_mode = AuthMode::SetupVerify;
        self.setup_challenge = Some(challenge);
        self.recovery_codes.clear();
        self.auth_busy = false;
        self.auth_error = None;
        self.auth_notice = None;
        self.auth_form.clear_secrets();
        self.auth_form.skip_mfa = false;
    }

    /// Desafio expirado ou tentativas esgotadas: volta ao formulário de setup
    /// com mensagem durável; o usuário pode recomeçar/reenviar o cadastro.
    pub fn auth_setup_expired(&mut self, message: impl Into<String>) {
        self.setup_challenge = None;
        self.auth_mode = AuthMode::Setup;
        self.auth_busy = false;
        self.auth_error = Some(message.into());
        self.auth_form.clear_secrets();
        self.auth_form.skip_mfa = false;
    }

    /// Recomeça o cadastro a partir da segunda etapa (mantém só campos não
    /// sensíveis; senha, bootstrap e código são limpos).
    pub fn auth_setup_restart(&mut self) {
        self.setup_challenge = None;
        self.auth_mode = AuthMode::Setup;
        self.auth_busy = false;
        self.auth_error = None;
        self.auth_notice = Some("Preencha o cadastro novamente.".to_string());
        self.auth_form.clear_secrets();
        self.auth_form.skip_mfa = false;
    }

    /// Pré-visualização local da segunda etapa quando não há servidor.
    pub fn preview_setup_challenge(&mut self) {
        if self.is_authenticated() {
            return;
        }
        self.auth_mode = AuthMode::SetupVerify;
        self.setup_challenge = Some(SetupChallenge::demo_preview());
        self.recovery_codes.clear();
        self.auth_busy = false;
        self.auth_error = None;
        self.auth_notice = None;
        self.auth_form.clear_secrets();
        self.auth_form.skip_mfa = false;
    }

    /// `true` quando o desafio ativo em memória já expirou em `now_ms`.
    pub fn setup_challenge_expired(&self, now_ms: u64) -> bool {
        self.setup_challenge
            .as_ref()
            .is_some_and(|challenge| challenge.is_expired(now_ms))
    }

    /// `true` quando a segunda etapa exibida é apenas a pré-visualização demo.
    pub fn is_setup_demo_preview(&self) -> bool {
        self.setup_challenge
            .as_ref()
            .is_some_and(|challenge| challenge.demo_preview)
    }

    /// O backend exigiu TOTP: mantém apenas o necessário em memória para o
    /// reenvio e exibe a etapa do código.
    pub fn auth_requires_totp(&mut self, username: &str) {
        self.auth_busy = false;
        self.auth_mfa_required = true;
        self.auth_mode = AuthMode::Totp;
        self.auth_form.username = username.to_string();
        self.auth_form.totp_code.clear();
        self.auth_error = None;
    }

    /// Resolve o envio da segunda etapa do setup inicial (`SetupVerify`).
    ///
    /// Sempre limpa `self.auth_form.skip_mfa = false` para que uma falha anterior
    /// em "Continuar sem 2FA" nunca contamine um envio subsequente com código TOTP.
    pub fn resolve_setup_verify_submit(
        &mut self,
        setup_code: &str,
        explicit_skip_mfa: bool,
        now_ms: u64,
    ) -> SetupVerifyAction {
        let demo = self.is_setup_demo_preview();
        let expired = self.setup_challenge_expired(now_ms);
        let setup_token = self
            .setup_challenge
            .as_ref()
            .map(|challenge| challenge.setup_token.clone())
            .unwrap_or_default();
        self.auth_form.setup_code = if explicit_skip_mfa {
            String::new()
        } else {
            setup_code.to_string()
        };
        self.auth_form.skip_mfa = false;
        self.begin_auth_submit();
        if demo {
            let msg = "Pré-visualização (demonstração): nada foi enviado ao servidor.";
            self.auth_failed(msg);
            return SetupVerifyAction::Failed(msg);
        }
        if expired {
            let msg = "O prazo para confirmar expirou. Recomece o cadastro.";
            self.auth_setup_expired(msg);
            return SetupVerifyAction::Expired(msg);
        }
        if setup_token.trim().is_empty() {
            let msg = "Não foi possível confirmar o cadastro. Recomece.";
            self.auth_failed(msg);
            return SetupVerifyAction::Failed(msg);
        }
        if !explicit_skip_mfa && setup_code.trim().is_empty() {
            let msg =
                "Informe o código do autenticador (6 dígitos) ou use \"Continuar sem verificação em duas etapas\".";
            self.auth_failed(msg);
            return SetupVerifyAction::Failed(msg);
        }
        SetupVerifyAction::Send {
            setup_token,
            code: if explicit_skip_mfa {
                None
            } else {
                Some(setup_code.to_string())
            },
            skip_mfa: explicit_skip_mfa,
        }
    }

    /// Falha do envio de acesso: limpa os segredos e mantém erro durável.
    pub fn auth_failed(&mut self, message: impl Into<String>) {
        self.auth_busy = false;
        self.auth_error = Some(message.into());
        self.auth_form.clear_secrets();
        self.auth_form.skip_mfa = false;
    }

    /// Troca a etapa do formulário limpando segredos da etapa anterior.
    pub fn set_auth_mode(&mut self, mode: AuthMode) {
        if self.auth_mode != mode {
            self.auth_form.clear_secrets();
        }
        if mode != AuthMode::SetupVerify {
            self.setup_challenge = None;
            self.auth_form.skip_mfa = false;
        }
        if !matches!(mode, AuthMode::Login | AuthMode::Totp) {
            self.auth_form.trust_browser = false;
        }
        self.auth_mode = mode;
        self.auth_error = None;
        self.auth_notice = None;
    }

    /// Códigos de recuperação devolvidos uma única vez pelo setup.
    pub fn set_recovery_codes(&mut self, codes: Vec<String>) {
        self.recovery_codes = codes;
    }

    pub fn dismiss_recovery_codes(&mut self) {
        self.clear_recovery_codes();
    }

    // ----- Sondagem do backend (somente leitura, sem gravação) -----

    pub fn begin_api_check(&mut self) {
        self.load = LoadState::CheckingApi;
    }

    /// Backend não respondeu: mantém demonstração, identificando o motivo.
    pub fn api_fallback_demo(&mut self, reason: impl Into<String>) {
        self.source = DataSource::Demo;
        self.data = demo_data();
        self.load = LoadState::DemoReady;
        self.raw_state = None;
        self.state_etag = None;
        self.state_save_busy = false;
        self.pending_state_snapshot = None;
        self.api = ApiInfo {
            detail: Some(reason.into()),
            ..ApiInfo::default()
        };
        self.normalize_selection();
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

    /// `/api/state` respondeu com envelope reconhecível. As telas só trocam
    /// para dados reais via [`App::api_loaded_state`]; este método registra o
    /// resumo e os estados de recuperação/instalação nova.
    pub fn api_state_loaded(&mut self, summary: StateSummary) {
        let status = summary.normalized_status();
        let server_message = summary
            .message
            .clone()
            .filter(|message| !message.trim().is_empty());
        self.api.authenticated = Some(true);
        self.api.state = Some(summary);
        match status.as_deref() {
            Some("RECOVERY_REQUIRED") | Some("RECOVERY") | Some("FUTURE_SCHEMA_ERROR") => {
                let detail = match status.as_deref() {
                    Some("FUTURE_SCHEMA_ERROR") => {
                        "Os dados foram salvos por uma versão mais nova. Atualize o ATRIUM."
                            .to_string()
                    }
                    _ => server_message.unwrap_or_else(|| HEALTH_PROBLEM.to_string()),
                };
                self.api.detail = Some(detail.clone());
                self.source = DataSource::Demo;
                self.data = demo_data();
                self.load = LoadState::Error(detail);
                self.normalize_selection();
            }
            _ => {
                self.api.detail = None;
                self.load = LoadState::ApiReady;
            }
        }
    }

    /// Aplica o estado completo recebido do backend. Em instalação nova as
    /// coleções ficam vazias (sem inventar dados); em recuperação/conflito o
    /// chamador usa [`App::state_load_failed`] ou [`App::api_state_loaded`].
    pub fn api_loaded_state(&mut self, loaded: LoadedState) {
        let is_ready = !loaded.summary.is_unavailable_status();
        self.api_state_loaded(loaded.summary.clone());
        if is_ready {
            self.data = loaded.data;
            self.raw_state = loaded.raw_state;
            self.refresh_finance_entries();
            self.state_etag = loaded.etag;
            self.state_save_busy = false;
            self.pending_state_snapshot = None;
            self.source = DataSource::Api;
            self.load = LoadState::ApiReady;
            self.normalize_selection();
            self.refresh_open_cadastro();
        } else {
            self.raw_state = None;
            self.state_etag = None;
            self.state_save_busy = false;
            self.pending_state_snapshot = None;
        }
    }

    /// Releitura logo após uma gravação. O aviso de que outra pessoa salvou
    /// antes continua: a alteração feita na lista não foi gravada.
    pub fn api_reread_state(&mut self, loaded: LoadedState) {
        let before = self.load.clone();
        self.api_loaded_state(loaded);
        if matches!(before, LoadState::Conflict(_)) && self.load == LoadState::ApiReady {
            self.load = before;
        }
    }

    /// Backend ativo, mas sem sessão autenticada (401 em auth ou state).
    pub fn api_unauthenticated(&mut self, detail: impl Into<String>) {
        let detail = detail.into();
        let had_session = self.auth_user.is_some()
            || self.csrf_token.is_some()
            || !matches!(self.source, DataSource::Demo)
            || self.raw_state.is_some();
        if had_session {
            self.auth_signed_out(None);
        }
        self.api.authenticated = Some(false);
        self.api.state = None;
        self.raw_state = None;
        self.state_etag = None;
        self.state_save_busy = false;
        self.pending_state_snapshot = None;
        self.api.detail = Some(detail.clone());
        self.source = DataSource::Demo;
        self.data = DemoData::empty();
        self.load = LoadState::Unauthorized(detail);
        self.screen = Screen::Acesso;
        self.normalize_selection();
    }

    /// Falha ao carregar `/api/state`: mantém a mensagem durável e volta à
    /// demonstração identificada (nunca finge dados do servidor).
    pub fn state_load_failed(&mut self, error: &ApiError) {
        self.apply_api_error(error);
        self.raw_state = None;
        self.state_etag = None;
        self.state_save_busy = false;
        self.pending_state_snapshot = None;
        self.source = DataSource::Demo;
        self.data = demo_data();
        self.normalize_selection();
    }

    /// Registra erro HTTP/transporte do backend sem presumir sucesso.
    pub fn apply_api_error(&mut self, error: &ApiError) {
        match error {
            ApiError::Conflict(detail) => self.report_conflict(detail),
            ApiError::Unauthorized { .. } => self.api_unauthenticated(error.message()),
            ApiError::Throttled { .. } => self.report_throttled(&error.message()),
            ApiError::Unavailable(_)
            | ApiError::Forbidden { .. }
            | ApiError::NotFound(_)
            | ApiError::Validation(_)
            | ApiError::Locked(_)
            | ApiError::Server(_, _) => {
                self.report_error(&error.message());
            }
        }
    }

    /// Sessão expirada/recusada: zera todos os dados reais em RAM, limpa
    /// identidade, CSRF, filtros, rascunhos, cálculos e redireciona para `Screen::Acesso`.
    pub fn session_expired(&mut self, detail: impl Into<String>) {
        let detail = detail.into();
        self.auth_signed_out(Some(detail.clone()));
        self.api.authenticated = Some(false);
        self.api.detail = Some(detail);
    }

    /// Garante que a seleção aponte para um item existente.
    pub fn normalize_selection(&mut self) {
        if self
            .selected_process
            .as_deref()
            .is_none_or(|id| !self.data.processes.iter().any(|item| item.id == id))
        {
            self.selected_process = self.data.processes.first().map(|item| item.id.clone());
        }
        let visible_ids: Vec<String> = self
            .visible_publications()
            .iter()
            .map(|item| item.id.clone())
            .collect();
        if self
            .selected_publication
            .as_deref()
            .is_none_or(|id| !visible_ids.iter().any(|visible| visible == id))
        {
            self.selected_publication = visible_ids.first().cloned();
        }
    }

    /// Publicações visíveis para a pessoa usuária atual. Na demonstração,
    /// particulares de terceiros nunca aparecem (reflexo do escopo). Com dados
    /// reais, a UI não replica ACL/escopo: exibe o que o backend devolveu. O
    /// `atrium-server` de referência deste repositório ainda devolve o estado
    /// bruto, sem projeção por principal; essa lacuna é do servidor e está
    /// documentada no README e no relatório da entrega.
    pub fn visible_publications(&self) -> Vec<&Publication> {
        self.data
            .publications
            .iter()
            .filter(|item| {
                self.source == DataSource::Api
                    || !item.particular
                    || item.owner == DEMO_USER
                    || item.owner.is_empty()
            })
            .collect()
    }

    pub fn filtered_processes(&self) -> Vec<&Process> {
        let query = normalize_query(&self.process_query);
        if query.is_empty() {
            return self.data.processes.iter().collect();
        }
        let query_digits = digits_only(&query);
        self.data
            .processes
            .iter()
            .filter(|item| {
                // Em segredo de justiça, somente o rótulo exibido é pesquisável:
                // o nome real não pode vazar por busca (nem por correspondência parcial).
                let displayed_client = item.display_client();
                matches_query(&displayed_client, &query)
                    || matches_query(&item.court, &query)
                    || matches_query(&item.number, &query)
                    || matches_query(&item.area, &query)
                    || matches_query(&item.last_movement, &query)
                    || (query_digits.len() >= 3 && item.number.contains(&query_digits))
            })
            .collect()
    }

    pub fn filtered_publications(&self) -> Vec<&Publication> {
        let mut visible = self.visible_publications();
        visible.retain(|item| self.publication_filter.matches(item));
        let query = normalize_query(&self.publication_query);
        if query.is_empty() {
            return visible;
        }
        let query_digits = digits_only(&query);
        visible.retain(|item| {
            let displayed_client = item.display_client();
            matches_query(&item.summary, &query)
                || matches_query(&item.court, &query)
                || matches_query(&displayed_client, &query)
                || matches_query(&item.process_number, &query)
                || (query_digits.len() >= 3 && item.process_number.contains(&query_digits))
        });
        visible
    }

    /// Classifica a urgência da tarefa comparando `due_on` (AAAA-MM-DD) com `self.today_iso`.
    pub fn task_urgency(&self, task: &Task) -> TaskUrgency {
        if !task.is_open() {
            return TaskUrgency::Closed;
        }
        let due = task.due_on.trim();
        let today = self.today_iso.trim();
        if !is_iso_date_prefix(due) || !is_iso_date_prefix(today) {
            return TaskUrgency::NoDueDate;
        }
        let due_day = &due.as_bytes()[..10];
        let today_day = &today.as_bytes()[..10];
        if due_day < today_day {
            TaskUrgency::Overdue
        } else if due_day == today_day {
            TaskUrgency::DueToday
        } else {
            TaskUrgency::Upcoming
        }
    }

    pub fn filtered_tasks(&self) -> Vec<&Task> {
        let query = normalize_query(&self.task_query);
        let mut tasks: Vec<&Task> = if query.is_empty() {
            self.data.tasks.iter().collect()
        } else {
            self.data
                .tasks
                .iter()
                .filter(|item| {
                    let displayed_client = item.display_client();
                    matches_query(&item.title, &query) || matches_query(&displayed_client, &query)
                })
                .collect()
        };
        tasks.sort_by(|a, b| {
            let ua = self.task_urgency(a);
            let ub = self.task_urgency(b);
            let pa = match a.priority {
                Priority::High => 0u8,
                Priority::Normal => 1u8,
                Priority::Low => 2u8,
            };
            let pb = match b.priority {
                Priority::High => 0u8,
                Priority::Normal => 1u8,
                Priority::Low => 2u8,
            };
            ua.cmp(&ub)
                .then_with(|| a.due_on.trim().cmp(b.due_on.trim()))
                .then_with(|| b.fatal.cmp(&a.fatal))
                .then_with(|| pa.cmp(&pb))
                .then_with(|| a.id.cmp(&b.id))
        });
        tasks
    }

    pub fn tasks_by_status(&self, status: TaskStatus) -> Vec<&Task> {
        self.filtered_tasks()
            .into_iter()
            .filter(|item| item.status == status)
            .collect()
    }

    pub fn filtered_agenda(&self) -> Vec<&AgendaEvent> {
        let query = normalize_query(&self.agenda_query);
        if query.is_empty() {
            return self.data.agenda.iter().collect();
        }
        self.data
            .agenda
            .iter()
            .filter(|item| {
                let displayed_title = item.display_title();
                let displayed_detail = item.display_detail();
                matches_query(&displayed_title, &query)
                    || matches_query(&displayed_detail, &query)
                    || matches_query(&item.kind, &query)
            })
            .collect()
    }

    /// Próximo compromisso declarado a partir de hoje (`date >= today_iso` para
    /// datas ISO AAAA-MM-DD), independente do filtro de busca da tela Agenda.
    pub fn next_agenda_item(&self) -> Option<&AgendaEvent> {
        let today = self.today_iso.trim();
        let today_iso_valid = is_iso_date_prefix(today);
        self.data
            .agenda
            .iter()
            .filter(|item| {
                let date = item.date.trim();
                if date.is_empty() {
                    return false;
                }
                if today_iso_valid && is_iso_date_prefix(date) {
                    date.as_bytes()[..10] >= today.as_bytes()[..10]
                } else {
                    true
                }
            })
            .min_by(|a, b| a.date.cmp(&b.date).then_with(|| a.time.cmp(&b.time)))
    }

    pub fn filtered_contacts(&self) -> Vec<&Contact> {
        let query = normalize_query(&self.contact_query);
        let archived = self.archived_contacts();
        let role_filtered = self
            .data
            .contacts
            .iter()
            .filter(|item| !archived.contains(item.id.as_str()))
            .filter(|item| self.contact_role.is_none_or(|role| item.role == role));
        if query.is_empty() {
            return role_filtered.collect();
        }
        role_filtered
            .filter(|item| {
                let displayed_name = item.display_name();
                let displayed_email = item.display_email();
                let displayed_phone = item.display_phone();
                matches_query(&displayed_name, &query)
                    || matches_query(&displayed_email, &query)
                    || matches_query(&displayed_phone, &query)
            })
            .collect()
    }

    pub fn selected_process_item(&self) -> Option<&Process> {
        let selected = self.selected_process.as_deref()?;
        self.data.processes.iter().find(|item| item.id == selected)
    }

    pub fn selected_publication_item(&self) -> Option<&Publication> {
        let selected = self.selected_publication.as_deref()?;
        self.visible_publications()
            .into_iter()
            .find(|item| item.id == selected)
    }

    /// Seleciona um contato pelo id estável.
    pub fn select_contact(&mut self, id: &str) -> bool {
        match self
            .filtered_contacts()
            .into_iter()
            .find(|item| item.id == id)
        {
            Some(found) => {
                self.selected_contact = Some(found.id.clone());
                true
            }
            None => false,
        }
    }

    pub fn selected_contact_item(&self) -> Option<&Contact> {
        let selected = self.selected_contact.as_deref()?;
        self.filtered_contacts()
            .into_iter()
            .find(|item| item.id == selected)
    }

    /// Seleciona um processo pelo id estável.
    pub fn select_process(&mut self, id: &str) -> bool {
        match self.data.processes.iter().find(|item| item.id == id) {
            Some(found) => {
                self.selected_process = Some(found.id.clone());
                true
            }
            None => false,
        }
    }

    /// Seleciona uma publicação visível pelo id (particulares alheias recusam).
    /// Abre a publicação na lista, tirando a aba ou o filtro que a esconderia.
    pub fn open_publication(&mut self, id: &str) -> bool {
        if !self.select_publication(id) {
            return false;
        }
        self.navigate(Screen::Publicacoes);
        self.publications_tab = PublicationsTab::Publications;
        if !self
            .filtered_publications()
            .iter()
            .any(|item| item.id == id)
        {
            self.publication_filter = PublicationFilter::All;
            self.publication_query.clear();
        }
        true
    }

    /// Abre Tarefas em lista com a tarefa visível.
    pub fn open_task(&mut self, id: &str) -> bool {
        if !self.data.tasks.iter().any(|item| item.id == id) {
            return false;
        }
        self.navigate(Screen::Tarefas);
        self.task_mode = TaskViewMode::List;
        self.task_query.clear();
        true
    }

    pub fn select_publication(&mut self, id: &str) -> bool {
        match self
            .visible_publications()
            .into_iter()
            .find(|item| item.id == id)
        {
            Some(found) => {
                self.selected_publication = Some(found.id.clone());
                true
            }
            None => false,
        }
    }

    /// Marca/desmarca leitura no ATRIUM. Leitura não altera o tratamento nem
    /// equivale a ciência judicial. Particulares de terceiros são ignoradas na
    /// demonstração.
    pub fn set_read(&mut self, id: &str, read: bool) {
        let can_edit = self.source == DataSource::Api;
        let found = self.data.publications.iter_mut().find(|item| {
            item.id == id && (can_edit || !item.particular || item.owner == DEMO_USER)
        });
        if let Some(item) = found {
            item.read = read;
            self.notice = Some(if self.source == DataSource::Api {
                "Leitura alterada só nesta tela. Nenhuma gravação foi feita.".to_string()
            } else if read {
                "Publicação marcada como lida na demonstração. Nenhuma gravação foi feita."
                    .to_string()
            } else {
                "Publicação marcada como não lida na demonstração. Nenhuma gravação foi feita."
                    .to_string()
            });
        }
    }

    /// Marca uma publicação como lida (atalho compatível).
    pub fn mark_read(&mut self, id: &str) {
        self.set_read(id, true);
    }

    pub fn mark_unread(&mut self, id: &str) {
        self.set_read(id, false);
    }

    /// Altera o tratamento. Nunca confirma sucesso de persistência: registra o
    /// aviso durável correspondente à origem dos dados.
    pub fn set_treatment(&mut self, id: &str, treatment: Treatment) {
        let can_edit = self.source == DataSource::Api;
        let found = self.data.publications.iter_mut().find(|item| {
            item.id == id && (can_edit || !item.particular || item.owner == DEMO_USER)
        });
        if let Some(item) = found {
            item.treatment = treatment;
            self.notice = Some(match self.source {
                DataSource::Demo => {
                    "Tratamento alterado na demonstração. Nenhuma gravação foi feita.".to_string()
                }
                DataSource::Api => {
                    "Tratamento alterado só nesta tela. Nenhuma gravação foi feita.".to_string()
                }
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
                "Situação alterada para {} na demonstração. Nenhuma gravação foi feita.",
                status.label()
            ));
        }
    }

    /// Alterna tarefa entre concluída e pendente (em demonstração atua só em memória).
    pub fn toggle_task_done(&mut self, id: &str) -> Option<TaskStatus> {
        let current = self.data.tasks.iter().find(|item| item.id == id)?.status;
        let next = if current == TaskStatus::Done {
            TaskStatus::Pending
        } else {
            TaskStatus::Done
        };
        self.move_task(id, next);
        Some(next)
    }

    /// Adiciona tarefa rápida somente em memória local (modo demonstração).
    pub fn add_task(&mut self, id: String, draft: &TaskDraft) -> Result<Task, &'static str> {
        let task = build_task_from_draft(id, draft)?;
        self.data.tasks.insert(0, task.clone());
        self.task_draft.reset();
        self.task_form_error = None;
        self.task_seq = self.task_seq.saturating_add(1);
        self.notice = Some(match self.source {
            DataSource::Demo => {
                "Tarefa criada na demonstração. Nenhuma gravação foi feita.".to_string()
            }
            DataSource::Api => {
                "Tarefa criada só nesta tela. Nenhuma gravação foi feita.".to_string()
            }
        });
        Ok(task)
    }

    fn snapshot_for_state_save(&mut self) {
        self.pending_state_snapshot = Some(StateSnapshot {
            data: self.data.clone(),
            raw_state: self.raw_state.clone(),
            state_summary: self.api.state.clone(),
            state_etag: self.state_etag.clone(),
            selected_publication: self.selected_publication.clone(),
            task_draft: self.task_draft.clone(),
        });
    }

    fn ensure_can_persist_state(&self) -> Result<(), String> {
        if self.source != DataSource::Api {
            return Err("Modo demonstração: nada foi gravado.".into());
        }
        if self.state_save_busy {
            return Err("Aguarde a gravação anterior terminar.".into());
        }
        Ok(())
    }

    fn build_state_save_plan(&self, next_raw_state: Value) -> StateSaveRequestPlan {
        let expected_revision = self
            .api
            .state
            .as_ref()
            .and_then(|summary| summary.revision.clone());
        let if_match =
            if_match_header_value(self.state_etag.as_deref(), expected_revision.as_deref());
        StateSaveRequestPlan {
            request: StateSaveRequest {
                expected_revision,
                state: next_raw_state.clone(),
            },
            if_match,
            next_raw_state,
        }
    }

    /// Prepara mutação otimista de leitura de publicação para `POST /api/state`.
    pub fn prepare_publication_read_save(
        &mut self,
        id: &str,
        read: bool,
    ) -> Result<StateSaveRequestPlan, String> {
        self.ensure_can_persist_state()?;
        if !self.data.publications.iter().any(|item| item.id == id) {
            return Err("Este item mudou. Recarregue os dados.".to_string());
        }
        let schema = self
            .api
            .state
            .as_ref()
            .and_then(|summary| summary.schema_version);
        let mut next_raw = ensure_state_object(self.raw_state.as_ref(), schema);
        if !apply_publication_read_to_json(&mut next_raw, id, read) {
            return Err("Este item mudou. Recarregue os dados.".to_string());
        }
        self.snapshot_for_state_save();
        if let Some(item) = self.data.publications.iter_mut().find(|item| item.id == id) {
            item.read = read;
        }
        self.state_save_busy = true;
        self.notice = Some("Salvando…".to_string());
        Ok(self.build_state_save_plan(next_raw))
    }

    /// Prepara mutação otimista de tratamento de publicação para `POST /api/state`.
    pub fn prepare_publication_treatment_save(
        &mut self,
        id: &str,
        treatment: Treatment,
    ) -> Result<StateSaveRequestPlan, String> {
        self.ensure_can_persist_state()?;
        if !self.data.publications.iter().any(|item| item.id == id) {
            return Err("Este item mudou. Recarregue os dados.".to_string());
        }
        let schema = self
            .api
            .state
            .as_ref()
            .and_then(|summary| summary.schema_version);
        let mut next_raw = ensure_state_object(self.raw_state.as_ref(), schema);
        if !apply_publication_treatment_to_json(&mut next_raw, id, treatment) {
            return Err("Este item mudou. Recarregue os dados.".to_string());
        }
        self.snapshot_for_state_save();
        if let Some(item) = self.data.publications.iter_mut().find(|item| item.id == id) {
            item.treatment = treatment;
        }
        self.state_save_busy = true;
        self.notice = Some("Salvando…".to_string());
        Ok(self.build_state_save_plan(next_raw))
    }

    /// Prepara mutação otimista de status de tarefa para `POST /api/state`.
    pub fn prepare_task_status_save(
        &mut self,
        id: &str,
        status: TaskStatus,
    ) -> Result<StateSaveRequestPlan, String> {
        self.ensure_can_persist_state()?;
        if !self.data.tasks.iter().any(|item| item.id == id) {
            return Err("Este item mudou. Recarregue os dados.".to_string());
        }
        let schema = self
            .api
            .state
            .as_ref()
            .and_then(|summary| summary.schema_version);
        let mut next_raw = ensure_state_object(self.raw_state.as_ref(), schema);
        if !apply_task_status_to_json(&mut next_raw, id, status) {
            return Err("Este item mudou. Recarregue os dados.".to_string());
        }
        self.snapshot_for_state_save();
        if let Some(item) = self.data.tasks.iter_mut().find(|item| item.id == id) {
            item.status = status;
        }
        self.state_save_busy = true;
        self.notice = Some("Salvando…".to_string());
        Ok(self.build_state_save_plan(next_raw))
    }

    /// Prepara inclusão otimista de nova tarefa rápida para `POST /api/state`.
    pub fn prepare_add_task_save(
        &mut self,
        id: String,
        draft: &TaskDraft,
    ) -> Result<StateSaveRequestPlan, String> {
        self.ensure_can_persist_state()?;
        let task = build_task_from_draft(id, draft).map_err(str::to_string)?;
        let schema = self
            .api
            .state
            .as_ref()
            .and_then(|summary| summary.schema_version);
        let mut next_raw = ensure_state_object(self.raw_state.as_ref(), schema);
        if !append_task_to_json(&mut next_raw, &task) {
            return Err("Não foi possível criar a tarefa. Recarregue os dados.".to_string());
        }
        self.snapshot_for_state_save();
        self.data.tasks.push(task);
        self.task_draft.reset();
        self.task_form_error = None;
        self.task_seq = self.task_seq.saturating_add(1);
        self.state_save_busy = true;
        self.notice = Some("Salvando…".to_string());
        Ok(self.build_state_save_plan(next_raw))
    }

    /// Verdadeiro quando a sessão pode ver o financeiro. O servidor continua
    /// sendo a autoridade: sem permissão, o estado já chega sem esses valores.
    pub fn can_read_finance(&self) -> bool {
        if self.source != DataSource::Api {
            return true;
        }
        self.auth_user.as_ref().is_some_and(|user| {
            user.is_admin()
                || user.permissions.iter().any(|permission| {
                    matches!(
                        permission.trim(),
                        "finance.read" | "finance.write" | "office.manage" | "office.principal"
                    )
                })
        })
    }

    /// Verdadeiro quando a sessão pode alterar lançamentos. A tela só esconde
    /// o formulário; a recusa definitiva vem do servidor.
    pub fn can_write_finance(&self) -> bool {
        if self.source != DataSource::Api {
            return true;
        }
        self.auth_user.as_ref().is_some_and(|user| {
            user.is_admin()
                || user.permissions.iter().any(|permission| {
                    matches!(
                        permission.trim(),
                        "finance.write" | "office.manage" | "office.principal"
                    )
                })
        })
    }

    pub fn filtered_finance_entries(&self) -> Vec<&FinanceEntry> {
        let query = normalize_query(&self.finance_query);
        self.finance_entries
            .iter()
            .filter(|entry| match self.finance_filter {
                FinanceFilter::All => true,
                FinanceFilter::Despesa => entry.kind == FinanceKind::Despesa,
                FinanceFilter::Parcela => entry.kind == FinanceKind::Parcela,
                FinanceFilter::Recebimento => entry.kind == FinanceKind::Recebimento,
            })
            .filter(|entry| {
                query.is_empty()
                    || matches_query(&entry.description, &query)
                    || matches_query(&entry.owner_label, &query)
                    || matches_query(entry.kind.label(), &query)
            })
            .collect()
    }

    /// Estado que os cadastros leem: o do servidor ou o da demonstração.
    pub fn cadastro_state(&self) -> Cow<'_, Value> {
        match self.raw_state.as_ref() {
            Some(state) => Cow::Borrowed(state),
            None => Cow::Owned(demo_state_from_views(&self.data)),
        }
    }

    /// Fecha o que estava aberto e o aviso da ação anterior.
    fn start_cadastro(&mut self) {
        self.close_cadastro_forms();
        self.notice = None;
    }

    pub fn open_contact_create(&mut self) {
        self.start_cadastro();
        self.contact_form_open = true;
    }

    pub fn open_contact_edit(&mut self, id: &str) {
        let draft = ContactDraft::from_state(&self.cadastro_state(), id);
        self.start_cadastro();
        if let Some(draft) = self.found_or_gone(draft) {
            self.contact_original = Some(draft.clone());
            self.contact_draft = draft;
            self.contact_form_open = true;
        }
    }

    pub fn open_process_create(&mut self) {
        self.start_cadastro();
        self.process_form_open = true;
    }

    pub fn open_process_edit(&mut self, id: &str) {
        let draft = ProcessDraft::from_state(&self.cadastro_state(), id);
        self.start_cadastro();
        if let Some(draft) = self.found_or_gone(draft) {
            self.process_original = Some(draft.clone());
            self.process_draft = draft;
            self.process_form_open = true;
            self.selected_process = Some(id.to_string());
        }
    }

    pub fn open_finance_create(&mut self) {
        self.start_cadastro();
        self.finance_draft.date = self.today_iso.clone();
        self.finance_form_open = true;
    }

    pub fn open_finance_edit(&mut self, id: &str) {
        let draft = FinanceDraft::from_state(&self.cadastro_state(), id);
        self.start_cadastro();
        if let Some(draft) = self.found_or_gone(draft) {
            self.finance_original = Some(draft.clone());
            self.finance_draft = draft;
            self.finance_form_open = true;
        }
    }

    fn found_or_gone<D>(&mut self, draft: Option<D>) -> Option<D> {
        if draft.is_none() {
            self.cadastro_form_error = Some(GONE.into());
        }
        draft
    }

    pub fn cadastro_form_open(&self) -> bool {
        self.contact_form_open || self.process_form_open || self.finance_form_open
    }

    pub fn close_cadastro_forms(&mut self) {
        self.contact_form_open = false;
        self.process_form_open = false;
        self.finance_form_open = false;
        self.cadastro_form_error = None;
        self.pending_delete = None;
        self.scrub_cadastro_drafts();
    }

    fn scrub_cadastro_drafts(&mut self) {
        fn scrub<D: Draft>(draft: &mut D) {
            draft.texts().into_iter().for_each(scrub_string);
        }
        scrub(&mut self.contact_draft);
        scrub(&mut self.process_draft);
        scrub(&mut self.finance_draft);
        self.contact_original.iter_mut().for_each(scrub);
        self.process_original.iter_mut().for_each(scrub);
        self.finance_original.iter_mut().for_each(scrub);
        for conflict in &mut self.cadastro_conflicts {
            scrub_string(&mut conflict.mine);
            scrub_string(&mut conflict.mine_shown);
            scrub_string(&mut conflict.theirs);
            scrub_string(&mut conflict.theirs_shown);
        }
        self.contact_draft = ContactDraft::default();
        self.process_draft = ProcessDraft::default();
        self.finance_draft = FinanceDraft::default();
        self.contact_original = None;
        self.process_original = None;
        self.finance_original = None;
        self.cadastro_conflicts.clear();
    }

    fn set_cadastro_field(&mut self, field: &str, value: &str) {
        match field.split('-').next() {
            Some("contact") => self.contact_draft.set(field, value),
            Some("process") => self.process_draft.set(field, value),
            Some("finance") => self.finance_draft.set(field, value),
            _ => {}
        }
    }

    fn shown_cadastro_value(&self, field: &str) -> String {
        let state = self.cadastro_state();
        match field.split('-').next() {
            Some("contact") => shown_value(&self.contact_draft, &state, field),
            Some("process") => shown_value(&self.process_draft, &state, field),
            _ => shown_value(&self.finance_draft, &state, field),
        }
    }

    /// Guarda o que a pessoa digitou. Devolve `true` se outro campo mudou junto
    /// e o formulário precisa ser redesenhado.
    pub fn edit_cadastro_field(&mut self, field: &str, value: &str) -> bool {
        self.set_cadastro_field(field, value);
        let index = self
            .cadastro_conflicts
            .iter()
            .position(|item| item.field == field);
        if let Some(index) = index {
            // Digitar de novo no campo é escolher o próprio valor.
            let shown = self.shown_cadastro_value(field);
            let conflict = &mut self.cadastro_conflicts[index];
            conflict.mine = value.to_string();
            conflict.mine_shown = shown;
            conflict.keep_mine = Some(true);
        }
        match field {
            "finance-kind" => {
                let status = self.finance_draft.kind.default_status();
                self.edit_cadastro_field("finance-status", status);
                true
            }
            "process-contact" => {
                let contact = self
                    .data
                    .contacts
                    .iter()
                    .find(|item| same_id(&item.id, value));
                if let Some(name) = contact.map(|item| item.name.clone()) {
                    self.edit_cadastro_field("process-client", &name);
                }
                true
            }
            _ => false,
        }
    }

    /// Resolve um campo que as duas pessoas mudaram.
    pub fn choose_cadastro_value(&mut self, field: &str, keep_mine: bool) {
        let Some(conflict) = self
            .cadastro_conflicts
            .iter_mut()
            .find(|item| item.field == field)
        else {
            return;
        };
        conflict.keep_mine = Some(keep_mine);
        let value = if keep_mine {
            conflict.mine.clone()
        } else {
            conflict.theirs.clone()
        };
        self.set_cadastro_field(field, &value);
        if self
            .cadastro_form_error
            .as_ref()
            .is_some_and(|error| error.field == field)
        {
            self.cadastro_form_error = None;
        }
    }

    pub fn ask_delete_cadastro(&mut self, kind: &str, id: &str) {
        self.pending_delete = Some((kind.to_string(), id.to_string()));
        self.cadastro_form_error = None;
        self.notice = None;
    }

    pub fn cancel_delete_cadastro(&mut self) {
        self.pending_delete = None;
        self.cadastro_form_error = None;
    }

    fn fail_cadastro<T>(&mut self, error: FieldError) -> Result<T, String> {
        let message = error.message.clone();
        self.notice = None;
        self.cadastro_form_error = Some(error);
        Err(message)
    }

    /// Junta ao rascunho aberto o que mudou no servidor desde a abertura.
    fn settle_open_form(&mut self) -> FormResult {
        let state = match self.raw_state.as_ref() {
            Some(state) => Cow::Borrowed(state),
            None => Cow::Owned(demo_state_from_views(&self.data)),
        };
        let conflicts = &mut self.cadastro_conflicts;
        if self.contact_form_open {
            settle(
                &mut self.contact_draft,
                &mut self.contact_original,
                conflicts,
                &state,
            )
        } else if self.process_form_open {
            settle(
                &mut self.process_draft,
                &mut self.process_original,
                conflicts,
                &state,
            )
        } else if self.finance_form_open {
            settle(
                &mut self.finance_draft,
                &mut self.finance_original,
                conflicts,
                &state,
            )
        } else {
            Ok(())
        }
    }

    /// Estado novo com um cadastro aberto: mostra na hora o que mudou.
    fn refresh_open_cadastro(&mut self) {
        if let Err(error) = self.settle_open_form() {
            self.cadastro_form_error = Some(error);
        }
        let Some((kind, id)) = &self.pending_delete else {
            return;
        };
        if !record_exists(&self.cadastro_state(), kind, id) {
            self.pending_delete = None;
            self.cadastro_form_error = Some(GONE.into());
        }
    }

    /// Grava contato em memória (demonstração) ou prepara o `POST /api/state`.
    pub fn save_contact_draft(
        &mut self,
        id: String,
        now_iso: &str,
    ) -> Result<Option<StateSaveRequestPlan>, String> {
        let id = self.contact_draft.id.clone().unwrap_or(id);
        let plan = self.save_open_form(|app, state, owner| {
            upsert_contact(state, &app.contact_draft, &id, owner, now_iso)
        })?;
        self.selected_contact = Some(id);
        Ok(plan)
    }

    pub fn save_process_draft(
        &mut self,
        id: String,
        now_iso: &str,
    ) -> Result<Option<StateSaveRequestPlan>, String> {
        let id = self.process_draft.id.clone().unwrap_or(id);
        let plan = self.save_open_form(|app, state, owner| {
            upsert_process(state, &app.process_draft, &id, owner, now_iso)
        })?;
        self.selected_process = Some(id);
        Ok(plan)
    }

    pub fn save_finance_draft(
        &mut self,
        id: String,
        now_iso: &str,
    ) -> Result<Option<StateSaveRequestPlan>, String> {
        if !self.can_write_finance() {
            return self.fail_cadastro(NO_FINANCE_WRITE.into());
        }
        let id = self.finance_draft.id.clone().unwrap_or(id);
        self.save_open_form(|app, state, owner| {
            upsert_finance(state, &app.finance_draft, &id, owner, now_iso)
        })
    }

    fn save_open_form(
        &mut self,
        upsert: impl FnOnce(&App, &mut Value, Option<&str>) -> FormResult,
    ) -> Result<Option<StateSaveRequestPlan>, String> {
        if let Err(error) = self.settle_open_form() {
            return self.fail_cadastro(error);
        }
        let plan = self.apply_cadastro_mutation(|app, state| {
            let owner = app.auth_user.as_ref().map(|user| user.id.as_str());
            upsert(app, state, owner)
        })?;
        self.cadastro_conflicts.clear();
        Ok(plan)
    }

    pub fn confirm_delete_cadastro(
        &mut self,
        now_iso: &str,
    ) -> Result<Option<StateSaveRequestPlan>, String> {
        let Some((kind, id)) = self.pending_delete.clone() else {
            return Err("Nada para excluir.".to_string());
        };
        if kind == "finance" && !self.can_write_finance() {
            return self.fail_cadastro(NO_FINANCE_WRITE.into());
        }
        let plan = self.apply_cadastro_mutation(|_, state| {
            match kind.as_str() {
                "contact" if contact_link_count(state, &id) > 0 => {
                    archive_contact(state, &id, now_iso)
                }
                "contact" => delete_contact(state, &id),
                "process" => delete_process(state, &id),
                "finance" => delete_finance(state, &id),
                _ => Err("Nada para excluir.".to_string()),
            }?;
            Ok(())
        })?;
        Ok(plan)
    }

    fn archived_contacts(&self) -> HashSet<&str> {
        self.raw_state
            .as_ref()
            .and_then(|state| state.get("contacts"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|item| {
                item.get("archived").and_then(Value::as_bool) == Some(true)
                    || item
                        .get("archivedAt")
                        .and_then(Value::as_str)
                        .is_some_and(|date| !date.trim().is_empty())
            })
            .filter_map(|item| item.get("id").and_then(Value::as_str))
            .collect()
    }

    /// Aplica a mudança na tela. Com servidor, devolve o plano de gravação; na
    /// demonstração, encerra o formulário.
    fn apply_cadastro_mutation(
        &mut self,
        mutate: impl FnOnce(&App, &mut Value) -> FormResult,
    ) -> Result<Option<StateSaveRequestPlan>, String> {
        let online = self.source == DataSource::Api;
        if online {
            if let Err(message) = self.ensure_can_persist_state() {
                return self.fail_cadastro(message.into());
            }
        }
        let mut next_raw = if self.raw_state.is_some() {
            let schema = self
                .api
                .state
                .as_ref()
                .and_then(|summary| summary.schema_version);
            ensure_state_object(self.raw_state.as_ref(), schema)
        } else {
            demo_state_from_views(&self.data)
        };
        if let Err(error) = mutate(self, &mut next_raw) {
            return self.fail_cadastro(error);
        }
        if online {
            self.snapshot_for_state_save();
        }
        self.raw_state = Some(next_raw.clone());
        self.refresh_views_from_raw_state();
        self.cadastro_form_error = None;
        if !online {
            self.close_cadastro_forms();
            self.notice =
                Some("Alteração feita só nesta tela. Nenhuma gravação foi feita.".to_string());
            return Ok(None);
        }
        self.state_save_busy = true;
        self.notice = Some("Salvando…".to_string());
        Ok(Some(self.build_state_save_plan(next_raw)))
    }

    fn refresh_finance_entries(&mut self) {
        self.finance_entries = self
            .raw_state
            .as_ref()
            .map(list_finance_entries)
            .unwrap_or_default();
    }

    fn refresh_views_from_raw_state(&mut self) {
        if let Some(raw) = self.raw_state.as_ref() {
            if let Ok(body) = serde_json::to_string(raw) {
                if let Ok(loaded) = parse_state(&body) {
                    if self.source == DataSource::Api {
                        self.data = loaded.data;
                    } else {
                        self.data.processes = loaded.data.processes;
                        self.data.contacts = loaded.data.contacts;
                    }
                }
            }
        }
        self.refresh_finance_entries();
        self.normalize_selection();
    }

    /// Confirmação `200` de `POST /api/state`: atualiza revisão, `ETag` e aviso.
    pub fn state_mutation_saved(
        &mut self,
        next_raw_state: Value,
        response: &StateSaveResponse,
        etag: Option<String>,
    ) {
        self.pending_state_snapshot = None;
        self.state_save_busy = false;
        self.raw_state = Some(next_raw_state);
        self.refresh_views_from_raw_state();
        self.state_etag = etag
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let prev_schema = self
            .api
            .state
            .as_ref()
            .and_then(|summary| summary.schema_version);
        let revision = response.revision.clone();
        self.api.state = Some(StateSummary {
            state_status: Some("READY".to_string()),
            message: None,
            revision: revision.clone(),
            schema_version: response
                .schema_version
                .or(prev_schema)
                .or(Some(STATE_SCHEMA_VERSION)),
            processes: self.data.processes.len(),
            publications: self.data.publications.len(),
            tasks: self.data.tasks.len(),
            agenda: self.data.agenda.len(),
            contacts: self.data.contacts.len(),
            calculations: self.data.calculations.len(),
            sources: self.data.sources.len(),
        });
        self.load = LoadState::ApiReady;
        self.close_cadastro_forms();
        self.notice = Some("Alteração salva.".to_string());
    }

    /// Falha em `POST /api/state`: reverte o estado otimista e exibe o erro
    /// honesto sem sobrescrever silenciosamente. Em 401 encerra a sessão local.
    pub fn state_mutation_failed(&mut self, error: &ApiError, expire_session: bool) {
        if let Some(snapshot) = self.pending_state_snapshot.take() {
            self.data = snapshot.data;
            self.raw_state = snapshot.raw_state;
            self.api.state = snapshot.state_summary;
            self.state_etag = snapshot.state_etag;
            self.selected_publication = snapshot.selected_publication;
            self.task_draft = snapshot.task_draft;
            self.refresh_views_from_raw_state();
        }
        self.state_save_busy = false;
        self.notice = None;
        if expire_session {
            self.auth_signed_out(Some(
                "Sua sessão expirou antes de salvar. Entre novamente.".to_string(),
            ));
            self.api_unauthenticated(error.message());
            return;
        }
        if self.cadastro_form_open() || self.pending_delete.is_some() {
            // O formulário continua aberto: a mensagem fica nele, sem faixa de carga.
            self.load = LoadState::ApiReady;
            let message = match error {
                ApiError::Conflict(_) if self.pending_delete.is_some() => {
                    "Outra pessoa salvou antes de você. Confira e confirme de novo.".to_string()
                }
                ApiError::Conflict(_) => {
                    "Outra pessoa salvou antes de você. Confira e salve de novo.".to_string()
                }
                ApiError::Forbidden { detail }
                    if self.pending_delete.is_some()
                        && detail
                            .as_deref()
                            .is_none_or(|text| text.contains("permissão")) =>
                {
                    "Você não tem permissão para excluir este cadastro.".to_string()
                }
                _ => error.message(),
            };
            self.cadastro_form_error = Some(message.into());
            return;
        }
        match error {
            ApiError::Conflict(detail) => self.report_conflict(detail),
            ApiError::Throttled { .. } => self.report_throttled(&error.message()),
            _ => self.report_error(&error.message()),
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

    /// Registra limite de tentativas (429) de forma durável.
    pub fn report_throttled(&mut self, detail: &str) {
        self.load = LoadState::Throttled(detail.to_string());
    }

    // ----- Cofre judicial (tela administrativa) -----

    pub fn credentials_loading(&mut self) {
        self.credentials = CredentialsState::Loading;
        self.credential_error = None;
    }

    pub fn credentials_loaded(&mut self, items: Vec<CredentialMetadata>) {
        self.credentials = CredentialsState::Loaded(items);
        self.credential_busy = false;
        self.credential_error = None;
    }

    /// Mapeia falha do cofre para estado durável. O 404 vira indisponibilidade
    /// explícita ("rota ausente no servidor").
    pub fn credentials_failed(&mut self, error: &ApiError) {
        self.credential_busy = false;
        let message = error.message();
        self.credential_error = Some(message.clone());
        self.credentials = match error {
            ApiError::NotFound(_) => CredentialsState::Unavailable(
                "As credenciais não estão disponíveis neste servidor (404).".to_string(),
            ),
            ApiError::Forbidden { .. } | ApiError::Unauthorized { .. } => {
                CredentialsState::Forbidden(message)
            }
            ApiError::Conflict(_) => CredentialsState::Conflict(message),
            ApiError::Throttled { .. } => CredentialsState::Throttled(message),
            _ => CredentialsState::Error(message),
        };
    }

    pub fn set_credential_pfx_loaded(&mut self, name: String, size_bytes: usize) {
        self.credential_draft.pfx_file_name = name;
        self.credential_pfx_size_bytes = Some(size_bytes);
        if self.credential_invalid_field == Some("credential-pfx") {
            self.credential_invalid_field = None;
            self.credential_error = None;
        }
    }

    pub fn clear_credential_pfx(&mut self) {
        self.credential_draft.pfx_file_name.clear();
        self.credential_pfx_size_bytes = None;
    }

    pub fn clear_credential_invalid_field(&mut self, field: &str) -> bool {
        if self.credential_invalid_field == Some(field) {
            self.credential_invalid_field = None;
            true
        } else {
            false
        }
    }

    /// Limpa o destaque em `credential-pfx` quando o erro pendente era apenas
    /// ausência de A1 ou TOTP e o usuário acabou de fornecer um TOTP/QR.
    pub fn clear_missing_factor_pfx_invalid(&mut self) -> bool {
        if self.credential_invalid_field == Some("credential-pfx")
            && self.credential_error.as_deref()
                == Some("Anexe o certificado A1 ou informe o código do autenticador.")
        {
            self.credential_invalid_field = None;
            true
        } else {
            false
        }
    }

    pub fn begin_credential_submit(&mut self) {
        self.credential_busy = true;
        self.credential_invalid_field = None;
        self.credential_error = None;
        self.credential_notice = None;
    }

    /// Cadastro concluído: limpa o rascunho e segredos, sem ecoar valores.
    pub fn credential_submitted(
        &mut self,
        metadata: Option<CredentialMetadata>,
        qr_data_url: Option<String>,
        otpauth_uri: Option<String>,
    ) {
        self.credential_busy = false;
        self.credential_draft.reset();
        self.credential_pfx_size_bytes = None;
        self.credential_invalid_field = None;
        self.clear_qr_inspection();
        self.credential_qr = qr_data_url;
        self.credential_otpauth = otpauth_uri;
        self.credentials_tab = CredentialsTab::Vault;
        let label = metadata
            .as_ref()
            .map(CredentialMetadata::label_with_portal)
            .unwrap_or_else(|| "Credencial judicial".to_string());
        self.credential_notice = Some(format!("{label} salva."));
        if let Some(metadata) = metadata {
            if let CredentialsState::Loaded(items) = &mut self.credentials {
                items.retain(|item| item.id != metadata.id);
                items.push(metadata);
            }
        }
    }

    pub fn credential_failed(&mut self, message: impl Into<String>) {
        self.credential_busy = false;
        self.credential_invalid_field = None;
        self.credential_error = Some(message.into());
    }

    pub fn credential_failed_on_field(&mut self, field: &'static str, message: impl Into<String>) {
        self.credential_busy = false;
        self.credentials_tab = CredentialsTab::Create;
        self.credential_invalid_field = Some(field);
        self.credential_error = Some(message.into());
    }

    pub fn request_credential_delete(&mut self, id: &str) {
        self.credential_pending_delete = Some(id.to_string());
    }

    pub fn cancel_credential_delete(&mut self) {
        self.credential_pending_delete = None;
    }

    /// Falha em mutação do cofre (`POST`/`DELETE`): preserva a lista já
    /// carregada quando o erro é da operação/registro (ex.: `400` ou
    /// `404 CREDENTIAL_NOT_FOUND`), evitando esconder credenciais válidas.
    pub fn credential_mutation_failed(&mut self, error: &ApiError, code: Option<&str>) {
        self.credential_busy = false;
        if matches!(error, ApiError::NotFound(_)) && code == Some("CREDENTIAL_NOT_FOUND") {
            self.credential_pending_delete = None;
            self.credential_error = Some(error.message());
            return;
        }
        let has_loaded = matches!(self.credentials, CredentialsState::Loaded(_));
        if has_loaded
            && matches!(
                error,
                ApiError::Validation(_)
                    | ApiError::Conflict(_)
                    | ApiError::Throttled { .. }
                    | ApiError::Server(_, _)
                    | ApiError::Unavailable(_)
            )
        {
            self.credential_error = Some(error.message());
            return;
        }
        self.credentials_failed(error);
    }

    pub fn credential_deleted(&mut self, id: &str) {
        self.credential_pending_delete = None;
        self.credential_busy = false;
        if self.credential_pending_totp_verify.as_deref() == Some(id) {
            self.credential_pending_totp_verify = None;
            self.credential_totp_busy = false;
        }
        if self.diagnose_draft.credential_id == id {
            self.diagnose_draft.credential_id.clear();
        }
        if let CredentialsState::Loaded(items) = &mut self.credentials {
            items.retain(|item| item.id != id);
        }
        self.credential_notice = Some("Credencial removida.".to_string());
    }

    pub fn dismiss_credential_feedback(&mut self) {
        self.credential_invalid_field = None;
        self.credential_error = None;
        self.credential_notice = None;
        self.credential_totp_error = None;
        self.credential_totp_notice = None;
        self.credential_qr = None;
        self.credential_otpauth = None;
    }

    pub fn request_credential_totp_verify(&mut self, id: &str) {
        self.credential_pending_totp_verify = Some(id.to_string());
        self.credential_totp_error = None;
        self.credential_totp_notice = None;
    }

    pub fn cancel_credential_totp_verify(&mut self) {
        self.credential_pending_totp_verify = None;
        self.credential_totp_busy = false;
        self.credential_totp_error = None;
    }

    pub fn begin_credential_totp_verify(&mut self) {
        self.credential_totp_busy = true;
        self.credential_totp_error = None;
        self.credential_totp_notice = None;
    }

    pub fn credential_totp_verified(&mut self, valid: bool, message: impl Into<String>) {
        self.credential_totp_busy = false;
        let message = message.into();
        if valid {
            self.credential_pending_totp_verify = None;
            self.credential_totp_error = None;
            self.credential_totp_notice = Some(message);
        } else {
            self.credential_totp_notice = None;
            self.credential_totp_error = Some(message);
        }
    }

    pub fn credential_totp_verify_failed(&mut self, error: &ApiError) {
        self.credential_totp_verify_failed_with_code(error, None);
    }

    /// Trata erro de `POST /api/judicial/credentials/{id}/totp/verify`
    /// diferenciando `404 CREDENTIAL_NOT_FOUND` de rota ausente no servidor.
    pub fn credential_totp_verify_failed_with_code(
        &mut self,
        error: &ApiError,
        code: Option<&str>,
    ) {
        self.credential_totp_busy = false;
        self.credential_totp_notice = None;
        self.credential_totp_error = Some(match error {
            ApiError::NotFound(_) if code == Some("CREDENTIAL_NOT_FOUND") => error.message(),
            ApiError::NotFound(_) if code.is_none() || code == Some("NOT_FOUND") => {
                "O teste do autenticador não está disponível neste servidor (404).".to_string()
            }
            _ => error.message(),
        });
    }

    // ----- Diagnóstico somente leitura dos coletores -----

    pub fn begin_collector_diagnose(&mut self) {
        self.diagnose_state = DiagnoseState::Running;
    }

    pub fn collector_diagnose_completed(&mut self, result: CollectorDiagnoseResponse) {
        self.diagnose_state = DiagnoseState::Ready(result);
    }

    pub fn collector_diagnose_failed(&mut self, error: &ApiError) {
        self.diagnose_state = match error {
            ApiError::NotFound(_) => DiagnoseState::Unavailable(
                "O diagnóstico não está disponível neste servidor (404).".to_string(),
            ),
            _ => DiagnoseState::Error(error.message()),
        };
    }

    // ----- QR local na tela de credenciais -----

    pub fn set_qr_totp_loaded(&mut self, kind: QrTotpKind) {
        self.credential_qr_loaded_kind = Some(kind);
        self.credential_qr_status = Some("QR Code lido.".to_string());
        self.credential_qr_error = None;
    }

    pub fn clear_qr_totp_loaded(&mut self) {
        self.credential_qr_loaded_kind = None;
        self.credential_qr_status = None;
        self.credential_qr_error = None;
        self.clear_qr_inspection();
    }

    pub fn set_qr_totp_error(&mut self, message: impl Into<String>) {
        self.credential_qr_loaded_kind = None;
        self.credential_qr_status = None;
        self.credential_qr_error = Some(message.into());
    }

    // ----- Gestão de Conta: Step-up -----

    pub fn open_step_up_modal(&mut self, scope: &str) {
        if STEP_UP_SCOPES.contains(&scope.trim()) {
            self.step_up_modal_scope = scope.trim().to_string();
        }
        self.step_up_modal_open = true;
        self.step_up_modal_prompt = None;
        self.step_up_error = None;
        self.step_up_notice = None;
    }

    pub fn open_step_up_modal_for(&mut self, scope: &str, prompt: impl Into<String>) {
        self.open_step_up_modal(scope);
        self.step_up_modal_prompt = Some(prompt.into());
    }

    pub fn close_step_up_modal(&mut self) {
        self.step_up_modal_open = false;
        self.step_up_modal_prompt = None;
        self.step_up_busy = false;
        self.step_up_error = None;
    }

    pub fn begin_step_up(&mut self) {
        self.step_up_busy = true;
        self.step_up_error = None;
        self.step_up_notice = None;
    }

    pub fn step_up_succeeded(&mut self, response: StepUpResponse, requested_scope: &str) {
        let grant = StepUpGrant::from_response(response, requested_scope);
        self.step_up_grant = Some(grant);
        self.step_up_busy = false;
        self.step_up_error = None;
        self.step_up_modal_open = false;
        self.step_up_modal_prompt = None;
        self.step_up_notice = Some("Identidade confirmada.".to_string());
    }

    pub fn step_up_failed(&mut self, error: &ApiError) {
        self.step_up_busy = false;
        self.step_up_error = Some(match error {
            ApiError::NotFound(_) => {
                "A confirmação de identidade não está disponível neste servidor (404).".to_string()
            }
            _ => error.message(),
        });
    }

    /// Consome e limpa o `stepUpToken` em memória para o escopo exigido.
    /// Se estiver expirado ou com escopo divergente, limpa e devolve `None`.
    pub fn take_step_up_token(&mut self, scope: &str, now_ms: u64) -> Option<String> {
        let mut grant = self.step_up_grant.take()?;
        if grant.is_expired(now_ms) || !grant.matches_scope(scope) {
            self.step_up_notice = None;
            return None;
        }
        self.step_up_notice = None;
        Some(std::mem::take(&mut grant.token))
    }

    pub fn clear_step_up_token(&mut self) {
        self.step_up_grant = None;
        self.step_up_notice = None;
    }

    pub fn has_valid_step_up(&self, scope: &str, now_ms: u64) -> bool {
        self.step_up_grant
            .as_ref()
            .is_some_and(|grant| !grant.is_expired(now_ms) && grant.matches_scope(scope))
    }

    // ----- Gestão de Conta: MFA -----

    pub fn begin_mfa_action(&mut self) {
        self.mfa_busy = true;
        self.mfa_error = None;
        self.mfa_notice = None;
    }

    pub fn mfa_enroll_started(&mut self, challenge: MfaEnrollChallenge) {
        self.mfa_busy = false;
        self.mfa_error = None;
        self.mfa_notice = Some(if challenge.is_rotation {
            "Leia o novo QR Code e informe o código.".to_string()
        } else {
            "Leia o QR Code e informe o código.".to_string()
        });
        self.mfa_enroll_challenge = Some(challenge);
    }

    pub fn mfa_enroll_verified(&mut self, mfa_enabled: bool, recovery_codes: Vec<String>) {
        self.mfa_busy = false;
        self.mfa_error = None;
        self.mfa_enroll_challenge = None;
        if let Some(user) = &mut self.auth_user {
            user.mfa_enabled = Some(mfa_enabled);
        }
        if mfa_enabled {
            // Ativar ou rotacionar o MFA revoga os dispositivos no servidor.
            self.forget_trusted_devices();
        }
        if !recovery_codes.is_empty() {
            self.set_recovery_codes(recovery_codes);
        }
        self.mfa_notice = Some(if mfa_enabled {
            "Verificação em duas etapas ativada.".to_string()
        } else {
            "A verificação em duas etapas não foi ativada.".to_string()
        });
    }

    pub fn mfa_disabled(&mut self, mfa_enabled: bool) {
        self.mfa_busy = false;
        self.mfa_error = None;
        self.mfa_enroll_challenge = None;
        if let Some(user) = &mut self.auth_user {
            user.mfa_enabled = Some(mfa_enabled);
        }
        if !mfa_enabled {
            self.forget_trusted_devices();
        }
        self.mfa_notice = Some(if !mfa_enabled {
            "Verificação em duas etapas desativada.".to_string()
        } else {
            "A verificação em duas etapas continua ativa.".to_string()
        });
    }

    pub fn mfa_recovery_codes_rotated(&mut self, codes: Vec<String>) {
        self.mfa_busy = false;
        self.mfa_error = None;
        self.mfa_enroll_challenge = None;
        if !codes.is_empty() {
            self.set_recovery_codes(codes);
            self.mfa_notice =
                Some("Novos códigos gerados. Os anteriores deixaram de valer.".to_string());
        } else {
            self.mfa_notice =
                Some("Os códigos anteriores deixaram de valer, mas nenhum código novo foi gerado. Gere novamente.".to_string());
        }
    }

    pub fn mfa_action_failed(&mut self, error: &ApiError) {
        self.mfa_busy = false;
        self.mfa_notice = None;
        self.mfa_error = Some(match error {
            ApiError::NotFound(_) => {
                "A verificação em duas etapas não está disponível neste servidor (404).".to_string()
            }
            _ => error.message(),
        });
    }

    pub fn cancel_mfa_challenge(&mut self) {
        self.mfa_enroll_challenge = None;
        self.mfa_notice = None;
        self.mfa_error = None;
    }

    // ----- Gestão de Conta: Troca de senha -----

    pub fn begin_password_change(&mut self) {
        self.password_change_busy = true;
        self.password_change_error = None;
        self.password_change_notice = None;
    }

    pub fn password_changed(&mut self, sessions_revoked: u64) {
        self.password_change_busy = false;
        self.password_change_error = None;
        self.forget_trusted_devices();
        self.password_change_notice = Some(if sessions_revoked > 0 {
            "Senha alterada. As outras sessões foram encerradas.".to_string()
        } else {
            "Senha alterada.".to_string()
        });
    }

    pub fn password_change_failed(&mut self, error: &ApiError) {
        self.password_change_busy = false;
        self.password_change_notice = None;
        self.password_change_error = Some(match error {
            ApiError::NotFound(_) => {
                "A troca de senha não está disponível neste servidor (404).".to_string()
            }
            _ => error.message(),
        });
    }

    // ----- Administração de usuários, convites e titularidade -----

    pub fn admin_users_loading(&mut self) {
        self.admin_users = RemoteListState::Loading;
    }

    pub fn admin_users_loaded(&mut self, users: Vec<AdminUserItem>) {
        self.admin_users = RemoteListState::Loaded(users);
    }

    pub fn admin_users_failed(&mut self, error: &ApiError) {
        self.admin_users = match error {
            ApiError::NotFound(_) => RemoteListState::Unavailable(
                "A lista de usuários não está disponível neste servidor (404).".to_string(),
            ),
            ApiError::Forbidden { .. } | ApiError::Unauthorized { .. } => {
                RemoteListState::Forbidden(error.message())
            }
            _ => RemoteListState::Error(error.message()),
        };
    }

    pub fn admin_invites_loading(&mut self) {
        self.admin_invites = RemoteListState::Loading;
    }

    pub fn admin_invites_loaded(&mut self, invites: Vec<AdminInviteItem>) {
        self.admin_invites = RemoteListState::Loaded(invites);
    }

    pub fn admin_invites_failed(&mut self, error: &ApiError) {
        self.admin_invites = match error {
            ApiError::NotFound(_) => RemoteListState::Unavailable(
                "Os convites não estão disponíveis neste servidor (404).".to_string(),
            ),
            ApiError::Forbidden { .. } | ApiError::Unauthorized { .. } => {
                RemoteListState::Forbidden(error.message())
            }
            _ => RemoteListState::Error(error.message()),
        };
    }

    pub fn begin_admin_mutation(&mut self) {
        self.admin_busy = true;
        self.admin_error = None;
        self.admin_notice = None;
    }

    pub fn invite_created(&mut self, invite: AdminInviteItem, invite_token: String) {
        self.admin_busy = false;
        self.admin_error = None;
        let email = invite.email.clone();
        if let RemoteListState::Loaded(items) = &mut self.admin_invites {
            items.retain(|existing| existing.id != invite.id);
            items.insert(0, invite);
        } else {
            self.admin_invites = RemoteListState::Loaded(vec![invite]);
        }
        self.invite_draft_email.clear();
        if invite_token.is_empty() {
            self.pending_invite_token = None;
            self.pending_invite_email = None;
            self.admin_notice = Some(format!(
                "Convite criado para {email}, mas sem código. Revogue e crie outro."
            ));
        } else {
            self.pending_invite_token = Some(invite_token);
            self.pending_invite_email = Some(email.clone());
            self.admin_notice = Some(
                "Convite criado. Copie o código agora: ele aparece uma única vez.".to_string(),
            );
        }
    }

    pub fn dismiss_invite_token(&mut self) {
        self.pending_invite_token = None;
        self.pending_invite_email = None;
    }

    pub fn invite_revoked(&mut self, id: &str) {
        self.admin_busy = false;
        self.admin_error = None;
        if let RemoteListState::Loaded(items) = &mut self.admin_invites {
            items.retain(|item| item.id != id);
        }
        self.admin_notice = Some("Convite revogado.".to_string());
    }

    pub fn admin_user_updated(&mut self, user: AdminUserItem, message: impl Into<String>) {
        self.admin_busy = false;
        self.admin_error = None;
        if let RemoteListState::Loaded(items) = &mut self.admin_users {
            if let Some(existing) = items.iter_mut().find(|item| item.id == user.id) {
                *existing = user;
            } else {
                items.push(user);
            }
        }
        self.admin_notice = Some(message.into());
    }

    pub fn request_ownership_transfer(&mut self, target_user_id: &str) {
        let trimmed = target_user_id.trim();
        if trimmed.is_empty() {
            self.admin_error = Some("Selecione o novo titular.".into());
            return;
        }
        self.pending_ownership_target = Some(trimmed.to_string());
        self.admin_error = None;
    }

    pub fn cancel_ownership_transfer(&mut self) {
        self.pending_ownership_target = None;
    }

    /// Nome do usuário na lista administrativa, para confirmações.
    pub fn admin_user_name(&self, id: &str) -> String {
        self.admin_users
            .items()
            .iter()
            .find(|user| user.id == id)
            .map(|user| user.label())
            .unwrap_or_else(|| "o usuário selecionado".to_string())
    }

    pub fn ownership_transferred(&mut self, new_owner_id: &str) {
        let message = format!(
            "Titularidade transferida para {}. Entre novamente.",
            self.admin_user_name(new_owner_id)
        );
        self.auth_signed_out(Some(message.clone()));
        self.api.authenticated = Some(false);
        self.api.detail = Some(message);
    }

    pub fn admin_mutation_failed(&mut self, error: &ApiError) {
        self.admin_busy = false;
        self.admin_notice = None;
        self.admin_error = Some(match error {
            ApiError::NotFound(_) => {
                "Esta ação não está disponível neste servidor (404).".to_string()
            }
            _ => error.message(),
        });
    }

    // ----- Backups e restauração -----

    pub fn backups_loading(&mut self) {
        self.backups = RemoteListState::Loading;
    }

    pub fn backups_loaded(&mut self, items: Vec<BackupEntry>) {
        self.backups = RemoteListState::Loaded(items);
    }

    pub fn backups_failed(&mut self, error: &ApiError) {
        self.backups = match error {
            ApiError::NotFound(_) => RemoteListState::Unavailable(
                "Os backups não estão disponíveis neste servidor (404).".to_string(),
            ),
            ApiError::Forbidden { .. } | ApiError::Unauthorized { .. } => {
                RemoteListState::Forbidden(error.message())
            }
            _ => RemoteListState::Error(error.message()),
        };
    }

    pub fn begin_backup_mutation(&mut self) {
        self.backups_busy = true;
        self.backups_error = None;
        self.backups_notice = None;
    }

    pub fn backup_created(&mut self, backup: Option<BackupEntry>) {
        self.backups_busy = false;
        self.backups_error = None;
        if let Some(entry) = backup {
            let name = entry.name.clone();
            if let RemoteListState::Loaded(items) = &mut self.backups {
                items.retain(|existing| existing.name != entry.name);
                items.insert(0, entry);
            } else {
                self.backups = RemoteListState::Loaded(vec![entry]);
            }
            self.backups_notice = Some(format!("Backup criado: {name}."));
        } else {
            self.backups_notice = Some("Backup criado.".to_string());
        }
    }

    pub fn request_backup_restore(&mut self, name: &str) {
        self.backup_pending_restore = Some(name.trim().to_string());
        self.backup_restore_confirmed = false;
        self.backups_error = None;
    }

    pub fn cancel_backup_restore(&mut self) {
        self.backup_pending_restore = None;
        self.backup_restore_confirmed = false;
    }

    pub fn set_backup_restore_confirmed(&mut self, confirmed: bool) {
        self.backup_restore_confirmed = confirmed;
    }

    pub fn backup_restored(&mut self) {
        self.backups_busy = false;
        self.backups_error = None;
        self.backup_pending_restore = None;
        self.backup_restore_confirmed = false;
        self.backups_notice = Some("Backup restaurado. Recarregue os dados.".to_string());
    }

    pub fn backup_mutation_failed(&mut self, error: &ApiError) {
        self.backups_busy = false;
        self.backups_notice = None;
        self.backups_error = Some(match error {
            ApiError::NotFound(_) => {
                "Os backups não estão disponíveis neste servidor (404).".to_string()
            }
            _ => error.message(),
        });
    }

    // ----- Importação CNIS e execução de cálculo no servidor -----

    pub fn begin_cnis_import(&mut self) {
        self.cnis_file_name = None;
        self.cnis_file_format = None;
        self.cnis_state = CnisImportState::Loading;
    }

    pub fn cnis_import_completed(&mut self, response: CnisImportResponse) {
        if !response.links.is_empty() {
            if let Ok(json) = serde_json::to_string_pretty(&serde_json::json!({
                "source": response.source,
                "links": response.links,
            })) {
                self.calc_run_payload = json;
            }
        }
        self.cnis_file_name = None;
        self.cnis_file_format = None;
        self.cnis_state = CnisImportState::Loaded(response);
    }

    pub fn cnis_import_failed(&mut self, error: &ApiError) {
        self.cnis_file_name = None;
        self.cnis_file_format = None;
        self.cnis_state = match error {
            ApiError::NotFound(_) => CnisImportState::Unavailable(
                "A importação do CNIS não está disponível neste servidor (404).".to_string(),
            ),
            _ => CnisImportState::Error(error.message()),
        };
    }

    pub fn begin_calc_run(&mut self) {
        self.calc_run_state = CalcRunState::Running;
    }

    pub fn calc_run_completed(&mut self, response: CalculationRunResponse) {
        self.calc_run_state = CalcRunState::Ready(response);
    }

    pub fn calc_run_failed(&mut self, error: &ApiError) {
        self.calc_run_state = match error {
            ApiError::NotFound(_) => CalcRunState::Unavailable(
                "Este cálculo não está disponível neste servidor (404).".to_string(),
            ),
            _ => CalcRunState::Error(error.message()),
        };
    }

    // ----- Onda 5: Memorial HTML -----

    pub fn begin_calc_memorial(&mut self) {
        self.calc_memorial_state = CalcMemorialState::Generating;
    }

    pub fn calc_memorial_completed(&mut self, response: CalculationMemorialResponse) {
        self.calc_memorial_state = CalcMemorialState::Ready(response);
    }

    pub fn calc_memorial_failed(&mut self, error: &ApiError) {
        self.calc_memorial_state = if is_route_unavailable(error) {
            CalcMemorialState::Unavailable(
                "O memorial não está disponível neste servidor.".to_string(),
            )
        } else if let ApiError::Server(413, detail) = error {
            let suffix = if detail.trim().is_empty() {
                String::new()
            } else {
                format!(" {}", detail.trim())
            };
            CalcMemorialState::Error(format!("O memorial é grande demais (413).{suffix}"))
        } else {
            CalcMemorialState::Error(error.message())
        };
    }

    pub fn clear_calc_memorial(&mut self) {
        scrub_string(&mut self.calc_memorial_titulo);
        scrub_string(&mut self.calc_memorial_processo);
        scrub_string(&mut self.calc_memorial_interessado);
        self.calc_memorial_state = CalcMemorialState::Idle;
    }

    // ----- Onda 5: Inspeção multi-conta otpauth-migration -----

    pub fn begin_qr_inspect(&mut self) -> u64 {
        self.qr_inspect_seq = self.qr_inspect_seq.wrapping_add(1);
        self.qr_inspect_state = QrInspectState::Inspecting;
        self.selected_qr_account_index = None;
        self.credential_draft.qr_account_index = None;
        self.qr_inspect_seq
    }

    pub fn qr_inspect_completed(&mut self, response: QrInspectResponse) {
        let seq = self.qr_inspect_seq;
        self.qr_inspect_completed_seq(seq, response);
    }

    /// Aplica resultado de `inspect-qr` apenas se `seq` corresponder à requisição ativa.
    pub fn qr_inspect_completed_seq(&mut self, seq: u64, response: QrInspectResponse) -> bool {
        if self.qr_inspect_seq != seq {
            return false;
        }
        let auto = response.auto_selected_index();
        self.selected_qr_account_index = auto;
        self.credential_draft.qr_account_index = auto;
        self.qr_inspect_state = QrInspectState::Ready(response);
        true
    }

    pub fn qr_inspect_failed(&mut self, error: &ApiError) {
        let seq = self.qr_inspect_seq;
        self.qr_inspect_failed_seq(seq, error);
    }

    /// Aplica erro de `inspect-qr` apenas se `seq` corresponder à requisição ativa.
    pub fn qr_inspect_failed_seq(&mut self, seq: u64, error: &ApiError) -> bool {
        if self.qr_inspect_seq != seq {
            return false;
        }
        self.selected_qr_account_index = None;
        self.credential_draft.qr_account_index = None;
        self.qr_inspect_state = if is_route_unavailable(error) {
            QrInspectState::Unavailable(
                "A leitura do QR Code não está disponível neste servidor.".to_string(),
            )
        } else {
            QrInspectState::Error(error.message())
        };
        true
    }

    /// Seleciona apenas um índice compatível presente na última inspeção.
    pub fn select_qr_account(&mut self, index: usize) -> bool {
        let allowed = matches!(
            &self.qr_inspect_state,
            QrInspectState::Ready(resp)
                if resp
                    .accounts
                    .iter()
                    .any(|acc| acc.index == index && acc.totp_compatible)
        );
        if !allowed {
            return false;
        }
        self.selected_qr_account_index = Some(index);
        self.credential_draft.qr_account_index = Some(index);
        true
    }

    /// Limpa inspeção e índice selecionado, invalidando requisições em voo.
    /// Retorna `true` se havia estado ativo.
    pub fn clear_qr_inspection(&mut self) -> bool {
        let had_state = !matches!(self.qr_inspect_state, QrInspectState::Idle)
            || self.selected_qr_account_index.is_some()
            || self.credential_draft.qr_account_index.is_some();
        self.qr_inspect_seq = self.qr_inspect_seq.wrapping_add(1);
        self.qr_inspect_state = QrInspectState::Idle;
        self.selected_qr_account_index = None;
        self.credential_draft.qr_account_index = None;
        had_state
    }

    // ----- Onda 5: Trilha de auditoria do cofre judicial -----

    pub fn begin_credential_audit_load(&mut self) {
        self.credential_audit = CredentialAuditState::Loading;
    }

    pub fn credential_audit_loaded(&mut self, response: CredentialAuditResponse) {
        self.credential_audit = CredentialAuditState::Loaded(response);
    }

    pub fn credential_audit_failed(&mut self, error: &ApiError) {
        self.credential_audit = match error {
            ApiError::Forbidden { .. } => {
                CredentialAuditState::Forbidden("Acesso restrito a administradores.".to_string())
            }
            _ if is_route_unavailable(error) => CredentialAuditState::Unavailable(
                "O histórico não está disponível neste servidor.".to_string(),
            ),
            _ => CredentialAuditState::Error(error.message()),
        };
    }

    // ----- Onda 5: Deep-link SPA -----

    pub fn set_pending_deep_link(&mut self, link: Option<DeepLink>) {
        self.pending_deep_link = link;
    }

    pub fn take_pending_deep_link(&mut self) -> Option<DeepLink> {
        self.pending_deep_link.take()
    }

    pub fn apply_deep_link(&mut self, link: DeepLink) {
        match link.screen {
            Screen::Acesso => {
                self.open_account_tab(link.account_tab.unwrap_or(AccountTab::Account));
            }
            Screen::Credenciais => {
                self.open_credentials_tab(link.credentials_tab.unwrap_or(CredentialsTab::Vault));
            }
            screen => {
                self.navigate(screen);
                match screen {
                    Screen::Processos => {
                        self.processes_tab = link.processes_tab.unwrap_or_default();
                    }
                    Screen::Publicacoes => {
                        self.publications_tab = link.publications_tab.unwrap_or_default();
                        if self.publications_tab == PublicationsTab::Publications {
                            self.publication_filter =
                                link.publication_filter.unwrap_or(PublicationFilter::All);
                        }
                    }
                    Screen::Integracoes => {
                        self.integrations_tab = link.integrations_tab.unwrap_or_default();
                    }
                    Screen::Tarefas => {
                        self.task_mode = link.task_mode.unwrap_or(TaskViewMode::List);
                    }
                    Screen::Contatos => self.contact_role = link.contact_role,
                    Screen::Financeiro => {
                        self.finance_filter = link.finance_filter.unwrap_or(FinanceFilter::All);
                    }
                    _ => {}
                }
            }
        }
    }

    /// Endereço da visualização atual, sempre derivado do estado. O valor
    /// padrão fica fora da URL e o texto de busca nunca entra nela.
    pub fn deep_link_query(&self) -> String {
        let base = format_deep_link_query_full(self.screen, self.account_tab, self.credentials_tab);
        let extra = match self.screen {
            Screen::Processos if self.processes_tab != ProcessesTab::default() => {
                Some(("tab", self.processes_tab.key()))
            }
            Screen::Publicacoes if self.publications_tab != PublicationsTab::default() => {
                Some(("tab", self.publications_tab.key()))
            }
            Screen::Publicacoes if self.publication_filter != PublicationFilter::All => {
                Some(("filter", self.publication_filter.key()))
            }
            Screen::Integracoes if self.integrations_tab != IntegrationsTab::default() => {
                Some(("tab", self.integrations_tab.key()))
            }
            Screen::Tarefas if self.task_mode != TaskViewMode::List => {
                Some(("mode", self.task_mode.key()))
            }
            Screen::Contatos => self.contact_role.map(|role| ("role", role.key())),
            Screen::Financeiro if self.finance_filter != FinanceFilter::All => {
                Some(("filter", self.finance_filter.key()))
            }
            _ => None,
        };
        match extra {
            Some((key, value)) => format!("{base}&{key}={value}"),
            None => base,
        }
    }

    // ----- Contadores do Dashboard -----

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
        self.data.tasks.iter().filter(|item| item.is_open()).count()
    }

    pub fn fatal_open_task_count(&self) -> usize {
        self.data
            .tasks
            .iter()
            .filter(|item| item.fatal && item.is_open())
            .count()
    }
}

fn is_iso_date_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_valid_iso_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let digits_ok = bytes
        .iter()
        .enumerate()
        .all(|(idx, byte)| idx == 4 || idx == 7 || byte.is_ascii_digit());
    if !digits_ok {
        return false;
    }
    let month: u32 = value[5..7].parse().unwrap_or(0);
    let day: u32 = value[8..10].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn build_task_from_draft(id: String, draft: &TaskDraft) -> Result<Task, &'static str> {
    let title = draft.title.trim();
    if title.is_empty() {
        return Err("Informe um título para a nova tarefa.");
    }
    if title.chars().count() > 160 || title.chars().any(char::is_control) {
        return Err("Título da tarefa inválido.");
    }
    let client = draft.client.trim();
    if client.chars().any(char::is_control) {
        return Err("Cliente/processo da tarefa contém caracteres inválidos.");
    }
    let due_on = draft.due_on.trim();
    if !due_on.is_empty() && !is_valid_iso_date(due_on) {
        return Err("Informe uma data de vencimento válida.");
    }
    let task_id = if id.trim().is_empty() {
        "task-local".to_string()
    } else {
        id.trim().to_string()
    };
    Ok(Task {
        id: task_id,
        title: title.to_string(),
        client: client.to_string(),
        due_on: due_on.to_string(),
        priority: draft.priority,
        status: TaskStatus::Pending,
        fatal: draft.fatal,
        secrecy: false,
    })
}

impl App {
    // ----- Onda 3B-3: aceite de convite, busca global, fila, comunicações, documentos e workspaces -----

    /// Conclui o aceite de convite limpando todos os segredos e redirecionando ao login.
    pub fn invite_accepted(&mut self, username: &str, status: &str) {
        self.auth_busy = false;
        self.auth_error = None;
        self.auth_form.clear_secrets();
        self.auth_form.display_name.clear();
        self.auth_form.email.clear();
        self.auth_form.username = username.trim().to_string();
        self.auth_mode = AuthMode::Login;
        let pending = status.trim().eq_ignore_ascii_case("pending_approval");
        self.auth_notice = Some(if pending {
            "Convite aceito. A conta aguarda aprovação de um administrador antes do primeiro acesso."
                .to_string()
        } else {
            "Convite aceito com sucesso. Entre com seu usuário e senha.".to_string()
        });
    }

    pub fn open_processes_tab(&mut self, tab: ProcessesTab) {
        self.screen = Screen::Processos;
        self.processes_tab = tab;
        self.sidebar_open = false;
    }

    pub fn open_publications_tab(&mut self, tab: PublicationsTab) {
        self.screen = Screen::Publicacoes;
        self.publications_tab = tab;
        self.sidebar_open = false;
    }

    pub fn open_integrations_tab(&mut self, tab: IntegrationsTab) {
        self.screen = Screen::Integracoes;
        self.integrations_tab = tab;
        self.sidebar_open = false;
    }

    // ----- Busca global -----

    pub fn begin_global_search(&mut self, query: &str) -> u64 {
        self.global_search_seq = self.global_search_seq.wrapping_add(1);
        self.global_search_query = query.trim().to_string();
        self.global_search_open = true;
        self.global_search_state = GlobalSearchState::Loading;
        self.global_search_seq
    }

    pub fn global_search_loaded(&mut self, seq: u64, response: GlobalSearchResponse) {
        if seq != self.global_search_seq {
            return;
        }
        self.global_search_state = GlobalSearchState::Loaded(response);
    }

    pub fn global_search_failed(&mut self, seq: u64, err: &ApiError) {
        if seq != self.global_search_seq {
            return;
        }
        self.global_search_open = true;
        self.global_search_state = if is_route_unavailable(err) {
            GlobalSearchState::Unavailable(
                "A busca não está disponível neste servidor.".to_string(),
            )
        } else {
            GlobalSearchState::Error(err.message())
        };
    }

    pub fn global_search_validation_error(&mut self, message: impl Into<String>) {
        self.global_search_open = true;
        self.global_search_state = GlobalSearchState::Error(message.into());
    }

    pub fn close_global_search(&mut self) {
        self.global_search_open = false;
    }

    pub fn open_global_search_item(&mut self, kind: &str, id: &str) {
        let normalized = kind.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "process" | "movement" => {
                self.open_processes_tab(ProcessesTab::Processes);
                let mut processes = self.data.processes.iter();
                if let Some(found) =
                    processes.find(|p| normalized == "process" && same_id(&p.id, id))
                {
                    self.selected_process = Some(found.id.clone());
                }
            }
            "document" => {
                self.open_processes_tab(ProcessesTab::Documents);
            }
            "publication" | "note" => {
                self.open_publications_tab(PublicationsTab::Publications);
                let mut publications = self.data.publications.iter();
                if let Some(found) =
                    publications.find(|p| normalized == "publication" && same_id(&p.id, id))
                {
                    self.selected_publication = Some(found.id.clone());
                }
            }
            "communication" => {
                self.open_publications_tab(PublicationsTab::Communications);
            }
            "task" => {
                self.navigate(Screen::Tarefas);
            }
            "contact" | "lead" => {
                self.navigate(Screen::Contatos);
            }
            "appointment" => {
                self.navigate(Screen::Agenda);
            }
            "calculation" => {
                self.navigate(Screen::Calculos);
            }
            _ => {}
        }
        self.global_search_open = false;
    }

    // ----- Fila de coleta judicial -----

    pub fn judicial_jobs_loading(&mut self) {
        self.judicial_jobs = RemoteListState::Loading;
        self.judicial_job_error = None;
    }

    pub fn judicial_jobs_loaded(&mut self, jobs: Vec<JudicialJobItem>) {
        self.judicial_jobs = RemoteListState::Loaded(jobs);
    }

    pub fn judicial_jobs_load_failed(&mut self, err: &ApiError) {
        self.judicial_jobs = map_remote_list_failure("As coletas não estão disponíveis", err);
    }

    pub fn begin_judicial_job_create(&mut self) {
        self.judicial_job_busy = true;
        self.judicial_job_error = None;
        self.judicial_job_notice = None;
    }

    pub fn judicial_job_created(&mut self, job: JudicialJobItem) {
        self.judicial_job_busy = false;
        self.judicial_job_error = None;
        self.judicial_job_notice = Some("Coleta agendada.".to_string());
        upsert_job(&mut self.judicial_jobs, job);
    }

    pub fn begin_judicial_job_run(&mut self, id: &str) {
        self.judicial_job_running_id = Some(id.to_string());
        self.judicial_job_error = None;
        self.judicial_job_notice = None;
    }

    pub fn judicial_job_ran(&mut self, job: JudicialJobItem) {
        self.judicial_job_running_id = None;
        self.judicial_job_error = None;
        self.judicial_job_notice = Some("Coleta iniciada.".to_string());
        upsert_job(&mut self.judicial_jobs, job);
    }

    pub fn judicial_job_mutation_failed(&mut self, err: &ApiError) {
        self.judicial_job_busy = false;
        self.judicial_job_running_id = None;
        self.judicial_job_error = Some(if is_route_unavailable(err) {
            "As coletas não estão disponíveis neste servidor.".to_string()
        } else {
            err.message()
        });
    }

    // ----- Comunicações capturadas -----

    pub fn communications_loading(&mut self) {
        self.communications = RemoteListState::Loading;
    }

    pub fn communications_loaded(&mut self, items: Vec<CommunicationItem>) {
        self.communications = RemoteListState::Loaded(items);
    }

    pub fn communications_load_failed(&mut self, err: &ApiError) {
        self.communications = map_remote_list_failure("As comunicações não estão disponíveis", err);
    }

    // ----- Documentos cifrados -----

    pub fn documents_loading(&mut self) {
        self.documents = RemoteListState::Loading;
        self.document_error = None;
    }

    pub fn documents_loaded(&mut self, items: Vec<DocumentItem>) {
        self.documents = RemoteListState::Loaded(items);
    }

    pub fn documents_load_failed(&mut self, err: &ApiError) {
        self.documents = map_remote_list_failure("Os documentos não estão disponíveis", err);
    }

    pub fn begin_document_upload(&mut self) {
        self.document_busy = true;
        self.document_upload_name = None;
        self.document_upload_size = None;
        self.document_upload_mime.clear();
        self.document_error = None;
        self.document_notice = None;
    }

    pub fn clear_document_selection(&mut self) {
        self.document_upload_name = None;
        self.document_upload_size = None;
        self.document_upload_mime.clear();
        self.document_error = None;
    }

    pub fn document_uploaded(&mut self, doc: DocumentItem) {
        self.document_busy = false;
        self.document_error = None;
        self.document_upload_name = None;
        self.document_upload_size = None;
        self.document_upload_mime.clear();
        self.document_upload_process_id.clear();
        self.document_notice = Some(format!("Documento {} adicionado.", doc.name));
        match &mut self.documents {
            RemoteListState::Loaded(items) => {
                items.retain(|existing| existing.id != doc.id);
                items.insert(0, doc);
            }
            _ => {
                self.documents = RemoteListState::Loaded(vec![doc]);
            }
        }
    }

    pub fn document_mutation_failed(&mut self, err: &ApiError) {
        self.document_busy = false;
        self.document_pending_delete = None;
        self.document_upload_name = None;
        self.document_upload_size = None;
        self.document_upload_mime.clear();
        self.document_error = Some(document_error_message(err));
    }

    /// Falha de `DELETE /api/documents/{id}`: preserva qualquer upload pendente em memória.
    pub fn document_delete_failed(&mut self, err: &ApiError) {
        self.document_busy = false;
        self.document_pending_delete = None;
        self.document_error = Some(document_error_message(err));
    }

    pub fn request_document_delete(&mut self, id: &str) {
        self.document_pending_delete = Some(id.to_string());
        self.document_error = None;
    }

    pub fn cancel_document_delete(&mut self) {
        self.document_pending_delete = None;
    }

    pub fn document_deleted(&mut self, id: &str) {
        self.document_busy = false;
        self.document_pending_delete = None;
        self.document_error = None;
        self.document_notice = Some("Documento removido.".to_string());
        if let RemoteListState::Loaded(items) = &mut self.documents {
            items.retain(|item| item.id != id);
        }
    }

    // ----- Workspaces -----

    pub fn workspaces_loading(&mut self) {
        self.workspaces = RemoteListState::Loading;
    }

    pub fn workspaces_loaded(&mut self, response: WorkspacesResponse) {
        self.active_workspace_id = response
            .active_workspace()
            .map(|ws| ws.id.clone())
            .or(response.active_workspace_id);
        self.workspaces = RemoteListState::Loaded(response.items);
    }

    pub fn workspaces_load_failed(&mut self, err: &ApiError) {
        self.active_workspace_id = None;
        self.workspaces = map_remote_list_failure("Os escritórios não estão disponíveis", err);
    }

    pub fn active_workspace(&self) -> Option<&WorkspaceItem> {
        let items = self.workspaces.items();
        if let Some(id) = self.active_workspace_id.as_deref() {
            if let Some(found) = items.iter().find(|item| item.id == id) {
                return Some(found);
            }
        }
        items.iter().find(|item| item.active).or_else(|| {
            if items.len() == 1 {
                items.first()
            } else {
                None
            }
        })
    }
}

fn document_error_message(err: &ApiError) -> String {
    if is_route_unavailable(err) {
        "Os documentos não estão disponíveis neste servidor.".to_string()
    } else {
        err.message()
    }
}

fn map_remote_list_failure<T>(label: &str, err: &ApiError) -> RemoteListState<T> {
    if is_route_unavailable(err) {
        RemoteListState::Unavailable(format!("{label} neste servidor."))
    } else if matches!(err, ApiError::Forbidden { .. }) {
        RemoteListState::Forbidden(err.message())
    } else {
        RemoteListState::Error(err.message())
    }
}

fn upsert_job(state: &mut RemoteListState<JudicialJobItem>, job: JudicialJobItem) {
    match state {
        RemoteListState::Loaded(items) => {
            if let Some(pos) = items.iter().position(|existing| existing.id == job.id) {
                items[pos] = job;
            } else {
                items.insert(0, job);
            }
        }
        _ => {
            *state = RemoteListState::Loaded(vec![job]);
        }
    }
}

/// Estado de carregamento do painel de atualizações do aplicativo.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SystemUpdateLoadState {
    #[default]
    NotLoaded,
    Loading,
    Loaded(Box<SystemUpdateStatus>),
    Failed(String),
}

impl App {
    pub fn system_updates_loading(&mut self) {
        self.system_updates = SystemUpdateLoadState::Loading;
        self.system_updates_error = None;
    }

    pub fn system_updates_loaded(&mut self, status: SystemUpdateStatus) {
        self.update_draft_auto = status.auto_update_enabled;
        self.update_draft_interval = if status.check_interval_minutes >= 15 {
            status.check_interval_minutes
        } else {
            360
        };
        self.update_draft_channel = if status.channel == "beta" {
            "beta".to_string()
        } else {
            "stable".to_string()
        };
        self.system_updates_busy = false;
        self.system_updates_error = None;
        self.system_updates = SystemUpdateLoadState::Loaded(Box::new(status));
    }

    pub fn system_updates_failed(&mut self, error: &ApiError) {
        self.system_updates_busy = false;
        let detail = error.message().to_string();
        self.system_updates = SystemUpdateLoadState::Failed(detail);
    }

    pub fn begin_system_update_mutation(&mut self) {
        self.system_updates_busy = true;
        self.system_updates_error = None;
        self.system_updates_notice = None;
    }

    pub fn system_update_mutation_succeeded(
        &mut self,
        status: SystemUpdateStatus,
        notice: impl Into<String>,
    ) {
        self.system_updates_loaded(status);
        self.system_updates_notice = Some(notice.into());
    }

    pub fn system_update_mutation_failed(&mut self, error: &ApiError) {
        self.system_updates_busy = false;
        self.system_updates_notice = None;
        self.system_updates_error = Some(error.message().to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{AuthSessionResponse, LoadedState, StateSummary};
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
    fn next_agenda_item_ignora_compromissos_passados() {
        let mut app = App {
            today_iso: "2026-12-20".to_string(),
            ..App::default()
        };
        app.data.agenda = vec![
            crate::model::AgendaEvent {
                id: "ag-past".to_string(),
                date: "2026-12-18".to_string(),
                time: "10:00".to_string(),
                title: "Audiência passada".to_string(),
                kind: "Audiência".to_string(),
                detail: String::new(),
                secrecy: false,
            },
            crate::model::AgendaEvent {
                id: "ag-future".to_string(),
                date: "2026-12-22".to_string(),
                time: "14:00".to_string(),
                title: "Reunião futura".to_string(),
                kind: "Reunião".to_string(),
                detail: String::new(),
                secrecy: false,
            },
        ];
        let next = app
            .next_agenda_item()
            .expect("deve escolher compromisso futuro");
        assert_eq!(next.id, "ag-future");
        assert_eq!(next.date, "2026-12-22");

        // Quando só há compromissos anteriores a hoje, retorna None.
        app.data.agenda.retain(|item| item.id == "ag-past");
        assert!(app.next_agenda_item().is_none());
    }

    #[test]
    fn busca_normaliza_acentos_sem_quebrar_sigilo() {
        let mut app = App::default();
        app.data.tasks.push(crate::model::Task {
            id: "t-acento".to_string(),
            title: "Protocolar Petição Inicial".to_string(),
            client: "José Conceição".to_string(),
            due_on: "2026-12-25".to_string(),
            priority: Priority::Normal,
            fatal: false,
            status: TaskStatus::Pending,
            secrecy: false,
        });
        app.data.tasks.push(crate::model::Task {
            id: "t-sigilo".to_string(),
            title: "Acompanhar autos".to_string(),
            client: "Conceição Secreta".to_string(),
            due_on: "2026-12-25".to_string(),
            priority: Priority::Normal,
            fatal: false,
            status: TaskStatus::Pending,
            secrecy: true,
        });
        app.task_query = "peticao".to_string();
        let found = app.filtered_tasks();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "t-acento");

        // Busca por nome mascarado não pode vazar registro sob segredo de justiça.
        app.task_query = "conceicao secreta".to_string();
        assert!(app.filtered_tasks().is_empty());
    }

    #[test]
    fn paginacao_carrega_mais_e_reseta_ao_navegar() {
        let mut app = App::default();
        assert_eq!(app.publication_limit, DEFAULT_PAGE_LIMIT);
        assert!(app.load_more("publications"));
        assert_eq!(app.publication_limit, DEFAULT_PAGE_LIMIT * 2);
        app.navigate(Screen::Processos);
        assert_eq!(app.publication_limit, DEFAULT_PAGE_LIMIT);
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
            .contains("encontrou um problema"));
        assert!(!app.api.detail.as_deref().expect("detalhe").contains(".."));

        app.apply_api_error(&ApiError::Conflict("revisão 3 x 4".to_string()));
        assert!(matches!(app.load, LoadState::Conflict(_)));
        app.apply_api_error(&ApiError::Unauthorized { detail: None });
        assert!(matches!(app.load, LoadState::Unauthorized(_)));
        app.apply_api_error(&ApiError::Server(500, "falha".to_string()));
        assert!(matches!(app.load, LoadState::Error(_)));
        app.apply_api_error(&ApiError::Throttled {
            retry_after: Some("20".to_string()),
            detail: "muitas tentativas".to_string(),
        });
        assert!(matches!(app.load, LoadState::Throttled(_)));
    }

    #[test]
    fn aviso_pode_ser_dispensado() {
        let mut app = App::default();
        app.mark_read("pub-1");
        assert!(app.notice.is_some());
        app.dismiss_notice();
        assert!(app.notice.is_none());
    }

    #[test]
    fn dados_reais_substituem_demonstracao_e_nao_sao_filtrados_pelo_cliente() {
        let mut app = App::default();
        let loaded = crate::api::parse_state(
            r#"{"revision":"r1","state":{"processes":[{"id":"real-1","number":"123","client":"Cliente Real"}],
                "intimations":[{"id":"real-pub","summary":"Intimação real","scope":"private","privateOwnerUserId":"outra.pessoa"}],
                "tasks":[],"agenda":[],"contacts":[],"calculations":[],"sources":[]}}"#,
        )
        .expect("estado");
        app.api_loaded_state(loaded);
        assert_eq!(app.source, DataSource::Api);
        assert_eq!(app.load, LoadState::ApiReady);
        assert_eq!(app.data.processes.len(), 1);
        assert_eq!(app.selected_process.as_deref(), Some("real-1"));
        // O backend é a autoridade: particular de terceiro devolvida pelo
        // servidor não é escondida no cliente.
        assert_eq!(app.visible_publications().len(), 1);
        assert_eq!(app.visible_publications()[0].id, "real-pub");
        assert_eq!(app.selected_publication.as_deref(), Some("real-pub"));
    }

    #[test]
    fn falha_de_estado_volta_a_demonstracao_com_mensagem_duravel() {
        let mut app = App::default();
        app.state_load_failed(&ApiError::Forbidden { detail: None });
        assert_eq!(app.source, DataSource::Demo);
        assert!(matches!(app.load, LoadState::Error(_)));
        assert!(app.data.processes.iter().any(|item| item.id == "proc-1"));
        app.state_load_failed(&ApiError::Conflict("revisão 1 x 2".to_string()));
        assert!(matches!(app.load, LoadState::Conflict(_)));
    }

    #[test]
    fn sessao_real_guarda_csrf_apenas_em_memoria_e_limpa_segredos() {
        let mut app = App::default();
        app.apply_auth_status(AuthStatus {
            authenticated: false,
            configured: Some(false),
            user: None,
            csrf_token: None,
            mfa_required: None,
            trusted_device: None,
        });
        assert_eq!(app.auth_mode, AuthMode::Setup);
        app.auth_form.password = "senha-sintetica".to_string();
        app.begin_auth_submit();
        let user = AuthUser {
            username: "ana".to_string(),
            display_name: "Ana Teste".to_string(),
            role: "master_admin".to_string(),
            ..AuthUser::default()
        };
        app.auth_signed_in(user.clone(), Some("csrf-sintetico".to_string()));
        assert!(app.is_authenticated());
        assert!(app.is_admin());
        assert_eq!(app.csrf_token.as_deref(), Some("csrf-sintetico"));
        assert!(app.auth_form.password.is_empty());
        assert_eq!(app.admin_gate(), AdminGate::Allowed);
        assert_eq!(app.displayed_user_name(), "Ana Teste");
        app.auth_signed_out(Some("Sessão encerrada.".to_string()));
        assert!(!app.is_authenticated());
        assert!(app.csrf_token.is_none());
        assert_eq!(app.admin_gate(), AdminGate::DemoPreview);
    }

    #[test]
    fn login_que_exige_totp_mantem_apenas_o_necessario() {
        let mut app = App::default();
        app.auth_form.password = "senha-sintetica".to_string();
        app.begin_auth_submit();
        app.auth_requires_totp("ana");
        assert_eq!(app.auth_mode, AuthMode::Totp);
        assert!(app.auth_mfa_required);
        assert_eq!(app.auth_form.username, "ana");
        assert!(app.auth_form.totp_code.is_empty());
        app.auth_failed("Código inválido.");
        assert!(app.auth_form.password.is_empty());
        assert!(app
            .auth_error
            .as_deref()
            .expect("erro")
            .contains("inválido"));
    }

    #[test]
    fn gate_de_credenciais_respeita_papel_da_sessao() {
        let mut app = App::default();
        assert_eq!(app.admin_gate(), AdminGate::DemoPreview);
        app.auth_signed_in(
            AuthUser {
                username: "comum".to_string(),
                role: "associate".to_string(),
                ..AuthUser::default()
            },
            None,
        );
        assert_eq!(app.admin_gate(), AdminGate::Denied);
        app.auth_signed_in(
            AuthUser {
                username: "admin".to_string(),
                role: "admin".to_string(),
                ..AuthUser::default()
            },
            None,
        );
        assert_eq!(app.admin_gate(), AdminGate::Allowed);
    }

    #[test]
    fn cofre_mapeia_404_403_429_e_sucesso_sem_ecoar_segredo() {
        let mut app = App::default();
        app.credentials_loading();
        app.credentials_failed(&ApiError::NotFound("Rota não encontrada.".to_string()));
        assert!(matches!(app.credentials, CredentialsState::Unavailable(_)));
        let html = app.credentials.clone();
        let debug = format!("{html:?}");
        assert!(
            debug.contains("Disponível quando o servidor integrar o cofre")
                || debug.contains("404")
        );

        app.credentials_failed(&ApiError::Forbidden { detail: None });
        assert!(matches!(app.credentials, CredentialsState::Forbidden(_)));
        app.credentials_failed(&ApiError::Throttled {
            retry_after: None,
            detail: "limite".to_string(),
        });
        assert!(matches!(app.credentials, CredentialsState::Throttled(_)));

        app.credentials_loaded(vec![CredentialMetadata {
            id: "cred-1".to_string(),
            label: "TJRS".to_string(),
            portal: "tjrs".to_string(),
            has_pfx: true,
            has_totp: true,
            ..CredentialMetadata::default()
        }]);
        app.credential_draft.label = "Nova".to_string();
        app.begin_credential_submit();
        app.credential_submitted(
            Some(CredentialMetadata {
                id: "cred-2".to_string(),
                label: "Nova".to_string(),
                portal: "tjrs".to_string(),
                ..CredentialMetadata::default()
            }),
            Some("data:image/png;base64,QUJD".to_string()),
            None,
        );
        assert!(app.credential_draft.label.is_empty());
        assert_eq!(app.credential_draft.portal, "tjrs");
        assert_eq!(app.credentials.items().len(), 2);
        assert!(app
            .credential_notice
            .as_deref()
            .expect("aviso")
            .contains("Nova (TJRS) salva"));
        app.request_credential_delete("cred-2");
        assert_eq!(app.credential_pending_delete.as_deref(), Some("cred-2"));
        app.credential_deleted("cred-2");
        assert_eq!(app.credentials.items().len(), 1);
    }

    #[test]
    fn debug_do_app_e_do_formulario_redige_segredos_de_sessao() {
        let mut app = App::default();
        app.auth_form.password = "PASSWORD-SECRET".to_string();
        app.auth_form.totp_code = "TOTP-SECRET".to_string();
        app.auth_form.reset_token = "RESET-SECRET".to_string();
        app.auth_form.bootstrap_token = "BOOTSTRAP-SECRET".to_string();
        app.auth_form.setup_code = "SETUPCODE".to_string();
        app.csrf_token = Some("CSRF-SECRET".to_string());
        app.recovery_codes = vec!["RECOVERY-SECRET".to_string()];
        app.setup_challenge = Some(crate::api::SetupChallenge {
            setup_token: "SETUP-TOKEN-SECRET".to_string(),
            manual_secret: "TOTP-SECRET-SETUP".to_string(),
            otpauth_url: "otpauth://totp/X?secret=TOTP-SECRET-SETUP".to_string(),
            expires_at_ms: Some(1_700_000_000_000),
            qr_data_url: Some("data:image/png;base64,QUJD".to_string()),
            demo_preview: false,
        });
        let debug = format!("{app:?}");
        for secret in [
            "PASSWORD-SECRET",
            "TOTP-SECRET",
            "RESET-SECRET",
            "CSRF-SECRET",
            "RECOVERY-SECRET",
            "BOOTSTRAP-SECRET",
            "SETUPCODE",
            "SETUP-TOKEN-SECRET",
            "TOTP-SECRET-SETUP",
            "data:image/png",
        ] {
            assert!(!debug.contains(secret), "segredo vazou no Debug: {secret}");
        }
        assert!(debug.contains("redigid"));
        let form_debug = format!("{:?}", app.auth_form);
        assert!(!form_debug.contains("PASSWORD-SECRET"));
        assert!(!form_debug.contains("TOTP-SECRET"));
        assert!(!form_debug.contains("BOOTSTRAP-SECRET"));
        assert!(!form_debug.contains("SETUPCODE"));
    }

    #[test]
    fn sessao_expirada_limpa_identidade_e_csrf() {
        let mut app = App::default();
        app.auth_signed_in(
            AuthUser {
                username: "admin".to_string(),
                role: "admin".to_string(),
                ..AuthUser::default()
            },
            Some("csrf-em-memoria".to_string()),
        );
        assert!(app.is_authenticated());
        app.session_expired("Sessão expirada no cofre.");
        assert!(!app.is_authenticated());
        assert!(app.csrf_token.is_none());
        assert_eq!(app.admin_gate(), AdminGate::DemoPreview);
        assert_eq!(app.api.authenticated, Some(false));
    }

    #[test]
    fn auth_session_response_e_apenas_dado_publico() {
        let response = AuthSessionResponse {
            authenticated: true,
            ..AuthSessionResponse::default()
        };
        assert!(response.authenticated);
    }

    #[test]
    fn setup_em_duas_etapas_mantem_desafio_apenas_em_memoria() {
        let mut app = App::default();
        app.apply_auth_status(AuthStatus {
            authenticated: false,
            configured: Some(false),
            user: None,
            csrf_token: None,
            mfa_required: None,
            trusted_device: None,
        });
        assert_eq!(app.auth_mode, AuthMode::Setup);
        app.auth_form.username = "ana".to_string();
        app.auth_form.display_name = "Ana Teste".to_string();
        app.auth_form.password = "senha-sintetica".to_string();
        app.auth_form.bootstrap_token = "bootstrap-sintetico".to_string();
        app.begin_auth_submit();
        app.auth_setup_challenge(crate::api::SetupChallenge {
            setup_token: "setup-token-sintetico".to_string(),
            manual_secret: "JBSWY3DPEHPK3PXP".to_string(),
            otpauth_url: "otpauth://totp/ATRIUM:ana?secret=JBSWY3DPEHPK3PXP".to_string(),
            expires_at_ms: Some(1_700_000_000_000),
            qr_data_url: None,
            demo_preview: false,
        });
        assert_eq!(app.auth_mode, AuthMode::SetupVerify);
        assert!(app.setup_challenge.is_some());
        assert!(app.auth_form.password.is_empty());
        assert!(app.auth_form.bootstrap_token.is_empty());
        assert_eq!(app.auth_form.username, "ana");
        assert!(!app.setup_challenge_expired(1_699_999_999_999));
        assert!(app.setup_challenge_expired(1_700_000_000_000));

        // Falha de código inválido mantém o desafio para reenvio.
        app.auth_form.setup_code = "000000".to_string();
        app.auth_failed("Código de autenticação inválido.");
        assert_eq!(app.auth_mode, AuthMode::SetupVerify);
        assert!(app.setup_challenge.is_some());
        assert!(app.auth_form.setup_code.is_empty());
        assert!(app
            .auth_error
            .as_deref()
            .expect("erro")
            .contains("inválido"));

        // Conclusão autentica, limpa o desafio e exibe recoveryCodes uma vez.
        let user = AuthUser {
            username: "ana".to_string(),
            display_name: "Ana Teste".to_string(),
            role: "master_admin".to_string(),
            ..AuthUser::default()
        };
        app.auth_signed_in(user, Some("csrf-sintetico".to_string()));
        assert!(app.setup_challenge.is_none());
        assert_eq!(app.auth_mode, AuthMode::Login);
        assert_eq!(app.auth_configured, Some(true));
        assert!(app.is_authenticated());
        assert_eq!(app.csrf_token.as_deref(), Some("csrf-sintetico"));
        app.set_recovery_codes(vec!["11111-22222".to_string()]);
        assert_eq!(app.recovery_codes.len(), 1);
        app.dismiss_recovery_codes();
        assert!(app.recovery_codes.is_empty());
        assert!(app.auth_notice.is_none());
    }

    #[test]
    fn desafio_expirado_ou_reinicio_volta_ao_cadastro_sem_presumir_sessao() {
        let mut app = App::default();
        app.set_auth_mode(AuthMode::Setup);
        app.auth_form.username = "ana".to_string();
        app.auth_form.password = "senha-sintetica".to_string();
        app.auth_form.bootstrap_token = "bootstrap-sintetico".to_string();
        app.auth_form.setup_code = "123456".to_string();
        app.auth_setup_challenge(crate::api::SetupChallenge {
            setup_token: "setup-token".to_string(),
            manual_secret: "SEG".to_string(),
            otpauth_url: "otpauth://totp/X?secret=SEG".to_string(),
            expires_at_ms: Some(10),
            qr_data_url: None,
            demo_preview: false,
        });
        app.auth_setup_expired("A configuração expirou. Recomece o cadastro.");
        assert_eq!(app.auth_mode, AuthMode::Setup);
        assert!(app.setup_challenge.is_none());
        assert!(app.auth_error.as_deref().expect("erro").contains("expirou"));
        assert!(app.auth_form.password.is_empty());
        assert!(app.auth_form.bootstrap_token.is_empty());
        assert!(app.auth_form.setup_code.is_empty());
        assert_eq!(app.auth_form.username, "ana");
        assert!(!app.is_authenticated());

        app.auth_setup_challenge(crate::api::SetupChallenge {
            setup_token: "setup-token".to_string(),
            manual_secret: "SEG".to_string(),
            otpauth_url: "otpauth://totp/X?secret=SEG".to_string(),
            expires_at_ms: Some(20),
            qr_data_url: None,
            demo_preview: false,
        });
        app.auth_setup_restart();
        assert_eq!(app.auth_mode, AuthMode::Setup);
        assert!(app.setup_challenge.is_none());
        assert!(app
            .auth_notice
            .as_deref()
            .expect("aviso")
            .contains("Preencha o cadastro novamente"));
        assert_eq!(app.auth_form.username, "ana");
    }

    #[test]
    fn pre_visualizacao_sem_servidor_e_identificada_e_nao_autentica() {
        let mut app = App::default();
        assert!(!app.api.connected());
        app.preview_setup_challenge();
        assert_eq!(app.auth_mode, AuthMode::SetupVerify);
        assert!(app.is_setup_demo_preview());
        assert!(!app.is_authenticated());
        app.navigate(Screen::Acesso);
        assert!(crate::render::render_app(&app).contains("Nada é enviado ao servidor."));
        let challenge = app.setup_challenge.as_ref().expect("desafio demo");
        assert!(challenge.demo_preview);
        assert!(challenge.setup_token.is_empty());

        app.auth_signed_in(
            AuthUser {
                username: "ana".to_string(),
                role: "master_admin".to_string(),
                ..AuthUser::default()
            },
            Some("csrf".to_string()),
        );
        app.preview_setup_challenge();
        assert!(app.is_authenticated());
        assert!(app.setup_challenge.is_none());
        assert_eq!(app.auth_mode, AuthMode::Login);
    }

    #[test]
    fn estado_carregado_de_instalacao_nova_fica_vazio_e_identificado() {
        let mut app = App::default();
        app.api_loaded_state(LoadedState {
            summary: StateSummary {
                state_status: Some("NEW_INSTALL".to_string()),
                schema_version: Some(12),
                ..StateSummary::default()
            },
            data: DemoData::default(),
            state_present: false,
            raw_state: None,
            etag: None,
        });
        assert_eq!(app.source, DataSource::Api);
        assert!(app.data.processes.is_empty());
        assert!(app.selected_process.is_none());
        assert_eq!(app.load, LoadState::ApiReady);
    }

    #[test]
    fn lista_de_dispositivos_confiaveis_revoga_e_limpa_na_saida() {
        let device = |id: &str, is_current| TrustedDeviceItem {
            id: id.to_string(),
            is_current,
            ..TrustedDeviceItem::default()
        };
        let list = || vec![device("atual", true), device("outro", false)];
        let sign_in = |app: &mut App| {
            app.auth_signed_in(AuthUser::default(), Some("csrf-sintetico".to_string()));
            app.set_trusted_device(true);
        };
        let mut app = App::default();
        // Resposta tardia sem sessão não repõe dados.
        assert!(!app.should_load_trusted_devices());
        app.trusted_devices_loaded(list());
        assert!(app.trusted_devices.items().is_empty());

        sign_in(&mut app);
        assert!(app.should_load_trusted_devices());
        app.trusted_devices_loaded(list());
        app.begin_trusted_devices_revoke();
        app.trusted_devices_revoked(Some("outro"));
        assert!(app.auth_trusted_device, "o navegador atual segue confiável");
        assert_eq!(app.trusted_devices.items().len(), 1);
        app.trusted_devices_revoked(Some("atual"));
        assert!(!app.auth_trusted_device);
        assert!(app.trusted_devices.items().is_empty());

        app.set_trusted_device(true);
        app.trusted_devices_loaded(list());
        app.trusted_devices_revoked(None);
        assert!(!app.auth_trusted_device && app.trusted_devices.items().is_empty());

        for expire in [false, true] {
            sign_in(&mut app);
            app.trusted_devices_loaded(list());
            app.begin_trusted_devices_revoke();
            app.trusted_devices_error = Some("falha".to_string());
            app.trusted_devices_notice = Some("aviso".to_string());
            if expire {
                app.session_expired("Sessão expirada (401).");
            } else {
                app.auth_signed_out(None);
            }
            assert_eq!(app.trusted_devices, RemoteListState::NotLoaded);
            assert!(!app.trusted_devices_busy);
            assert!(app.trusted_devices_error.is_none() && app.trusted_devices_notice.is_none());
        }
    }

    #[test]
    fn trusted_device_fluxo_completo_e_limpeza_no_logout() {
        let mut app = App::default();
        app.auth_form.trust_browser = true;
        app.auth_requires_totp("ana");
        assert!(
            app.auth_form.trust_browser,
            "trust_browser deve sobreviver ao challenge TOTP"
        );
        app.auth_signed_in(
            AuthUser {
                username: "ana".to_string(),
                role: "admin".to_string(),
                ..AuthUser::default()
            },
            Some("csrf-1".to_string()),
        );
        assert!(!app.auth_form.trust_browser);
        app.set_trusted_device(true);
        assert!(app.auth_trusted_device);

        app.begin_revoke_trusted_device();
        assert!(app.auth_revoke_busy);
        app.revoke_trusted_device_failed("Permissão negada (403).");
        assert!(!app.auth_revoke_busy);
        assert!(
            app.auth_trusted_device,
            "falha 403/500 não deve limpar o indicador"
        );
        assert!(app.auth_error.as_deref().expect("erro").contains("403"));

        app.begin_revoke_trusted_device();
        app.trusted_device_revoked(Some(true));
        assert!(!app.auth_revoke_busy);
        assert!(!app.auth_trusted_device);
        assert!(app
            .auth_notice
            .as_deref()
            .expect("aviso")
            .contains("revogado"));

        app.set_trusted_device(true);
        app.auth_signed_out(Some("Saiu.".to_string()));
        assert!(!app.auth_trusted_device);
    }

    #[test]
    fn mutacao_otimista_de_estado_confirma_200_e_reverte_em_409_422_423_401() {
        let loaded = crate::api::parse_state(
            r#"{
                "stateStatus": "READY",
                "revision": "rev-1",
                "schemaVersion": 12,
                "state": {
                    "schemaVersion": 12,
                    "settings": {"officeName": "Escritório Teste"},
                    "intimations": [{"id": "i-1", "title": "Pub", "unread": true, "treatmentStatus": "untreated"}],
                    "tasks": [{"id": "t-1", "title": "Tarefa 1", "status": "pendente"}]
                }
            }"#,
        )
        .expect("estado")
        .with_etag(Some("\"etag-1\"".to_string()));
        let mut app = App::default();
        app.api_loaded_state(loaded);

        let plan = app
            .prepare_publication_read_save("i-1", true)
            .expect("plano leitura");
        assert_eq!(plan.if_match.as_deref(), Some("\"etag-1\""));
        assert_eq!(plan.request.expected_revision.as_deref(), Some("rev-1"));
        assert!(app.data.publications[0].read);
        assert!(app.state_save_busy);

        // Sucesso 200 atualiza revisão e ETag.
        app.state_mutation_saved(
            plan.next_raw_state,
            &crate::api::StateSaveResponse {
                ok: true,
                revision: Some("rev-2".to_string()),
                schema_version: Some(12),
                updated_at: None,
                message: None,
            },
            Some("\"etag-2\"".to_string()),
        );
        assert!(!app.state_save_busy);
        assert_eq!(app.state_etag.as_deref(), Some("\"etag-2\""));
        assert_eq!(
            app.api.state.as_ref().and_then(|s| s.revision.as_deref()),
            Some("rev-2")
        );
        assert_eq!(app.notice.as_deref(), Some("Alteração salva."));

        // 409 reverte edição otimista.
        let plan_conflict = app
            .prepare_publication_treatment_save("i-1", Treatment::Treated)
            .expect("plano tratamento");
        assert_eq!(plan_conflict.if_match.as_deref(), Some("\"etag-2\""));
        assert_eq!(app.data.publications[0].treatment, Treatment::Treated);
        app.state_mutation_failed(&ApiError::Conflict("rev-3 venceu".to_string()), false);
        assert!(!app.state_save_busy);
        assert_eq!(app.data.publications[0].treatment, Treatment::Untreated);
        assert!(matches!(app.load, LoadState::Conflict(_)));
        assert_eq!(app.source, DataSource::Api);

        // 422 e 423 também revertem e mantêm erro durável.
        let _ = app
            .prepare_task_status_save("t-1", TaskStatus::Done)
            .expect("plano tarefa");
        assert_eq!(app.data.tasks[0].status, TaskStatus::Done);
        app.state_mutation_failed(&ApiError::Validation("FUTURE_SCHEMA".to_string()), false);
        assert_eq!(app.data.tasks[0].status, TaskStatus::Pending);
        assert!(matches!(app.load, LoadState::Error(_)));

        let draft = TaskDraft {
            title: "Tarefa Nova".to_string(),
            client: "Cliente Teste".to_string(),
            due_on: "2026-12-30".to_string(),
            priority: crate::model::Priority::High,
            fatal: true,
        };
        let _ = app
            .prepare_add_task_save("t-2".to_string(), &draft)
            .expect("plano add task");
        assert_eq!(app.data.tasks.len(), 2);
        app.state_mutation_failed(&ApiError::Locked("RECOVERY_REQUIRED".to_string()), false);
        assert_eq!(app.data.tasks.len(), 1);
        assert!(matches!(app.load, LoadState::Error(_)));

        // 401 reverte e expira a sessão.
        app.auth_signed_in(
            AuthUser {
                username: "ana".to_string(),
                role: "admin".to_string(),
                ..AuthUser::default()
            },
            Some("csrf".to_string()),
        );
        let loaded_for_401 = crate::api::parse_state(
            r#"{
                "stateStatus": "READY",
                "revision": "rev-1",
                "schemaVersion": 12,
                "state": {
                    "schemaVersion": 12,
                    "settings": {"officeName": "Escritório Teste"},
                    "tasks": [{"id": "t-1", "title": "Tarefa 1", "status": "pendente"}]
                }
            }"#,
        )
        .expect("estado 401")
        .with_etag(Some("\"etag-1\"".to_string()));
        app.api_loaded_state(loaded_for_401);
        let _ = app
            .prepare_task_status_save("t-1", TaskStatus::Done)
            .expect("plano 401");
        app.state_mutation_failed(&ApiError::Unauthorized { detail: None }, true);
        assert!(!app.is_authenticated());
        assert!(app.raw_state.is_none());
        assert!(app.state_etag.is_none());
        assert!(app.data.tasks.is_empty());
        assert_eq!(app.screen, Screen::Acesso);
    }

    #[test]
    fn diagnostico_e_totp_verify_tratam_404_honestamente_e_limpam_no_logout() {
        let mut app = App::default();
        app.auth_signed_in(
            AuthUser {
                username: "admin".to_string(),
                role: "admin".to_string(),
                ..AuthUser::default()
            },
            Some("csrf".to_string()),
        );
        app.request_credential_totp_verify("cred-1");
        app.credential_totp_verify_failed(&ApiError::NotFound("ausente".to_string()));
        assert!(app
            .credential_totp_error
            .as_deref()
            .expect("erro 404")
            .contains("404"));
        app.credential_totp_verified(true, "Código válido.");
        assert!(app.credential_pending_totp_verify.is_none());
        assert!(app.credential_totp_notice.is_some());

        app.begin_collector_diagnose();
        assert!(matches!(app.diagnose_state, DiagnoseState::Running));
        app.collector_diagnose_failed(&ApiError::NotFound("ausente".to_string()));
        assert!(matches!(app.diagnose_state, DiagnoseState::Unavailable(_)));
        app.auth_signed_out(None);
        assert!(matches!(app.diagnose_state, DiagnoseState::NotRun));
        assert!(app.credential_totp_notice.is_none());
    }

    #[test]
    fn regressao_i2_s2_s3_totp_404_lista_preservada_e_limpeza_no_logout() {
        let mut app = App::default();
        app.auth_signed_in(
            AuthUser {
                username: "socia".to_string(),
                role: "partner".to_string(),
                office_role_id: "office_principal".to_string(),
                is_principal: true,
                permissions: vec!["integrations.manage".to_string()],
                ..AuthUser::default()
            },
            Some("csrf".to_string()),
        );
        assert_eq!(app.admin_gate(), AdminGate::Allowed);

        app.credentials_loaded(vec![CredentialMetadata {
            id: "cred-1".to_string(),
            label: "TJRS".to_string(),
            portal: "tjrs".to_string(),
            has_pfx: true,
            has_totp: true,
            ..CredentialMetadata::default()
        }]);
        // I-2: CREDENTIAL_NOT_FOUND preserva a mensagem do servidor, não "rota não habilitada".
        app.credential_totp_verify_failed_with_code(
            &ApiError::NotFound("Credencial judicial não encontrada.".to_string()),
            Some("CREDENTIAL_NOT_FOUND"),
        );
        let msg = app.credential_totp_error.as_deref().expect("erro");
        assert!(msg.contains("Credencial judicial não encontrada"));
        assert!(!msg.contains("não está disponível neste servidor"));

        // S-2: erro de mutação não apaga CredentialsState::Loaded.
        app.credential_mutation_failed(
            &ApiError::NotFound("Credencial judicial não encontrada.".to_string()),
            Some("CREDENTIAL_NOT_FOUND"),
        );
        assert_eq!(app.credentials.items().len(), 1);
        app.credential_mutation_failed(&ApiError::Validation("dados inválidos".to_string()), None);
        assert_eq!(app.credentials.items().len(), 1);

        // S-2: credential_deleted limpa diagnose_draft.credential_id e totp pending.
        app.diagnose_draft.credential_id = "cred-1".to_string();
        app.request_credential_totp_verify("cred-1");
        app.credential_deleted("cred-1");
        assert!(app.diagnose_draft.credential_id.is_empty());
        assert!(app.credential_pending_totp_verify.is_none());

        // S-2: auth_signed_out redefine cofre e rascunhos.
        app.credential_draft.label = "Resíduo".to_string();
        app.diagnose_draft.cnj = "0001234-56.2026.8.21.0001".to_string();
        app.auth_signed_out(None);
        assert!(matches!(app.credentials, CredentialsState::NotLoaded));
        assert!(app.credential_draft.label.is_empty());
        assert!(app.diagnose_draft.cnj.is_empty());

        // S-3: task_draft é restaurado em rollback de POST /api/state.
        let loaded = crate::api::parse_state(
            r#"{"stateStatus":"READY","revision":"r1","schemaVersion":12,"state":{"schemaVersion":12,"tasks":[]}}"#,
        )
        .expect("estado");
        app.api_loaded_state(loaded);
        app.task_draft.title = "Rascunho importante".to_string();
        let draft = app.task_draft.clone();
        let _ = app
            .prepare_add_task_save("t-new".to_string(), &draft)
            .expect("plano");
        assert!(app.task_draft.title.is_empty());
        app.state_mutation_failed(&ApiError::Conflict("conflito".to_string()), false);
        assert_eq!(app.task_draft.title, "Rascunho importante");
    }

    #[test]
    fn r2_b1_multibyte_utf8_dates_do_not_panic_in_agenda_or_task_urgency() {
        let mut app = App {
            today_iso: "2026-12-20".to_string(),
            ..Default::default()
        };

        // Datas livres com caracteres multibyte cruzando o byte 10.
        let multibyte_dates = ["2026-12-1º", "2026-12-aé", "2026-12-0ç"];
        for bad_date in multibyte_dates {
            let task = Task {
                id: format!("t-{bad_date}"),
                title: "Tarefa teste".to_string(),
                client: String::new(),
                due_on: bad_date.to_string(),
                priority: Priority::Normal,
                status: TaskStatus::Pending,
                fatal: false,
                secrecy: false,
            };
            assert_eq!(app.task_urgency(&task), TaskUrgency::NoDueDate);
        }

        // today_iso malformado multibyte também não causa panic.
        let app_bad_today = App {
            today_iso: "2026-12-1º".to_string(),
            ..Default::default()
        };
        let valid_task = Task {
            id: "t-ok".to_string(),
            title: "Tarefa ISO".to_string(),
            client: String::new(),
            due_on: "2026-12-22".to_string(),
            priority: Priority::Normal,
            status: TaskStatus::Pending,
            fatal: false,
            secrecy: false,
        };
        assert_eq!(
            app_bad_today.task_urgency(&valid_task),
            TaskUrgency::NoDueDate
        );
        assert_eq!(app.task_urgency(&valid_task), TaskUrgency::Upcoming);

        // Agenda contendo passado ISO, datas livres multibyte e futuro ISO válido.
        app.data.agenda = vec![
            AgendaEvent {
                id: "ev-past".to_string(),
                date: "2026-12-10".to_string(),
                time: "09:00".to_string(),
                kind: "Audiência".to_string(),
                title: "Passado".to_string(),
                detail: String::new(),
                secrecy: false,
            },
            AgendaEvent {
                id: "ev-mb-1".to_string(),
                date: "2026-12-1º".to_string(),
                time: "10:00".to_string(),
                kind: "Prazo".to_string(),
                title: "Data livre 1".to_string(),
                detail: String::new(),
                secrecy: false,
            },
            AgendaEvent {
                id: "ev-mb-2".to_string(),
                date: "2026-12-aé".to_string(),
                time: "11:00".to_string(),
                kind: "Prazo".to_string(),
                title: "Data livre 2".to_string(),
                detail: String::new(),
                secrecy: false,
            },
            AgendaEvent {
                id: "ev-mb-3".to_string(),
                date: "2026-12-0ç".to_string(),
                time: "12:00".to_string(),
                kind: "Prazo".to_string(),
                title: "Data livre 3".to_string(),
                detail: String::new(),
                secrecy: false,
            },
            AgendaEvent {
                id: "ev-future".to_string(),
                date: "2026-12-22".to_string(),
                time: "14:00".to_string(),
                kind: "Audiência".to_string(),
                title: "Futuro válido".to_string(),
                detail: String::new(),
                secrecy: false,
            },
        ];

        // Sem panic; item ISO passado é filtrado e o próximo compromisso é retornado.
        let next = app.next_agenda_item().expect("compromisso esperado");
        assert_ne!(next.id, "ev-past");

        // Quando só há ISO passado e ISO futuro + multibyte posterior lexicograficamente,
        // seleciona corretamente o ISO futuro.
        app.data.agenda = vec![
            AgendaEvent {
                id: "ev-past".to_string(),
                date: "2026-12-10".to_string(),
                time: "09:00".to_string(),
                kind: "Audiência".to_string(),
                title: "Passado".to_string(),
                detail: String::new(),
                secrecy: false,
            },
            AgendaEvent {
                id: "ev-mb-late".to_string(),
                date: "2026-12-aé".to_string(),
                time: "11:00".to_string(),
                kind: "Prazo".to_string(),
                title: "Data livre".to_string(),
                detail: String::new(),
                secrecy: false,
            },
            AgendaEvent {
                id: "ev-future".to_string(),
                date: "2026-12-22".to_string(),
                time: "14:00".to_string(),
                kind: "Audiência".to_string(),
                title: "Futuro válido".to_string(),
                detail: String::new(),
                secrecy: false,
            },
        ];
        let next = app.next_agenda_item().expect("compromisso futuro esperado");
        assert_eq!(next.id, "ev-future");
    }

    #[test]
    fn classe7_session_expired_zera_ram_filtros_calculos_perfil_e_incrementa_epoch() {
        let mut app = App::default();
        let initial_epoch = app.auth_epoch;
        app.api_health_recorded(true);
        app.auth_signed_in(
            AuthUser {
                username: "adv.alice".to_string(),
                display_name: "Dra. Alice".to_string(),
                email: "alice@escritorio.test".to_string(),
                role: "admin".to_string(),
                ..AuthUser::default()
            },
            Some("csrf-segredo-alice".to_string()),
        );
        let epoch_after_login = app.auth_epoch;
        assert_eq!(epoch_after_login, initial_epoch.wrapping_add(1));

        // Carrega dados reais sensíveis do escritório
        let loaded = crate::api::parse_state(
            r#"{
                "stateStatus": "READY",
                "revision": "rev-7",
                "schemaVersion": 12,
                "state": {
                    "schemaVersion": 12,
                    "processes": [{"id": "p1", "number": "00099998820268210001", "client": "Cliente Sigiloso Alfa", "court": "TJRS"}],
                    "intimations": [{"id": "i1", "title": "Intimação Sigilosa Alfa", "unread": true, "treatmentStatus": "untreated"}],
                    "tasks": [{"id": "t1", "title": "Petição Confidencial Alfa", "client": "Cliente Sigiloso Alfa", "status": "pendente"}],
                    "agenda": [{"id": "a1", "date": "2026-08-10", "title": "Audiência Sigilosa Alfa"}],
                    "contacts": [{"id": "c1", "name": "Contato Sigiloso Alfa", "email": "alfa@cliente.test"}]
                }
            }"#,
        )
        .expect("estado real");
        app.api_loaded_state(loaded);
        app.navigate(Screen::Processos);

        // Preenche filtros, rascunhos, cálculos, perfil e segredos em RAM
        app.process_query = "Cliente Sigiloso Alfa".to_string();
        app.publication_query = "Intimação Sigilosa".to_string();
        app.task_query = "Petição Confidencial".to_string();
        app.agenda_query = "Audiência Sigilosa".to_string();
        app.contact_query = "Contato Sigiloso".to_string();
        app.global_search_query = "Alfa".to_string();
        app.task_draft.title = "Rascunho Sigiloso".to_string();
        app.task_draft.client = "Cliente Sigiloso Alfa".to_string();
        app.task_form_error = Some("Erro residual".to_string());
        app.notice = Some("Aviso com nome do Cliente Sigiloso Alfa".to_string());
        app.submit_calculation("50.000,00", "24", "1,50", "2,00", "10,00");
        assert!(app.calc_result.is_some());
        app.calc_memorial_titulo = "Memorial Alfa".to_string();
        app.calc_memorial_processo = "0009999-88.2026.8.21.0001".to_string();
        app.calc_memorial_interessado = "Cliente Sigiloso Alfa".to_string();
        app.auth_form.username = "adv.alice".to_string();
        app.auth_form.display_name = "Dra. Alice".to_string();
        app.auth_form.email = "alice@escritorio.test".to_string();
        app.auth_form.oab = "123456".to_string();
        app.auth_form.oab_uf = "RS".to_string();
        app.auth_form.identifier = "alice@escritorio.test".to_string();
        app.set_recovery_codes(vec!["AAAAA-11111".to_string(), "BBBBB-22222".to_string()]);
        app.pending_invite_token = Some("invite-secret-token".to_string());
        app.step_up_grant = Some(StepUpGrant {
            token: "step-up-secret-token".to_string(),
            scope: "vault:write".to_string(),
            expires_at_ms: Some(9_999_999_999_999),
        });

        // Simula 401 -> session_expired
        app.session_expired("Sessão expirada (401).");

        assert!(!app.is_authenticated());
        assert_eq!(app.auth_epoch, epoch_after_login.wrapping_add(1));
        assert_eq!(app.screen, Screen::Acesso);
        assert!(matches!(app.load, LoadState::Unauthorized(_)));
        assert_eq!(app.source, DataSource::Demo);
        assert!(app.data.processes.is_empty());
        assert!(app.data.publications.is_empty());
        assert!(app.data.tasks.is_empty());
        assert!(app.data.agenda.is_empty());
        assert!(app.data.contacts.is_empty());
        assert!(app.data.calculations.is_empty());
        assert!(app.process_query.is_empty());
        assert!(app.publication_query.is_empty());
        assert!(app.task_query.is_empty());
        assert!(app.agenda_query.is_empty());
        assert!(app.contact_query.is_empty());
        assert!(app.global_search_query.is_empty());
        assert!(app.task_draft.title.is_empty());
        assert!(app.task_draft.client.is_empty());
        assert!(app.task_form_error.is_none());
        assert!(app.notice.is_none());
        assert!(app.calc_result.is_none());
        assert_eq!(app.calc_form, CalcForm::default());
        assert!(app.calc_memorial_titulo.is_empty());
        assert!(app.calc_memorial_processo.is_empty());
        assert!(app.calc_memorial_interessado.is_empty());
        assert!(app.auth_form.username.is_empty());
        assert!(app.auth_form.display_name.is_empty());
        assert!(app.auth_form.email.is_empty());
        assert!(app.auth_form.oab.is_empty());
        assert!(app.auth_form.oab_uf.is_empty());
        assert!(app.auth_form.identifier.is_empty());
        assert!(app.recovery_codes.is_empty());
        assert!(app.csrf_token.is_none());
        assert!(app.pending_invite_token.is_none());
        assert!(app.step_up_grant.is_none());
    }

    #[test]
    fn classe7_auth_signed_in_limpa_estado_residual_do_usuario_anterior_e_incrementa_epoch() {
        let mut app = App::default();
        app.auth_signed_in(
            AuthUser {
                username: "usuario.a".to_string(),
                role: "admin".to_string(),
                ..AuthUser::default()
            },
            Some("csrf-a".to_string()),
        );
        let epoch_a = app.auth_epoch;
        app.process_query = "Segredo Usuario A".to_string();
        app.task_draft.title = "Tarefa Residual A".to_string();
        app.submit_calculation("25.000,00", "10", "1,00", "0,00", "0,00");
        app.auth_form.email = "a@escritorio.test".to_string();
        app.set_recovery_codes(vec!["CODE-A".to_string()]);

        // Novo login como Usuário B deve limpar todo estado residual de A
        app.auth_signed_in(
            AuthUser {
                username: "usuario.b".to_string(),
                role: "member".to_string(),
                ..AuthUser::default()
            },
            Some("csrf-b".to_string()),
        );
        assert_eq!(app.auth_epoch, epoch_a.wrapping_add(1));
        assert_eq!(
            app.auth_user.as_ref().map(|u| u.username.as_str()),
            Some("usuario.b")
        );
        assert_eq!(app.csrf_token.as_deref(), Some("csrf-b"));
        assert!(app.data.processes.is_empty());
        assert!(app.process_query.is_empty());
        assert!(app.task_draft.title.is_empty());
        assert!(app.calc_result.is_none());
        assert!(app.auth_form.email.is_empty());
        assert!(app.recovery_codes.is_empty());
    }

    #[test]
    fn classe7_drop_de_desafios_e_step_up_grant_executa_zeroizacao() {
        let mut setup = crate::api::SetupChallenge {
            setup_token: "setup-secret-token".to_string(),
            manual_secret: "JBSWY3DPEHPK3PXP".to_string(),
            otpauth_url: "otpauth://totp/ATRIUM:test?secret=JBSWY3DPEHPK3PXP".to_string(),
            expires_at_ms: Some(12345),
            qr_data_url: Some("data:image/png;base64,AAAA".to_string()),
            demo_preview: false,
        };
        let mut mfa = crate::api::MfaEnrollChallenge {
            enroll_token: "enroll-secret-token".to_string(),
            manual_secret: "JBSWY3DPEHPK3PXP".to_string(),
            otpauth_url: "otpauth://totp/ATRIUM:test?secret=JBSWY3DPEHPK3PXP".to_string(),
            expires_at_ms: Some(12345),
            qr_data_url: Some("data:image/png;base64,BBBB".to_string()),
            is_rotation: false,
        };
        let mut grant = StepUpGrant {
            token: "stepup-secret-token".to_string(),
            scope: "vault:write".to_string(),
            expires_at_ms: Some(12345),
        };
        // Só compila se cada tipo tiver `impl Drop` próprio (`needs_drop` já seria
        // verdadeiro para qualquer struct com `String`).
        #[allow(drop_bounds)]
        fn assert_implements_drop<T: Drop>(_: &T) {}
        assert_implements_drop(&setup);
        assert_implements_drop(&mfa);
        assert_implements_drop(&grant);

        // `scrub` é o corpo do `Drop` de cada tipo.
        setup.scrub();
        assert!(setup.setup_token.is_empty());
        assert!(setup.manual_secret.is_empty());
        assert!(setup.otpauth_url.is_empty());
        assert!(setup.qr_data_url.is_none());
        assert!(setup.expires_at_ms.is_none());
        mfa.scrub();
        assert!(mfa.enroll_token.is_empty());
        assert!(mfa.manual_secret.is_empty());
        assert!(mfa.otpauth_url.is_empty());
        assert!(mfa.qr_data_url.is_none());
        assert!(mfa.expires_at_ms.is_none());
        grant.scrub();
        assert!(grant.token.is_empty());
        assert!(grant.scope.is_empty());
        assert!(grant.expires_at_ms.is_none());
        drop(setup);
        drop(mfa);
        drop(grant);
    }
}
