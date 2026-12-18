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

use crate::api::{
    ApiError, ApiInfo, AuthStatus, AuthUser, CredentialDraft, CredentialMetadata, LoadedState,
    SetupChallenge, StateSummary,
};
use crate::model::{
    calculate, demo_data, format_brl, format_percent_hundredths, parse_calc_form, AgendaEvent,
    CalcError, CalcInput, CalcResult, Contact, ContactRole, DemoData, Process, Publication, Task,
    TaskStatus, Treatment, DEMO_OAB, DEMO_USER, DEMO_USER_NAME,
};

/// As 8 telas do escopo Basic (navegação principal).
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
    /// Entrada, cadastro do primeiro acesso e recuperação (fora do escopo Basic).
    Acesso,
    /// Cofre de credenciais judiciais (administrativo).
    Credenciais,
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
            Screen::Acesso => "Acesso",
            Screen::Credenciais => "Credenciais judiciais",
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
            Screen::Acesso => "/acesso",
            Screen::Credenciais => "/sistema/credenciais-judiciais",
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
            Screen::Acesso => "login",
            Screen::Credenciais => "shield",
        }
    }

    /// As 8 telas do escopo Basic.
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

    /// Telas administrativas/de sessão, fora do escopo Basic.
    pub fn extras() -> [Screen; 2] {
        [Screen::Acesso, Screen::Credenciais]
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
}

impl AuthMode {
    pub fn label(self) -> &'static str {
        match self {
            AuthMode::Login => "Entrar",
            AuthMode::Setup => "Criar o primeiro acesso",
            AuthMode::SetupVerify => "Confirmar configuração",
            AuthMode::Totp => "Confirmar código TOTP",
            AuthMode::Forgot => "Recuperar senha",
            AuthMode::Reset => "Definir nova senha",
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
        }
    }
}

/// Campos do formulário de acesso.
///
/// `password`, `confirm_password`, `totp_code`, `new_password` e `reset_token`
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
            .finish()
    }
}

impl AuthForm {
    /// Limpa os campos sensíveis (o HTML nunca os reexibe).
    pub fn clear_secrets(&mut self) {
        self.password.clear();
        self.confirm_password.clear();
        self.totp_code.clear();
        self.new_password.clear();
        self.reset_token.clear();
        self.bootstrap_token.clear();
        self.setup_code.clear();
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

/// Estado completo da aplicação (único store da UI).
///
/// `Debug` é redigido para os segredos de sessão (CSRF, códigos de recuperação
/// e campos sensíveis de [`AuthForm`]); o restante do estado é diagnóstico.
#[derive(Clone)]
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
    pub selected_process: Option<String>,
    pub publication_query: String,
    pub publication_filter: PublicationFilter,
    pub selected_publication: Option<String>,
    pub task_query: String,
    pub task_mode: TaskViewMode,
    pub agenda_query: String,
    pub contact_query: String,
    pub contact_role: Option<ContactRole>,
    pub calc_input: CalcInput,
    pub calc_form: CalcForm,
    pub calc_result: Option<Result<CalcResult, CalcError>>,
    pub calculate_once: bool,

    // ----- Sessão e acesso (somente memória) -----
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

    // ----- Cofre judicial -----
    pub credentials: CredentialsState,
    pub credential_draft: CredentialDraft,
    pub credential_busy: bool,
    pub credential_error: Option<String>,
    pub credential_notice: Option<String>,
    /// Remoção em duas etapas (id aguardando confirmação).
    pub credential_pending_delete: Option<String>,
    /// QR de imagem devolvido pela API (data URL já validada).
    pub credential_qr: Option<String>,
    /// URI otpauth devolvida pela API (texto exibido uma vez).
    pub credential_otpauth: Option<String>,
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
            selected_process: Some("proc-1".to_string()),
            publication_query: String::new(),
            publication_filter: PublicationFilter::All,
            selected_publication: Some("pub-1".to_string()),
            task_query: String::new(),
            task_mode: TaskViewMode::List,
            agenda_query: String::new(),
            contact_query: String::new(),
            contact_role: None,
            calc_input: CalcInput::default(),
            calc_form: CalcForm::default(),
            calc_result: None,
            calculate_once: false,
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
            credentials: CredentialsState::default(),
            credential_draft: CredentialDraft::with_defaults(),
            credential_busy: false,
            credential_error: None,
            credential_notice: None,
            credential_pending_delete: None,
            credential_qr: None,
            credential_otpauth: None,
        }
    }
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("screen", &self.screen)
            .field("theme", &self.theme)
            .field("source", &self.source)
            .field("load", &self.load)
            .field("api", &self.api)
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
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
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

    /// OAB exibida no shell.
    pub fn displayed_oab(&self) -> String {
        self.auth_user
            .as_ref()
            .and_then(AuthUser::oab_label)
            .unwrap_or_else(|| DEMO_OAB.to_string())
    }

    /// E-mail exibido no shell (nunca um segredo).
    pub fn displayed_email(&self) -> String {
        match &self.auth_user {
            Some(user) if !user.email.trim().is_empty() => user.email.clone(),
            Some(_) => "e-mail não informado".to_string(),
            None => "teste@example.test".to_string(),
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

    /// Aplica `GET /api/auth/status` sem presumir sessão.
    pub fn apply_auth_status(&mut self, status: AuthStatus) {
        self.auth_checked = true;
        self.auth_configured = status.configured;
        self.auth_mfa_required = status.mfa_required.unwrap_or(false);
        if status.authenticated {
            if let Some(user) = status.user {
                self.auth_user = Some(user);
                self.auth_error = None;
                self.setup_challenge = None;
                if self.auth_mode != AuthMode::Forgot && self.auth_mode != AuthMode::Reset {
                    self.auth_mode = AuthMode::Login;
                }
            } else {
                self.auth_user = None;
                self.auth_error = Some(
                    "O backend informou sessão autenticada sem devolver o perfil público. \
                     Recarregue o status antes de continuar."
                        .to_string(),
                );
            }
            if let Some(csrf) = status.csrf_token {
                self.csrf_token = Some(csrf);
            }
        } else {
            self.auth_user = None;
            self.csrf_token = None;
            if !matches!(
                self.auth_mode,
                AuthMode::Totp | AuthMode::SetupVerify | AuthMode::Forgot | AuthMode::Reset
            ) {
                self.auth_mode = if status.configured == Some(false) {
                    AuthMode::Setup
                } else {
                    AuthMode::Login
                };
            }
        }
        self.auth_busy = false;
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

    /// Login/setup aceito: guarda perfil e CSRF apenas em memória e limpa
    /// todos os segredos do formulário.
    pub fn auth_signed_in(&mut self, user: AuthUser, csrf_token: Option<String>) {
        self.auth_user = Some(user);
        self.auth_configured = Some(true);
        if csrf_token.is_some() {
            self.csrf_token = csrf_token;
        }
        self.auth_busy = false;
        self.auth_error = None;
        self.auth_mfa_required = false;
        self.setup_challenge = None;
        self.auth_form.clear_secrets();
        self.auth_mode = AuthMode::Login;
    }

    /// Sessão encerrada (logout ou 401): limpa identidade e CSRF em memória.
    pub fn auth_signed_out(&mut self, detail: Option<String>) {
        self.auth_user = None;
        self.csrf_token = None;
        self.recovery_codes.clear();
        self.setup_challenge = None;
        self.auth_busy = false;
        self.auth_mode = AuthMode::Login;
        self.auth_form.clear_secrets();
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
        self.auth_notice =
            Some("Recomece o cadastro para gerar um novo desafio de configuração.".to_string());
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
        self.auth_notice = Some(
            "Pré-visualização local (demonstração): nenhum desafio real foi emitido e nada será \
             enviado ao servidor."
                .to_string(),
        );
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

    /// Falha do envio de acesso: limpa os segredos e mantém erro durável.
    pub fn auth_failed(&mut self, message: impl Into<String>) {
        self.auth_busy = false;
        self.auth_error = Some(message.into());
        self.auth_form.clear_secrets();
    }

    /// Troca a etapa do formulário limpando segredos da etapa anterior.
    pub fn set_auth_mode(&mut self, mode: AuthMode) {
        if self.auth_mode != mode {
            self.auth_form.clear_secrets();
        }
        if mode != AuthMode::SetupVerify {
            self.setup_challenge = None;
        }
        self.auth_mode = mode;
        self.auth_error = None;
        self.auth_notice = None;
    }

    /// Códigos de recuperação devolvidos uma única vez pelo setup.
    pub fn set_recovery_codes(&mut self, codes: Vec<String>) {
        self.recovery_codes = codes;
        if !self.recovery_codes.is_empty() {
            self.auth_notice = Some(
                "Guarde os códigos de recuperação agora: eles não são exibidos novamente."
                    .to_string(),
            );
        }
    }

    pub fn dismiss_recovery_codes(&mut self) {
        if !self.recovery_codes.is_empty() {
            self.auth_notice = None;
        }
        self.recovery_codes.clear();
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
        let message = summary.message.clone();
        self.api.authenticated = Some(true);
        self.api.state = Some(summary);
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
            self.source = DataSource::Api;
            self.load = LoadState::ApiReady;
            self.normalize_selection();
        }
    }

    /// Backend ativo, mas sem sessão autenticada (401 em auth ou state).
    pub fn api_unauthenticated(&mut self, detail: impl Into<String>) {
        self.api.authenticated = Some(false);
        self.api.state = None;
        let detail = detail.into();
        self.api.detail = Some(detail.clone());
        self.source = DataSource::Demo;
        self.data = demo_data();
        self.load = LoadState::Unauthorized(detail);
        self.normalize_selection();
    }

    /// Falha ao carregar `/api/state`: mantém a mensagem durável e volta à
    /// demonstração identificada (nunca finge dados do servidor).
    pub fn state_load_failed(&mut self, error: &ApiError) {
        self.apply_api_error(error);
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
            | ApiError::Server(_, _) => {
                self.report_error(&error.message());
            }
        }
    }

    /// Sessão expirada/recusada: limpa identidade e CSRF em memória sem
    /// apagar os dados já exibidos (o próximo carregamento revalida).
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
        let query = normalize_query(&self.publication_query);
        let query_digits = digits_only(&query);
        let mut visible = self.visible_publications();
        visible.retain(|item| self.publication_filter.matches(item));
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

    pub fn filtered_tasks(&self) -> Vec<&Task> {
        let query = normalize_query(&self.task_query);
        self.data
            .tasks
            .iter()
            .filter(|item| {
                matches_query(&item.title, &query) || matches_query(&item.client, &query)
            })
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
                matches_query(&item.title, &query)
                    || matches_query(&item.detail, &query)
                    || matches_query(&item.kind, &query)
            })
            .collect()
    }

    /// Próximo compromisso declarado (ordem por data/hora), independente do
    /// filtro de busca da tela Agenda. Sem relógio do sistema no host.
    pub fn next_agenda_item(&self) -> Option<&AgendaEvent> {
        self.data
            .agenda
            .iter()
            .filter(|item| !item.date.trim().is_empty())
            .min_by(|a, b| a.date.cmp(&b.date).then_with(|| a.time.cmp(&b.time)))
    }

    pub fn filtered_contacts(&self) -> Vec<&Contact> {
        let query = normalize_query(&self.contact_query);
        self.data
            .contacts
            .iter()
            .filter(|item| self.contact_role.is_none_or(|role| item.role == role))
            .filter(|item| {
                matches_query(&item.name, &query)
                    || matches_query(&item.email, &query)
                    || matches_query(&item.phone, &query)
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
                format!(
                    "Leitura alterada apenas nesta visualização ({}). Nenhuma gravação no \
                         servidor foi feita; o backend é a autoridade.",
                    if read { "lida" } else { "não lida" }
                )
            } else if read {
                "Marcação local de leitura aplicada na demonstração. Tratar não é ciência \
                     judicial; no servidor, a autoridade é o backend."
                    .to_string()
            } else {
                "Publicação marcada como não lida na demonstração. A leitura é apenas um \
                     estado local; nenhuma gravação no servidor foi feita."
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
                DataSource::Demo => "Alteração local de demonstração. Nenhuma gravação no \
                     servidor foi feita; o backend é a autoridade."
                    .to_string(),
                DataSource::Api => format!(
                    "Tratamento atualizado apenas nesta visualização para {}: {}. A confirmação \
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
                "Tarefa movida para {} apenas nesta visualização. Sem gravação no servidor.",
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
    /// explícita ("disponível quando o servidor integrar o cofre").
    pub fn credentials_failed(&mut self, error: &ApiError) {
        self.credential_busy = false;
        let message = error.message();
        self.credential_error = Some(message.clone());
        self.credentials = match error {
            ApiError::NotFound(_) => CredentialsState::Unavailable(format!(
                "O servidor ainda não expõe o cofre judicial ({message}). Disponível quando o \
                 servidor integrar o cofre."
            )),
            ApiError::Forbidden { .. } => CredentialsState::Forbidden(message),
            ApiError::Unauthorized { .. } => CredentialsState::Forbidden(format!(
                "{message} Entre novamente como administrador."
            )),
            ApiError::Conflict(_) => CredentialsState::Conflict(message),
            ApiError::Throttled { .. } => CredentialsState::Throttled(message),
            _ => CredentialsState::Error(message),
        };
    }

    pub fn begin_credential_submit(&mut self) {
        self.credential_busy = true;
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
        self.credential_qr = qr_data_url;
        self.credential_otpauth = otpauth_uri;
        let label = metadata
            .as_ref()
            .map(CredentialMetadata::label_with_portal)
            .unwrap_or_else(|| "Credencial judicial".to_string());
        self.credential_notice = Some(format!(
            "{label} cadastrada. Os campos sensíveis foram limpos; a senha e o PFX nunca são \
             reexibidos."
        ));
        if let Some(metadata) = metadata {
            if let CredentialsState::Loaded(items) = &mut self.credentials {
                items.retain(|item| item.id != metadata.id);
                items.push(metadata);
            }
        }
    }

    pub fn credential_failed(&mut self, message: impl Into<String>) {
        self.credential_busy = false;
        self.credential_error = Some(message.into());
    }

    pub fn request_credential_delete(&mut self, id: &str) {
        self.credential_pending_delete = Some(id.to_string());
    }

    pub fn cancel_credential_delete(&mut self) {
        self.credential_pending_delete = None;
    }

    pub fn credential_deleted(&mut self, id: &str) {
        self.credential_pending_delete = None;
        self.credential_busy = false;
        if let CredentialsState::Loaded(items) = &mut self.credentials {
            items.retain(|item| item.id != id);
        }
        self.credential_notice = Some("Credencial removida no servidor.".to_string());
    }

    pub fn dismiss_credential_feedback(&mut self) {
        self.credential_error = None;
        self.credential_notice = None;
        self.credential_qr = None;
        self.credential_otpauth = None;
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
            .contains("campos sensíveis foram limpos"));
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
        assert!(app
            .auth_notice
            .as_deref()
            .expect("aviso")
            .contains("não são exibidos novamente"));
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
            .contains("Recomece"));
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
        assert!(app
            .auth_notice
            .as_deref()
            .expect("aviso")
            .contains("demonstração"));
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
        });
        assert_eq!(app.source, DataSource::Api);
        assert!(app.data.processes.is_empty());
        assert!(app.selected_process.is_none());
        assert_eq!(app.load, LoadState::ApiReady);
    }
}
