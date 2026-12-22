//! Portas (contratos de integração) do servidor HTTP.
//!
//! O servidor depende dos crates reais de domínio, segurança e persistência
//! ([`atrium_core`], [`atrium_security`], [`atrium_storage`]) através das
//! fronteiras declaradas aqui:
//!
//! - [`StateRepository`]: persistência revisionada do estado (envelope cifrado
//!   AES-256-GCM, migrações 1→12, backup e saúde do store).
//! - [`AuthService`]: autenticação, sessão, CSRF, TOTP/recuperação, trusted
//!   device, RBAC básico e throttle persistido em `security.json`.
//! - [`StateValidator`]: validação/sanitização de domínio (`atrium-core`).
//! - [`Clock`]: fonte de tempo substituível em testes.
//!
//! As implementações reais vivem em [`crate::storage_adapter`],
//! [`crate::security_adapter`] e [`crate::validator`]. Os adaptadores de
//! [`crate::reference`] permanecem apenas para testes unitários e para os
//! testes de contrato do `atrium-qa` que injetam portas em memória.

use atrium_security::SecretString;
use serde_json::Value;
use std::fmt;
use thiserror::Error;

/// Mensagem pública uniforme de `POST /api/auth/password/forgot`.
pub const PASSWORD_RESET_PUBLIC_MESSAGE: &str =
    "Se a conta existir e estiver ativa, enviaremos instruções de redefinição.";

/// Nome do arquivo do snapshot cifrado de sessões no diretório de dados.
pub const SESSIONS_SNAPSHOT_FILE_NAME: &str = "sessions.enc.json";

/// Versão corrente do schema de estado, a mesma do Senda.
pub const SCHEMA_VERSION: u32 = 12;

/// Nome legado do arquivo de estado-de-referência. O armazenamento real grava
/// `app-state.json` (`atrium_storage::APP_STATE_FILE_NAME`).
pub const STATE_FILE_NAME: &str = "state.reference.json";

/// Nome legado do arquivo de autenticação-de-referência. O adaptador real
/// persiste em `security.json`.
pub const AUTH_FILE_NAME: &str = "auth.reference.json";

/// Envelope público do estado: metadados + conteúdo devolvido a um cliente autorizado.
#[derive(Debug, Clone, PartialEq)]
pub struct StateEnvelope {
    /// Revisão opaca corrente (`null` quando ainda não há estado salvo).
    pub revision: Option<String>,
    /// Versão do schema persistido.
    pub schema_version: u32,
    /// Instante da última gravação, ISO 8601 UTC (vazio quando não há estado).
    pub updated_at: String,
    /// Conteúdo do estado (`None` quando ainda não há estado salvo).
    pub state: Option<Value>,
}

impl StateEnvelope {
    /// Envelope de instalação nova, sem estado.
    pub fn empty() -> Self {
        Self {
            revision: None,
            schema_version: SCHEMA_VERSION,
            updated_at: String::new(),
            state: None,
        }
    }
}

/// Vista pública e segura da saúde do store, usada em `/api/health` e
/// `/api/state`.
#[derive(Debug, Clone, PartialEq)]
pub struct StoreHealthInfo {
    /// `INITIALIZING`, `NEW_INSTALL`, `READY`, `RECOVERY_REQUIRED` ou
    /// `FUTURE_SCHEMA_ERROR`.
    pub store_status: String,
    /// `ok` ou `degraded`.
    pub store_integrity: String,
    /// Detalhes de recuperação/quarentena (`camelCase`), quando houver.
    pub recovery_details: Option<Value>,
    /// Instante da última migração de schema aplicada no boot.
    pub last_migration_at: Option<String>,
}

impl StoreHealthInfo {
    /// `true` quando o store está pronto para uso normal.
    pub fn is_ready(&self) -> bool {
        self.store_status == "READY"
    }

    /// `true` quando o store está bloqueado por schema futuro (HTTP 422).
    pub fn is_future_schema(&self) -> bool {
        self.store_status == "FUTURE_SCHEMA_ERROR"
    }

    /// `true` para os estados operacionais de bloqueio (`RECOVERY_REQUIRED` e
    /// `FUTURE_SCHEMA_ERROR`).
    pub fn is_blocked(&self) -> bool {
        matches!(
            self.store_status.as_str(),
            "RECOVERY_REQUIRED" | "FUTURE_SCHEMA_ERROR"
        )
    }
}

/// Metadados seguros de um backup `.atrium-backup` devolvidos pela API HTTP.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupEntryDto {
    /// Nome do arquivo em `backups/`.
    pub name: String,
    /// Tamanho do arquivo em bytes.
    pub size_bytes: u64,
    /// Instante de criação ISO 8601 UTC (vazio se indisponível).
    pub created_at: String,
}

/// Resultado de uma restauração de backup pela API HTTP.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRestoreDto {
    /// Nome do arquivo restaurado.
    pub restored_from: String,
    /// Nova revisão gravada após a restauração.
    pub revision: String,
    /// Snapshot de segurança criado antes da restauração, quando houver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safety_snapshot: Option<String>,
}

/// Erro das operações de backup/restore HTTP (sem vazar caminhos ou segredos).
#[derive(Debug, Error)]
pub enum BackupError {
    /// Repositório não suporta operações de backup HTTP.
    #[error("backups indisponíveis")]
    Unavailable,
    /// Nome do arquivo de backup inválido ou tentativa de traversal.
    #[error("{0}")]
    InvalidName(String),
    /// Backup não encontrado no diretório de backups.
    #[error("backup não encontrado")]
    NotFound,
    /// Conteúdo de backup inválido ou checksum divergente.
    #[error("{0}")]
    Invalid(String),
    /// Backup pertence a outro workspace.
    #[error("workspace divergente")]
    WorkspaceMismatch,
    /// Backup excede o limite de tamanho.
    #[error("backup acima do limite permitido")]
    PayloadTooLarge,
    /// Schema futuro não suportado.
    #[error("schema futuro")]
    FutureSchema {
        /// Versão encontrada no backup.
        found_version: u64,
        /// Versão suportada.
        current_version: u32,
    },
    /// Store bloqueado em modo de recuperação / schema futuro.
    #[error("estado em modo de recuperação")]
    RecoveryRequired,
    /// Falha de entrada/saída ou interna.
    #[error("falha de entrada/saída")]
    Io,
}

/// Falha do repositório de estado. O detalhe interno nunca chega ao cliente.
#[derive(Debug, Error)]
pub enum StateRepositoryError {
    /// Revisão esperada divergente da revisão oficial.
    #[error("conflito de revisão")]
    Conflict {
        /// Revisão oficial vigente, para o cliente recarregar com segurança.
        current_revision: Option<String>,
    },
    /// Schema mais novo que o suportado (HTTP 422).
    #[error("schema futuro")]
    FutureSchema {
        /// Versão encontrada nos dados.
        found_version: u64,
        /// Versão corrente suportada.
        current_version: u32,
    },
    /// Entrada recusada pela validação de domínio (HTTP 400).
    #[error("estado inválido: {0}")]
    InvalidState(String),
    /// Carga acima do limite de transporte (HTTP 413).
    #[error("carga maior que o limite permitido")]
    PayloadTooLarge {
        /// Limite configurado em bytes.
        limit_bytes: usize,
    },
    /// Store em modo de recuperação ou schema futuro (HTTP 423).
    #[error("estado em modo de recuperação")]
    RecoveryRequired,
    /// Arquivo de estado presente, porém ilegível/corrompido.
    #[error("estado corrompido")]
    Corrupt,
    /// Falha de entrada/saída (disco, permissão).
    #[error("falha de entrada/saída")]
    Io,
}

/// Porta de persistência do estado revisionado.
///
/// Invariante exigido de qualquer implementação (inclusive a de
/// `atrium-storage`): `save` é serializado e atômico em relação à comparação de
/// revisão — se a revisão oficial divergir de `expected_revision`, devolve
/// [`StateRepositoryError::Conflict`] sem gravar nada. `expected_revision = None`
/// significa "não deve existir revisão vigente" (equivalente ao `null` do Senda:
/// salvar sem revisão sobre um estado existente é conflito).
pub trait StateRepository: Send + Sync {
    /// Lê o envelope vigente, ou `Ok(None)` em instalação nova.
    fn load(&self) -> Result<Option<StateEnvelope>, StateRepositoryError>;

    /// Devolve apenas a revisão vigente (`revision`), ou `Ok(None)` em
    /// instalação nova. Permite responder `304 Not Modified` sem clonar nem
    /// projetar o estado completo.
    fn current_revision(&self) -> Result<Option<String>, StateRepositoryError> {
        Ok(self.load()?.and_then(|envelope| envelope.revision))
    }

    /// Grava `next_state` se a revisão vigente for `expected_revision` e devolve
    /// o novo envelope (com a nova revisão).
    fn save(
        &self,
        expected_revision: Option<&str>,
        next_state: Value,
    ) -> Result<StateEnvelope, StateRepositoryError>;

    /// Saúde observável do store (`storeStatus`/`storeIntegrity`).
    fn health(&self) -> Result<StoreHealthInfo, StateRepositoryError> {
        match self.load() {
            Ok(Some(_)) => Ok(StoreHealthInfo {
                store_status: "READY".to_string(),
                store_integrity: "ok".to_string(),
                recovery_details: None,
                last_migration_at: None,
            }),
            Ok(None) => Ok(StoreHealthInfo {
                store_status: "NEW_INSTALL".to_string(),
                store_integrity: "degraded".to_string(),
                recovery_details: None,
                last_migration_at: None,
            }),
            Err(StateRepositoryError::FutureSchema {
                found_version,
                current_version,
            }) => Ok(StoreHealthInfo {
                store_status: "FUTURE_SCHEMA_ERROR".to_string(),
                store_integrity: "degraded".to_string(),
                recovery_details: Some(serde_json::json!({
                    "reason": "FUTURE_SCHEMA",
                    "foundVersion": found_version,
                    "expectedVersion": current_version,
                    "message": format!(
                        "Estes dados foram criados por uma versão mais nova do ATRIUM \
                         (schema {found_version} > {current_version}). Atualize o ATRIUM."
                    ),
                })),
                last_migration_at: None,
            }),
            Err(StateRepositoryError::RecoveryRequired) => Ok(StoreHealthInfo {
                store_status: "RECOVERY_REQUIRED".to_string(),
                store_integrity: "degraded".to_string(),
                recovery_details: None,
                last_migration_at: None,
            }),
            Err(_) => Ok(StoreHealthInfo {
                store_status: "RECOVERY_REQUIRED".to_string(),
                store_integrity: "degraded".to_string(),
                recovery_details: None,
                last_migration_at: None,
            }),
        }
    }

    /// Identificador do workspace associado a este repositório, quando aplicável.
    fn workspace_id(&self) -> Option<&str> {
        None
    }

    /// Lista backups `.atrium-backup` do store, quando suportado.
    fn list_backups(&self) -> Result<Vec<BackupEntryDto>, BackupError> {
        Err(BackupError::Unavailable)
    }

    /// Cria um backup manual do estado atual, quando suportado.
    fn create_backup(&self, _created_by: &str) -> Result<BackupEntryDto, BackupError> {
        Err(BackupError::Unavailable)
    }

    /// Restaura um arquivo `.atrium-backup` do diretório `backups/`.
    fn restore_backup_file(
        &self,
        _file_name: &str,
        _actor: &str,
    ) -> Result<BackupRestoreDto, BackupError> {
        Err(BackupError::Unavailable)
    }
}

/// Falha da validação de domínio do estado.
#[derive(Debug, Error)]
pub enum StateValidationError {
    /// Schema mais novo que o suportado (recusa fechada, como no Senda).
    #[error("schema futuro")]
    FutureSchema {
        /// Versão encontrada no conteúdo enviado.
        found_version: u64,
    },
    /// Conteúdo rejeitado pelo validador corrente.
    #[error("estado inválido")]
    Invalid(String),
}

/// Porta de validação de domínio.
pub trait StateValidator: Send + Sync {
    /// Valida o estado candidato a gravação.
    fn validate(&self, state: &Value) -> Result<(), StateValidationError>;
}

/// Validador de referência: aceita qualquer objeto, recusando apenas schema futuro.
#[derive(Debug, Default)]
pub struct SchemaVersionValidator;

impl StateValidator for SchemaVersionValidator {
    fn validate(&self, state: &Value) -> Result<(), StateValidationError> {
        let found = state
            .get("schemaVersion")
            .and_then(Value::as_u64)
            .or_else(|| state.get("dataVersion").and_then(Value::as_u64));
        if let Some(found_version) = found {
            if found_version > u64::from(SCHEMA_VERSION) {
                return Err(StateValidationError::FutureSchema { found_version });
            }
        }
        Ok(())
    }
}

/// Perfil público do usuário autenticado (nunca inclui hash, sal ou segredos).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct AuthUser {
    /// Identificador estável do usuário.
    pub id: String,
    /// Nome de usuário (minúsculas).
    pub username: String,
    /// Nome de exibição.
    #[serde(rename = "displayName")]
    pub display_name: String,
    /// E-mail público da conta.
    pub email: String,
    /// Papel (`master_admin` para o primeiro responsável; papéis finos virão de
    /// `atrium-security`).
    pub role: String,
    /// OAB declarada, quando houver.
    #[serde(rename = "oab", skip_serializing_if = "Option::is_none")]
    pub oab: Option<String>,
    /// UF da OAB, quando houver.
    #[serde(rename = "oabUf", skip_serializing_if = "Option::is_none")]
    pub oab_uf: Option<String>,
    /// Consentimento explícito para monitoramento judicial automático.
    #[serde(rename = "judicialMonitoringEnabled")]
    pub judicial_monitoring_enabled: bool,
    /// Escritório da conta.
    #[serde(rename = "workspaceId", default)]
    pub workspace_id: String,
    /// Papel de escritório resolvido (RBAC de `atrium-security`).
    #[serde(rename = "officeRoleId", default)]
    pub office_role_id: String,
    /// Permissões efetivas resolvidas no login/requisição.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Titular do escritório.
    #[serde(rename = "isPrincipal", default)]
    pub is_principal: bool,
    /// Equipes do usuário.
    #[serde(rename = "teamIds", default)]
    pub team_ids: Vec<String>,
    /// Indica se a conta possui segundo fator (MFA) ativo.
    #[serde(rename = "mfaEnabled", default)]
    pub mfa_enabled: bool,
}

/// Sessão autenticada resolvida a partir do cookie.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionInfo {
    /// Usuário dono da sessão.
    pub user: AuthUser,
    /// Token CSRF vinculado à sessão (nunca persistido em claro no cliente além
    /// da entrega em memória pela resposta de login).
    pub csrf_token: String,
    /// Expiração em segundos Unix.
    pub expires_at_unix: i64,
    /// Escritório resolvido da sessão.
    pub workspace_id: String,
    /// Modo de acesso do escritório (`shadow`/`enforced`).
    pub access_mode: String,
    /// Papel de escritório efetivo.
    pub office_role_id: String,
    /// Permissões efetivas.
    pub permissions: Vec<String>,
    /// Titularidade.
    pub is_principal: bool,
    /// Equipes do usuário.
    pub team_ids: Vec<String>,
}

/// Dispositivo confiável da própria conta, sem token nem hash.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedDeviceDto {
    /// Identificador público, usado para revogar.
    pub id: String,
    /// Resumo do navegador (ex.: `Chrome em Windows`).
    pub label: String,
    /// Registro (ms Unix).
    pub created_at_ms: u64,
    /// Expiração (ms Unix).
    pub expires_at_ms: u64,
    /// Último login com o dispositivo (ms Unix), quando conhecido.
    pub last_used_at_ms: Option<u64>,
    /// É o navegador que fez esta requisição?
    pub is_current: bool,
}

/// Resultado de login/setup: token de sessão novo + perfil público.
#[derive(Debug, Clone, PartialEq)]
pub struct LoginOutcome {
    /// Token opaco da sessão (vai apenas no cookie `HttpOnly`).
    pub token: String,
    /// Token CSRF da sessão.
    pub csrf_token: String,
    /// Perfil público do usuário.
    pub user: AuthUser,
    /// Códigos de recuperação em claro (somente na conclusão do setup com MFA).
    pub recovery_codes: Vec<String>,
    /// Token de dispositivo confiável (somente quando pedido no login).
    pub trusted_token: Option<String>,
    /// Este navegador é confiável para a conta (novo vínculo ou vínculo vigente
    /// que dispensou o segundo fator).
    pub trusted_device: bool,
}

/// Estado público de autenticação, espelho do `publicStatus` do Senda.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct AuthStatus {
    /// `true` quando já existe conta do responsável configurada.
    pub configured: bool,
    /// `true` quando a requisição traz sessão válida.
    pub authenticated: bool,
    /// Perfil público, quando autenticado.
    pub user: Option<AuthUser>,
    /// Token CSRF, quando autenticado.
    #[serde(rename = "csrfToken")]
    pub csrf_token: Option<String>,
    /// `atrium-security` preenche `false` em `publicStatus` como o Senda.
    #[serde(rename = "mfaRequired")]
    pub mfa_required: bool,
    /// Sessão nascida de dispositivo confiável ou cookie presente.
    #[serde(rename = "trustedDevice")]
    pub trusted_device: bool,
}

/// Dados do primeiro responsável (setup). Campos espelham o formulário do Senda.
/// `Debug` redige senha e token de bootstrap.
#[derive(Clone, PartialEq)]
pub struct SetupInput {
    /// Nome de usuário.
    pub username: String,
    /// Nome de exibição.
    pub display_name: String,
    /// E-mail.
    pub email: String,
    /// Senha em claro apenas em memória, somente no instante da requisição.
    pub password: String,
    /// OAB opcional.
    pub oab: Option<String>,
    /// UF da OAB, exigida quando `oab` é informada.
    pub oab_uf: Option<String>,
    /// Consentimento para ativar monitoramento judicial (validado na camada HTTP
    /// quanto à presença de OAB/UF; o perfil persistido fica a cargo do serviço).
    pub enable_monitoring: bool,
    /// Nome do escritório (opcional; padrão do serviço).
    pub workspace_name: Option<String>,
    /// Token de bootstrap opcional exigido por instalações com `SETUP_BOOTSTRAP_TOKEN`.
    pub bootstrap_token: Option<String>,
}

impl fmt::Debug for SetupInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupInput")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("email", &self.email)
            .field("password", &"<redigido>")
            .field("oab", &self.oab)
            .field("oab_uf", &self.oab_uf)
            .field("enable_monitoring", &self.enable_monitoring)
            .field("workspace_name", &self.workspace_name)
            .field(
                "bootstrap_token",
                &self.bootstrap_token.as_ref().map(|_| "<redigido>"),
            )
            .finish()
    }
}

/// Entrada da verificação do setup em duas etapas (`POST /api/auth/setup/verify`).
/// `Debug` redige token de setup e código TOTP.
#[derive(Clone, PartialEq)]
pub struct SetupVerifyInput {
    /// Token assinado devolvido pela primeira etapa.
    pub setup_token: String,
    /// Código TOTP do autenticador (obrigatório salvo `skip_mfa`).
    pub code: Option<String>,
    /// Conclui sem ativar MFA (compatível com `skipMfa` do Senda).
    pub skip_mfa: bool,
}

impl fmt::Debug for SetupVerifyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupVerifyInput")
            .field("setup_token", &"<redigido>")
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field("skip_mfa", &self.skip_mfa)
            .finish()
    }
}

/// Resultado da primeira etapa de configuração.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum SetupBeginOutcome {
    /// Serviço de referência de um passo: já abriu sessão.
    Session(LoginOutcome),
    /// Serviço real em duas etapas: desafio TOTP pendente de verificação.
    Challenge {
        /// Token assinado com o segredo de sessão.
        setup_token: String,
        /// Segredo TOTP em base32 (exibido uma única vez).
        manual_secret: String,
        /// URL `otpauth://` para o autenticador.
        otpauth_url: String,
        /// Expiração do desafio em milissegundos Unix.
        expires_at_ms: u64,
    },
}

/// Entrada de login com segundo fator/trusted device. `Debug` redige segredos.
#[derive(Clone, PartialEq)]
pub struct LoginInput {
    /// Usuário ou e-mail.
    pub username: String,
    /// Senha em claro apenas em memória.
    pub password: String,
    /// Código TOTP ou de recuperação opcional.
    pub code: Option<String>,
    /// Código de recuperação alternativo.
    pub recovery_code: Option<String>,
    /// Emite cookie `keller_trusted` após autenticação bem-sucedida.
    pub trust_browser: bool,
}

impl fmt::Debug for LoginInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginInput")
            .field("username", &self.username)
            .field("password", &"<redigido>")
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "<redigido>"),
            )
            .field("trust_browser", &self.trust_browser)
            .finish()
    }
}

/// Contexto da requisição HTTP (cookies/UA/endereço do socket) entregue às
/// portas de autenticação. O endereço vem sempre do socket (`peer_addr`), nunca
/// de cabeçalhos de proxy.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AuthContext {
    /// Tokens de sessão presentes nos cookies (nome atual e legado).
    pub session_tokens: Vec<String>,
    /// Token do dispositivo confiável (`keller_trusted`), quando presente.
    pub trusted_token: Option<String>,
    /// `User-Agent` bruto do cabeçalho.
    pub user_agent: String,
    /// Endereço IP do socket (`peer_addr`), sem porta, quando disponível.
    pub remote_address: Option<String>,
}

/// Mensagem entregue fora-de-banda para redefinição de senha.
///
/// `Debug` e `Display` redigem o token e o e-mail para evitar vazamento em logs.
#[derive(Clone)]
pub struct PasswordResetMessage {
    /// Identificador da conta alvo.
    pub user_id: String,
    /// Workspace da conta alvo.
    pub workspace_id: String,
    /// E-mail de destino.
    pub email: String,
    /// Token HMAC de uso único (nunca exposto na resposta HTTP).
    pub token: SecretString,
    /// Instante de expiração em milissegundos Unix.
    pub expires_at_ms: u64,
}

impl fmt::Debug for PasswordResetMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordResetMessage")
            .field("user_id", &self.user_id)
            .field("workspace_id", &self.workspace_id)
            .field("email", &"<redigido>")
            .field("token", &"<redigido>")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl fmt::Display for PasswordResetMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PasswordResetMessage(workspace_id={}, token=<redigido>)",
            self.workspace_id
        )
    }
}

/// Porta injetável de entrega fora-de-banda de tokens de redefinição de senha.
///
/// Sem SMTP configurado, a implementação padrão apenas registra evento auditado
/// sem o token; testes podem injetar um sink em memória.
///
/// **Segurança (temporização):** implementações reais de rede/SMTP **devem**
/// enfileirar o envio de forma assíncrona (fila/task desacoplada) e retornar
/// imediatamente, evitando canal lateral de latência exclusivamente para contas
/// ativas em `POST /api/auth/password/forgot`.
pub trait PasswordResetDelivery: Send + Sync {
    /// Entrega (ou enfileira) a instrução de redefinição fora-de-banda.
    fn deliver(&self, message: PasswordResetMessage);
}

/// Implementação padrão sem SMTP: registra evento auditado sem token, e-mail ou
/// identificador do usuário.
#[derive(Debug, Default)]
pub struct NoopAuditPasswordResetDelivery;

impl PasswordResetDelivery for NoopAuditPasswordResetDelivery {
    fn deliver(&self, message: PasswordResetMessage) {
        eprintln!(
            "[ATRIUM_AUTH_EVENT] event=password_reset_delivery_skipped reason=smtp_not_configured workspace={}",
            message.workspace_id
        );
    }
}

/// Desafio de ativação de MFA retornado em `POST /api/auth/mfa/enroll`.
/// `Debug` redige todos os segredos.
#[derive(Clone)]
pub struct MfaEnrollChallengeDto {
    /// Token HMAC de ativação (`confirm_mfa_enroll`).
    pub enroll_token: SecretString,
    /// Segredo TOTP base32 exibido uma única vez.
    pub manual_secret: SecretString,
    /// URI `otpauth://totp/...`.
    pub otpauth_url: SecretString,
    /// Expiração em ms Unix.
    pub expires_at_ms: u64,
}

impl fmt::Debug for MfaEnrollChallengeDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollChallengeDto")
            .field("enroll_token", &"<redigido>")
            .field("manual_secret", &"<redigido>")
            .field("otpauth_url", &"<redigido>")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Entrada de `POST /api/auth/mfa/verify`. `Debug` redige token e código.
#[derive(Clone)]
pub struct MfaVerifyInput {
    /// Token de desafio devolvido por `enroll` ou `rotate`.
    pub enroll_token: SecretString,
    /// Código TOTP de 6 dígitos.
    pub code: SecretString,
}

impl fmt::Debug for MfaVerifyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaVerifyInput")
            .field("enroll_token", &"<redigido>")
            .field("code", &"<redigido>")
            .finish()
    }
}

/// Resultado de confirmação de MFA com códigos de recuperação de exibição única.
#[derive(Clone)]
pub struct MfaVerifyOutcome {
    /// Estado final de MFA (`true`).
    pub mfa_enabled: bool,
    /// 8 códigos de recuperação em claro (exibidos uma única vez).
    pub recovery_codes: Vec<SecretString>,
}

impl fmt::Debug for MfaVerifyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaVerifyOutcome")
            .field("mfa_enabled", &self.mfa_enabled)
            .field("recovery_codes", &"<redigido>")
            .field("recovery_codes_count", &self.recovery_codes.len())
            .finish()
    }
}

/// Entrada de `POST /api/auth/mfa/disable`. `Debug` redige senha e segundo fator.
#[derive(Clone)]
pub struct MfaDisableInput {
    /// Senha atual da conta.
    pub password: SecretString,
    /// Código TOTP opcional.
    pub code: Option<SecretString>,
    /// Código de recuperação opcional.
    pub recovery_code: Option<SecretString>,
}

impl fmt::Debug for MfaDisableInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaDisableInput")
            .field("password", &"<redigido>")
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "<redigido>"),
            )
            .finish()
    }
}

/// Ação solicitada em `POST /api/auth/mfa/rotate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaRotateAction {
    /// Regenera códigos de recuperação invalidando os anteriores.
    RecoveryCodes,
    /// Inicia ou confirma rotação do segredo TOTP (exige step-up `account:mfa`).
    Totp,
    /// Alias de confirmação de rotação TOTP pendente sem exigir 2º step-up
    /// (exige `enrollToken` de finalidade `Rotate` e código TOTP do novo segredo).
    Confirm,
}

/// Entrada de `POST /api/auth/mfa/rotate`. `Debug` redige códigos e tokens.
#[derive(Clone)]
pub struct MfaRotateInput {
    /// Operação (`recovery_codes` ou `totp`).
    pub action: MfaRotateAction,
    /// Código TOTP (atual para iniciar ou novo para confirmar).
    pub code: Option<SecretString>,
    /// Código de recuperação alternativo para iniciar rotação.
    pub recovery_code: Option<SecretString>,
    /// Token de desafio para confirmar rotação TOTP já iniciada.
    pub enroll_token: Option<SecretString>,
}

impl fmt::Debug for MfaRotateInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaRotateInput")
            .field("action", &self.action)
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "<redigido>"),
            )
            .field(
                "enroll_token",
                &self.enroll_token.as_ref().map(|_| "<redigido>"),
            )
            .finish()
    }
}

/// Resultado de `POST /api/auth/mfa/rotate`. `Debug` redige segredos.
#[derive(Clone)]
pub enum MfaRotateOutcome {
    /// Novos códigos de recuperação gerados (exibidos uma única vez).
    RecoveryCodes(Vec<SecretString>),
    /// Desafio de rotação TOTP pendente de confirmação.
    TotpChallenge(MfaEnrollChallengeDto),
    /// Rotação TOTP confirmada com novos códigos de recuperação.
    TotpConfirmed(MfaVerifyOutcome),
}

impl fmt::Debug for MfaRotateOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecoveryCodes(codes) => f
                .debug_struct("RecoveryCodes")
                .field("count", &codes.len())
                .field("codes", &"<redigido>")
                .finish(),
            Self::TotpChallenge(challenge) => {
                f.debug_tuple("TotpChallenge").field(challenge).finish()
            }
            Self::TotpConfirmed(outcome) => f.debug_tuple("TotpConfirmed").field(outcome).finish(),
        }
    }
}

/// Entrada de `POST /api/auth/step-up`. `Debug` redige senha e segundo fator.
#[derive(Clone)]
pub struct StepUpIssueInput {
    /// Escopo da ação sensível (`account:mfa`, `office:ownership`, etc.).
    pub scope: String,
    /// Senha atual.
    pub password: Option<SecretString>,
    /// Código TOTP opcional.
    pub code: Option<SecretString>,
    /// Código de recuperação opcional.
    pub recovery_code: Option<SecretString>,
}

impl fmt::Debug for StepUpIssueInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpIssueInput")
            .field("scope", &self.scope)
            .field("password", &self.password.as_ref().map(|_| "<redigido>"))
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "<redigido>"),
            )
            .finish()
    }
}

/// Prova de step-up emitida. `Debug` redige o token assinado.
#[derive(Clone)]
pub struct StepUpIssuedDto {
    /// Token assinado para o cabeçalho `X-Step-Up-Token`.
    pub step_up_token: SecretString,
    /// Escopo vinculado à prova.
    pub scope: String,
    /// Expiração em ms Unix.
    pub expires_at_ms: u64,
}

impl fmt::Debug for StepUpIssuedDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpIssuedDto")
            .field("step_up_token", &"<redigido>")
            .field("scope", &self.scope)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Entrada de `POST /api/auth/password/change`. `Debug` redige ambas as senhas.
#[derive(Clone)]
pub struct PasswordChangeDtoInput {
    /// Senha atual.
    pub current_password: SecretString,
    /// Nova senha desejada.
    pub new_password: SecretString,
}

impl fmt::Debug for PasswordChangeDtoInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordChangeDtoInput")
            .field("current_password", &"<redigido>")
            .field("new_password", &"<redigido>")
            .finish()
    }
}

/// Sessão emitida em substituição às anteriores após mudança de credencial
/// (senha trocada ou MFA desativado). `Debug` redige token e CSRF.
#[derive(Clone)]
pub struct RotatedSession {
    /// Novo token opaco para o cookie de sessão.
    pub token: SecretString,
    /// Novo token CSRF pareado à sessão.
    pub csrf_token: SecretString,
    /// Outras sessões revogadas (não conta a sessão atual, que foi substituída).
    pub other_sessions_revoked: usize,
}

impl fmt::Debug for RotatedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotatedSession")
            .field("token", &"<redigido>")
            .field("csrf_token", &"<redigido>")
            .field("other_sessions_revoked", &self.other_sessions_revoked)
            .finish()
    }
}

/// Resultado de `POST /api/auth/password/change`.
#[derive(Debug, Clone)]
pub struct PasswordChangeOutcome {
    /// Quantidade de outras sessões revogadas no workspace.
    pub sessions_revoked: usize,
    /// Sessão nova que substitui a que fez a troca.
    pub session: RotatedSession,
}

/// Entrada de `POST /api/auth/password/forgot`.
#[derive(Debug, Clone)]
pub struct PasswordForgotDtoInput {
    /// Usuário ou e-mail informado.
    pub identifier: String,
}

/// Entrada de `POST /api/auth/password/reset`. `Debug` redige token e senha.
#[derive(Clone)]
pub struct PasswordResetDtoInput {
    /// Token HMAC recebido fora-de-banda.
    pub token: SecretString,
    /// Nova senha desejada.
    pub new_password: SecretString,
}

impl fmt::Debug for PasswordResetDtoInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordResetDtoInput")
            .field("token", &"<redigido>")
            .field("new_password", &"<redigido>")
            .finish()
    }
}

/// Visão pública administrativa de uma conta (jamais hashes/segredos).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUserDto {
    /// Identificador da conta.
    pub id: String,
    /// Nome de usuário.
    pub username: String,
    /// Nome completo.
    pub display_name: String,
    /// E-mail cadastrado.
    pub email: String,
    /// Papel legado (`master_admin`, `admin`, `collaborator`, etc.).
    pub role: String,
    /// Papel de escritório (`office_principal`, `office_manager`, ...).
    pub office_role_id: String,
    /// Status (`active`, `suspended`, `inactive`, `pending_approval`).
    pub status: String,
    /// MFA ativo?
    pub mfa_enabled: bool,
    /// Conta titular?
    pub is_principal: bool,
    /// Instante de criação ISO 8601 (ou vazio se legado).
    pub created_at: String,
}

/// Visão pública de um convite (jamais token ou hash).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminInviteDto {
    /// Identificador do convite.
    pub id: String,
    /// E-mail convidado.
    pub email: String,
    /// Papel legado do convite.
    pub role: String,
    /// Papel de escritório do convite.
    pub office_role_id: String,
    /// Status (`pending`, `accepted`, `revoked`).
    pub status: String,
    /// Expiração em ms Unix.
    pub expires_at: u64,
    /// Criação em ms Unix.
    pub created_at: u64,
}

/// Entrada de `POST /api/admin/invites`.
#[derive(Debug, Clone)]
pub struct CreateInviteDtoInput {
    /// E-mail convidado.
    pub email: String,
    /// Papel legado ou de escritório.
    pub role: String,
    /// Papel de escritório explícito opcional.
    pub office_role_id: Option<String>,
    /// Tipo de membro opcional (`lawyer` ou `staff`).
    pub member_kind: Option<String>,
    /// Concessões individuais de permissão.
    pub permission_overrides: Vec<String>,
    /// Exigir aprovação após aceite?
    pub requires_approval: bool,
    /// TTL em milissegundos opcional (padrão: 7 dias).
    pub ttl_ms: Option<u64>,
}

/// Resultado de `POST /api/admin/invites` (token exibido uma única vez).
#[derive(Clone)]
pub struct CreatedInviteDto {
    /// Metadados públicos do convite criado.
    pub invite: AdminInviteDto,
    /// Token de aceite (exibido uma única vez).
    pub invite_token: SecretString,
}

impl fmt::Debug for CreatedInviteDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedInviteDto")
            .field("invite", &self.invite)
            .field("invite_token", &"<redigido>")
            .finish()
    }
}

/// Entrada de `POST /api/auth/invite/accept`. `Debug` redige token e senha.
#[derive(Clone)]
pub struct AcceptInviteDtoInput {
    /// Token de convite recebido fora-de-banda.
    pub invite_token: SecretString,
    /// Nome de usuário escolhido.
    pub username: String,
    /// Nome completo.
    pub display_name: String,
    /// Senha inicial.
    pub password: SecretString,
    /// E-mail opcional (quando presente, precisa coincidir com o convite).
    pub email: Option<String>,
}

impl fmt::Debug for AcceptInviteDtoInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptInviteDtoInput")
            .field("invite_token", &"<redigido>")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("password", &"<redigido>")
            .field("email", &self.email)
            .finish()
    }
}

/// Conta recém-criada em `POST /api/auth/invite/accept`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptedInviteUserDto {
    /// Identificador da nova conta.
    pub id: String,
    /// Nome de usuário normalizado.
    pub username: String,
    /// Nome completo.
    pub display_name: String,
    /// E-mail normalizado.
    pub email: String,
    /// Papel legado.
    pub role: String,
    /// Papel de escritório.
    pub office_role_id: String,
    /// Status inicial (`active` ou `pending_approval`).
    pub status: String,
}

/// Entrada de `POST /api/admin/users/{id}/role`.
#[derive(Debug, Clone)]
pub struct ChangeUserRoleDtoInput {
    /// Papel legado ou de escritório.
    pub role: String,
    /// Papel de escritório explícito opcional.
    pub office_role_id: Option<String>,
    /// Tipo de membro opcional.
    pub member_kind: Option<String>,
    /// Concessões individuais (quando ausente, mantém as atuais).
    pub permission_overrides: Option<Vec<String>>,
}

/// Resultado de `POST /api/admin/ownership/transfer`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipTransferDto {
    /// Antigo titular (agora `admin` / `office_manager`).
    pub previous_owner_id: String,
    /// Novo titular (agora `master_admin` / `office_principal`).
    pub new_owner_id: String,
}

/// Falha de autenticação. As mensagens públicas são decididas na camada HTTP.
#[derive(Debug, Error)]
pub enum AuthError {
    /// A instalação já tem responsável configurado.
    #[error("instalação já configurada")]
    AlreadyConfigured,
    /// Credencial recusada (mensagem genérica, sem distinguir usuário/senha).
    #[error("credenciais inválidas")]
    InvalidCredentials,
    /// Senha correta, mas a conta exige segundo fator (TOTP/recuperação).
    #[error("segundo fator obrigatório")]
    MfaRequired,
    /// Entrada inválida, com mensagem em português segura para o cliente.
    #[error("{0}")]
    Validation(String),
    /// Requisição não autenticada/rejeitada (ex.: setup expirado, TOTP inválido).
    #[error("{0}")]
    Unauthorized(String),
    /// Requisição não autenticada/rejeitada com código estável.
    #[error("{message}")]
    UnauthorizedWithCode {
        /// Mensagem pública em português.
        message: String,
        /// Código de contrato estável.
        code: &'static str,
    },
    /// Requisição autenticada sem permissão (conta suspensa/pendente).
    #[error("{0}")]
    Forbidden(String),
    /// Ação sensível exige prova de step-up válida para o escopo.
    #[error("step-up obrigatório")]
    StepUpRequired,
    /// Conteúdo incompatível com o workspace da sessão.
    #[error("workspace divergente")]
    WorkspaceMismatch,
    /// Recurso de conta/convite não encontrado (HTTP 404).
    #[error("{message}")]
    NotFound {
        /// Mensagem pública em português.
        message: String,
        /// Código de contrato opcional.
        code: Option<&'static str>,
    },
    /// Conflito de estado, RBAC ou proteção de titularidade (HTTP 409).
    #[error("{message}")]
    Conflict {
        /// Mensagem pública em português.
        message: String,
        /// Código de contrato opcional (`ROLE_ESCALATION`, etc.).
        code: Option<&'static str>,
    },
    /// Excesso de tentativas; `Retry-After` é derivado de `retry_after_secs`.
    #[error("{message}")]
    Throttled {
        /// Mensagem pública em português.
        message: String,
        /// Segundos até liberar; opcional quando o bloqueio é só de tentativas.
        retry_after_secs: Option<u64>,
    },
    /// Operação não suportada por este provedor de autenticação (HTTP 501).
    #[error("{0}")]
    NotImplemented(String),
    /// Falha interna (disco etc.); o cliente recebe erro genérico.
    #[error("falha interna de autenticação")]
    Internal,
}

impl AuthError {
    /// `404` único para dispositivo inexistente ou de outra conta (anti-IDOR).
    pub fn trusted_device_not_found() -> Self {
        Self::NotFound {
            message: "Dispositivo confiável não encontrado.".to_string(),
            code: Some("TRUSTED_DEVICE_NOT_FOUND"),
        }
    }
}

/// Porta de autenticação e sessão.
///
/// Toda mutação autenticada deve passar por [`AuthService::validate_csrf`] —
/// CSRF é obrigatório, nunca condicional à presença do cabeçalho. Os métodos
/// `*_with_context`/`setup_begin`/`setup_verify` têm implementações padrão que
/// delegam ao contrato antigo, preservando o adaptador de referência dos testes
/// de contrato; a implementação real sobrescreve todos com `atrium-security`.
pub trait AuthService: Send + Sync {
    /// Estado público para a requisição, dado o token de sessão apresentado.
    fn status(&self, session_token: Option<&str>) -> AuthStatus;

    /// Cria o primeiro responsável e abre sessão (referência de um passo).
    fn setup(&self, input: SetupInput) -> Result<LoginOutcome, AuthError>;

    /// Autentica usuário/senha e abre sessão nova.
    fn login(&self, username: &str, password: &str) -> Result<LoginOutcome, AuthError>;

    /// Resolve o token de sessão em [`SessionInfo`], respeitando a expiração.
    fn resolve(&self, session_token: &str) -> Option<SessionInfo>;

    /// Revoga a sessão do token (logout).
    fn logout(&self, session_token: &str);

    /// Compara, em tempo constante, o token CSRF apresentado com o da sessão.
    fn validate_csrf(&self, session: &SessionInfo, supplied: Option<&str>) -> bool {
        match supplied {
            Some(token) if !token.is_empty() => {
                atrium_security::constant_time_eq_str(token, &session.csrf_token)
            }
            _ => false,
        }
    }

    /// Estado público com contexto completo (cookies/UA/endereço).
    fn status_with_context(&self, session_token: Option<&str>, ctx: &AuthContext) -> AuthStatus {
        if let Some(token) = session_token {
            let candidate = self.status(Some(token));
            if candidate.authenticated {
                return candidate;
            }
        }
        for token in &ctx.session_tokens {
            let candidate = self.status(Some(token));
            if candidate.authenticated {
                return candidate;
            }
        }
        self.status(None)
    }

    /// Primeira etapa do setup (referência devolve sessão; real devolve desafio).
    fn setup_begin(
        &self,
        input: SetupInput,
        _ctx: &AuthContext,
    ) -> Result<SetupBeginOutcome, AuthError> {
        self.setup(input).map(SetupBeginOutcome::Session)
    }

    /// Segunda etapa do setup em dois passos (TOTP/recovery codes).
    fn setup_verify(
        &self,
        _input: SetupVerifyInput,
        _ctx: &AuthContext,
    ) -> Result<LoginOutcome, AuthError> {
        Err(AuthError::Validation(
            "A verificação em duas etapas não está disponível neste serviço.".to_string(),
        ))
    }

    /// Login com contexto (TOTP/recuperação/trusted device/throttle).
    fn login_with_context(
        &self,
        input: LoginInput,
        _ctx: &AuthContext,
    ) -> Result<LoginOutcome, AuthError> {
        self.login(&input.username, &input.password)
    }

    /// Resolve a sessão pelos cookies de sessão. O dispositivo confiável não
    /// autentica: apenas dispensa o segundo fator em `login_with_context`.
    fn resolve_with_context(&self, ctx: &AuthContext) -> Option<(String, SessionInfo)> {
        for token in &ctx.session_tokens {
            if let Some(info) = self.resolve(token) {
                return Some((token.clone(), info));
            }
        }
        None
    }

    /// Logout considerando contexto (revoga sessão e dispositivo confiável).
    fn logout_with_context(&self, session_token: &str, _ctx: &AuthContext) {
        self.logout(session_token);
    }

    /// Variante fallível do logout: a implementação real propaga falhas de
    /// persistência (`security.json`) antes de revogar sessão/dispositivo.
    fn try_logout_with_context(
        &self,
        session_token: &str,
        ctx: &AuthContext,
    ) -> Result<(), AuthError> {
        self.logout_with_context(session_token, ctx);
        Ok(())
    }

    /// Revoga o dispositivo confiável apresentado no contexto; `false` se ausente.
    fn revoke_trusted_device(&self, _ctx: &AuthContext) -> bool {
        false
    }

    /// Variante fallível da revogação do dispositivo confiável; propaga erro
    /// de persistência em `security.json` sem alegar sucesso.
    fn try_revoke_trusted_device(&self, ctx: &AuthContext) -> Result<bool, AuthError> {
        Ok(self.revoke_trusted_device(ctx))
    }

    /// Dispositivos confiáveis vigentes da conta `(workspace_id, user_id)`, do
    /// mais novo para o mais antigo. O token atual só marca `is_current`.
    fn list_trusted_devices_for_user(
        &self,
        _workspace_id: &str,
        _user_id: &str,
        _current_trusted_token: Option<&str>,
    ) -> Result<Vec<TrustedDeviceDto>, AuthError> {
        Ok(Vec::new())
    }

    /// Revoga um dispositivo da conta `(workspace_id, user_id)`; `true` quando era
    /// o do token atual. ID inexistente ou de outra conta dá o mesmo `NotFound`.
    fn revoke_trusted_device_by_id(
        &self,
        _workspace_id: &str,
        _user_id: &str,
        _device_id: &str,
        _current_trusted_token: Option<&str>,
    ) -> Result<bool, AuthError> {
        Err(AuthError::trusted_device_not_found())
    }

    /// Revoga todos os dispositivos da conta `(workspace_id, user_id)` e devolve
    /// quantos vigentes saíram.
    fn revoke_all_trusted_devices_for_user(
        &self,
        _workspace_id: &str,
        _user_id: &str,
    ) -> Result<usize, AuthError> {
        Ok(0)
    }

    /// RBAC básico: consulta se a sessão possui a permissão.
    fn has_permission(&self, session: &SessionInfo, permission: &str) -> bool {
        session.permissions.iter().any(|item| item == permission)
    }

    /// Inicia a ativação de MFA para a conta da sessão autenticada.
    fn mfa_enroll(
        &self,
        _session_token: &str,
        _ctx: &AuthContext,
    ) -> Result<MfaEnrollChallengeDto, AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de MFA indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Confirma a ativação ou rotação pendente de MFA.
    fn mfa_verify(
        &self,
        _session_token: &str,
        _input: MfaVerifyInput,
        _ctx: &AuthContext,
    ) -> Result<MfaVerifyOutcome, AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de MFA indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Desativa MFA após verificar senha atual e segundo fator; revoga todas as
    /// sessões do usuário no workspace e devolve a sessão substituta.
    fn mfa_disable(
        &self,
        _session_token: &str,
        _input: MfaDisableInput,
        _ctx: &AuthContext,
    ) -> Result<RotatedSession, AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de MFA indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Rotaciona códigos de recuperação ou segredo TOTP (exige step-up `account:mfa`).
    fn mfa_rotate(
        &self,
        _session_token: &str,
        _step_up_token: &str,
        _input: MfaRotateInput,
        _ctx: &AuthContext,
    ) -> Result<MfaRotateOutcome, AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de MFA indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Emite prova de step-up de uso único vinculada à sessão e ao escopo.
    fn issue_step_up(
        &self,
        _session_token: &str,
        _input: StepUpIssueInput,
        _ctx: &AuthContext,
    ) -> Result<StepUpIssuedDto, AuthError> {
        Err(AuthError::NotImplemented(
            "Step-up indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Verifica e consome atomicamente (uso único) uma prova de step-up para
    /// o escopo indicado (`backup:restore`, etc.). Falha fechada por padrão.
    fn consume_step_up(
        &self,
        _session_token: &str,
        _step_up_token: &str,
        _scope: &str,
        _ctx: &AuthContext,
    ) -> Result<(), AuthError> {
        Err(AuthError::StepUpRequired)
    }

    /// Troca a senha da conta autenticada, revoga todas as sessões dela no
    /// workspace e devolve a sessão substituta.
    fn change_password(
        &self,
        _session_token: &str,
        _input: PasswordChangeDtoInput,
        _ctx: &AuthContext,
    ) -> Result<PasswordChangeOutcome, AuthError> {
        Err(AuthError::NotImplemented(
            "Troca de senha indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Solicita redefinição de senha com resposta estritamente uniforme.
    fn forgot_password(
        &self,
        _input: PasswordForgotDtoInput,
        _ctx: &AuthContext,
    ) -> Result<String, AuthError> {
        Err(AuthError::NotImplemented(
            "Redefinição de senha indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Conclui redefinição de senha com token HMAC de uso único.
    fn reset_password(
        &self,
        _input: PasswordResetDtoInput,
        _ctx: &AuthContext,
    ) -> Result<(), AuthError> {
        Err(AuthError::NotImplemented(
            "Redefinição de senha indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Lista usuários do workspace (sem segredos/hashes).
    fn list_users(
        &self,
        _session_token: &str,
        _ctx: &AuthContext,
    ) -> Result<Vec<AdminUserDto>, AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de usuários indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Lista convites do workspace (sem tokens/hashes).
    fn list_invites(
        &self,
        _session_token: &str,
        _ctx: &AuthContext,
    ) -> Result<Vec<AdminInviteDto>, AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de convites indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Cria um convite de uso único (token retornado uma única vez).
    fn create_invite(
        &self,
        _session_token: &str,
        _input: CreateInviteDtoInput,
        _ctx: &AuthContext,
    ) -> Result<CreatedInviteDto, AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de convites indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Revoga um convite pendente.
    fn revoke_invite(
        &self,
        _session_token: &str,
        _invite_id: &str,
        _ctx: &AuthContext,
    ) -> Result<(), AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de convites indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Aceita um convite público e cria a nova conta.
    fn accept_invite(
        &self,
        _input: AcceptInviteDtoInput,
        _ctx: &AuthContext,
    ) -> Result<AcceptedInviteUserDto, AuthError> {
        Err(AuthError::NotImplemented(
            "Aceite de convite indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Altera o status (`active`, `suspended`, `inactive`) de uma conta.
    fn change_user_status(
        &self,
        _session_token: &str,
        _target_user_id: &str,
        _status: &str,
        _ctx: &AuthContext,
    ) -> Result<AdminUserDto, AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de usuários indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Altera papel/permissões de uma conta respeitando RBAC e titularidade.
    fn change_user_role(
        &self,
        _session_token: &str,
        _target_user_id: &str,
        _input: ChangeUserRoleDtoInput,
        _ctx: &AuthContext,
    ) -> Result<AdminUserDto, AuthError> {
        Err(AuthError::NotImplemented(
            "Gestão de usuários indisponível neste provedor de autenticação.".to_string(),
        ))
    }

    /// Transfere titularidade do escritório (exige titular + step-up `office:ownership`).
    fn transfer_ownership(
        &self,
        _session_token: &str,
        _step_up_token: &str,
        _target_user_id: &str,
        _ctx: &AuthContext,
    ) -> Result<OwnershipTransferDto, AuthError> {
        Err(AuthError::NotImplemented(
            "Transferência de titularidade indisponível neste provedor de autenticação."
                .to_string(),
        ))
    }
}

/// Fonte de relógio substituível (testes determinísticos, integração futura).
pub trait Clock: Send + Sync {
    /// Segundos desde a época Unix.
    fn now_unix(&self) -> i64;

    /// Milissegundos desde a época Unix (usado por sessão/TOTP/throttle).
    fn now_unix_ms(&self) -> u64 {
        self.now_unix().max(0) as u64 * 1000
    }
}

/// Relógio do sistema operacional.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        crate::timefmt::now_unix()
    }

    fn now_unix_ms(&self) -> u64 {
        atrium_security::now_unix_ms()
    }
}

/// Comparação em tempo constante sobre hashes SHA-256 dos dois valores.
/// Não vaza comprimento nem conteúdo por temporização mensurável.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let mut hasher_a = Sha256::new();
    hasher_a.update(a);
    let hash_a = hasher_a.finalize();
    let mut hasher_b = Sha256::new();
    hasher_b.update(b);
    let hash_b = hasher_b.finalize();
    let mut diff = 0u8;
    for i in 0..hash_a.len() {
        diff |= hash_a[i] ^ hash_b[i];
    }
    diff == 0
}
