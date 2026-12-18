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

use serde_json::Value;
use thiserror::Error;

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
#[derive(Debug, Clone, PartialEq)]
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

/// Entrada da verificação do setup em duas etapas (`POST /api/auth/setup/verify`).
#[derive(Debug, Clone, PartialEq)]
pub struct SetupVerifyInput {
    /// Token assinado devolvido pela primeira etapa.
    pub setup_token: String,
    /// Código TOTP do autenticador (obrigatório salvo `skip_mfa`).
    pub code: Option<String>,
    /// Conclui sem ativar MFA (compatível com `skipMfa` do Senda).
    pub skip_mfa: bool,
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

/// Entrada de login com segundo fator/trusted device.
#[derive(Debug, Clone, PartialEq)]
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
    /// Requisição autenticada sem permissão (conta suspensa/pendente).
    #[error("{0}")]
    Forbidden(String),
    /// Excesso de tentativas; `Retry-After` é derivado de `retry_after_secs`.
    #[error("{message}")]
    Throttled {
        /// Mensagem pública em português.
        message: String,
        /// Segundos até liberar; opcional quando o bloqueio é só de tentativas.
        retry_after_secs: Option<u64>,
    },
    /// Falha interna (disco etc.); o cliente recebe erro genérico.
    #[error("falha interna de autenticação")]
    Internal,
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

    /// Resolve a sessão considerando cookies de sessão e dispositivo confiável.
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

    /// RBAC básico: consulta se a sessão possui a permissão.
    fn has_permission(&self, session: &SessionInfo, permission: &str) -> bool {
        session.permissions.iter().any(|item| item == permission)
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
