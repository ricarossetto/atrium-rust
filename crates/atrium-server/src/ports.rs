//! Portas (contratos de integração) do servidor HTTP.
//!
//! O servidor não depende diretamente dos crates irmãos ainda não implementados
//! (`atrium-core`, `atrium-security`, `atrium-storage`). Em vez disso, declara
//! aqui as fronteiras que esses crates preencherão na integração:
//!
//! - [`StateRepository`]: persistência revisionada do estado. Futuro
//!   `atrium-storage` (envelope cifrado AES-256-GCM, migrações 1→12, backup).
//! - [`AuthService`]: autenticação, sessão e CSRF. Futuro `atrium-security`
//!   (scrypt, TOTP RFC 6238, RBAC fino, throttle persistido).
//! - [`StateValidator`]: validação/sanitização de domínio. Futuro `atrium-core`
//!   (`AppState`, schema 12, chaves perigosas).
//! - [`Clock`]: fonte de tempo substituível em testes.
//!
//! As implementações de referência em [`crate::reference`] servem apenas para
//! testes locais e desenvolvimento isolado: arquivo JSON simples e **sem
//! cifragem** para o estado (nunca usar com dados reais) e hash iterado com sal
//! para senhas. Não substituem storage/security oficiais.

use serde_json::Value;
use thiserror::Error;

/// Versão corrente do schema de estado, a mesma do Senda.
pub const SCHEMA_VERSION: u32 = 12;

/// Nome do arquivo de estado-de-referência dentro do diretório de dados.
/// É também o arquivo que `atrium state inspect` lê (somente metadados).
pub const STATE_FILE_NAME: &str = "state.reference.json";

/// Nome do arquivo de autenticação-de-referência dentro do diretório de dados.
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

/// Falha do repositório de estado. O detalhe interno nunca chega ao cliente.
#[derive(Debug, Error)]
pub enum StateRepositoryError {
    /// Revisão esperada divergente da revisão oficial.
    #[error("conflito de revisão")]
    Conflict {
        /// Revisão oficial vigente, para o cliente recarregar com segurança.
        current_revision: Option<String>,
    },
    /// Arquivo de estado presente, porém ilegível/corrompido.
    #[error("estado corrompido")]
    Corrupt,
    /// Falha de entrada/saída (disco, permissão).
    #[error("falha de entrada/saída")]
    Io,
}

/// Porta de persistência do estado revisionado.
///
/// Invariante exigido de qualquer implementação (inclusive a futura de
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

/// Porta de validação de domínio. O padrão de referência apenas recusa schema
/// futuro; a validação completa (coleções, chaves perigosas, defaults) virá de
/// `atrium-core` na integração.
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
    /// O serviço de referência não exige segundo fator; o futuro
    /// `atrium-security` preencherá `true` quando aplicável.
    #[serde(rename = "mfaRequired")]
    pub mfa_required: bool,
    /// Dispositivo confiável: não implementado na referência.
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
    /// Entrada inválida, com mensagem em português segura para o cliente.
    #[error("{0}")]
    Validation(String),
    /// Falha interna (disco etc.); o cliente recebe erro genérico.
    #[error("falha interna de autenticação")]
    Internal,
}

/// Porta de autenticação e sessão.
///
/// Toda mutação autenticada deve passar por [`AuthService::validate_csrf`] —
/// CSRF é obrigatório, nunca condicional à presença do cabeçalho (invariante do
/// Senda, §32). A implementação futura (`atrium-security`) preserva este contrato.
pub trait AuthService: Send + Sync {
    /// Estado público para a requisição, dado o token de sessão apresentado.
    fn status(&self, session_token: Option<&str>) -> AuthStatus;

    /// Cria o primeiro responsável e abre sessão. Recusado com
    /// [`AuthError::AlreadyConfigured`] se a instalação já estiver configurada.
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
            Some(token) => constant_time_eq(token.as_bytes(), session.csrf_token.as_bytes()),
            None => false,
        }
    }
}

/// Fonte de relógio substituível (testes determinísticos, integração futura).
pub trait Clock: Send + Sync {
    /// Segundos desde a época Unix.
    fn now_unix(&self) -> i64;
}

/// Relógio do sistema operacional.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        crate::timefmt::now_unix()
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
