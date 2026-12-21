//! Gestão de contas do escritório: troca e redefinição de senha, convites,
//! aprovação/suspensão/reativação, alteração de papel com hierarquia RBAC e
//! transferência de titularidade protegida por step-up.
//!
//! Todas as primitivas são puras (relógio `now_ms` injetado), fail-closed e
//! reaproveitam `password`, `rbac`, `session`, `step_up`, `tokens` e `mfa`
//! sem duplicar criptografia. Nenhum segredo, hash, salt, nonce ou token em
//! claro aparece em `Debug`, `Display` ou `Serialize`.

use crate::domain_token::{
    compute_expires_at, ensure_hmac_secret, is_exact_base64url_len, is_valid_timestamp_pair,
    normalize_display_name, normalize_email, normalize_username_strict, sign_domain_token,
    validate_identifier, validate_now_ms, validate_workspace_id, verify_domain_token, REDACTED,
};
use crate::encoding::base64_decode;
use crate::error::{Result, SecurityError};
use crate::judicial_credentials::SecretString;
use crate::mfa::MfaConfig;
use crate::password::{
    generate_salt_base64, hash_password, validate_password_strength, verify_password, ScryptParams,
};
use crate::rbac::{
    assert_no_exclusive_principal_permission, assert_principal_mutation_allowed,
    is_office_principal_member, RoleCatalog, PRINCIPAL_PROTECTION_MESSAGE,
};
use crate::session::{SessionStore, TrustedDevice};
use crate::step_up::{consume_step_up_proof, StepUpContext, StepUpReplayCache, StepUpScope};
use crate::tokens::{
    constant_time_eq_str, random_token_base64url, sha256_base64url, CSRF_TOKEN_BYTES, SALT_BYTES,
    SESSION_TOKEN_BYTES, TRUSTED_DEVICE_ID_BYTES,
};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// TTL padrão do token de redefinição de senha (20 minutos).
pub const PASSWORD_RESET_DEFAULT_TTL_MS: u64 = 20 * 60 * 1000;
/// TTL máximo permitido para token de redefinição de senha (30 minutos).
pub const PASSWORD_RESET_MAX_TTL_MS: u64 = 30 * 60 * 1000;
/// Limite de bytes do token de reset verificado antes de decodificar.
pub const MAX_PASSWORD_RESET_TOKEN_BYTES: usize = 2048;
/// Prefixo de domínio HMAC dos tokens de redefinição de senha.
pub const PASSWORD_RESET_TOKEN_DOMAIN: &str = "atrium-pwd-reset-v1";

/// TTL padrão do convite de membro (7 dias).
pub const INVITE_DEFAULT_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// TTL máximo permitido para convite de membro (30 dias).
pub const INVITE_MAX_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Limite de bytes do token de convite verificado antes de decodificar.
pub const MAX_INVITE_TOKEN_BYTES: usize = 2048;
/// Prefixo de domínio HMAC dos tokens de convite.
pub const INVITE_TOKEN_DOMAIN: &str = "atrium-invite-v1";

/// Teto de contas por workspace.
pub const MAX_ACCOUNTS_PER_WORKSPACE: usize = 512;
/// Teto de convites pendentes ativos simultâneos por workspace.
pub const MAX_ACTIVE_INVITES: usize = 100;
/// Teto total de convites retidos por workspace (ativos + histórico recente).
pub const MAX_TOTAL_INVITES: usize = 512;
/// Teto de solicitações de redefinição de senha pendentes por workspace.
pub const MAX_PENDING_PASSWORD_RESETS: usize = 256;

/// Mensagem pública uniforme devolvida no pedido de redefinição de senha
/// (idêntica para conta ativa, inexistente, pendente, suspensa ou desativada).
pub const PASSWORD_RESET_UNIFORM_MESSAGE: &str =
    "Se o e-mail corresponder a uma conta ativa, enviaremos as instruções de redefinição.";

/// Estado de ciclo de vida de uma conta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    /// Aguardando aprovação de um gestor autorizado.
    PendingApproval,
    /// Conta ativa, apta a autenticar.
    Active,
    /// Conta suspensa (sessões e dispositivos confiáveis revogados).
    Suspended,
    /// Conta desativada permanentemente/administrativamente.
    Disabled,
}

impl AccountStatus {
    /// Representação textual estável do estado.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for AccountStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Estado de um convite de membro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteStatus {
    /// Aguardando aceite dentro do TTL.
    Pending,
    /// Já consumido (uso único).
    Accepted,
    /// Revogado por gestor autorizado.
    Revoked,
}

impl fmt::Display for InviteStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => formatter.write_str("pending"),
            Self::Accepted => formatter.write_str("accepted"),
            Self::Revoked => formatter.write_str("revoked"),
        }
    }
}

/// Visão pública (sem segredos) de uma conta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicAccount {
    /// Identificador da conta.
    pub id: String,
    /// Nome de usuário normalizado.
    pub username: String,
    /// Nome de exibição.
    pub display_name: String,
    /// E-mail normalizado.
    pub email: String,
    /// Workspace dono da conta.
    pub workspace_id: String,
    /// Papel legado (`master_admin`, `admin`, `collaborator`).
    pub role: String,
    /// Papel de escritório (`office_principal`, `office_manager`, ...).
    pub office_role_id: String,
    /// Tipo de membro (`lawyer` ou `staff`).
    pub member_kind: String,
    /// Verdadeiro para o titular do escritório.
    pub is_principal: bool,
    /// Concessões individuais de permissão.
    pub permission_overrides: Vec<String>,
    /// Equipes da conta.
    pub team_ids: Vec<String>,
    /// Estado da conta.
    pub status: AccountStatus,
    /// MFA ativo?
    pub mfa_enabled: bool,
    /// Quantidade de códigos de recuperação ainda disponíveis.
    pub recovery_codes_remaining: usize,
    /// Criação (ms Unix).
    pub created_at_ms: u64,
    /// Última atualização (ms Unix).
    pub updated_at_ms: u64,
}

/// Conta persistida do escritório.
///
/// `salt`, `password_hash` e os materiais de MFA são mantidos em memória com
/// zeroização no drop e nunca aparecem em `Debug`, `Display` ou `Serialize`
/// (que emite apenas a visão pública segura).
#[derive(Clone)]
pub struct AccountRecord {
    id: String,
    username: String,
    display_name: String,
    email: String,
    workspace_id: String,
    role: String,
    office_role_id: String,
    member_kind: String,
    is_principal: bool,
    permission_overrides: Vec<String>,
    team_ids: Vec<String>,
    status: AccountStatus,
    salt: Zeroizing<String>,
    password_hash: Zeroizing<String>,
    mfa: MfaConfig,
    created_at_ms: u64,
    updated_at_ms: u64,
}

/// Parâmetros para criar uma nova conta já com senha scrypt validada.
pub struct NewAccountInput<'a> {
    /// Identificador estável da conta.
    pub id: &'a str,
    /// Nome de usuário (3–32 chars).
    pub username: &'a str,
    /// Nome completo (3–100 chars).
    pub display_name: &'a str,
    /// E-mail válido.
    pub email: &'a str,
    /// Workspace dono.
    pub workspace_id: &'a str,
    /// Papel legado (`master_admin`, `admin`, `collaborator`).
    pub role: &'a str,
    /// Papel de escritório.
    pub office_role_id: &'a str,
    /// Tipo de membro opcional (resolvido por `RoleCatalog` quando ausente).
    pub member_kind: Option<&'a str>,
    /// Verdadeiro apenas para o titular do escritório.
    pub is_principal: bool,
    /// Concessões individuais de permissão.
    pub permission_overrides: &'a [String],
    /// Equipes.
    pub team_ids: &'a [String],
    /// Estado inicial.
    pub status: AccountStatus,
    /// Senha inicial em claro (apenas validada e convertida em hash scrypt).
    pub password: &'a str,
}

impl fmt::Debug for NewAccountInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewAccountInput")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("email", &self.email)
            .field("workspace_id", &self.workspace_id)
            .field("role", &self.role)
            .field("office_role_id", &self.office_role_id)
            .field("member_kind", &self.member_kind)
            .field("is_principal", &self.is_principal)
            .field("status", &self.status)
            .field("password", &REDACTED)
            .finish()
    }
}

/// Parâmetros para reconstruir uma conta a partir de `security.json`.
pub struct PersistedAccountInput {
    /// Identificador da conta.
    pub id: String,
    /// Nome de usuário.
    pub username: String,
    /// Nome completo.
    pub display_name: String,
    /// E-mail.
    pub email: String,
    /// Workspace dono.
    pub workspace_id: String,
    /// Papel legado.
    pub role: String,
    /// Papel de escritório.
    pub office_role_id: String,
    /// Tipo de membro (`lawyer` ou `staff`).
    pub member_kind: String,
    /// Titularidade.
    pub is_principal: bool,
    /// Concessões individuais.
    pub permission_overrides: Vec<String>,
    /// Equipes.
    pub team_ids: Vec<String>,
    /// Estado da conta.
    pub status: AccountStatus,
    /// Salt base64 de 16 bytes.
    pub salt_base64: String,
    /// Hash scrypt base64.
    pub password_hash_base64: String,
    /// Estado de MFA da conta.
    pub mfa: MfaConfig,
    /// Criação (ms Unix).
    pub created_at_ms: u64,
    /// Atualização (ms Unix).
    pub updated_at_ms: u64,
}

impl fmt::Debug for PersistedAccountInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PersistedAccountInput")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("workspace_id", &self.workspace_id)
            .field("role", &self.role)
            .field("office_role_id", &self.office_role_id)
            .field("status", &self.status)
            .field("salt_base64", &REDACTED)
            .field("password_hash_base64", &REDACTED)
            .field("mfa", &self.mfa)
            .finish()
    }
}

fn validate_member_kind(raw: &str) -> Result<String> {
    match raw {
        "lawyer" | "staff" => Ok(raw.to_owned()),
        _ => Err(SecurityError::InvalidInput(
            "Tipo de membro inválido.".into(),
        )),
    }
}

fn normalize_non_principal_legacy_role(role: &str) -> Result<String> {
    match role {
        "admin" | "collaborator" => Ok(role.to_owned()),
        "master_admin" => Err(SecurityError::PrincipalTransferRequired),
        _ => Err(SecurityError::InvalidInput("Papel legado inválido.".into())),
    }
}

fn validate_account_legacy_role(role: &str) -> Result<String> {
    match role {
        "master_admin" | "admin" | "collaborator" => Ok(role.to_owned()),
        _ => Err(SecurityError::InvalidInput("Papel legado inválido.".into())),
    }
}

fn dedup_valid_overrides(overrides: &[String]) -> Result<Vec<String>> {
    let mut cleaned = Vec::with_capacity(overrides.len());
    for permission in overrides {
        if !crate::rbac::is_office_permission(permission) {
            return Err(SecurityError::RoleEscalation);
        }
        if !cleaned.contains(permission) {
            cleaned.push(permission.clone());
        }
    }
    Ok(cleaned)
}

impl AccountRecord {
    /// Cria uma nova conta validando força de senha, e-mail, usuário,
    /// workspace e compatibilidade de papel/tipo de membro.
    pub fn new_with_password(
        role_catalog: &RoleCatalog,
        input: NewAccountInput<'_>,
        now_ms: u64,
    ) -> Result<Self> {
        validate_now_ms(now_ms)?;
        let id = validate_identifier(input.id, "Identificador de usuário")?;
        let username = normalize_username_strict(input.username)?;
        let display_name = normalize_display_name(input.display_name)?;
        let email = normalize_email(input.email)?;
        let workspace_id = validate_workspace_id(input.workspace_id)?;
        let role = validate_account_legacy_role(input.role)?;
        validate_password_strength(input.password)?;

        if let Some(kind) = input.member_kind {
            validate_member_kind(kind)?;
        }
        let member_kind = role_catalog
            .default_member_kind(input.member_kind, input.office_role_id, "", &workspace_id)
            .to_owned();
        role_catalog.assert_member_kind_matches_role(
            input.office_role_id,
            &member_kind,
            &workspace_id,
        )?;
        let permission_overrides = dedup_valid_overrides(input.permission_overrides)?;
        let is_principal_role = input.office_role_id == "office_principal";
        if !input.is_principal && (role == "master_admin" || is_principal_role) {
            return Err(SecurityError::PrincipalTransferRequired);
        }
        if !is_principal_role {
            assert_no_exclusive_principal_permission(&permission_overrides)?;
        }
        if input.is_principal && (role != "master_admin" || !is_principal_role) {
            return Err(SecurityError::InvalidInput(
                "Conta titular deve usar papel master_admin/office_principal.".into(),
            ));
        }

        let salt = Zeroizing::new(generate_salt_base64());
        let password_hash = Zeroizing::new(hash_password(input.password, &salt)?);
        Ok(Self {
            id,
            username,
            display_name,
            email,
            workspace_id,
            role,
            office_role_id: input.office_role_id.to_owned(),
            member_kind,
            is_principal: input.is_principal,
            permission_overrides,
            team_ids: input.team_ids.to_vec(),
            status: input.status,
            salt,
            password_hash,
            mfa: MfaConfig::disabled(),
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        })
    }

    /// Reconstrói uma conta a partir de campos já persistidos em disco.
    pub fn from_persisted(input: PersistedAccountInput) -> Result<Self> {
        let mut salt = Zeroizing::new(input.salt_base64);
        let mut password_hash = Zeroizing::new(input.password_hash_base64);
        let id = validate_identifier(&input.id, "Identificador de usuário")?;
        let username = normalize_username_strict(&input.username)?;
        let display_name = normalize_display_name(&input.display_name)?;
        let email = normalize_email(&input.email)?;
        let workspace_id = validate_workspace_id(&input.workspace_id)?;
        let role = validate_account_legacy_role(&input.role)?;
        let office_role_id = validate_identifier(&input.office_role_id, "Papel do escritório")?;
        let member_kind = validate_member_kind(&input.member_kind)?;
        let permission_overrides = dedup_valid_overrides(&input.permission_overrides)?;
        let is_principal_role = office_role_id == "office_principal";
        if !is_principal_role {
            assert_no_exclusive_principal_permission(&permission_overrides)?;
        }
        let is_master = role == "master_admin";
        if input.is_principal != is_master || input.is_principal != is_principal_role {
            return Err(SecurityError::InvalidInput(
                "Estado de titularidade da conta inconsistente.".into(),
            ));
        }
        let salt_bytes = Zeroizing::new(
            base64_decode(&salt)
                .map_err(|_| SecurityError::InvalidInput("Salt persistido inválido.".into()))?,
        );
        let hash_bytes = Zeroizing::new(base64_decode(&password_hash).map_err(|_| {
            SecurityError::InvalidInput("Hash de senha persistido inválido.".into())
        })?);
        if salt_bytes.len() != SALT_BYTES
            || hash_bytes.len() != ScryptParams::SENDA_PASSWORD.key_len
        {
            return Err(SecurityError::InvalidInput(
                "Credenciais persistidas da conta têm tamanho inválido.".into(),
            ));
        }
        validate_now_ms(input.created_at_ms)?;
        validate_now_ms(input.updated_at_ms)?;
        if input.updated_at_ms < input.created_at_ms {
            return Err(SecurityError::InvalidInput(
                "Timestamps da conta persistida são inconsistentes.".into(),
            ));
        }
        Ok(Self {
            id,
            username,
            display_name,
            email,
            workspace_id,
            role,
            office_role_id,
            member_kind,
            is_principal: input.is_principal,
            permission_overrides,
            team_ids: input.team_ids,
            status: input.status,
            salt: Zeroizing::new(std::mem::take(&mut *salt)),
            password_hash: Zeroizing::new(std::mem::take(&mut *password_hash)),
            mfa: input.mfa,
            created_at_ms: input.created_at_ms,
            updated_at_ms: input.updated_at_ms,
        })
    }

    /// Identificador da conta.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Nome de usuário normalizado.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// E-mail normalizado.
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Workspace dono da conta.
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Papel legado atual.
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Papel de escritório atual.
    pub fn office_role_id(&self) -> &str {
        &self.office_role_id
    }

    /// Nome de exibição.
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// Tipo de membro (`lawyer` ou `staff`).
    pub fn member_kind(&self) -> &str {
        &self.member_kind
    }

    /// Flag explícita de titularidade persistida.
    pub fn is_principal(&self) -> bool {
        self.is_principal
    }

    /// Concessões individuais de permissão.
    pub fn permission_overrides(&self) -> &[String] {
        &self.permission_overrides
    }

    /// Equipes da conta.
    pub fn team_ids(&self) -> &[String] {
        &self.team_ids
    }

    /// Instante de criação (ms Unix).
    pub fn created_at_ms(&self) -> u64 {
        self.created_at_ms
    }

    /// Instante da última atualização (ms Unix).
    pub fn updated_at_ms(&self) -> u64 {
        self.updated_at_ms
    }

    /// Estado atual da conta.
    pub fn status(&self) -> AccountStatus {
        self.status
    }

    /// Salt base64 persistível (não aparece em `Debug`/`Display`/`Serialize`).
    pub fn salt_base64(&self) -> &str {
        &self.salt
    }

    /// Hash scrypt base64 persistível (não aparece em `Debug`/`Display`/`Serialize`).
    pub fn password_hash_base64(&self) -> &str {
        &self.password_hash
    }

    /// Estado de MFA da conta (leitura).
    pub fn mfa(&self) -> &MfaConfig {
        &self.mfa
    }

    /// Estado de MFA da conta (mutação).
    pub fn mfa_mut(&mut self) -> &mut MfaConfig {
        &mut self.mfa
    }

    /// Verdadeiro se a conta é o titular do escritório.
    pub fn is_principal_member(&self) -> bool {
        is_office_principal_member(self.is_principal, &self.role, Some(&self.office_role_id))
    }

    /// Verdadeiro se a conta carrega o papel legado `master_admin`.
    pub fn is_master_admin(&self) -> bool {
        self.role == "master_admin"
    }

    /// Verifica uma senha em claro contra o hash scrypt em tempo constante.
    pub fn verify_password(&self, candidate: &str) -> bool {
        verify_password(candidate, &self.salt, &self.password_hash)
    }

    /// Converte para a visão pública sem segredos.
    pub fn public_view(&self) -> PublicAccount {
        PublicAccount {
            id: self.id.clone(),
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            email: self.email.clone(),
            workspace_id: self.workspace_id.clone(),
            role: self.role.clone(),
            office_role_id: self.office_role_id.clone(),
            member_kind: self.member_kind.clone(),
            is_principal: self.is_principal,
            permission_overrides: self.permission_overrides.clone(),
            team_ids: self.team_ids.clone(),
            status: self.status,
            mfa_enabled: self.mfa.is_enabled(),
            recovery_codes_remaining: self.mfa.recovery_codes_remaining(),
            created_at_ms: self.created_at_ms,
            updated_at_ms: self.updated_at_ms,
        }
    }
}

impl fmt::Debug for AccountRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountRecord")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("workspace_id", &self.workspace_id)
            .field("role", &self.role)
            .field("office_role_id", &self.office_role_id)
            .field("is_principal", &self.is_principal)
            .field("status", &self.status)
            .field("salt", &REDACTED)
            .field("password_hash", &REDACTED)
            .field("mfa", &self.mfa)
            .finish()
    }
}

impl fmt::Display for AccountRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "AccountRecord(id={}, status={}, {REDACTED})",
            self.id, self.status
        )
    }
}

impl Serialize for AccountRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.public_view().serialize(serializer)
    }
}

/// Entrada da troca autenticada de senha. `Debug` redige senhas e token.
#[derive(Clone, Copy)]
pub struct PasswordChangeInput<'a> {
    /// Usuário autenticado.
    pub user_id: &'a str,
    /// Senha atual (conferida via scrypt em tempo constante).
    pub current_password: &'a str,
    /// Nova senha (validada pela política de força).
    pub new_password: &'a str,
    /// Token da sessão atual a preservar (todas as outras são revogadas).
    pub keep_session_token: Option<&'a str>,
}

impl fmt::Debug for PasswordChangeInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordChangeInput")
            .field("user_id", &self.user_id)
            .field("current_password", &REDACTED)
            .field("new_password", &REDACTED)
            .field(
                "keep_session_token",
                &self.keep_session_token.map(|_| REDACTED),
            )
            .finish()
    }
}

/// Resultado da troca autenticada de senha.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChangeResult {
    /// Usuário atualizado.
    pub user_id: String,
    /// Quantidade de outras sessões revogadas.
    pub revoked_sessions: usize,
    /// Quantidade de dispositivos confiáveis revogados.
    pub revoked_trusted_devices: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordResetTokenPayload {
    user_id: String,
    workspace_id: String,
    nonce: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl Drop for PasswordResetTokenPayload {
    fn drop(&mut self) {
        self.user_id.zeroize();
        self.workspace_id.zeroize();
        self.nonce.zeroize();
    }
}

/// Registro persistível de redefinição de senha pendente (sem segredo em claro).
///
/// `Debug`, `Display` e `Serialize` redigem `nonce_hash` e `token_hash`.
#[derive(Clone)]
pub struct PendingPasswordReset {
    user_id: String,
    workspace_id: String,
    nonce_hash: String,
    token_hash: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl PendingPasswordReset {
    /// Reconstrói um pedido pendente a partir de campos persistidos.
    pub fn from_persisted(
        user_id: String,
        workspace_id: String,
        nonce_hash: String,
        token_hash: String,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self> {
        let mut nonce_hash = Zeroizing::new(nonce_hash);
        let mut token_hash = Zeroizing::new(token_hash);
        let user_id = validate_identifier(&user_id, "Identificador de usuário")?;
        let workspace_id = validate_workspace_id(&workspace_id)?;
        if !is_exact_base64url_len(&nonce_hash, 32) || !is_exact_base64url_len(&token_hash, 32) {
            return Err(SecurityError::InvalidInput(
                "Hashes de redefinição de senha inválidos.".into(),
            ));
        }
        validate_now_ms(issued_at_ms)?;
        validate_now_ms(expires_at_ms)?;
        if expires_at_ms <= issued_at_ms
            || expires_at_ms.saturating_sub(issued_at_ms) > PASSWORD_RESET_MAX_TTL_MS
        {
            return Err(SecurityError::InvalidInput(
                "Intervalo de validade do token de redefinição inválido.".into(),
            ));
        }
        Ok(Self {
            user_id,
            workspace_id,
            nonce_hash: std::mem::take(&mut *nonce_hash),
            token_hash: std::mem::take(&mut *token_hash),
            issued_at_ms,
            expires_at_ms,
        })
    }

    /// Usuário alvo.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Workspace alvo.
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Hash SHA-256 base64url do nonce.
    pub fn nonce_hash(&self) -> &str {
        &self.nonce_hash
    }

    /// Hash SHA-256 base64url do token completo.
    pub fn token_hash(&self) -> &str {
        &self.token_hash
    }

    /// Emissão (ms Unix).
    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }

    /// Expiração (ms Unix).
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}

impl Drop for PendingPasswordReset {
    fn drop(&mut self) {
        self.nonce_hash.zeroize();
        self.token_hash.zeroize();
    }
}

impl fmt::Debug for PendingPasswordReset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingPasswordReset")
            .field("user_id", &self.user_id)
            .field("workspace_id", &self.workspace_id)
            .field("nonce_hash", &REDACTED)
            .field("token_hash", &REDACTED)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl fmt::Display for PendingPasswordReset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "PendingPasswordReset(user_id={}, {REDACTED})",
            self.user_id
        )
    }
}

impl Serialize for PendingPasswordReset {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("PendingPasswordReset", 5)?;
        state.serialize_field("userId", &self.user_id)?;
        state.serialize_field("workspaceId", &self.workspace_id)?;
        state.serialize_field("tokenHash", REDACTED)?;
        state.serialize_field("issuedAt", &self.issued_at_ms)?;
        state.serialize_field("expiresAt", &self.expires_at_ms)?;
        state.end()
    }
}

/// Token de redefinição de senha emitido para envio fora-de-banda (e-mail).
///
/// `Debug`, `Display` e `Serialize` sempre redigem o token.
#[derive(Clone)]
pub struct IssuedPasswordReset {
    user_id: String,
    workspace_id: String,
    token: SecretString,
    expires_at_ms: u64,
}

impl IssuedPasswordReset {
    /// Usuário alvo.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Workspace alvo.
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Expõe o token assinado apenas para envio fora-de-banda (nunca HTTP).
    pub fn expose_token(&self) -> &str {
        self.token.expose_secret()
    }

    /// Expiração (ms Unix).
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for IssuedPasswordReset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IssuedPasswordReset")
            .field("token", &REDACTED)
            .field("workspace_id", &self.workspace_id)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl fmt::Display for IssuedPasswordReset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "IssuedPasswordReset({REDACTED})")
    }
}

impl Serialize for IssuedPasswordReset {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("IssuedPasswordReset", 3)?;
        state.serialize_field("token", REDACTED)?;
        state.serialize_field("workspaceId", &self.workspace_id)?;
        state.serialize_field("expiresAt", &self.expires_at_ms)?;
        state.end()
    }
}

/// Resposta anti-enumeração de `password/forgot`.
///
/// `Debug`, `Display` e `Serialize` produzem exatamente a mesma saída
/// independentemente de a conta existir, estar ativa ou estar suspensa.
#[derive(Clone)]
pub struct PasswordResetRequestOutcome {
    public_message: &'static str,
    issued: Option<IssuedPasswordReset>,
}

impl PasswordResetRequestOutcome {
    fn uniform(issued: Option<IssuedPasswordReset>) -> Self {
        Self {
            public_message: PASSWORD_RESET_UNIFORM_MESSAGE,
            issued,
        }
    }

    /// Mensagem pública uniforme apropriada para a resposta HTTP.
    pub fn public_message(&self) -> &'static str {
        self.public_message
    }

    /// Material de entrega fora-de-banda (e-mail). Nunca exponha na resposta HTTP.
    pub fn issued_for_delivery(&self) -> Option<&IssuedPasswordReset> {
        self.issued.as_ref()
    }

    /// Extrai o token para envio fora-de-banda consumindo o outcome.
    pub fn take_issued_for_delivery(&mut self) -> Option<IssuedPasswordReset> {
        self.issued.take()
    }
}

impl fmt::Debug for PasswordResetRequestOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordResetRequestOutcome")
            .field("public_message", &self.public_message)
            .field("issued", &REDACTED)
            .finish()
    }
}

impl fmt::Display for PasswordResetRequestOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.public_message)
    }
}

impl Serialize for PasswordResetRequestOutcome {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("PasswordResetRequestOutcome", 1)?;
        state.serialize_field("message", self.public_message)?;
        state.end()
    }
}

/// Resultado da confirmação de redefinição de senha (`password/reset`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordResetResult {
    /// Conta que teve a senha redefinida.
    pub user_id: String,
    /// Todas as sessões revogadas da conta.
    pub revoked_sessions: usize,
    /// Todos os dispositivos confiáveis revogados da conta.
    pub revoked_trusted_devices: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteTokenPayload {
    invite_id: String,
    workspace_id: String,
    email: String,
    nonce: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl Drop for InviteTokenPayload {
    fn drop(&mut self) {
        self.invite_id.zeroize();
        self.workspace_id.zeroize();
        self.email.zeroize();
        self.nonce.zeroize();
    }
}

/// Visão pública (sem tokens/hashes) de um convite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicInvite {
    /// Identificador do convite.
    pub id: String,
    /// Workspace do convite.
    pub workspace_id: String,
    /// E-mail convidado (normalizado).
    pub email: String,
    /// Papel legado atribuído no aceite.
    pub role: String,
    /// Papel de escritório atribuído no aceite.
    pub office_role_id: String,
    /// Tipo de membro atribuído no aceite.
    pub member_kind: String,
    /// Concessões individuais.
    pub permission_overrides: Vec<String>,
    /// Se `true`, a conta nasce em `PendingApproval`.
    pub requires_approval: bool,
    /// Estado atual.
    pub status: InviteStatus,
    /// Usuário que criou o convite.
    pub invited_by_user_id: String,
    /// Criação (ms Unix).
    pub created_at_ms: u64,
    /// Expiração (ms Unix).
    pub expires_at_ms: u64,
}

/// Convite persistido (sem token nem nonce em claro).
///
/// `Debug`, `Display` e `Serialize` nunca expõem `nonce_hash` ou `token_hash`.
#[derive(Clone)]
pub struct InviteRecord {
    id: String,
    workspace_id: String,
    email: String,
    role: String,
    office_role_id: String,
    member_kind: String,
    permission_overrides: Vec<String>,
    requires_approval: bool,
    status: InviteStatus,
    invited_by_user_id: String,
    accepted_by_user_id: Option<String>,
    accepted_at_ms: Option<u64>,
    revoked_by_user_id: Option<String>,
    revoked_at_ms: Option<u64>,
    nonce_hash: String,
    token_hash: String,
    created_at_ms: u64,
    expires_at_ms: u64,
}

/// Parâmetros para reconstruir um convite a partir de armazenamento.
pub struct PersistedInviteInput {
    /// Identificador do convite.
    pub id: String,
    /// Workspace do convite.
    pub workspace_id: String,
    /// E-mail convidado.
    pub email: String,
    /// Papel legado.
    pub role: String,
    /// Papel de escritório.
    pub office_role_id: String,
    /// Tipo de membro.
    pub member_kind: String,
    /// Concessões individuais.
    pub permission_overrides: Vec<String>,
    /// Exige aprovação após o aceite?
    pub requires_approval: bool,
    /// Estado.
    pub status: InviteStatus,
    /// Quem convidou.
    pub invited_by_user_id: String,
    /// Conta criada ao aceitar.
    pub accepted_by_user_id: Option<String>,
    /// Instante do aceite.
    pub accepted_at_ms: Option<u64>,
    /// Quem revogou.
    pub revoked_by_user_id: Option<String>,
    /// Instante da revogação.
    pub revoked_at_ms: Option<u64>,
    /// Hash SHA-256 base64url do nonce.
    pub nonce_hash: String,
    /// Hash SHA-256 base64url do token.
    pub token_hash: String,
    /// Criação (ms Unix).
    pub created_at_ms: u64,
    /// Expiração (ms Unix).
    pub expires_at_ms: u64,
}

impl InviteRecord {
    /// Reconstrói um convite validando limites e invariantes.
    pub fn from_persisted(input: PersistedInviteInput) -> Result<Self> {
        let mut nonce_hash = Zeroizing::new(input.nonce_hash);
        let mut token_hash = Zeroizing::new(input.token_hash);
        let id = validate_identifier(&input.id, "Identificador de convite")?;
        let workspace_id = validate_workspace_id(&input.workspace_id)?;
        let email = normalize_email(&input.email)?;
        let role = normalize_non_principal_legacy_role(&input.role)?;
        if input.office_role_id == "office_principal" {
            return Err(SecurityError::PrincipalTransferRequired);
        }
        let permission_overrides = dedup_valid_overrides(&input.permission_overrides)?;
        assert_no_exclusive_principal_permission(&permission_overrides)?;
        let member_kind = validate_member_kind(&input.member_kind)?;
        if !is_exact_base64url_len(&nonce_hash, 32) || !is_exact_base64url_len(&token_hash, 32) {
            return Err(SecurityError::InvalidInput(
                "Hashes de convite inválidos.".into(),
            ));
        }
        validate_now_ms(input.created_at_ms)?;
        validate_now_ms(input.expires_at_ms)?;
        if input.expires_at_ms <= input.created_at_ms
            || input.expires_at_ms.saturating_sub(input.created_at_ms) > INVITE_MAX_TTL_MS
        {
            return Err(SecurityError::InvalidInput(
                "Intervalo de validade do convite inválido.".into(),
            ));
        }
        Ok(Self {
            id,
            workspace_id,
            email,
            role,
            office_role_id: input.office_role_id,
            member_kind,
            permission_overrides,
            requires_approval: input.requires_approval,
            status: input.status,
            invited_by_user_id: input.invited_by_user_id,
            accepted_by_user_id: input.accepted_by_user_id,
            accepted_at_ms: input.accepted_at_ms,
            revoked_by_user_id: input.revoked_by_user_id,
            revoked_at_ms: input.revoked_at_ms,
            nonce_hash: std::mem::take(&mut *nonce_hash),
            token_hash: std::mem::take(&mut *token_hash),
            created_at_ms: input.created_at_ms,
            expires_at_ms: input.expires_at_ms,
        })
    }

    /// Identificador do convite.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Workspace do convite.
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// E-mail convidado (normalizado).
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Papel legado do convite.
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Papel de escritório do convite.
    pub fn office_role_id(&self) -> &str {
        &self.office_role_id
    }

    /// Tipo de membro do convite.
    pub fn member_kind(&self) -> &str {
        &self.member_kind
    }

    /// Concessões individuais do convite.
    pub fn permission_overrides(&self) -> &[String] {
        &self.permission_overrides
    }

    /// Se exige aprovação após aceite.
    pub fn requires_approval(&self) -> bool {
        self.requires_approval
    }

    /// Usuário que emitiu o convite.
    pub fn invited_by_user_id(&self) -> &str {
        &self.invited_by_user_id
    }

    /// Usuário criado ao aceitar o convite, se já aceito.
    pub fn accepted_by_user_id(&self) -> Option<&str> {
        self.accepted_by_user_id.as_deref()
    }

    /// Instante do aceite (ms Unix), se já aceito.
    pub fn accepted_at_ms(&self) -> Option<u64> {
        self.accepted_at_ms
    }

    /// Usuário que revogou o convite, se revogado.
    pub fn revoked_by_user_id(&self) -> Option<&str> {
        self.revoked_by_user_id.as_deref()
    }

    /// Instante da revogação (ms Unix), se revogado.
    pub fn revoked_at_ms(&self) -> Option<u64> {
        self.revoked_at_ms
    }

    /// Criação (ms Unix).
    pub fn created_at_ms(&self) -> u64 {
        self.created_at_ms
    }

    /// Expiração (ms Unix).
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Hash SHA-256 base64url do nonce.
    pub fn nonce_hash(&self) -> &str {
        &self.nonce_hash
    }

    /// Hash SHA-256 base64url do token.
    pub fn token_hash(&self) -> &str {
        &self.token_hash
    }

    /// Estado atual.
    pub fn status(&self) -> InviteStatus {
        self.status
    }

    /// Visão pública sem hashes/tokens.
    pub fn public_view(&self) -> PublicInvite {
        PublicInvite {
            id: self.id.clone(),
            workspace_id: self.workspace_id.clone(),
            email: self.email.clone(),
            role: self.role.clone(),
            office_role_id: self.office_role_id.clone(),
            member_kind: self.member_kind.clone(),
            permission_overrides: self.permission_overrides.clone(),
            requires_approval: self.requires_approval,
            status: self.status,
            invited_by_user_id: self.invited_by_user_id.clone(),
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
        }
    }
}

impl Drop for InviteRecord {
    fn drop(&mut self) {
        self.nonce_hash.zeroize();
        self.token_hash.zeroize();
    }
}

impl fmt::Debug for InviteRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InviteRecord")
            .field("id", &self.id)
            .field("workspace_id", &self.workspace_id)
            .field("email", &self.email)
            .field("office_role_id", &self.office_role_id)
            .field("status", &self.status)
            .field("nonce_hash", &REDACTED)
            .field("token_hash", &REDACTED)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl fmt::Display for InviteRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "InviteRecord(id={}, status={}, {REDACTED})",
            self.id, self.status
        )
    }
}

impl Serialize for InviteRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.public_view().serialize(serializer)
    }
}

/// Convite recém-criado com token em claro (entrega única fora-de-banda).
///
/// `Debug`, `Display` e `Serialize` sempre redigem `token`.
#[derive(Clone)]
pub struct IssuedInvite {
    /// Metadados públicos do convite.
    pub invite: PublicInvite,
    token: SecretString,
}

impl IssuedInvite {
    /// Expõe o token assinado apenas para entrega ao convidado.
    pub fn expose_token(&self) -> &str {
        self.token.expose_secret()
    }
}

impl fmt::Debug for IssuedInvite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IssuedInvite")
            .field("invite", &self.invite)
            .field("token", &REDACTED)
            .finish()
    }
}

impl fmt::Display for IssuedInvite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "IssuedInvite(id={}, token={REDACTED})",
            self.invite.id
        )
    }
}

impl Serialize for IssuedInvite {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("IssuedInvite", 2)?;
        state.serialize_field("invite", &self.invite)?;
        state.serialize_field("token", REDACTED)?;
        state.end()
    }
}

/// Dados para emitir um convite de novo membro.
#[derive(Debug, Clone)]
pub struct CreateInviteInput<'a> {
    /// Usuário autenticado emitindo o convite (exige `members.invite`).
    pub actor_user_id: &'a str,
    /// E-mail do convidado.
    pub email: &'a str,
    /// Papel legado (`admin` ou `collaborator`; nunca `master_admin`).
    pub role: &'a str,
    /// Papel de escritório (nunca `office_principal`).
    pub office_role_id: &'a str,
    /// Tipo de membro opcional.
    pub member_kind: Option<&'a str>,
    /// Concessões individuais (nunca `office.principal`).
    pub permission_overrides: &'a [String],
    /// Se verdadeiro, a conta nasce em `PendingApproval`.
    pub requires_approval: bool,
    /// TTL em ms (`1..=INVITE_MAX_TTL_MS`).
    pub ttl_ms: u64,
}

/// Dados para aceitar um convite. `Debug` redige a senha.
#[derive(Clone, Copy)]
pub struct AcceptInviteInput<'a> {
    /// Identificador opcional da nova conta (gerado quando ausente).
    pub user_id: Option<&'a str>,
    /// Nome de usuário escolhido.
    pub username: &'a str,
    /// Nome completo.
    pub display_name: &'a str,
    /// E-mail (deve coincidir exatamente com o convite).
    pub email: &'a str,
    /// Senha inicial (validada pela política de força).
    pub password: &'a str,
}

impl fmt::Debug for AcceptInviteInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AcceptInviteInput")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("email", &self.email)
            .field("password", &REDACTED)
            .finish()
    }
}

/// Resultado de suspensão/mudança de status com contagens de revogação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountStatusChangeResult {
    /// Visão pública atualizada da conta.
    pub account: PublicAccount,
    /// Sessões revogadas.
    pub revoked_sessions: usize,
    /// Dispositivos confiáveis revogados.
    pub revoked_trusted_devices: usize,
}

/// Dados para alterar papel/permissões de uma conta.
#[derive(Debug, Clone)]
pub struct RoleChangeInput<'a> {
    /// Gestor autenticado (exige `members.manage`).
    pub actor_user_id: &'a str,
    /// Conta alvo (diferente do ator: impede auto-escalonamento).
    pub target_user_id: &'a str,
    /// Novo papel legado (`admin` ou `collaborator`).
    pub next_role: &'a str,
    /// Novo papel de escritório (nunca `office_principal`).
    pub next_office_role_id: &'a str,
    /// Novas concessões individuais (nunca `office.principal`).
    pub next_permission_overrides: &'a [String],
    /// Tipo de membro opcional.
    pub next_member_kind: Option<&'a str>,
}

/// Resultado da alteração de papel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleChangeResult {
    /// Visão pública atualizada.
    pub account: PublicAccount,
    /// Sessões revogadas para forçar resolução fresca de permissões.
    pub revoked_sessions: usize,
}

/// Dados para transferir a titularidade do escritório.
///
/// `Debug` redige `actor_session_id` e `step_up_token`.
#[derive(Clone, Copy)]
pub struct OwnershipTransferInput<'a> {
    /// Titular atual.
    pub actor_user_id: &'a str,
    /// Identificador da sessão do titular (vinculado à prova de step-up).
    pub actor_session_id: &'a str,
    /// Novo titular (conta ativa do mesmo workspace).
    pub target_user_id: &'a str,
    /// Prova de step-up válida e não consumida para `office:ownership`.
    pub step_up_token: &'a str,
}

impl fmt::Debug for OwnershipTransferInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OwnershipTransferInput")
            .field("actor_user_id", &self.actor_user_id)
            .field("actor_session_id", &REDACTED)
            .field("target_user_id", &self.target_user_id)
            .field("step_up_token", &REDACTED)
            .finish()
    }
}

/// Resultado da transferência de titularidade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipTransferResult {
    /// Antigo titular (agora `admin`/`office_manager`).
    pub previous_owner: PublicAccount,
    /// Novo titular (agora `master_admin`/`office_principal`).
    pub new_owner: PublicAccount,
    /// Sessões revogadas de ambos os usuários.
    pub revoked_sessions: usize,
}

/// Coleção de contas, convites e pedidos de redefinição de senha de um único
/// workspace, com invariantes de unicidade, RBAC, titularidade e limites.
#[derive(Clone)]
pub struct WorkspaceAccounts {
    workspace_id: String,
    accounts: BTreeMap<String, AccountRecord>,
    invites: BTreeMap<String, InviteRecord>,
    password_resets: BTreeMap<String, PendingPasswordReset>,
}

impl WorkspaceAccounts {
    /// Cria um registro vazio vinculado a `workspace_id`.
    pub fn new(workspace_id: &str) -> Result<Self> {
        Ok(Self {
            workspace_id: validate_workspace_id(workspace_id)?,
            accounts: BTreeMap::new(),
            invites: BTreeMap::new(),
            password_resets: BTreeMap::new(),
        })
    }

    /// Workspace dono desta coleção.
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Quantidade de contas cadastradas.
    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    /// Consulta uma conta pelo identificador.
    pub fn account(&self, user_id: &str) -> Option<&AccountRecord> {
        self.accounts.get(user_id)
    }

    /// Acesso mutável a uma conta (ex.: operações de MFA).
    pub fn account_mut(&mut self, user_id: &str) -> Option<&mut AccountRecord> {
        self.accounts.get_mut(user_id)
    }

    /// Visões públicas de todas as contas.
    pub fn public_accounts(&self) -> Vec<PublicAccount> {
        self.accounts
            .values()
            .map(AccountRecord::public_view)
            .collect()
    }

    /// Visões públicas de todos os convites.
    pub fn public_invites(&self) -> Vec<PublicInvite> {
        self.invites
            .values()
            .map(InviteRecord::public_view)
            .collect()
    }

    /// Iterador explícito de contas para persistência externa (ex.: `security.json`).
    pub fn accounts_for_persistence(&self) -> impl Iterator<Item = &AccountRecord> {
        self.accounts.values()
    }

    /// Iterador explícito de convites para persistência externa (inclui hashes via getters).
    pub fn invites_for_persistence(&self) -> impl Iterator<Item = &InviteRecord> {
        self.invites.values()
    }

    /// Iterador explícito de pedidos pendentes de redefinição para persistência externa.
    pub fn password_resets_for_persistence(&self) -> impl Iterator<Item = &PendingPasswordReset> {
        self.password_resets.values()
    }

    /// Remove convites pendentes já vencidos e aplica o teto total
    /// [`MAX_TOTAL_INVITES`], descartando primeiro registros históricos mais
    /// antigos (`Accepted`/`Revoked`) sem jamais evictar convites pendentes ativos.
    fn prune_invites(&mut self, now_ms: u64, reserve_slot: bool) {
        self.invites.retain(|_, invite| {
            !(invite.status == InviteStatus::Pending && invite.expires_at_ms <= now_ms)
        });
        let target_max = if reserve_slot {
            MAX_TOTAL_INVITES.saturating_sub(1)
        } else {
            MAX_TOTAL_INVITES
        };
        while self.invites.len() > target_max {
            let oldest_historical = self
                .invites
                .iter()
                .filter(|(_, invite)| invite.status != InviteStatus::Pending)
                .min_by_key(|(id, invite)| {
                    (
                        invite
                            .accepted_at_ms
                            .or(invite.revoked_at_ms)
                            .unwrap_or(invite.created_at_ms),
                        (*id).clone(),
                    )
                })
                .map(|(id, _)| id.clone());
            let Some(evict_id) = oldest_historical else {
                break;
            };
            self.invites.remove(&evict_id);
        }
    }

    /// Insere uma conta respeitando isolamento de workspace, titularidade
    /// única, teto e unicidade de `id`, `username` e `email`.
    pub fn insert_account(&mut self, account: AccountRecord) -> Result<()> {
        if account.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if account.is_principal_member() && self.count_principals() > 0 {
            return Err(SecurityError::PrincipalTransferRequired);
        }
        if self.accounts.len() >= MAX_ACCOUNTS_PER_WORKSPACE {
            return Err(SecurityError::AccountConflict(
                "Limite de contas do workspace atingido.".into(),
            ));
        }
        if self.accounts.contains_key(&account.id) {
            return Err(SecurityError::AccountConflict(
                "Já existe uma conta com este identificador.".into(),
            ));
        }
        if self
            .accounts
            .values()
            .any(|existing| existing.username == account.username)
        {
            return Err(SecurityError::AccountConflict(
                "Já existe uma conta com este nome de usuário.".into(),
            ));
        }
        if self
            .accounts
            .values()
            .any(|existing| existing.email == account.email)
        {
            return Err(SecurityError::AccountConflict(
                "Já existe uma conta com este e-mail.".into(),
            ));
        }
        self.accounts.insert(account.id.clone(), account);
        Ok(())
    }

    /// Insere um convite persistido respeitando workspace, poda e tetos.
    pub fn insert_invite(&mut self, invite: InviteRecord, now_ms: u64) -> Result<()> {
        validate_now_ms(now_ms)?;
        if invite.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if self.invites.contains_key(&invite.id) {
            return Err(SecurityError::AccountConflict(
                "Já existe um convite com este identificador.".into(),
            ));
        }
        if invite.status == InviteStatus::Pending
            && invite.expires_at_ms > now_ms
            && self.active_pending_invite_count(now_ms) >= MAX_ACTIVE_INVITES
        {
            return Err(SecurityError::AccountConflict(
                "Limite de convites ativos atingido.".into(),
            ));
        }
        self.prune_invites(now_ms, true);
        if self.invites.len() >= MAX_TOTAL_INVITES {
            return Err(SecurityError::AccountConflict(
                "Limite total de convites do workspace atingido.".into(),
            ));
        }
        self.invites.insert(invite.id.clone(), invite);
        Ok(())
    }

    /// Insere um pedido de redefinição de senha persistido.
    pub fn insert_password_reset(
        &mut self,
        reset: PendingPasswordReset,
        now_ms: u64,
    ) -> Result<()> {
        validate_now_ms(now_ms)?;
        if reset.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        self.password_resets
            .retain(|_, existing| existing.expires_at_ms > now_ms);
        if self.password_resets.len() >= MAX_PENDING_PASSWORD_RESETS
            && !self.password_resets.contains_key(&reset.user_id)
        {
            return Err(SecurityError::AccountConflict(
                "Limite de pedidos de redefinição de senha atingido.".into(),
            ));
        }
        self.password_resets.insert(reset.user_id.clone(), reset);
        Ok(())
    }

    fn active_pending_invite_count(&self, now_ms: u64) -> usize {
        self.invites
            .values()
            .filter(|invite| {
                invite.status == InviteStatus::Pending && invite.expires_at_ms > now_ms
            })
            .count()
    }

    fn count_active_master_admins(&self) -> usize {
        self.accounts
            .values()
            .filter(|account| account.status == AccountStatus::Active && account.is_master_admin())
            .count()
    }

    fn count_principals(&self) -> usize {
        self.accounts
            .values()
            .filter(|account| account.is_principal_member())
            .count()
    }

    fn require_active_actor_with_permission(
        &self,
        role_catalog: &RoleCatalog,
        actor_user_id: &str,
        any_of_permissions: &[&str],
    ) -> Result<&AccountRecord> {
        let actor = self
            .accounts
            .get(actor_user_id)
            .ok_or(SecurityError::Unauthenticated)?;
        if actor.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if actor.status != AccountStatus::Active {
            return Err(SecurityError::Unauthenticated);
        }
        let allowed = any_of_permissions.iter().any(|permission| {
            role_catalog.has_permission(
                &actor.office_role_id,
                &actor.permission_overrides,
                permission,
                &self.workspace_id,
            )
        });
        if !allowed {
            return Err(SecurityError::RoleEscalation);
        }
        Ok(actor)
    }

    fn assert_actor_can_manage_target_role(
        &self,
        role_catalog: &RoleCatalog,
        actor: &AccountRecord,
        target_legacy_role: &str,
        target_role_id: &str,
        target_overrides: &[String],
    ) -> Result<()> {
        let actor_has_principal = role_catalog.has_permission(
            &actor.office_role_id,
            &actor.permission_overrides,
            "office.principal",
            &self.workspace_id,
        );
        if target_legacy_role == "admin" && !actor_has_principal {
            return Err(SecurityError::RoleEscalation);
        }
        role_catalog.assert_can_grant_role(
            &actor.office_role_id,
            &actor.permission_overrides,
            Some(target_role_id),
            target_overrides,
            &self.workspace_id,
        )
    }

    fn revoke_trusted_devices_for_user(
        &self,
        trusted_devices: &mut Vec<TrustedDevice>,
        username: &str,
    ) -> usize {
        let before = trusted_devices.len();
        trusted_devices.retain(|device| {
            !(device.username == username && device.workspace_id == self.workspace_id)
        });
        before - trusted_devices.len()
    }

    /// Troca autenticada de senha (`password/change`): exige senha atual
    /// verificada com scrypt em tempo constante, valida força da nova senha,
    /// impede reutilizar a mesma senha e revoga as demais sessões e os
    /// dispositivos confiáveis da conta.
    pub fn change_password(
        &mut self,
        sessions: &mut SessionStore,
        trusted_devices: &mut Vec<TrustedDevice>,
        input: PasswordChangeInput<'_>,
        now_ms: u64,
    ) -> Result<PasswordChangeResult> {
        validate_now_ms(now_ms)?;
        let account = self
            .accounts
            .get_mut(input.user_id)
            .ok_or(SecurityError::Unauthenticated)?;
        if account.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        // Verifica scrypt antes de consultar status para não vazar estado.
        if !account.verify_password(input.current_password) {
            return Err(SecurityError::Unauthenticated);
        }
        if account.status != AccountStatus::Active {
            return Err(SecurityError::Unauthenticated);
        }
        validate_password_strength(input.new_password)?;
        if constant_time_eq_str(input.current_password, input.new_password) {
            return Err(SecurityError::InvalidInput(
                "A nova senha deve ser diferente da senha atual.".into(),
            ));
        }

        let new_salt = Zeroizing::new(generate_salt_base64());
        let new_hash = Zeroizing::new(hash_password(input.new_password, &new_salt)?);
        let username = account.username.clone();
        let user_id = account.id.clone();

        account.salt = new_salt;
        account.password_hash = new_hash;
        account.updated_at_ms = now_ms;
        // Cancela qualquer reset pendente anterior após troca autenticada.
        self.password_resets.remove(&user_id);

        let revoked_sessions = sessions.revoke_all_for_user_in_workspace(
            &self.workspace_id,
            &username,
            input.keep_session_token,
        );
        let revoked_trusted_devices =
            self.revoke_trusted_devices_for_user(trusted_devices, &username);
        Ok(PasswordChangeResult {
            user_id,
            revoked_sessions,
            revoked_trusted_devices,
        })
    }

    /// Solicita redefinição de senha (`password/forgot`).
    ///
    /// Nunca revela se o e-mail pertence a uma conta existente, pendente ou
    /// suspensa: devolve sempre [`PasswordResetRequestOutcome`] com a mesma
    /// mensagem pública e `Debug`/`Display`/`Serialize` idênticos. Quando há
    /// conta ativa, substitui qualquer pedido anterior daquela conta (apenas o
    /// último token vale) e armazena somente `sha256(nonce)` e `sha256(token)`.
    pub fn request_password_reset(
        &mut self,
        session_secret: &[u8],
        email: &str,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<PasswordResetRequestOutcome> {
        ensure_hmac_secret(session_secret)?;
        let normalized_email = normalize_email(email)?;
        let expires_at_ms = compute_expires_at(now_ms, ttl_ms, PASSWORD_RESET_MAX_TTL_MS)?;

        self.password_resets
            .retain(|_, existing| existing.expires_at_ms > now_ms);

        let Some(account) = self.accounts.values().find(|account| {
            account.workspace_id == self.workspace_id
                && account.email == normalized_email
                && account.status == AccountStatus::Active
        }) else {
            return Ok(PasswordResetRequestOutcome::uniform(None));
        };

        let user_id = account.id.clone();
        if self.password_resets.len() >= MAX_PENDING_PASSWORD_RESETS
            && !self.password_resets.contains_key(&user_id)
        {
            return Ok(PasswordResetRequestOutcome::uniform(None));
        }

        let mut nonce = Zeroizing::new(random_token_base64url(SESSION_TOKEN_BYTES)?);
        let nonce_hash = sha256_base64url(nonce.as_bytes());
        let payload = PasswordResetTokenPayload {
            user_id: user_id.clone(),
            workspace_id: self.workspace_id.clone(),
            nonce: std::mem::take(&mut *nonce),
            issued_at_ms: now_ms,
            expires_at_ms,
        };
        let token = sign_domain_token(session_secret, PASSWORD_RESET_TOKEN_DOMAIN, &payload)?;
        let token_hash = sha256_base64url(token.expose_secret().as_bytes());

        self.password_resets.insert(
            user_id.clone(),
            PendingPasswordReset {
                user_id: user_id.clone(),
                workspace_id: self.workspace_id.clone(),
                nonce_hash,
                token_hash,
                issued_at_ms: now_ms,
                expires_at_ms,
            },
        );
        Ok(PasswordResetRequestOutcome::uniform(Some(
            IssuedPasswordReset {
                user_id,
                workspace_id: self.workspace_id.clone(),
                token,
                expires_at_ms,
            },
        )))
    }

    /// Conclui a redefinição de senha (`password/reset`) com token HMAC de uso
    /// único, TTL estrito, prevenção contra replay e contra enumeração.
    ///
    /// Qualquer token inválido, expirado, de outro workspace, já usado ou
    /// associado a conta suspensa/inexistente devolve o mesmo
    /// [`SecurityError::Unauthenticated`]. Em sucesso, revoga todas as sessões
    /// e todos os dispositivos confiáveis da conta.
    pub fn confirm_password_reset(
        &mut self,
        sessions: &mut SessionStore,
        trusted_devices: &mut Vec<TrustedDevice>,
        session_secret: &[u8],
        reset_token: &str,
        new_password: &str,
        now_ms: u64,
    ) -> Result<PasswordResetResult> {
        ensure_hmac_secret(session_secret)?;
        validate_now_ms(now_ms)?;

        let payload: PasswordResetTokenPayload = verify_domain_token(
            session_secret,
            PASSWORD_RESET_TOKEN_DOMAIN,
            reset_token,
            MAX_PASSWORD_RESET_TOKEN_BYTES,
        )
        .ok_or(SecurityError::Unauthenticated)?;

        let time_ok = is_valid_timestamp_pair(
            payload.issued_at_ms,
            payload.expires_at_ms,
            PASSWORD_RESET_MAX_TTL_MS,
            now_ms,
        );
        let workspace_ok = constant_time_eq_str(&payload.workspace_id, &self.workspace_id);
        let nonce_ok = is_exact_base64url_len(&payload.nonce, SESSION_TOKEN_BYTES);
        if !(time_ok && workspace_ok && nonce_ok) {
            return Err(SecurityError::Unauthenticated);
        }

        let (pending_ok, pending_expired) = {
            let Some(pending) = self.password_resets.get(&payload.user_id) else {
                return Err(SecurityError::Unauthenticated);
            };
            let nonce_hash = Zeroizing::new(sha256_base64url(payload.nonce.as_bytes()));
            let token_hash = Zeroizing::new(sha256_base64url(reset_token.as_bytes()));
            let ok = constant_time_eq_str(&pending.workspace_id, &self.workspace_id)
                && pending.issued_at_ms == payload.issued_at_ms
                && pending.expires_at_ms == payload.expires_at_ms
                && now_ms < pending.expires_at_ms
                && constant_time_eq_str(nonce_hash.as_str(), &pending.nonce_hash)
                && constant_time_eq_str(token_hash.as_str(), &pending.token_hash);
            (ok, pending.expires_at_ms <= now_ms)
        };
        if !pending_ok {
            if pending_expired {
                self.password_resets.remove(&payload.user_id);
            }
            return Err(SecurityError::Unauthenticated);
        }

        let active_account = self.accounts.get(&payload.user_id).is_some_and(|account| {
            account.workspace_id == self.workspace_id && account.status == AccountStatus::Active
        });
        if !active_account {
            // Descarta o token caso a conta tenha sido suspensa após a emissão.
            self.password_resets.remove(&payload.user_id);
            return Err(SecurityError::Unauthenticated);
        }

        // Valida força somente após confirmar token + conta ativa (sem oráculo).
        validate_password_strength(new_password)?;

        let new_salt = Zeroizing::new(generate_salt_base64());
        let new_hash = Zeroizing::new(hash_password(new_password, &new_salt)?);
        let user_id = payload.user_id.clone();
        let account = self
            .accounts
            .get_mut(&user_id)
            .ok_or(SecurityError::Unauthenticated)?;
        let username = account.username.clone();
        account.salt = new_salt;
        account.password_hash = new_hash;
        account.updated_at_ms = now_ms;
        self.password_resets.remove(&user_id);

        let revoked_sessions =
            sessions.revoke_all_for_user_in_workspace(&self.workspace_id, &username, None);
        let revoked_trusted_devices =
            self.revoke_trusted_devices_for_user(trusted_devices, &username);
        Ok(PasswordResetResult {
            user_id,
            revoked_sessions,
            revoked_trusted_devices,
        })
    }

    /// Emite um convite de uso único vinculado a e-mail, papel e workspace.
    pub fn create_invite(
        &mut self,
        role_catalog: &RoleCatalog,
        session_secret: &[u8],
        input: CreateInviteInput<'_>,
        now_ms: u64,
    ) -> Result<IssuedInvite> {
        ensure_hmac_secret(session_secret)?;
        let expires_at_ms = compute_expires_at(now_ms, input.ttl_ms, INVITE_MAX_TTL_MS)?;
        let actor = self.require_active_actor_with_permission(
            role_catalog,
            input.actor_user_id,
            &["members.invite"],
        )?;
        let actor_office_role = actor.office_role_id.clone();
        let actor_overrides = actor.permission_overrides.clone();
        let actor_has_principal = role_catalog.has_permission(
            &actor_office_role,
            &actor_overrides,
            "office.principal",
            &self.workspace_id,
        );
        let invited_by_user_id = actor.id.clone();

        let email = normalize_email(input.email)?;
        if self.accounts.values().any(|account| account.email == email) {
            return Err(SecurityError::AccountConflict(
                "Já existe uma conta cadastrada com este e-mail.".into(),
            ));
        }
        if self.invites.values().any(|invite| {
            invite.status == InviteStatus::Pending
                && invite.expires_at_ms > now_ms
                && invite.email == email
        }) {
            return Err(SecurityError::AccountConflict(
                "Já existe um convite ativo para este e-mail.".into(),
            ));
        }
        if self.active_pending_invite_count(now_ms) >= MAX_ACTIVE_INVITES {
            return Err(SecurityError::AccountConflict(
                "Limite de convites ativos atingido.".into(),
            ));
        }

        let role = normalize_non_principal_legacy_role(input.role)?;
        if input.office_role_id == "office_principal" {
            return Err(SecurityError::PrincipalTransferRequired);
        }
        let permission_overrides = dedup_valid_overrides(input.permission_overrides)?;
        if (role == "secretary"
            || input
                .office_role_id
                .trim()
                .eq_ignore_ascii_case("secretary"))
            && !permission_overrides.is_empty()
        {
            return Err(SecurityError::RoleEscalation);
        }
        assert_no_exclusive_principal_permission(&permission_overrides)?;
        if role == "admin" && !actor_has_principal {
            return Err(SecurityError::RoleEscalation);
        }
        role_catalog.assert_can_grant_role(
            &actor_office_role,
            &actor_overrides,
            Some(input.office_role_id),
            &permission_overrides,
            &self.workspace_id,
        )?;
        if let Some(kind) = input.member_kind {
            validate_member_kind(kind)?;
        }
        let member_kind = role_catalog
            .default_member_kind(
                input.member_kind,
                input.office_role_id,
                "",
                &self.workspace_id,
            )
            .to_owned();
        role_catalog.assert_member_kind_matches_role(
            input.office_role_id,
            &member_kind,
            &self.workspace_id,
        )?;

        self.prune_invites(now_ms, true);
        if self.invites.len() >= MAX_TOTAL_INVITES {
            return Err(SecurityError::AccountConflict(
                "Limite total de convites do workspace atingido.".into(),
            ));
        }

        let invite_id = format!("inv-{}", random_token_base64url(TRUSTED_DEVICE_ID_BYTES)?);
        let mut nonce = Zeroizing::new(random_token_base64url(CSRF_TOKEN_BYTES)?);
        let nonce_hash = sha256_base64url(nonce.as_bytes());
        let payload = InviteTokenPayload {
            invite_id: invite_id.clone(),
            workspace_id: self.workspace_id.clone(),
            email: email.clone(),
            nonce: std::mem::take(&mut *nonce),
            issued_at_ms: now_ms,
            expires_at_ms,
        };
        let token = sign_domain_token(session_secret, INVITE_TOKEN_DOMAIN, &payload)?;
        let token_hash = sha256_base64url(token.expose_secret().as_bytes());

        let record = InviteRecord {
            id: invite_id.clone(),
            workspace_id: self.workspace_id.clone(),
            email,
            role,
            office_role_id: input.office_role_id.to_owned(),
            member_kind,
            permission_overrides,
            requires_approval: input.requires_approval,
            status: InviteStatus::Pending,
            invited_by_user_id,
            accepted_by_user_id: None,
            accepted_at_ms: None,
            revoked_by_user_id: None,
            revoked_at_ms: None,
            nonce_hash,
            token_hash,
            created_at_ms: now_ms,
            expires_at_ms,
        };
        let public_invite = record.public_view();
        self.invites.insert(invite_id, record);
        Ok(IssuedInvite {
            invite: public_invite,
            token,
        })
    }

    /// Aceita um convite de uso único criando a conta no workspace vinculado.
    pub fn accept_invite(
        &mut self,
        role_catalog: &RoleCatalog,
        session_secret: &[u8],
        invite_token: &str,
        input: AcceptInviteInput<'_>,
        now_ms: u64,
    ) -> Result<PublicAccount> {
        ensure_hmac_secret(session_secret)?;
        validate_now_ms(now_ms)?;

        let payload: InviteTokenPayload = verify_domain_token(
            session_secret,
            INVITE_TOKEN_DOMAIN,
            invite_token,
            MAX_INVITE_TOKEN_BYTES,
        )
        .ok_or(SecurityError::Unauthenticated)?;

        let time_ok = is_valid_timestamp_pair(
            payload.issued_at_ms,
            payload.expires_at_ms,
            INVITE_MAX_TTL_MS,
            now_ms,
        );
        let workspace_ok = constant_time_eq_str(&payload.workspace_id, &self.workspace_id);
        let nonce_ok = is_exact_base64url_len(&payload.nonce, CSRF_TOKEN_BYTES);
        if !(time_ok && workspace_ok && nonce_ok) {
            return Err(SecurityError::Unauthenticated);
        }

        let normalized_email =
            normalize_email(input.email).map_err(|_| SecurityError::Unauthenticated)?;
        let Some(record) = self.invites.get(&payload.invite_id) else {
            return Err(SecurityError::Unauthenticated);
        };
        let nonce_hash = Zeroizing::new(sha256_base64url(payload.nonce.as_bytes()));
        let token_hash = Zeroizing::new(sha256_base64url(invite_token.as_bytes()));
        let record_ok = record.status == InviteStatus::Pending
            && constant_time_eq_str(&record.workspace_id, &self.workspace_id)
            && record.created_at_ms == payload.issued_at_ms
            && record.expires_at_ms == payload.expires_at_ms
            && now_ms < record.expires_at_ms
            && constant_time_eq_str(&record.email, &payload.email)
            && constant_time_eq_str(&record.email, &normalized_email)
            && constant_time_eq_str(nonce_hash.as_str(), &record.nonce_hash)
            && constant_time_eq_str(token_hash.as_str(), &record.token_hash);
        if !record_ok {
            return Err(SecurityError::Unauthenticated);
        }

        let invite_id = payload.invite_id.clone();
        let invite_role = record.role.clone();
        let invite_office_role_id = record.office_role_id.clone();
        let invite_member_kind = record.member_kind.clone();
        let invite_overrides = record.permission_overrides.clone();
        let invite_requires_approval = record.requires_approval;
        let invite_email = record.email.clone();

        if invite_office_role_id == "office_principal" || invite_role == "master_admin" {
            return Err(SecurityError::PrincipalTransferRequired);
        }
        assert_no_exclusive_principal_permission(&invite_overrides)?;
        // Fail-closed caso um papel próprio tenha sido desativado após o convite.
        role_catalog.assert_member_kind_matches_role(
            &invite_office_role_id,
            &invite_member_kind,
            &self.workspace_id,
        )?;

        let generated_id = match input.user_id {
            Some(id) => id.to_owned(),
            None => format!("usr-{}", random_token_base64url(TRUSTED_DEVICE_ID_BYTES)?),
        };
        let status = if invite_requires_approval {
            AccountStatus::PendingApproval
        } else {
            AccountStatus::Active
        };
        let account = AccountRecord::new_with_password(
            role_catalog,
            NewAccountInput {
                id: &generated_id,
                username: input.username,
                display_name: input.display_name,
                email: &invite_email,
                workspace_id: &self.workspace_id,
                role: &invite_role,
                office_role_id: &invite_office_role_id,
                member_kind: Some(&invite_member_kind),
                is_principal: false,
                permission_overrides: &invite_overrides,
                team_ids: &[],
                status,
                password: input.password,
            },
            now_ms,
        )?;
        let public_account = account.public_view();
        let new_user_id = account.id.clone();
        self.insert_account(account)?;

        if let Some(record) = self.invites.get_mut(&invite_id) {
            record.status = InviteStatus::Accepted;
            record.accepted_by_user_id = Some(new_user_id);
            record.accepted_at_ms = Some(now_ms);
        }
        Ok(public_account)
    }

    /// Revoga um convite ainda pendente (respeitando a hierarquia RBAC sobre
    /// o papel legado e de escritório do convite).
    pub fn revoke_invite(
        &mut self,
        role_catalog: &RoleCatalog,
        actor_user_id: &str,
        invite_id: &str,
        now_ms: u64,
    ) -> Result<PublicInvite> {
        validate_now_ms(now_ms)?;
        let actor = self
            .require_active_actor_with_permission(
                role_catalog,
                actor_user_id,
                &["members.invite", "members.manage"],
            )?
            .clone();
        let (invite_workspace, invite_status, invite_role, invite_office_role, invite_overrides) = {
            let record = self
                .invites
                .get(invite_id)
                .ok_or_else(|| SecurityError::AccountConflict("Convite não encontrado.".into()))?;
            (
                record.workspace_id.clone(),
                record.status,
                record.role.clone(),
                record.office_role_id.clone(),
                record.permission_overrides.clone(),
            )
        };
        if invite_workspace != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if invite_status != InviteStatus::Pending {
            return Err(SecurityError::AccountConflict(
                "Apenas convites pendentes podem ser revogados.".into(),
            ));
        }
        self.assert_actor_can_manage_target_role(
            role_catalog,
            &actor,
            &invite_role,
            &invite_office_role,
            &invite_overrides,
        )?;
        let record = self
            .invites
            .get_mut(invite_id)
            .ok_or_else(|| SecurityError::AccountConflict("Convite não encontrado.".into()))?;
        record.status = InviteStatus::Revoked;
        record.revoked_by_user_id = Some(actor.id);
        record.revoked_at_ms = Some(now_ms);
        Ok(record.public_view())
    }

    /// Aprova uma conta em estado `PendingApproval`.
    pub fn approve_account(
        &mut self,
        role_catalog: &RoleCatalog,
        actor_user_id: &str,
        target_user_id: &str,
        now_ms: u64,
    ) -> Result<PublicAccount> {
        validate_now_ms(now_ms)?;
        if actor_user_id == target_user_id {
            return Err(SecurityError::RoleEscalation);
        }
        let actor = self
            .require_active_actor_with_permission(role_catalog, actor_user_id, &["members.manage"])?
            .clone();
        let target_snapshot = self
            .accounts
            .get(target_user_id)
            .ok_or_else(|| SecurityError::AccountConflict("Conta não encontrada.".into()))?;
        if target_snapshot.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if target_snapshot.status != AccountStatus::PendingApproval {
            return Err(SecurityError::AccountConflict(
                "Apenas contas pendentes podem ser aprovadas.".into(),
            ));
        }
        self.assert_actor_can_manage_target_role(
            role_catalog,
            &actor,
            &target_snapshot.role,
            &target_snapshot.office_role_id,
            &target_snapshot.permission_overrides,
        )?;
        let target = self
            .accounts
            .get_mut(target_user_id)
            .ok_or_else(|| SecurityError::AccountConflict("Conta não encontrada.".into()))?;
        target.status = AccountStatus::Active;
        target.updated_at_ms = now_ms;
        Ok(target.public_view())
    }

    /// Suspende uma conta ativa, revogando todas as suas sessões, dispositivos
    /// confiáveis e pedidos pendentes de redefinição de senha.
    ///
    /// Nunca permite suspender o titular (`office_principal`) nem o último
    /// `master_admin` ativo.
    pub fn suspend_account(
        &mut self,
        role_catalog: &RoleCatalog,
        sessions: &mut SessionStore,
        trusted_devices: &mut Vec<TrustedDevice>,
        actor_user_id: &str,
        target_user_id: &str,
        now_ms: u64,
    ) -> Result<AccountStatusChangeResult> {
        validate_now_ms(now_ms)?;
        if actor_user_id == target_user_id {
            return Err(SecurityError::AccountConflict(
                "Você não pode suspender a própria conta.".into(),
            ));
        }
        let actor = self
            .require_active_actor_with_permission(role_catalog, actor_user_id, &["members.manage"])?
            .clone();
        let target_snapshot = self
            .accounts
            .get(target_user_id)
            .ok_or_else(|| SecurityError::AccountConflict("Conta não encontrada.".into()))?;
        if target_snapshot.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if target_snapshot.status != AccountStatus::Active {
            return Err(SecurityError::AccountConflict(
                "Apenas contas ativas podem ser suspensas.".into(),
            ));
        }
        assert_principal_mutation_allowed(
            target_snapshot.is_principal,
            &target_snapshot.role,
            Some(&target_snapshot.office_role_id),
            Some("suspended"),
            None,
        )?;
        if target_snapshot.is_master_admin() && self.count_active_master_admins() <= 1 {
            return Err(SecurityError::PrincipalProtected(
                PRINCIPAL_PROTECTION_MESSAGE,
            ));
        }
        self.assert_actor_can_manage_target_role(
            role_catalog,
            &actor,
            &target_snapshot.role,
            &target_snapshot.office_role_id,
            &target_snapshot.permission_overrides,
        )?;

        let target = self
            .accounts
            .get_mut(target_user_id)
            .ok_or_else(|| SecurityError::AccountConflict("Conta não encontrada.".into()))?;
        target.status = AccountStatus::Suspended;
        target.updated_at_ms = now_ms;
        let username = target.username.clone();
        let user_id = target.id.clone();
        let public_account = target.public_view();

        self.password_resets.remove(&user_id);
        let revoked_sessions =
            sessions.revoke_all_for_user_in_workspace(&self.workspace_id, &username, None);
        let revoked_trusted_devices =
            self.revoke_trusted_devices_for_user(trusted_devices, &username);
        Ok(AccountStatusChangeResult {
            account: public_account,
            revoked_sessions,
            revoked_trusted_devices,
        })
    }

    /// Reativa uma conta `Suspended` ou `Disabled`.
    pub fn reactivate_account(
        &mut self,
        role_catalog: &RoleCatalog,
        actor_user_id: &str,
        target_user_id: &str,
        now_ms: u64,
    ) -> Result<PublicAccount> {
        validate_now_ms(now_ms)?;
        let actor = self
            .require_active_actor_with_permission(role_catalog, actor_user_id, &["members.manage"])?
            .clone();
        let target_snapshot = self
            .accounts
            .get(target_user_id)
            .ok_or_else(|| SecurityError::AccountConflict("Conta não encontrada.".into()))?;
        if target_snapshot.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if !matches!(
            target_snapshot.status,
            AccountStatus::Suspended | AccountStatus::Disabled
        ) {
            return Err(SecurityError::AccountConflict(
                "Apenas contas suspensas ou desativadas podem ser reativadas.".into(),
            ));
        }
        self.assert_actor_can_manage_target_role(
            role_catalog,
            &actor,
            &target_snapshot.role,
            &target_snapshot.office_role_id,
            &target_snapshot.permission_overrides,
        )?;
        let target = self
            .accounts
            .get_mut(target_user_id)
            .ok_or_else(|| SecurityError::AccountConflict("Conta não encontrada.".into()))?;
        target.status = AccountStatus::Active;
        target.updated_at_ms = now_ms;
        Ok(target.public_view())
    }

    /// Altera papel e concessões individuais respeitando hierarquia RBAC.
    ///
    /// Bloqueia auto-escalonamento (qualquer alteração do próprio papel),
    /// concessão de `master_admin`/`office_principal`/`office.principal` fora
    /// da transferência oficial e rebaixamento do titular ou do último
    /// `master_admin`. Em sucesso, revoga as sessões do alvo para aplicar as
    /// novas permissões imediatamente.
    pub fn change_account_role(
        &mut self,
        role_catalog: &RoleCatalog,
        sessions: &mut SessionStore,
        input: RoleChangeInput<'_>,
        now_ms: u64,
    ) -> Result<RoleChangeResult> {
        validate_now_ms(now_ms)?;
        if input.actor_user_id == input.target_user_id {
            return Err(SecurityError::RoleEscalation);
        }
        let actor = self
            .require_active_actor_with_permission(
                role_catalog,
                input.actor_user_id,
                &["members.manage"],
            )?
            .clone();
        let actor_has_principal = role_catalog.has_permission(
            &actor.office_role_id,
            &actor.permission_overrides,
            "office.principal",
            &self.workspace_id,
        );

        let target_snapshot = self
            .accounts
            .get(input.target_user_id)
            .ok_or_else(|| SecurityError::AccountConflict("Conta não encontrada.".into()))?
            .clone();
        if target_snapshot.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if target_snapshot.status == AccountStatus::Disabled {
            return Err(SecurityError::AccountConflict(
                "Não é possível alterar o papel de uma conta desativada.".into(),
            ));
        }

        let next_role = normalize_non_principal_legacy_role(input.next_role)?;
        if input.next_office_role_id == "office_principal" {
            return Err(SecurityError::PrincipalTransferRequired);
        }
        let next_overrides = dedup_valid_overrides(input.next_permission_overrides)?;
        if (next_role == "secretary"
            || input
                .next_office_role_id
                .trim()
                .eq_ignore_ascii_case("secretary"))
            && !next_overrides.is_empty()
        {
            return Err(SecurityError::RoleEscalation);
        }
        assert_no_exclusive_principal_permission(&next_overrides)?;

        assert_principal_mutation_allowed(
            target_snapshot.is_principal,
            &target_snapshot.role,
            Some(&target_snapshot.office_role_id),
            None,
            Some(input.next_office_role_id),
        )?;
        if target_snapshot.is_master_admin() && self.count_active_master_admins() <= 1 {
            return Err(SecurityError::PrincipalProtected(
                PRINCIPAL_PROTECTION_MESSAGE,
            ));
        }

        // Ator precisa poder administrar tanto o papel atual quanto o novo.
        self.assert_actor_can_manage_target_role(
            role_catalog,
            &actor,
            &target_snapshot.role,
            &target_snapshot.office_role_id,
            &target_snapshot.permission_overrides,
        )?;
        if next_role == "admin" && !actor_has_principal {
            return Err(SecurityError::RoleEscalation);
        }
        role_catalog.assert_can_grant_role(
            &actor.office_role_id,
            &actor.permission_overrides,
            Some(input.next_office_role_id),
            &next_overrides,
            &self.workspace_id,
        )?;
        if let Some(kind) = input.next_member_kind {
            validate_member_kind(kind)?;
        }
        let next_member_kind = role_catalog
            .default_member_kind(
                input
                    .next_member_kind
                    .or(Some(&target_snapshot.member_kind)),
                input.next_office_role_id,
                "",
                &self.workspace_id,
            )
            .to_owned();
        role_catalog.assert_member_kind_matches_role(
            input.next_office_role_id,
            &next_member_kind,
            &self.workspace_id,
        )?;

        let target = self
            .accounts
            .get_mut(input.target_user_id)
            .ok_or_else(|| SecurityError::AccountConflict("Conta não encontrada.".into()))?;
        target.role = next_role;
        target.office_role_id = input.next_office_role_id.to_owned();
        target.permission_overrides = next_overrides;
        target.member_kind = next_member_kind;
        target.updated_at_ms = now_ms;
        let username = target.username.clone();
        let public_account = target.public_view();

        let revoked_sessions =
            sessions.revoke_all_for_user_in_workspace(&self.workspace_id, &username, None);
        Ok(RoleChangeResult {
            account: public_account,
            revoked_sessions,
        })
    }

    /// Transfere atomicamente a titularidade (`master_admin` /
    /// `office_principal`) para outra conta ativa do mesmo workspace, exigindo
    /// prova de step-up válida e não consumida para [`StepUpScope::OfficeOwnership`].
    ///
    /// A prova de step-up só é consumida depois que todas as pré-condições
    /// passam, e as sessões de ambos os usuários são revogadas após a troca.
    pub fn transfer_ownership(
        &mut self,
        sessions: &mut SessionStore,
        step_up_cache: &mut StepUpReplayCache,
        session_secret: &[u8],
        input: OwnershipTransferInput<'_>,
        now_ms: u64,
    ) -> Result<OwnershipTransferResult> {
        ensure_hmac_secret(session_secret)?;
        validate_now_ms(now_ms)?;

        let actor = self
            .accounts
            .get(input.actor_user_id)
            .ok_or(SecurityError::Unauthenticated)?;
        if actor.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if actor.status != AccountStatus::Active {
            return Err(SecurityError::Unauthenticated);
        }
        if !actor.is_principal_member() {
            return Err(SecurityError::PrincipalTransferRequired);
        }
        if self.count_principals() != 1 {
            return Err(SecurityError::AccountConflict(
                "Estado de titularidade inconsistente no workspace.".into(),
            ));
        }
        if input.actor_user_id == input.target_user_id {
            return Err(SecurityError::AccountConflict(
                "O novo titular deve ser outra conta ativa.".into(),
            ));
        }
        let target = self.accounts.get(input.target_user_id).ok_or_else(|| {
            SecurityError::AccountConflict("Conta de destino não encontrada.".into())
        })?;
        if target.workspace_id != self.workspace_id {
            return Err(SecurityError::WorkspaceMismatch);
        }
        if target.status != AccountStatus::Active {
            return Err(SecurityError::AccountConflict(
                "O novo titular deve estar com a conta ativa.".into(),
            ));
        }

        consume_step_up_proof(
            step_up_cache,
            session_secret,
            input.step_up_token,
            StepUpContext {
                session_id: input.actor_session_id,
                user_id: input.actor_user_id,
                workspace_id: &self.workspace_id,
                scope: StepUpScope::OfficeOwnership,
            },
            now_ms,
        )?;

        let (prev_username, previous_owner) = {
            let previous = self
                .accounts
                .get_mut(input.actor_user_id)
                .ok_or(SecurityError::Unauthenticated)?;
            previous.is_principal = false;
            previous.role = "admin".to_owned();
            previous.office_role_id = "office_manager".to_owned();
            previous
                .permission_overrides
                .retain(|permission| permission != "office.principal");
            previous.updated_at_ms = now_ms;
            (previous.username.clone(), previous.public_view())
        };
        let (next_username, new_owner) = {
            let next = self.accounts.get_mut(input.target_user_id).ok_or_else(|| {
                SecurityError::AccountConflict("Conta de destino não encontrada.".into())
            })?;
            next.is_principal = true;
            next.role = "master_admin".to_owned();
            next.office_role_id = "office_principal".to_owned();
            next.updated_at_ms = now_ms;
            (next.username.clone(), next.public_view())
        };

        let revoked_prev =
            sessions.revoke_all_for_user_in_workspace(&self.workspace_id, &prev_username, None);
        let revoked_next =
            sessions.revoke_all_for_user_in_workspace(&self.workspace_id, &next_username, None);
        Ok(OwnershipTransferResult {
            previous_owner,
            new_owner,
            revoked_sessions: revoked_prev + revoked_next,
        })
    }
}

impl fmt::Debug for WorkspaceAccounts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkspaceAccounts")
            .field("workspace_id", &self.workspace_id)
            .field("accounts_count", &self.accounts.len())
            .field("invites_count", &self.invites.len())
            .field("password_resets_count", &self.password_resets.len())
            .finish()
    }
}

impl fmt::Display for WorkspaceAccounts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "WorkspaceAccounts(workspace_id={}, accounts={}, invites={})",
            self.workspace_id,
            self.accounts.len(),
            self.invites.len()
        )
    }
}

impl Serialize for WorkspaceAccounts {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("WorkspaceAccounts", 3)?;
        state.serialize_field("workspaceId", &self.workspace_id)?;
        state.serialize_field("accounts", &self.public_accounts())?;
        state.serialize_field("invites", &self.public_invites())?;
        state.end()
    }
}
