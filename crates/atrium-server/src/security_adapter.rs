//! Adaptador real de autenticação e segurança: [`atrium_security`].
//!
//! Persiste `security.json` e o snapshot cifrado `sessions.enc.json` no diretório
//! de dados (0600, escrita atômica), usando scrypt (`SENDA_PASSWORD`), sessões
//! com TTL/inatividade/revogação/snapshot persistente, CSRF em tempo constante,
//! MFA (enroll/verify/disable/rotate) com TOTP RFC 6238 anti-replay e códigos de
//! recuperação de uso único, step-up por escopo com cache anti-replay persistido,
//! troca/redefinição de senha, convites, papéis, transferência de titularidade,
//! dispositivo confiável, RBAC (`RoleCatalog`) e throttle persistido nos mesmos
//! `loginAttempts` do Senda. Segredos nunca aparecem em `Debug`, respostas ou logs.

#[path = "security_account.rs"]
mod security_account;

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use atrium_security::{
    add_trusted_device, assert_no_exclusive_principal_permission,
    assert_principal_mutation_allowed, begin_mfa_enroll, confirm_mfa_enroll, constant_time_eq_str,
    consume_recovery_code, consume_step_up_proof, decrypt_text, encrypt_text, find_trusted_device,
    generate_recovery_codes, generate_salt_base64, generate_totp, generate_totp_secret,
    hash_password, issue_step_up_proof, match_totp_step, random_token_base64url,
    regenerate_recovery_codes, retain_trusted_devices, rotate_mfa_totp, sha256_base64url,
    sha256_hex, sign_setup_token, totp_counter_at, validate_password_strength,
    verify_mfa_second_factor, verify_password, verify_setup_token, verify_step_up_proof_with_cache,
    AcceptInviteInput, AesGcmPayload, CreateInviteInput, CustomOfficeRole, EncryptionKey,
    InviteStatus, LoginAttempts, MfaEnrollPurpose, MfaSecondFactor, NewSession,
    OwnershipTransferInput, RoleCatalog, RoleChangeInput, SecretBytes, SecretString, SecurityError,
    Session, SessionStore, SetupTokenPayload, StepUpContext, StepUpReplayCache, StepUpScope,
    TotpReplayGuard, TrustedDevice, DEFAULT_MFA_ISSUER, INVITE_DEFAULT_TTL_MS,
    LOGIN_ATTEMPT_MAX_ENTRIES, MAX_ACCOUNTS_PER_WORKSPACE, MAX_INVITE_TOKEN_BYTES,
    MAX_PASSWORD_RESET_TOKEN_BYTES, PASSWORD_RESET_DEFAULT_TTL_MS, STEP_UP_MAX_TTL_MS,
    STEP_UP_RECOMMENDED_TTL_MS,
};
use atrium_storage::atomic::{
    atomic_write_bytes, ensure_private_dir_no_symlink, read_bytes_limited_no_symlink,
    remove_file_no_symlink,
};
use atrium_storage::{format_iso8601_ms, parse_iso8601_ms};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ports::{
    AcceptInviteDtoInput, AcceptedInviteUserDto, AdminInviteDto, AdminUserDto, AuthContext,
    AuthError, AuthService, AuthStatus, AuthUser, ChangeUserRoleDtoInput, Clock,
    CreateInviteDtoInput, CreatedInviteDto, LoginInput, LoginOutcome, MfaDisableInput,
    MfaEnrollChallengeDto, MfaRotateAction, MfaRotateInput, MfaRotateOutcome, MfaVerifyInput,
    MfaVerifyOutcome, NoopAuditPasswordResetDelivery, OwnershipTransferDto, PasswordChangeDtoInput,
    PasswordChangeOutcome, PasswordForgotDtoInput, PasswordResetDelivery, PasswordResetDtoInput,
    PasswordResetMessage, RotatedSession, SessionInfo, SetupBeginOutcome, SetupInput,
    SetupVerifyInput, StepUpIssueInput, StepUpIssuedDto, TrustedDeviceDto,
    PASSWORD_RESET_PUBLIC_MESSAGE, SESSIONS_SNAPSHOT_FILE_NAME,
};

use self::security_account::{
    accepted_user_dto, admin_invite_dto, admin_user_dto, apply_mfa_config,
    apply_workspace_accounts, build_mfa_config, build_workspace_accounts, clone_session_store,
    load_sessions_snapshot, map_security_error, mfa_challenge_dto, mfa_verify_outcome,
    persist_security_and_sessions, resolve_role_pair, seal_sessions_for_disk,
    set_session_mfa_verified, stored_status_to_account, strip_whitespace, sync_step_up_state,
    validate_and_prune_security_extensions, StoredInvite, StoredPasswordReset,
    StoredPendingMfaEnroll, StoredStepUpEntry, StoredStepUpMfaGrant,
};

const DEFAULT_WORKSPACE_ID: &str = "ws-default";
const DEFAULT_WORKSPACE_NAME: &str = "Escritório Principal";
const SETUP_TOKEN_TTL_MS: u64 = 10 * 60 * 1000;
const SETUP_MAX_VERIFICATION_ATTEMPTS: u32 = 5;
const SESSION_THROTTLE_MESSAGE: &str = "Muitas tentativas. Aguarde antes de tentar novamente.";

fn default_workspace_id() -> String {
    DEFAULT_WORKSPACE_ID.to_string()
}

fn default_workspace_name() -> String {
    DEFAULT_WORKSPACE_NAME.to_string()
}

fn default_status() -> String {
    "active".to_string()
}

fn default_access_mode() -> String {
    "shadow".to_string()
}

fn default_role() -> String {
    "collaborator".to_string()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredUser {
    #[serde(default)]
    id: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    oab: String,
    #[serde(default)]
    oab_uf: String,
    #[serde(default)]
    judicial_monitoring_enabled: bool,
    #[serde(default = "default_workspace_id")]
    workspace_id: String,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default)]
    office_role_id: String,
    #[serde(default = "default_status")]
    status: String,
    #[serde(default)]
    mfa_enabled: Option<bool>,
    #[serde(default)]
    salt: String,
    #[serde(default)]
    password_hash: String,
    #[serde(default)]
    encrypted_totp: Option<AesGcmPayload>,
    #[serde(default)]
    recovery_salt: Option<String>,
    #[serde(default)]
    recovery_hashes: Vec<String>,
    #[serde(default)]
    totp_last_used_step: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_mfa_enroll: Option<StoredPendingMfaEnroll>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    step_up_mfa_grant: Option<StoredStepUpMfaGrant>,
    #[serde(default)]
    permission_overrides: Vec<String>,
    #[serde(default)]
    member_kind: Option<String>,
    #[serde(default)]
    is_principal: bool,
    #[serde(default)]
    team_ids: Vec<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl fmt::Debug for StoredUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredUser")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("workspace_id", &self.workspace_id)
            .field("role", &self.role)
            .field("office_role_id", &self.office_role_id)
            .field("status", &self.status)
            .field("mfa_enabled", &self.mfa_enabled)
            .field("salt", &"<redigido>")
            .field("password_hash", &"<redigido>")
            .field(
                "encrypted_totp",
                &self.encrypted_totp.as_ref().map(|_| "<redigido>"),
            )
            .field(
                "recovery_salt",
                &self.recovery_salt.as_ref().map(|_| "<redigido>"),
            )
            .field("recovery_hashes_count", &self.recovery_hashes.len())
            .field("pending_mfa_enroll", &self.pending_mfa_enroll)
            .field("step_up_mfa_grant", &self.step_up_mfa_grant)
            .field("is_principal", &self.is_principal)
            .finish()
    }
}

impl StoredUser {
    fn has_active_mfa(&self) -> bool {
        self.mfa_enabled == Some(true)
            || (self.mfa_enabled.is_none() && self.encrypted_totp.is_some())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredWorkspace {
    #[serde(default = "default_workspace_id")]
    id: String,
    #[serde(default = "default_workspace_name")]
    name: String,
    #[serde(default = "default_status")]
    status: String,
    #[serde(default = "default_access_mode")]
    access_mode: String,
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl Default for StoredWorkspace {
    fn default() -> Self {
        Self {
            id: default_workspace_id(),
            name: default_workspace_name(),
            status: default_status(),
            access_mode: default_access_mode(),
            plan: None,
            created_at: None,
            updated_at: None,
            extra: Map::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustedDevicePersisted {
    #[serde(default)]
    id: String,
    #[serde(rename = "tokenHash", default)]
    token_hash: String,
    #[serde(rename = "userAgentHash", default)]
    user_agent_hash: String,
    #[serde(default)]
    username: String,
    #[serde(rename = "workspaceId", default = "default_workspace_id")]
    workspace_id: String,
    #[serde(rename = "createdAt", default)]
    created_at: String,
    #[serde(rename = "expiresAt", default)]
    expires_at: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    label: String,
    #[serde(
        rename = "lastUsedAt",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    last_used_at: Option<u64>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl fmt::Debug for TrustedDevicePersisted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedDevicePersisted")
            .field("id", &self.id)
            .field("token_hash", &"<redigido>")
            .field("user_agent_hash", &"<redigido>")
            .field("username", &self.username)
            .field("workspace_id", &self.workspace_id)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl TrustedDevicePersisted {
    fn from_device(device: &TrustedDevice) -> Self {
        Self {
            id: device.id.clone(),
            token_hash: device.token_hash.clone(),
            user_agent_hash: device.user_agent_hash.clone(),
            username: device.username.clone(),
            workspace_id: device.workspace_id.clone(),
            created_at: format_iso8601_ms(device.created_at_ms.min(i64::MAX as u64) as i64),
            expires_at: device.expires_at_ms,
            label: device.label.clone(),
            last_used_at: device.last_used_at_ms,
            extra: Map::new(),
        }
    }

    fn to_device(&self) -> TrustedDevice {
        TrustedDevice {
            id: self.id.clone(),
            token_hash: self.token_hash.clone(),
            user_agent_hash: self.user_agent_hash.clone(),
            username: self.username.clone(),
            workspace_id: self.workspace_id.clone(),
            created_at_ms: parse_iso8601_ms(&self.created_at)
                .map(|value| value.max(0) as u64)
                .unwrap_or(0),
            expires_at_ms: self.expires_at,
            label: self.label.clone(),
            last_used_at_ms: self.last_used_at,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingSetup {
    #[serde(default)]
    username: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    oab: String,
    #[serde(default)]
    oab_uf: String,
    #[serde(default)]
    judicial_monitoring_enabled: bool,
    #[serde(default = "default_workspace_id")]
    workspace_id: String,
    #[serde(default = "default_workspace_name")]
    workspace_name: String,
    #[serde(default)]
    password_hash: String,
    #[serde(default)]
    salt: String,
    encrypted_totp: AesGcmPayload,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    expires_at: u64,
    #[serde(default)]
    verification_attempts: u32,
    #[serde(default)]
    created_at: String,
}

impl fmt::Debug for PendingSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSetup")
            .field("username", &self.username)
            .field("workspace_id", &self.workspace_id)
            .field("password_hash", &"<redigido>")
            .field("salt", &"<redigido>")
            .field("encrypted_totp", &"<redigido>")
            .field("nonce", &"<redigido>")
            .field("expires_at", &self.expires_at)
            .field("verification_attempts", &self.verification_attempts)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecurityState {
    #[serde(default)]
    configured: bool,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    oab: Option<String>,
    #[serde(default)]
    oab_uf: Option<String>,
    #[serde(default)]
    judicial_monitoring_enabled: bool,
    #[serde(default)]
    password_hash: Option<String>,
    #[serde(default)]
    salt: Option<String>,
    #[serde(default)]
    encrypted_totp: Option<AesGcmPayload>,
    #[serde(default)]
    mfa_enabled: Option<bool>,
    #[serde(default)]
    recovery_salt: Option<String>,
    #[serde(default)]
    recovery_hashes: Vec<String>,
    #[serde(default)]
    totp_last_used_step: Option<u64>,
    #[serde(default)]
    users: Vec<StoredUser>,
    #[serde(default = "default_workspace_id")]
    default_workspace_id: String,
    #[serde(default)]
    workspaces: Vec<StoredWorkspace>,
    #[serde(default)]
    trusted_devices: Vec<TrustedDevicePersisted>,
    #[serde(default)]
    office_roles: Vec<CustomOfficeRole>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    invites: Vec<StoredInvite>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    password_resets: Vec<StoredPasswordReset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    step_up_consumed: Vec<StoredStepUpEntry>,
    #[serde(default)]
    pending: Option<PendingSetup>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl fmt::Debug for SecurityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityState")
            .field("configured", &self.configured)
            .field("default_workspace_id", &self.default_workspace_id)
            .field("users_count", &self.users.len())
            .field("workspaces_count", &self.workspaces.len())
            .field("trusted_devices_count", &self.trusted_devices.len())
            .field("invites_count", &self.invites.len())
            .field("password_resets_count", &self.password_resets.len())
            .field("step_up_consumed_count", &self.step_up_consumed.len())
            .field("has_pending_setup", &self.pending.is_some())
            .finish()
    }
}

impl SecurityState {
    fn fresh() -> Self {
        Self {
            configured: false,
            username: None,
            display_name: None,
            email: None,
            oab: None,
            oab_uf: None,
            judicial_monitoring_enabled: false,
            password_hash: None,
            salt: None,
            encrypted_totp: None,
            mfa_enabled: None,
            recovery_salt: None,
            recovery_hashes: Vec::new(),
            totp_last_used_step: None,
            users: Vec::new(),
            default_workspace_id: default_workspace_id(),
            workspaces: Vec::new(),
            trusted_devices: Vec::new(),
            office_roles: Vec::new(),
            invites: Vec::new(),
            password_resets: Vec::new(),
            step_up_consumed: Vec::new(),
            pending: None,
            created_at: None,
            updated_at: None,
            extra: Map::new(),
        }
    }
}

/// Mapeamento estrito e fail-closed de papel legado para papel de escritório
/// quando `officeRoleId` está ausente: preserva `secretary`, `intern`, etc.,
/// mapeia `collaborator` para `associate` e devolve `unknown` para valores
/// desconhecidos (nunca promove a `associate`).
fn strict_legacy_office_role(role: &str) -> &'static str {
    match role.trim().to_ascii_lowercase().as_str() {
        "master_admin" => "office_principal",
        "admin" => "office_manager",
        "collaborator" => "associate",
        "office_principal" => "office_principal",
        "office_manager" => "office_manager",
        "partner" => "partner",
        "associate" => "associate",
        "contractor" => "contractor",
        "paralegal" => "paralegal",
        "intern" => "intern",
        "secretary" => "secretary",
        "finance" => "finance",
        "operations" => "operations",
        _ => "unknown",
    }
}

fn normalize_state(state: &mut SecurityState, now_ms: u64) {
    if state.default_workspace_id.trim().is_empty() {
        state.default_workspace_id = default_workspace_id();
    }
    state.configured = state.configured || !state.users.is_empty();
    if state.workspaces.is_empty() {
        let workspace = StoredWorkspace {
            id: state.default_workspace_id.clone(),
            created_at: state.created_at.clone(),
            updated_at: state.updated_at.clone(),
            ..Default::default()
        };
        state.workspaces.push(workspace);
    }
    if state.users.is_empty() && state.configured {
        if let (Some(username), Some(password_hash), Some(salt)) = (
            state.username.clone(),
            state.password_hash.clone(),
            state.salt.clone(),
        ) {
            if !username.trim().is_empty() && !password_hash.is_empty() && !salt.is_empty() {
                let mfa_enabled = state
                    .mfa_enabled
                    .or_else(|| state.encrypted_totp.as_ref().map(|_| true));
                state.users.push(StoredUser {
                    id: "usr-master-1".to_string(),
                    username,
                    display_name: state
                        .display_name
                        .clone()
                        .unwrap_or_else(|| "Administrador".to_string()),
                    email: state.email.clone().unwrap_or_default(),
                    oab: state.oab.clone().unwrap_or_default(),
                    oab_uf: state.oab_uf.clone().unwrap_or_default(),
                    judicial_monitoring_enabled: state.judicial_monitoring_enabled,
                    workspace_id: state.default_workspace_id.clone(),
                    role: "master_admin".to_string(),
                    office_role_id: "office_principal".to_string(),
                    status: "active".to_string(),
                    mfa_enabled,
                    salt,
                    password_hash,
                    encrypted_totp: state.encrypted_totp.clone(),
                    recovery_salt: state.recovery_salt.clone(),
                    recovery_hashes: state.recovery_hashes.clone(),
                    totp_last_used_step: state.totp_last_used_step,
                    pending_mfa_enroll: None,
                    step_up_mfa_grant: None,
                    permission_overrides: Vec::new(),
                    member_kind: None,
                    is_principal: true,
                    team_ids: Vec::new(),
                    created_at: state.created_at.clone(),
                    updated_at: state.updated_at.clone(),
                    extra: Map::new(),
                });
            }
        }
    }
    let default_workspace = state.default_workspace_id.clone();
    for user in &mut state.users {
        if user.workspace_id.trim().is_empty() {
            user.workspace_id = default_workspace.clone();
        }
        if user.role.trim().is_empty() {
            user.role = default_role();
        }
        if user.office_role_id.trim().is_empty() {
            user.office_role_id = strict_legacy_office_role(&user.role).to_string();
        }
        if user.status.trim().is_empty() {
            user.status = default_status();
        }
        if user.id.trim().is_empty() {
            user.id = format!("user-{}", user.username);
        }
    }
    state
        .trusted_devices
        .retain(|device| device.expires_at > now_ms && !device.token_hash.is_empty());
    let mut devices: Vec<TrustedDevice> = state
        .trusted_devices
        .iter()
        .map(TrustedDevicePersisted::to_device)
        .collect();
    retain_trusted_devices(&mut devices, now_ms);
    let kept: HashSet<String> = devices
        .into_iter()
        .map(|device| device.token_hash)
        .collect();
    state
        .trusted_devices
        .retain(|device| kept.contains(&device.token_hash));
}

pub(super) const MAX_SECURITY_FILE_BYTES: usize = 8 * 1024 * 1024;

/// Máximo de cópias em quarentena por tipo de arquivo (`prefix`).
const MAX_QUARANTINED_FILES: usize = 10;

/// Preserva em `recovery/` (`0700`/`0600`) uma cópia dos bytes corrompidos.
///
/// O nome deriva do SHA-256 do conteúdo, então reinícios repetidos com o mesmo
/// arquivo não acumulam cópias. Mantém no máximo [`MAX_QUARANTINED_FILES`] por
/// `prefix`, descartando as mais antigas; o original nunca é tocado.
pub(super) fn quarantine_corrupt_security_file(
    original_path: &Path,
    prefix: &str,
    extension: &str,
    raw_bytes: &[u8],
) {
    let Some(data_dir) = original_path.parent() else {
        return;
    };
    let recovery_dir = data_dir.join("recovery");
    if ensure_private_dir_no_symlink(&recovery_dir).is_err() {
        return;
    }
    let digest = atrium_security::sha256_hex(raw_bytes);
    let file_name = format!(
        "{prefix}-{}.{extension}",
        digest.chars().take(16).collect::<String>()
    );
    let target = recovery_dir.join(&file_name);
    let already_quarantined = matches!(
        read_bytes_limited_no_symlink(&target, raw_bytes.len()),
        Ok(Some(existing)) if existing == raw_bytes
    );
    if !already_quarantined && atomic_write_bytes(&target, raw_bytes).is_err() {
        return;
    }
    prune_quarantine(&recovery_dir, prefix, extension, &file_name);
}

/// Remove as cópias mais antigas de `prefix` além do teto, preservando sempre
/// `keep` (a cópia do arquivo corrompido atual).
fn prune_quarantine(recovery_dir: &Path, prefix: &str, extension: &str, keep: &str) {
    let Ok(entries) = std::fs::read_dir(recovery_dir) else {
        return;
    };
    let name_prefix = format!("{prefix}-");
    let name_suffix = format!(".{extension}");
    let mut others: Vec<(std::time::SystemTime, String)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_string();
            if name == keep || !name.starts_with(&name_prefix) || !name.ends_with(&name_suffix) {
                return None;
            }
            // `DirEntry::metadata` não segue links simbólicos.
            let metadata = entry.metadata().ok().filter(|meta| meta.is_file())?;
            Some((metadata.modified().ok()?, name))
        })
        .collect();
    others.sort_unstable_by(|left, right| right.cmp(left));
    for (_, name) in others.into_iter().skip(MAX_QUARANTINED_FILES - 1) {
        let _ = remove_file_no_symlink(&recovery_dir.join(name));
    }
}

fn load_state(path: &Path, now_ms: u64) -> Result<(SecurityState, LoginAttempts), AuthError> {
    let Some(bytes) = read_bytes_limited_no_symlink(path, MAX_SECURITY_FILE_BYTES)
        .map_err(|_| AuthError::Internal)?
    else {
        return Ok((SecurityState::fresh(), LoginAttempts::new()));
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        quarantine_corrupt_security_file(path, "security-corrupt", "json", &bytes);
        return Err(AuthError::Internal);
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        quarantine_corrupt_security_file(path, "security-corrupt", "json", &bytes);
        return Err(AuthError::Internal);
    };
    if !value.is_object() {
        quarantine_corrupt_security_file(path, "security-corrupt", "json", &bytes);
        return Err(AuthError::Internal);
    }
    let Ok(mut state) = serde_json::from_value::<SecurityState>(value.clone()) else {
        quarantine_corrupt_security_file(path, "security-corrupt", "json", &bytes);
        return Err(AuthError::Internal);
    };
    let (attempts, _) = LoginAttempts::hydrate_from_security_state(&value, now_ms);
    normalize_state(&mut state, now_ms);
    Ok((state, attempts))
}

struct AuthInner {
    state: SecurityState,
    sessions: SessionStore,
    attempts: LoginAttempts,
    roles: RoleCatalog,
    step_up_cache: StepUpReplayCache,
}

/// Serviço real de autenticação e sessão apoiado em `atrium-security`.
pub struct SecurityAuthService {
    security_path: PathBuf,
    sessions_path: PathBuf,
    key: Arc<EncryptionKey>,
    session_secret: SecretBytes,
    clock: Arc<dyn Clock>,
    reset_delivery: Arc<dyn PasswordResetDelivery>,
    inner: Mutex<AuthInner>,
}

type ValidatedSetup = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
);

impl SecurityAuthService {
    /// Abre (ou cria em memória) `security.json` e hidrata `sessions.enc.json`
    /// do diretório de dados quando presente.
    pub fn new(
        data_dir: impl AsRef<Path>,
        key: EncryptionKey,
        session_secret: Vec<u8>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AuthError> {
        if session_secret.len() < 32 {
            return Err(AuthError::Internal);
        }
        let directory = data_dir.as_ref();
        let security_path = directory.join("security.json");
        let sessions_path = directory.join(SESSIONS_SNAPSHOT_FILE_NAME);
        let now_ms = clock.now_unix_ms();
        let (mut state, attempts) = load_state(&security_path, now_ms)?;
        let step_up_cache = validate_and_prune_security_extensions(&mut state, now_ms)?;
        let sessions = load_sessions_snapshot(&sessions_path, &key, &mut state, now_ms)?;
        let mut roles = RoleCatalog::new();
        roles.register_roles(&state.office_roles);
        Ok(Self {
            security_path,
            sessions_path,
            key: Arc::new(key),
            session_secret: SecretBytes::new(session_secret),
            clock,
            reset_delivery: Arc::new(NoopAuditPasswordResetDelivery),
            inner: Mutex::new(AuthInner {
                state,
                sessions,
                attempts,
                roles,
                step_up_cache,
            }),
        })
    }

    /// Injeta a porta fora-de-banda de entrega de tokens de redefinição de senha.
    pub fn with_password_reset_delivery(
        mut self,
        delivery: Arc<dyn PasswordResetDelivery>,
    ) -> Self {
        self.reset_delivery = delivery;
        self
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_unix_ms()
    }

    fn iso_now(&self) -> String {
        let now = self.now_ms().min(i64::MAX as u64) as i64;
        format_iso8601_ms(now)
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, AuthInner>, AuthError> {
        self.inner.lock().map_err(|_| AuthError::Internal)
    }

    fn serialize_security_parts(
        state: &SecurityState,
        attempts: &LoginAttempts,
    ) -> Result<Vec<u8>, AuthError> {
        let mut value = serde_json::to_value(state).map_err(|_| AuthError::Internal)?;
        attempts
            .write_to_security_state(&mut value)
            .map_err(|_| AuthError::Internal)?;
        serde_json::to_vec_pretty(&value).map_err(|_| AuthError::Internal)
    }

    fn persist_parts(
        &self,
        state: &SecurityState,
        attempts: &LoginAttempts,
    ) -> Result<(), AuthError> {
        let bytes = Self::serialize_security_parts(state, attempts)?;
        atomic_write_bytes(&self.security_path, &bytes).map_err(|_| AuthError::Internal)
    }

    fn persist_sessions_only(
        &self,
        state: &SecurityState,
        sessions: &SessionStore,
        now_ms: u64,
    ) -> Result<(), AuthError> {
        let bytes = seal_sessions_for_disk(&self.key, state, sessions, now_ms)?;
        atomic_write_bytes(&self.sessions_path, &bytes).map_err(|_| AuthError::Internal)
    }

    fn persist_both(
        &self,
        state: &SecurityState,
        attempts: &LoginAttempts,
        sessions: &SessionStore,
        now_ms: u64,
    ) -> Result<(), AuthError> {
        let security_bytes = Self::serialize_security_parts(state, attempts)?;
        let sessions_bytes = seal_sessions_for_disk(&self.key, state, sessions, now_ms)?;
        persist_security_and_sessions(
            &self.security_path,
            &self.sessions_path,
            &security_bytes,
            &sessions_bytes,
        )
    }

    fn record_failures_locked(
        &self,
        inner: &mut AuthInner,
        keys: &[&str],
        now: u64,
    ) -> Result<(), AuthError> {
        let mut next_attempts = inner.attempts.clone();
        next_attempts.record_failures(keys, now);
        self.persist_parts(&inner.state, &next_attempts)?;
        inner.attempts = next_attempts;
        Ok(())
    }

    fn find_user_index(state: &SecurityState, identifier: &str) -> Option<usize> {
        let normalized = identifier.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return None;
        }
        state.users.iter().position(|user| {
            user.username.trim().to_ascii_lowercase() == normalized
                || (!user.email.is_empty() && user.email.to_ascii_lowercase() == normalized)
        })
    }

    fn master_user_index(state: &SecurityState) -> Option<usize> {
        state
            .users
            .iter()
            .position(|user| user.role == "master_admin")
            .or_else(|| {
                state.username.as_deref().and_then(|master| {
                    let normalized = master.trim().to_ascii_lowercase();
                    state
                        .users
                        .iter()
                        .position(|user| user.username.trim().to_ascii_lowercase() == normalized)
                })
            })
            .or_else(|| (!state.users.is_empty()).then_some(0))
    }

    fn sync_master_legacy(state: &mut SecurityState) {
        let Some(index) = Self::master_user_index(state) else {
            return;
        };
        let master = state.users[index].clone();
        state.configured = true;
        state.username = Some(master.username);
        state.display_name = Some(master.display_name);
        state.email = Some(master.email);
        state.oab = Some(master.oab);
        state.oab_uf = Some(master.oab_uf);
        state.judicial_monitoring_enabled = master.judicial_monitoring_enabled;
        state.password_hash = Some(master.password_hash);
        state.salt = Some(master.salt);
        state.encrypted_totp = master.encrypted_totp;
        state.mfa_enabled = master.mfa_enabled;
        state.recovery_salt = master.recovery_salt;
        state.recovery_hashes = master.recovery_hashes;
        state.totp_last_used_step = master.totp_last_used_step;
    }

    fn require_active_session_user_index(
        inner: &mut AuthInner,
        session_token: &str,
        now_ms: u64,
    ) -> Result<(usize, String), AuthError> {
        let session = inner
            .sessions
            .authenticate(session_token, now_ms)
            .ok_or(AuthError::InvalidCredentials)?;
        let normalized = session.username.trim().to_ascii_lowercase();
        let index = inner
            .state
            .users
            .iter()
            .position(|user| user.username.trim().to_ascii_lowercase() == normalized)
            .ok_or(AuthError::InvalidCredentials)?;
        let user = &inner.state.users[index];
        if user.status != "active" || (!session.user_id.is_empty() && user.id != session.user_id) {
            return Err(AuthError::InvalidCredentials);
        }
        let workspace_id = Self::effective_workspace_id(&inner.state, user);
        if workspace_id != inner.state.default_workspace_id {
            return Err(AuthError::WorkspaceMismatch);
        }
        let Some(workspace) = Self::workspace_for(&inner.state, &workspace_id) else {
            return Err(AuthError::InvalidCredentials);
        };
        if workspace.status != "active" {
            return Err(AuthError::InvalidCredentials);
        }
        Ok((index, workspace_id))
    }

    fn actor_has_any_permission(
        inner: &AuthInner,
        user: &StoredUser,
        workspace_id: &str,
        permissions: &[&str],
    ) -> bool {
        let office_role_id = Self::effective_office_role(user);
        if office_role_id.eq_ignore_ascii_case("secretary")
            || user.role.trim().eq_ignore_ascii_case("secretary")
        {
            return false;
        }
        if Self::effective_is_principal(user, &office_role_id) {
            return true;
        }
        permissions.iter().any(|permission| {
            inner.roles.has_permission(
                &office_role_id,
                &user.permission_overrides,
                permission,
                workspace_id,
            )
        })
    }

    fn parse_second_factor<'a>(
        code: Option<&'a str>,
        recovery_code: Option<&'a str>,
    ) -> Option<MfaSecondFactor<'a>> {
        let code = code.map(str::trim).filter(|value| !value.is_empty());
        let recovery = recovery_code
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if let Some(raw) = code {
            let clean: String = raw.chars().filter(|ch| !ch.is_whitespace()).collect();
            if clean.len() == 6 && clean.bytes().all(|byte| byte.is_ascii_digit()) {
                return Some(MfaSecondFactor::Totp(raw));
            }
            return Some(MfaSecondFactor::RecoveryCode(raw));
        }
        recovery.map(MfaSecondFactor::RecoveryCode)
    }

    fn verify_second_factor_clean(
        mfa: &mut atrium_security::MfaConfig,
        key: &EncryptionKey,
        code: Option<&str>,
        recovery_code: Option<&str>,
        now_ms: u64,
    ) -> Result<(), SecurityError> {
        let code = code.map(str::trim).filter(|value| !value.is_empty());
        let recovery = recovery_code
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if let Some(raw) = code {
            let clean: String = raw.chars().filter(|ch| !ch.is_whitespace()).collect();
            if clean.len() == 6 && clean.bytes().all(|byte| byte.is_ascii_digit()) {
                return verify_mfa_second_factor(mfa, key, MfaSecondFactor::Totp(&clean), now_ms);
            }
            return verify_mfa_second_factor(mfa, key, MfaSecondFactor::RecoveryCode(raw), now_ms);
        }
        match recovery {
            Some(raw) => {
                verify_mfa_second_factor(mfa, key, MfaSecondFactor::RecoveryCode(raw), now_ms)
            }
            None => Err(SecurityError::Unauthenticated),
        }
    }

    fn revoke_devices_for_user(
        state: &mut SecurityState,
        workspace_id: &str,
        username: &str,
    ) -> usize {
        let before = state.trusted_devices.len();
        state.trusted_devices.retain(|device| {
            !(device.workspace_id == workspace_id
                && device.username.trim().eq_ignore_ascii_case(username.trim()))
        });
        before - state.trusted_devices.len()
    }

    /// Revoga **todas** as sessões do usuário no workspace (inclusive a atual) e
    /// emite uma sessão nova, com token e CSRF novos, a partir do estado já
    /// atualizado. Não persiste: o chamador grava `next_sessions` de forma
    /// atômica com `security.json`.
    fn rotate_user_sessions(
        roles: &RoleCatalog,
        next_sessions: &mut SessionStore,
        user: &StoredUser,
        workspace_id: &str,
        mfa_verified: bool,
        now_ms: u64,
    ) -> Result<RotatedSession, AuthError> {
        let revoked =
            next_sessions.revoke_all_for_user_in_workspace(workspace_id, &user.username, None);
        let office_role_id = Self::effective_office_role(user);
        let permissions =
            roles.resolve_permissions(&office_role_id, &user.permission_overrides, workspace_id);
        let is_principal = Self::effective_is_principal(user, &office_role_id);
        let created = next_sessions
            .create(
                NewSession {
                    user_id: user.id.clone(),
                    username: user.username.clone(),
                    role: user.role.clone(),
                    office_role_id,
                    workspace_id: workspace_id.to_string(),
                    permissions,
                    is_principal,
                    team_ids: user.team_ids.clone(),
                    mfa_verified,
                    trusted_device: false,
                },
                now_ms,
            )
            .map_err(|_| AuthError::Internal)?;
        Ok(RotatedSession {
            token: SecretString::new(created.token),
            csrf_token: SecretString::new(created.session.csrf_token.clone()),
            // A sessão atual é substituída, não encerrada: conta só as outras.
            other_sessions_revoked: revoked.saturating_sub(1),
        })
    }

    fn workspace_for<'a>(
        state: &'a SecurityState,
        workspace_id: &str,
    ) -> Option<&'a StoredWorkspace> {
        state
            .workspaces
            .iter()
            .find(|workspace| workspace.id == workspace_id)
            .or_else(|| {
                state
                    .workspaces
                    .iter()
                    .find(|workspace| workspace.id == state.default_workspace_id)
            })
    }

    fn effective_office_role(user: &StoredUser) -> String {
        if user.office_role_id.trim().is_empty() {
            strict_legacy_office_role(&user.role).to_string()
        } else {
            user.office_role_id.clone()
        }
    }

    fn effective_workspace_id(state: &SecurityState, user: &StoredUser) -> String {
        if user.workspace_id.trim().is_empty() {
            state.default_workspace_id.clone()
        } else {
            user.workspace_id.clone()
        }
    }

    fn effective_is_principal(user: &StoredUser, office_role_id: &str) -> bool {
        user.is_principal || user.role == "master_admin" || office_role_id == "office_principal"
    }

    fn public_user(user: &StoredUser, permissions: Vec<String>) -> AuthUser {
        AuthUser {
            id: user.id.clone(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            role: user.role.clone(),
            oab: (!user.oab.trim().is_empty()).then(|| user.oab.clone()),
            oab_uf: (!user.oab_uf.trim().is_empty()).then(|| user.oab_uf.clone()),
            judicial_monitoring_enabled: user.judicial_monitoring_enabled,
            workspace_id: user.workspace_id.clone(),
            office_role_id: Self::effective_office_role(user),
            permissions,
            is_principal: Self::effective_is_principal(user, &Self::effective_office_role(user)),
            team_ids: user.team_ids.clone(),
            mfa_enabled: user.has_active_mfa(),
        }
    }

    fn session_info_for(inner: &AuthInner, session: &Session) -> Option<SessionInfo> {
        let normalized = session.username.trim().to_ascii_lowercase();
        let index = inner
            .state
            .users
            .iter()
            .position(|user| user.username.trim().to_ascii_lowercase() == normalized)?;
        let user = &inner.state.users[index];
        if user.status != "active" {
            return None;
        }
        let workspace_id = Self::effective_workspace_id(&inner.state, user);
        // Invariante single-workspace por `data_dir` (`sessions.enc.json` único).
        if workspace_id != inner.state.default_workspace_id {
            return None;
        }
        let workspace = Self::workspace_for(&inner.state, &workspace_id)?;
        if workspace.status != "active" {
            return None;
        }
        let office_role_id = Self::effective_office_role(user);
        let permissions = inner.roles.resolve_permissions(
            &office_role_id,
            &user.permission_overrides,
            &workspace_id,
        );
        let is_principal = Self::effective_is_principal(user, &office_role_id);
        let auth_user = Self::public_user(user, permissions.clone());
        Some(SessionInfo {
            user: auth_user,
            csrf_token: session.csrf_token.clone(),
            expires_at_unix: (session.expires_at_ms / 1000) as i64,
            workspace_id,
            access_mode: workspace.access_mode.clone(),
            office_role_id,
            permissions,
            is_principal,
            team_ids: user.team_ids.clone(),
        })
    }

    fn resolve_token_locked(
        inner: &mut AuthInner,
        token: &str,
        now_ms: u64,
    ) -> Option<SessionInfo> {
        let session = inner.sessions.authenticate(token, now_ms)?;
        match Self::session_info_for(inner, &session) {
            Some(info) => Some(info),
            None => {
                inner.sessions.revoke(token);
                None
            }
        }
    }

    fn find_trusted_index(
        state: &SecurityState,
        token: Option<&str>,
        user_agent: &str,
        now_ms: u64,
    ) -> Option<usize> {
        let token = token.filter(|value| !value.is_empty())?;
        let devices: Vec<TrustedDevice> = state
            .trusted_devices
            .iter()
            .map(TrustedDevicePersisted::to_device)
            .collect();
        let found = find_trusted_device(&devices, token, user_agent, now_ms)?;
        devices.iter().position(|device| device.id == found.id)
    }

    /// Nome de usuário da conta `(workspace_id, user_id)`: os dispositivos são
    /// gravados por nome, que é único na instalação.
    fn account_username(
        state: &SecurityState,
        workspace_id: &str,
        user_id: &str,
    ) -> Option<String> {
        if user_id.trim().is_empty() {
            return None;
        }
        state
            .users
            .iter()
            .find(|user| {
                user.id == user_id && Self::effective_workspace_id(state, user) == workspace_id
            })
            .map(|user| user.username.clone())
    }

    fn is_current_device(device: &TrustedDevicePersisted, token_hash: Option<&str>) -> bool {
        token_hash.is_some_and(|hash| constant_time_eq_str(&device.token_hash, hash))
    }

    fn trusted_token_hash(token: Option<&str>) -> Option<String> {
        token
            .filter(|value| !value.is_empty())
            .map(|value| sha256_base64url(value.as_bytes()))
    }

    /// O dispositivo confiável apresentado pertence a este usuário **e** a este
    /// workspace? Serve apenas para dispensar o segundo fator depois da senha
    /// correta; nunca abre nem renova sessão sozinho.
    fn trusted_device_matches_user(
        state: &SecurityState,
        ctx: &AuthContext,
        username: &str,
        workspace_id: &str,
        now_ms: u64,
    ) -> bool {
        Self::find_trusted_index(state, ctx.trusted_token.as_deref(), &ctx.user_agent, now_ms)
            .and_then(|index| state.trusted_devices.get(index))
            .is_some_and(|device| {
                device.workspace_id == workspace_id
                    && device.username.trim().eq_ignore_ascii_case(username.trim())
            })
    }

    fn status_for_locked(inner: &mut AuthInner, ctx: &AuthContext, now_ms: u64) -> AuthStatus {
        let configured = inner.state.configured || !inner.state.users.is_empty();
        let trusted_present = Self::find_trusted_index(
            &inner.state,
            ctx.trusted_token.as_deref(),
            &ctx.user_agent,
            now_ms,
        )
        .is_some();
        for token in &ctx.session_tokens {
            if let Some(info) = Self::resolve_token_locked(inner, token, now_ms) {
                return AuthStatus {
                    configured,
                    authenticated: true,
                    user: Some(info.user),
                    csrf_token: Some(info.csrf_token),
                    mfa_required: false,
                    trusted_device: trusted_present,
                };
            }
        }
        AuthStatus {
            configured,
            authenticated: false,
            user: None,
            csrf_token: None,
            mfa_required: false,
            trusted_device: trusted_present,
        }
    }

    fn validate_setup_input(input: &SetupInput) -> Result<ValidatedSetup, AuthError> {
        let username = input.username.trim().to_ascii_lowercase();
        let valid_username = (3..=32).contains(&username.chars().count())
            && username.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
            });
        if !valid_username {
            return Err(AuthError::Validation(
                "Informe um nome de usuário válido (3 a 32 caracteres: letras, números, \
                 ponto, hífen ou sublinhado)."
                    .to_string(),
            ));
        }
        let display_name = input.display_name.trim().to_string();
        if !(3..=100).contains(&display_name.chars().count()) {
            return Err(AuthError::Validation(
                "Informe o nome completo do responsável (3 a 100 caracteres).".to_string(),
            ));
        }
        let email = input.email.trim().to_ascii_lowercase();
        if !email.is_empty() && !valid_email(&email) {
            return Err(AuthError::Validation(
                "Informe um endereço de e-mail válido.".to_string(),
            ));
        }
        atrium_security::validate_password_strength(&input.password)
            .map_err(|error| AuthError::Validation(error.to_string()))?;
        let oab = input
            .oab
            .as_deref()
            .map(|value| value.trim().to_ascii_uppercase())
            .filter(|value| !value.is_empty());
        let oab_uf = input
            .oab_uf
            .as_deref()
            .map(|value| value.trim().to_ascii_uppercase())
            .filter(|value| !value.is_empty());
        if let Some(number) = &oab {
            if !(3..=20).contains(&number.chars().count())
                || !number.chars().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '.' | '/' | '-')
                })
            {
                return Err(AuthError::Validation(
                    "Informe um número de OAB válido.".to_string(),
                ));
            }
        }
        let (oab, oab_uf) = match (oab, oab_uf) {
            (Some(number), Some(uf)) => {
                if uf.len() != 2 || !uf.chars().all(|character| character.is_ascii_alphabetic()) {
                    return Err(AuthError::Validation(
                        "Informe a UF da OAB com duas letras (por exemplo, RS).".to_string(),
                    ));
                }
                (Some(number), Some(uf))
            }
            (None, None) => (None, None),
            (Some(_), None) => {
                return Err(AuthError::Validation(
                    "Informe a UF da OAB ou remova o número da OAB.".to_string(),
                ))
            }
            (None, Some(_)) => {
                return Err(AuthError::Validation(
                    "Informe o número da OAB ou remova a UF.".to_string(),
                ))
            }
        };
        if input.enable_monitoring && (oab.is_none() || oab_uf.is_none()) {
            return Err(AuthError::Validation(
                "Informe a OAB e a UF para ativar o monitoramento automático.".to_string(),
            ));
        }
        let workspace_name = input
            .workspace_name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.chars().take(120).collect::<String>())
            .unwrap_or_else(default_workspace_name);
        Ok((username, display_name, email, oab, oab_uf, workspace_name))
    }
}

fn valid_email(email: &str) -> bool {
    if email.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

fn throttled_from(error: SecurityError) -> AuthError {
    match error {
        SecurityError::Throttled { retry_after_secs } => AuthError::Throttled {
            message: SESSION_THROTTLE_MESSAGE.to_string(),
            retry_after_secs: Some(retry_after_secs),
        },
        _ => AuthError::Internal,
    }
}

impl AuthService for SecurityAuthService {
    fn status(&self, session_token: Option<&str>) -> AuthStatus {
        let Ok(mut inner) = self.lock_inner() else {
            return AuthStatus {
                configured: false,
                authenticated: false,
                user: None,
                csrf_token: None,
                mfa_required: false,
                trusted_device: false,
            };
        };
        let now = self.now_ms();
        let configured = inner.state.configured || !inner.state.users.is_empty();
        if let Some(token) = session_token {
            if let Some(info) = Self::resolve_token_locked(&mut inner, token, now) {
                return AuthStatus {
                    configured,
                    authenticated: true,
                    user: Some(info.user),
                    csrf_token: Some(info.csrf_token),
                    mfa_required: false,
                    trusted_device: false,
                };
            }
        }
        AuthStatus {
            configured,
            authenticated: false,
            user: None,
            csrf_token: None,
            mfa_required: false,
            trusted_device: false,
        }
    }

    fn setup(&self, input: SetupInput) -> Result<LoginOutcome, AuthError> {
        match self.setup_begin(input, &AuthContext::default())? {
            SetupBeginOutcome::Session(outcome) => Ok(outcome),
            SetupBeginOutcome::Challenge { .. } => Err(AuthError::Validation(
                "Conclua a configuração pelo desafio TOTP em /api/auth/setup/verify.".to_string(),
            )),
        }
    }

    fn setup_begin(
        &self,
        input: SetupInput,
        ctx: &AuthContext,
    ) -> Result<SetupBeginOutcome, AuthError> {
        let now = {
            let mut inner = self.lock_inner()?;
            if inner.state.configured || !inner.state.users.is_empty() {
                return Err(AuthError::AlreadyConfigured);
            }
            let now = self.now_ms();
            let setup_key = atrium_security::setup_key(ctx.remote_address.as_deref());
            if let Err(error) = inner.attempts.assert_allowed(&setup_key, now) {
                return Err(throttled_from(error));
            }
            let mut next_attempts = inner.attempts.clone();
            next_attempts.register_login_attempt(&setup_key, now);
            self.persist_parts(&inner.state, &next_attempts)?;
            inner.attempts = next_attempts;
            now
        };

        let (username, display_name, email, oab, oab_uf, workspace_name) =
            Self::validate_setup_input(&input)?;
        let salt = generate_salt_base64();
        let password_hash =
            hash_password(&input.password, &salt).map_err(|_| AuthError::Internal)?;
        let totp_secret = generate_totp_secret();
        let encrypted_totp =
            encrypt_text(&self.key, &totp_secret).map_err(|_| AuthError::Internal)?;
        let nonce = random_token_base64url(18).map_err(|_| AuthError::Internal)?;
        let expires_at = now.saturating_add(SETUP_TOKEN_TTL_MS);
        let setup_token = sign_setup_token(
            self.session_secret.expose_secret(),
            &SetupTokenPayload {
                nonce: nonce.clone(),
                expires_at_ms: expires_at,
                purpose: None,
            },
        )
        .map_err(|_| AuthError::Internal)?;
        let workspace_id = default_workspace_id();
        let pending = PendingSetup {
            username: username.clone(),
            display_name,
            email,
            oab: oab.unwrap_or_default(),
            oab_uf: oab_uf.unwrap_or_default(),
            judicial_monitoring_enabled: input.enable_monitoring,
            workspace_id: workspace_id.clone(),
            workspace_name,
            password_hash,
            salt,
            encrypted_totp,
            nonce,
            expires_at,
            verification_attempts: 0,
            created_at: self.iso_now(),
        };

        let mut inner = self.lock_inner()?;
        if inner.state.configured || !inner.state.users.is_empty() {
            return Err(AuthError::AlreadyConfigured);
        }
        let mut next_state = inner.state.clone();
        let updated_at = self.iso_now();
        next_state.pending = Some(pending);
        next_state.updated_at = Some(updated_at);
        self.persist_parts(&next_state, &inner.attempts)?;
        inner.state = next_state;
        let otpauth_url = format!(
            "otpauth://totp/ATRIUM:{username}?secret={totp_secret}&issuer=ATRIUM&algorithm=SHA1&digits=6&period=30"
        );
        Ok(SetupBeginOutcome::Challenge {
            setup_token,
            manual_secret: totp_secret,
            otpauth_url,
            expires_at_ms: expires_at,
        })
    }

    fn setup_verify(
        &self,
        input: SetupVerifyInput,
        _ctx: &AuthContext,
    ) -> Result<LoginOutcome, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let Some(pending) = inner.state.pending.clone() else {
            return Err(AuthError::Unauthorized(
                "A configuração expirou. Recomece o cadastro.".to_string(),
            ));
        };
        if !verify_setup_token(
            self.session_secret.expose_secret(),
            &input.setup_token,
            &pending.nonce,
            pending.expires_at,
            None,
            now,
        ) {
            return Err(AuthError::Unauthorized(
                "A configuração expirou. Recomece o cadastro.".to_string(),
            ));
        }
        if pending.verification_attempts >= SETUP_MAX_VERIFICATION_ATTEMPTS {
            return Err(AuthError::Throttled {
                message: "Recomece a configuração para gerar um novo código de configuração."
                    .to_string(),
                retry_after_secs: None,
            });
        }
        let mut next_state = inner.state.clone();
        if let Some(current) = next_state.pending.as_mut() {
            current.verification_attempts = current.verification_attempts.saturating_add(1);
        }
        self.persist_parts(&next_state, &inner.attempts)?;
        inner.state = next_state;

        let mut mfa_enabled = false;
        let mut encrypted_totp = None;
        let mut recovery_codes = Vec::new();
        let mut recovery_salt = None;
        let mut recovery_hashes = Vec::new();
        let mut totp_last_used_step = None;
        if !input.skip_mfa {
            let Some(code) = input.code.as_deref() else {
                return Err(AuthError::Validation(
                    "Informe o código do autenticador para concluir a configuração inicial."
                        .to_string(),
                ));
            };
            let code = code.trim();
            if code.is_empty() {
                return Err(AuthError::Validation(
                    "Informe o código do autenticador para concluir a configuração inicial."
                        .to_string(),
                ));
            }
            let secret = decrypt_text(&self.key, &pending.encrypted_totp).map_err(|_| {
                AuthError::Unauthorized("Código de autenticação inválido.".to_string())
            })?;
            let mut guard = TotpReplayGuard::new(None);
            let Ok(step) = guard.verify_and_consume(&secret, code, now) else {
                return Err(AuthError::Unauthorized(
                    "Código de autenticação inválido.".to_string(),
                ));
            };
            totp_last_used_step = Some(step);
            mfa_enabled = true;
            encrypted_totp = Some(pending.encrypted_totp.clone());
            let generated = generate_recovery_codes().map_err(|_| AuthError::Internal)?;
            recovery_codes = generated.codes;
            recovery_salt = Some(generated.salt_base64);
            recovery_hashes = generated.hashes_base64url;
        }

        let iso = self.iso_now();
        let workspace_id = if pending.workspace_id.trim().is_empty() {
            inner.state.default_workspace_id.clone()
        } else {
            pending.workspace_id.clone()
        };
        let workspace_name = if pending.workspace_name.trim().is_empty() {
            default_workspace_name()
        } else {
            pending.workspace_name.clone()
        };
        let user = StoredUser {
            id: "usr-master-1".to_string(),
            username: pending.username.clone(),
            display_name: pending.display_name.clone(),
            email: pending.email.clone(),
            oab: pending.oab.clone(),
            oab_uf: pending.oab_uf.clone(),
            judicial_monitoring_enabled: pending.judicial_monitoring_enabled,
            workspace_id: workspace_id.clone(),
            role: "master_admin".to_string(),
            office_role_id: "office_principal".to_string(),
            status: "active".to_string(),
            mfa_enabled: Some(mfa_enabled),
            salt: pending.salt.clone(),
            password_hash: pending.password_hash.clone(),
            encrypted_totp,
            recovery_salt,
            recovery_hashes,
            totp_last_used_step,
            pending_mfa_enroll: None,
            step_up_mfa_grant: None,
            permission_overrides: Vec::new(),
            member_kind: None,
            is_principal: true,
            team_ids: Vec::new(),
            created_at: Some(iso.clone()),
            updated_at: Some(iso.clone()),
            extra: Map::new(),
        };
        let mut next_state = inner.state.clone();
        if !next_state
            .workspaces
            .iter()
            .any(|workspace| workspace.id == workspace_id)
        {
            let workspace = StoredWorkspace {
                id: workspace_id.clone(),
                name: workspace_name,
                created_at: Some(iso.clone()),
                updated_at: Some(iso.clone()),
                ..Default::default()
            };
            next_state.workspaces.push(workspace);
        }
        next_state.users = vec![user.clone()];
        next_state.pending = None;
        next_state.default_workspace_id = workspace_id.clone();
        next_state.created_at.get_or_insert_with(|| iso.clone());
        next_state.updated_at = Some(iso.clone());
        Self::sync_master_legacy(&mut next_state);

        let office_role_id = Self::effective_office_role(&user);
        let permissions = inner.roles.resolve_permissions(
            &office_role_id,
            &user.permission_overrides,
            &workspace_id,
        );
        let is_principal = Self::effective_is_principal(&user, &office_role_id);
        let mut next_sessions = clone_session_store(&inner.sessions, now);
        let created = next_sessions
            .create(
                NewSession {
                    user_id: user.id.clone(),
                    username: user.username.clone(),
                    role: user.role.clone(),
                    office_role_id: office_role_id.clone(),
                    workspace_id,
                    permissions: permissions.clone(),
                    is_principal,
                    team_ids: user.team_ids.clone(),
                    mfa_verified: mfa_enabled,
                    trusted_device: false,
                },
                now,
            )
            .map_err(|_| AuthError::Internal)?;
        self.persist_both(&next_state, &inner.attempts, &next_sessions, now)?;
        inner.state = next_state;
        inner.sessions = next_sessions;
        let public = Self::public_user(&user, permissions);
        Ok(LoginOutcome {
            token: created.token,
            csrf_token: created.session.csrf_token.clone(),
            user: public,
            recovery_codes,
            trusted_token: None,
            trusted_device: false,
        })
    }

    fn login(&self, username: &str, password: &str) -> Result<LoginOutcome, AuthError> {
        self.login_with_context(
            LoginInput {
                username: username.to_string(),
                password: password.to_string(),
                code: None,
                recovery_code: None,
                trust_browser: false,
            },
            &AuthContext::default(),
        )
    }

    fn login_with_context(
        &self,
        input: LoginInput,
        ctx: &AuthContext,
    ) -> Result<LoginOutcome, AuthError> {
        let normalized = input.username.trim().to_ascii_lowercase();
        let (now, keys, snapshot_user) = {
            let mut inner = self.lock_inner()?;
            let now = self.now_ms();
            let index = Self::find_user_index(&inner.state, &normalized);
            let resolved_username = index
                .map(|position| inner.state.users[position].username.to_ascii_lowercase())
                .unwrap_or_else(|| normalized.clone());
            let keys =
                atrium_security::login_keys(ctx.remote_address.as_deref(), &resolved_username);
            let key_refs = [
                keys.attempt.as_str(),
                keys.account.as_str(),
                keys.address.as_str(),
            ];
            if let Err(error) = inner.attempts.assert_allowed_keys(&key_refs, now) {
                return Err(throttled_from(error));
            }
            let snapshot = index.map(|position| inner.state.users[position].clone());
            (now, keys, snapshot)
        };

        // scrypt fora do mutex global para evitar contenção entre logins concorrentes.
        let (password_ok, snapshot_creds) = match snapshot_user {
            Some(user) => {
                let ok = verify_password(&input.password, &user.salt, &user.password_hash);
                (ok, Some((user.id, user.salt, user.password_hash)))
            }
            None => {
                let _ = hash_password(&input.password, &generate_salt_base64());
                (false, None)
            }
        };

        let mut inner = self.lock_inner()?;
        let now = self.now_ms().max(now);
        let key_refs = [
            keys.attempt.as_str(),
            keys.account.as_str(),
            keys.address.as_str(),
        ];
        if let Err(error) = inner.attempts.assert_allowed_keys(&key_refs, now) {
            return Err(throttled_from(error));
        }
        let Some((expected_id, expected_salt, expected_hash)) = snapshot_creds else {
            self.record_failures_locked(&mut inner, &key_refs, now)?;
            return Err(AuthError::InvalidCredentials);
        };
        let Some(index) = inner
            .state
            .users
            .iter()
            .position(|candidate| candidate.id == expected_id)
        else {
            self.record_failures_locked(&mut inner, &key_refs, now)?;
            return Err(AuthError::InvalidCredentials);
        };
        let user = inner.state.users[index].clone();
        // Rejeita se a senha mudou concorrentemente durante o scrypt fora do lock.
        if !password_ok
            || !constant_time_eq_str(&user.salt, &expected_salt)
            || !constant_time_eq_str(&user.password_hash, &expected_hash)
        {
            self.record_failures_locked(&mut inner, &key_refs, now)?;
            return Err(AuthError::InvalidCredentials);
        }
        if user.status != "active" {
            // Contas pendentes/suspensas/inativas recebem o mesmo erro
            // genérico (sem revelar existência/status) e contam no throttle.
            self.record_failures_locked(&mut inner, &key_refs, now)?;
            return Err(AuthError::InvalidCredentials);
        }

        let has_mfa = user.has_active_mfa();
        let workspace_id = Self::effective_workspace_id(&inner.state, &user);
        let mut second_factor_verified = false;
        let mut second_factor_waived = false;
        let mut updated_totp_step = user.totp_last_used_step;
        let mut updated_recovery_hashes = user.recovery_hashes.clone();
        if has_mfa {
            let candidate = input
                .code
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .or_else(|| {
                    input
                        .recovery_code
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                });
            // Senha correta e conta ativa já foram conferidas acima. Sem código
            // informado, o dispositivo confiável do mesmo usuário e workspace
            // dispensa somente o segundo fator; código informado é sempre validado.
            second_factor_waived = candidate.is_none()
                && Self::trusted_device_matches_user(
                    &inner.state,
                    ctx,
                    &user.username,
                    &workspace_id,
                    now,
                );
            if candidate.is_none() && !second_factor_waived {
                return Err(AuthError::MfaRequired);
            }
            if let Some(candidate) = candidate {
                let clean: String = candidate
                    .chars()
                    .filter(|character| !character.is_whitespace())
                    .collect();
                let mut ok = false;
                if clean.len() == 6 && clean.bytes().all(|byte| byte.is_ascii_digit()) {
                    if let Some(encrypted) = user.encrypted_totp.as_ref() {
                        if let Ok(secret) = decrypt_text(&self.key, encrypted) {
                            let mut guard = TotpReplayGuard::new(user.totp_last_used_step);
                            if let Ok(step) = guard.verify_and_consume(&secret, &clean, now) {
                                updated_totp_step = Some(step);
                                ok = true;
                            }
                        }
                    }
                } else if let Some(salt) = user.recovery_salt.as_deref() {
                    if !user.recovery_hashes.is_empty() {
                        let mut hashes = user.recovery_hashes.clone();
                        if consume_recovery_code(candidate, salt, &mut hashes) {
                            updated_recovery_hashes = hashes;
                            ok = true;
                        }
                    }
                }
                if !ok {
                    self.record_failures_locked(&mut inner, &key_refs, now)?;
                    return Err(AuthError::InvalidCredentials);
                }
                second_factor_verified = true;
            }
        }

        if workspace_id != inner.state.default_workspace_id {
            return Err(AuthError::WorkspaceMismatch);
        }
        let iso = self.iso_now();
        let mut next_state = inner.state.clone();
        {
            let stored = &mut next_state.users[index];
            stored.totp_last_used_step = updated_totp_step;
            stored.recovery_hashes = updated_recovery_hashes;
            stored.updated_at = Some(iso.clone());
        }
        let mut next_attempts = inner.attempts.clone();
        next_attempts.clear_keys(&[keys.attempt.as_str(), keys.account.as_str()]);
        next_state.updated_at = Some(iso);
        Self::sync_master_legacy(&mut next_state);

        if second_factor_waived {
            if let Some(device) = Self::find_trusted_index(
                &next_state,
                ctx.trusted_token.as_deref(),
                &ctx.user_agent,
                now,
            )
            .and_then(|position| next_state.trusted_devices.get_mut(position))
            {
                device.last_used_at = Some(now);
            }
        }

        let mut trusted_token = None;
        // Sem segundo fator novo a confiança não se renova: vale o prazo original.
        if input.trust_browser && !second_factor_waived {
            let mut devices: Vec<TrustedDevice> = next_state
                .trusted_devices
                .iter()
                .map(TrustedDevicePersisted::to_device)
                .collect();
            let (token, _) = add_trusted_device(
                &mut devices,
                &user.username,
                &workspace_id,
                &ctx.user_agent,
                now,
            )
            .map_err(|_| AuthError::Internal)?;
            next_state.trusted_devices = devices
                .iter()
                .map(TrustedDevicePersisted::from_device)
                .collect();
            trusted_token = Some(token);
        }

        let office_role_id = Self::effective_office_role(&user);
        let permissions = inner.roles.resolve_permissions(
            &office_role_id,
            &user.permission_overrides,
            &workspace_id,
        );
        let is_principal = Self::effective_is_principal(&user, &office_role_id);
        let mut next_sessions = clone_session_store(&inner.sessions, now);
        let created = next_sessions
            .create(
                NewSession {
                    user_id: user.id.clone(),
                    username: user.username.clone(),
                    role: user.role.clone(),
                    office_role_id,
                    workspace_id,
                    permissions: permissions.clone(),
                    is_principal,
                    team_ids: user.team_ids.clone(),
                    mfa_verified: second_factor_verified,
                    trusted_device: second_factor_waived,
                },
                now,
            )
            .map_err(|_| AuthError::Internal)?;
        self.persist_both(&next_state, &next_attempts, &next_sessions, now)?;
        inner.state = next_state;
        inner.attempts = next_attempts;
        inner.sessions = next_sessions;
        let public = Self::public_user(&user, permissions);
        Ok(LoginOutcome {
            token: created.token,
            csrf_token: created.session.csrf_token.clone(),
            user: public,
            recovery_codes: Vec::new(),
            trusted_device: second_factor_waived || trusted_token.is_some(),
            trusted_token,
        })
    }

    fn resolve(&self, session_token: &str) -> Option<SessionInfo> {
        let mut inner = self.inner.lock().ok()?;
        let now = self.now_ms();
        Self::resolve_token_locked(&mut inner, session_token, now)
    }

    fn resolve_with_context(&self, ctx: &AuthContext) -> Option<(String, SessionInfo)> {
        let mut inner = self.inner.lock().ok()?;
        let now = self.now_ms();
        for token in &ctx.session_tokens {
            if let Some(info) = Self::resolve_token_locked(&mut inner, token, now) {
                return Some((token.clone(), info));
            }
        }
        // `keller_trusted` nunca abre sessão: só dispensa o 2º fator no login.
        None
    }

    fn logout(&self, session_token: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            let now = self.now_ms();
            let mut next_sessions = clone_session_store(&inner.sessions, now);
            if next_sessions.revoke(session_token)
                && self
                    .persist_sessions_only(&inner.state, &next_sessions, now)
                    .is_ok()
            {
                inner.sessions = next_sessions;
            }
        }
    }

    fn logout_with_context(&self, session_token: &str, ctx: &AuthContext) {
        let _ = self.try_logout_with_context(session_token, ctx);
    }

    fn try_logout_with_context(
        &self,
        session_token: &str,
        ctx: &AuthContext,
    ) -> Result<(), AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let mut next_sessions = clone_session_store(&inner.sessions, now);
        let session = next_sessions.authenticate(session_token, now);
        next_sessions.revoke(session_token);
        let mut next_state = inner.state.clone();
        let device_index = session.as_ref().and_then(|session| {
            Self::find_trusted_index(
                &inner.state,
                ctx.trusted_token.as_deref(),
                &ctx.user_agent,
                now,
            )
            .filter(|&index| {
                inner.state.trusted_devices[index]
                    .to_device()
                    .belongs_to(&session.workspace_id, &session.username)
            })
        });
        if let Some(index) = device_index {
            next_state.trusted_devices.remove(index);
            next_state.updated_at = Some(self.iso_now());
            self.persist_both(&next_state, &inner.attempts, &next_sessions, now)?;
            inner.state = next_state;
        } else {
            self.persist_sessions_only(&inner.state, &next_sessions, now)?;
        }
        inner.sessions = next_sessions;
        Ok(())
    }

    fn revoke_trusted_device(&self, ctx: &AuthContext) -> bool {
        self.try_revoke_trusted_device(ctx).unwrap_or(false)
    }

    fn try_revoke_trusted_device(&self, ctx: &AuthContext) -> Result<bool, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let session = {
            let mut found = None;
            for token in &ctx.session_tokens {
                if let Some(session) = inner.sessions.authenticate(token, now) {
                    found = Some(session);
                    break;
                }
            }
            found
        };
        let Some(session) = session else {
            return Ok(false);
        };
        let Some(index) = Self::find_trusted_index(
            &inner.state,
            ctx.trusted_token.as_deref(),
            &ctx.user_agent,
            now,
        )
        .filter(|&index| {
            inner.state.trusted_devices[index]
                .to_device()
                .belongs_to(&session.workspace_id, &session.username)
        }) else {
            return Ok(false);
        };
        let mut next_state = inner.state.clone();
        next_state.trusted_devices.remove(index);
        next_state.updated_at = Some(self.iso_now());
        self.persist_both(&next_state, &inner.attempts, &inner.sessions, now)?;
        inner.state = next_state;
        Ok(true)
    }

    fn list_trusted_devices_for_user(
        &self,
        workspace_id: &str,
        user_id: &str,
        current_trusted_token: Option<&str>,
    ) -> Result<Vec<TrustedDeviceDto>, AuthError> {
        let inner = self.lock_inner()?;
        let now = self.now_ms();
        let Some(username) = Self::account_username(&inner.state, workspace_id, user_id) else {
            return Ok(Vec::new());
        };
        let current = Self::trusted_token_hash(current_trusted_token);
        Ok(inner
            .state
            .trusted_devices
            .iter()
            .rev()
            .filter_map(|persisted| {
                let device = persisted.to_device();
                (device.expires_at_ms > now && device.belongs_to(workspace_id, &username)).then(
                    || TrustedDeviceDto {
                        is_current: Self::is_current_device(persisted, current.as_deref()),
                        id: device.id,
                        label: if device.label.trim().is_empty() {
                            "Navegador não identificado".to_string()
                        } else {
                            device.label
                        },
                        created_at_ms: device.created_at_ms,
                        expires_at_ms: device.expires_at_ms,
                        last_used_at_ms: device.last_used_at_ms,
                    },
                )
            })
            .collect())
    }

    fn revoke_trusted_device_by_id(
        &self,
        workspace_id: &str,
        user_id: &str,
        device_id: &str,
        current_trusted_token: Option<&str>,
    ) -> Result<bool, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let username = Self::account_username(&inner.state, workspace_id, user_id)
            .ok_or_else(AuthError::trusted_device_not_found)?;
        let index = inner
            .state
            .trusted_devices
            .iter()
            .position(|persisted| {
                !device_id.is_empty()
                    && persisted.id == device_id
                    && persisted.expires_at > now
                    && persisted.to_device().belongs_to(workspace_id, &username)
            })
            .ok_or_else(AuthError::trusted_device_not_found)?;
        let mut next_state = inner.state.clone();
        let removed = next_state.trusted_devices.remove(index);
        next_state.updated_at = Some(self.iso_now());
        self.persist_both(&next_state, &inner.attempts, &inner.sessions, now)?;
        inner.state = next_state;
        let current = Self::trusted_token_hash(current_trusted_token);
        Ok(Self::is_current_device(&removed, current.as_deref()))
    }

    fn revoke_all_trusted_devices_for_user(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<usize, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let Some(username) = Self::account_username(&inner.state, workspace_id, user_id) else {
            return Ok(0);
        };
        let mut next_state = inner.state.clone();
        next_state
            .trusted_devices
            .retain(|device| device.expires_at > now);
        let revoked = Self::revoke_devices_for_user(&mut next_state, workspace_id, &username);
        if revoked > 0 {
            next_state.updated_at = Some(self.iso_now());
            self.persist_both(&next_state, &inner.attempts, &inner.sessions, now)?;
            inner.state = next_state;
        }
        Ok(revoked)
    }

    fn status_with_context(&self, _session_token: Option<&str>, ctx: &AuthContext) -> AuthStatus {
        match self.inner.lock() {
            Ok(mut inner) => {
                let now = self.now_ms();
                Self::status_for_locked(&mut inner, ctx, now)
            }
            Err(_) => AuthStatus {
                configured: false,
                authenticated: false,
                user: None,
                csrf_token: None,
                mfa_required: false,
                trusted_device: false,
            },
        }
    }

    fn mfa_enroll(
        &self,
        session_token: &str,
        _ctx: &AuthContext,
    ) -> Result<MfaEnrollChallengeDto, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let user = inner.state.users[index].clone();
        let mut mfa = build_mfa_config(&user)?;
        let account_label = if !user.email.trim().is_empty() {
            user.email.as_str()
        } else {
            user.username.as_str()
        };
        let challenge = begin_mfa_enroll(
            &mut mfa,
            &self.key,
            self.session_secret.expose_secret(),
            &user.id,
            &workspace_id,
            account_label,
            DEFAULT_MFA_ISSUER,
            now,
        )
        .map_err(map_security_error)?;
        let mut next_state = inner.state.clone();
        let iso = self.iso_now();
        apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
        next_state.updated_at = Some(iso);
        self.persist_both(&next_state, &inner.attempts, &inner.sessions, now)?;
        inner.state = next_state;
        Ok(mfa_challenge_dto(&challenge))
    }

    fn mfa_verify(
        &self,
        session_token: &str,
        input: MfaVerifyInput,
        ctx: &AuthContext,
    ) -> Result<MfaVerifyOutcome, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let user = inner.state.users[index].clone();
        let throttle_key = atrium_security::mfa_key(&user.username, ctx.remote_address.as_deref());
        if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
            return Err(throttled_from(error));
        }
        let clean_code = strip_whitespace(input.code.expose_secret());
        let mut mfa = build_mfa_config(&user)?;
        let result = confirm_mfa_enroll(
            &mut mfa,
            &self.key,
            self.session_secret.expose_secret(),
            &user.id,
            &workspace_id,
            input.enroll_token.expose_secret().trim(),
            &clean_code,
            now,
        );
        let iso = self.iso_now();
        let activation = match result {
            Ok(activation) => activation,
            Err(error) => {
                let mut next_state = inner.state.clone();
                apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
                next_state.updated_at = Some(iso);
                let mut next_attempts = inner.attempts.clone();
                if matches!(error, SecurityError::Unauthenticated) {
                    next_attempts.record_failure(&throttle_key, now);
                }
                self.persist_parts(&next_state, &next_attempts)?;
                inner.state = next_state;
                inner.attempts = next_attempts;
                return Err(match error {
                    SecurityError::Unauthenticated => AuthError::UnauthorizedWithCode {
                        message: "Código ou token de verificação de MFA inválido.".to_string(),
                        code: "INVALID_MFA_CODE",
                    },
                    other => map_security_error(other),
                });
            }
        };
        let mut next_state = inner.state.clone();
        apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
        next_state.users[index].step_up_mfa_grant = None;
        next_state.updated_at = Some(iso);
        Self::sync_master_legacy(&mut next_state);
        let mut next_attempts = inner.attempts.clone();
        next_attempts.clear(&throttle_key);
        let session_key = SessionStore::key_for_token(session_token);
        let next_sessions = set_session_mfa_verified(
            &inner.sessions,
            Some(&session_key),
            &workspace_id,
            &user.username,
            true,
            now,
        );
        // I-06: ativar ou rotacionar MFA revoga navegadores confiáveis antigos.
        Self::revoke_devices_for_user(&mut next_state, &workspace_id, &user.username);
        self.persist_both(&next_state, &next_attempts, &next_sessions, now)?;
        inner.state = next_state;
        inner.attempts = next_attempts;
        inner.sessions = next_sessions;
        Ok(mfa_verify_outcome(&activation))
    }

    fn mfa_disable(
        &self,
        session_token: &str,
        input: MfaDisableInput,
        ctx: &AuthContext,
    ) -> Result<RotatedSession, AuthError> {
        let (throttle_key, snapshot_user) = {
            let mut inner = self.lock_inner()?;
            let now = self.now_ms();
            let (index, _) =
                Self::require_active_session_user_index(&mut inner, session_token, now)?;
            let user = inner.state.users[index].clone();
            let throttle_key =
                atrium_security::mfa_key(&user.username, ctx.remote_address.as_deref());
            if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
                return Err(throttled_from(error));
            }
            (throttle_key, user)
        };

        // Verificação scrypt fora do mutex global.
        let password_ok = verify_password(
            input.password.expose_secret(),
            &snapshot_user.salt,
            &snapshot_user.password_hash,
        );

        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
            return Err(throttled_from(error));
        }
        let user = inner.state.users[index].clone();
        if !password_ok
            || !constant_time_eq_str(&user.salt, &snapshot_user.salt)
            || !constant_time_eq_str(&user.password_hash, &snapshot_user.password_hash)
        {
            self.record_failures_locked(&mut inner, &[throttle_key.as_str()], now)?;
            return Err(AuthError::UnauthorizedWithCode {
                message: "Credencial ou código de autenticação inválido.".to_string(),
                code: "INVALID_CREDENTIALS",
            });
        }
        let mut mfa = build_mfa_config(&user)?;
        if !mfa.is_enabled() {
            return Err(AuthError::Conflict {
                message: "MFA não está ativado nesta conta.".to_string(),
                code: None,
            });
        }
        let code = input.code.as_ref().map(SecretString::expose_secret);
        let recovery = input
            .recovery_code
            .as_ref()
            .map(SecretString::expose_secret);
        if Self::verify_second_factor_clean(&mut mfa, &self.key, code, recovery, now).is_err() {
            self.record_failures_locked(&mut inner, &[throttle_key.as_str()], now)?;
            return Err(AuthError::UnauthorizedWithCode {
                message: "Credencial ou código de autenticação inválido.".to_string(),
                code: "INVALID_CREDENTIALS",
            });
        }

        // Preserva totpLastUsedStep contra replay caso o MFA seja reativado.
        let mut next_state = inner.state.clone();
        let iso = self.iso_now();
        {
            let stored = &mut next_state.users[index];
            stored.mfa_enabled = Some(false);
            stored.encrypted_totp = None;
            stored.recovery_salt = None;
            stored.recovery_hashes = Vec::new();
            stored.totp_last_used_step = mfa.replay_guard().last_used_step;
            stored.pending_mfa_enroll = None;
            stored.step_up_mfa_grant = None;
            stored.updated_at = Some(iso.clone());
        }
        next_state.updated_at = Some(iso);
        Self::sync_master_legacy(&mut next_state);
        let mut next_attempts = inner.attempts.clone();
        next_attempts.clear(&throttle_key);
        let mut next_sessions = clone_session_store(&inner.sessions, now);
        let rotated = Self::rotate_user_sessions(
            &inner.roles,
            &mut next_sessions,
            &next_state.users[index],
            &workspace_id,
            false,
            now,
        )?;
        Self::revoke_devices_for_user(&mut next_state, &workspace_id, &user.username);
        self.persist_both(&next_state, &next_attempts, &next_sessions, now)?;
        inner.state = next_state;
        inner.attempts = next_attempts;
        inner.sessions = next_sessions;
        Ok(rotated)
    }

    fn mfa_rotate(
        &self,
        session_token: &str,
        step_up_token: &str,
        input: MfaRotateInput,
        ctx: &AuthContext,
    ) -> Result<MfaRotateOutcome, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let user = inner.state.users[index].clone();
        let session_id = SessionStore::key_for_token(session_token);
        let step_up_ctx = StepUpContext {
            session_id: &session_id,
            user_id: &user.id,
            workspace_id: &workspace_id,
            scope: StepUpScope::AccountMfa,
        };
        let throttle_key = atrium_security::mfa_key(&user.username, ctx.remote_address.as_deref());
        let mut mfa = build_mfa_config(&user)?;
        let iso = self.iso_now();
        let code_opt = input
            .code
            .as_ref()
            .map(SecretString::expose_secret)
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let recovery_opt = input
            .recovery_code
            .as_ref()
            .map(SecretString::expose_secret)
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let enroll_opt = input
            .enroll_token
            .as_ref()
            .map(SecretString::expose_secret)
            .map(str::trim)
            .filter(|value| !value.is_empty());

        // `action: "confirm"` confirma um desafio `Rotate` pendente sem exigir
        // segundo `X-Step-Up-Token`, pois o `enrollToken` HMAC já comprova a
        // autorização inicial via step-up.
        if input.action == MfaRotateAction::Confirm {
            let Some(enroll_token) = enroll_opt else {
                return Err(AuthError::Validation(
                    "Token de desafio de rotação MFA obrigatório.".to_string(),
                ));
            };
            let Some(raw_code) = code_opt else {
                return Err(AuthError::Validation(
                    "Informe o código TOTP gerado pelo novo autenticador.".to_string(),
                ));
            };
            if mfa
                .pending_enroll()
                .map(atrium_security::PendingMfaEnroll::purpose)
                != Some(MfaEnrollPurpose::Rotate)
            {
                return Err(AuthError::UnauthorizedWithCode {
                    message: "Não há rotação de MFA pendente para confirmar.".to_string(),
                    code: "INVALID_MFA_CODE",
                });
            }
            if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
                return Err(throttled_from(error));
            }
            let clean_code = strip_whitespace(raw_code);
            let activation = match confirm_mfa_enroll(
                &mut mfa,
                &self.key,
                self.session_secret.expose_secret(),
                &user.id,
                &workspace_id,
                enroll_token,
                &clean_code,
                now,
            ) {
                Ok(result) => result,
                Err(error) => {
                    let mut next_state = inner.state.clone();
                    apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
                    next_state.updated_at = Some(iso);
                    let mut next_attempts = inner.attempts.clone();
                    if matches!(error, SecurityError::Unauthenticated) {
                        next_attempts.record_failure(&throttle_key, now);
                    }
                    self.persist_parts(&next_state, &next_attempts)?;
                    inner.state = next_state;
                    inner.attempts = next_attempts;
                    return Err(match error {
                        SecurityError::Unauthenticated => AuthError::UnauthorizedWithCode {
                            message: "Código ou token de rotação de MFA inválido.".to_string(),
                            code: "INVALID_MFA_CODE",
                        },
                        other => map_security_error(other),
                    });
                }
            };
            let mut next_state = inner.state.clone();
            apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
            next_state.users[index].step_up_mfa_grant = None;
            next_state.updated_at = Some(iso);
            Self::sync_master_legacy(&mut next_state);
            let mut next_attempts = inner.attempts.clone();
            next_attempts.clear(&throttle_key);
            let next_sessions = set_session_mfa_verified(
                &inner.sessions,
                Some(&session_id),
                &workspace_id,
                &user.username,
                true,
                now,
            );
            Self::revoke_devices_for_user(&mut next_state, &workspace_id, &user.username);
            self.persist_both(&next_state, &next_attempts, &next_sessions, now)?;
            inner.state = next_state;
            inner.attempts = next_attempts;
            inner.sessions = next_sessions;
            return Ok(MfaRotateOutcome::TotpConfirmed(mfa_verify_outcome(
                &activation,
            )));
        }

        verify_step_up_proof_with_cache(
            &inner.step_up_cache,
            self.session_secret.expose_secret(),
            step_up_token,
            step_up_ctx,
            now,
        )
        .map_err(|_| AuthError::StepUpRequired)?;

        match input.action {
            MfaRotateAction::RecoveryCodes => {
                if !mfa.is_enabled() {
                    return Err(AuthError::Conflict {
                        message: "MFA não está ativado nesta conta.".to_string(),
                        code: None,
                    });
                }
                let mut next_state = inner.state.clone();
                let mut next_attempts = inner.attempts.clone();
                let new_codes = if let Some(sf) = Self::parse_second_factor(code_opt, recovery_opt)
                {
                    if let Err(error) = next_attempts.assert_allowed(&throttle_key, now) {
                        return Err(throttled_from(error));
                    }
                    let clean_code;
                    let sf_clean = match sf {
                        MfaSecondFactor::Totp(raw) => {
                            clean_code = strip_whitespace(raw);
                            MfaSecondFactor::Totp(&clean_code)
                        }
                        MfaSecondFactor::RecoveryCode(raw) => MfaSecondFactor::RecoveryCode(raw),
                    };
                    match regenerate_recovery_codes(&mut mfa, &self.key, sf_clean, now) {
                        Ok(codes) => {
                            next_attempts.clear(&throttle_key);
                            apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
                            codes
                        }
                        Err(error) => {
                            if matches!(error, SecurityError::Unauthenticated) {
                                self.record_failures_locked(
                                    &mut inner,
                                    &[throttle_key.as_str()],
                                    now,
                                )?;
                                return Err(AuthError::UnauthorizedWithCode {
                                    message: "Código de autenticação inválido.".to_string(),
                                    code: "INVALID_MFA_CODE",
                                });
                            }
                            return Err(map_security_error(error));
                        }
                    }
                } else {
                    // O step-up account:mfa de uso único já comprovou senha + segundo fator.
                    let generated = generate_recovery_codes().map_err(|_| AuthError::Internal)?;
                    let stored = &mut next_state.users[index];
                    stored.recovery_salt = Some(generated.salt_base64);
                    stored.recovery_hashes = generated.hashes_base64url;
                    stored.updated_at = Some(iso.clone());
                    generated.codes.into_iter().map(SecretString::new).collect()
                };
                let mut next_cache = inner.step_up_cache.clone();
                consume_step_up_proof(
                    &mut next_cache,
                    self.session_secret.expose_secret(),
                    step_up_token,
                    step_up_ctx,
                    now,
                )
                .map_err(map_security_error)?;
                sync_step_up_state(&mut next_state, &next_cache, now);
                next_state.users[index].step_up_mfa_grant = None;
                next_state.updated_at = Some(iso);
                Self::sync_master_legacy(&mut next_state);
                self.persist_both(&next_state, &next_attempts, &inner.sessions, now)?;
                inner.state = next_state;
                inner.attempts = next_attempts;
                inner.step_up_cache = next_cache;
                Ok(MfaRotateOutcome::RecoveryCodes(new_codes))
            }
            MfaRotateAction::Totp => {
                if let Some(enroll_token) = enroll_opt {
                    let Some(raw_code) = code_opt else {
                        return Err(AuthError::Validation(
                            "Informe o código TOTP gerado pelo novo autenticador.".to_string(),
                        ));
                    };
                    if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
                        return Err(throttled_from(error));
                    }
                    let clean_code = strip_whitespace(raw_code);
                    let activation = match confirm_mfa_enroll(
                        &mut mfa,
                        &self.key,
                        self.session_secret.expose_secret(),
                        &user.id,
                        &workspace_id,
                        enroll_token,
                        &clean_code,
                        now,
                    ) {
                        Ok(result) => result,
                        Err(error) => {
                            let mut next_state = inner.state.clone();
                            apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
                            next_state.updated_at = Some(iso);
                            let mut next_attempts = inner.attempts.clone();
                            if matches!(error, SecurityError::Unauthenticated) {
                                next_attempts.record_failure(&throttle_key, now);
                            }
                            self.persist_parts(&next_state, &next_attempts)?;
                            inner.state = next_state;
                            inner.attempts = next_attempts;
                            return Err(match error {
                                SecurityError::Unauthenticated => AuthError::UnauthorizedWithCode {
                                    message: "Código ou token de rotação de MFA inválido."
                                        .to_string(),
                                    code: "INVALID_MFA_CODE",
                                },
                                other => map_security_error(other),
                            });
                        }
                    };
                    let mut next_cache = inner.step_up_cache.clone();
                    consume_step_up_proof(
                        &mut next_cache,
                        self.session_secret.expose_secret(),
                        step_up_token,
                        step_up_ctx,
                        now,
                    )
                    .map_err(map_security_error)?;
                    let mut next_state = inner.state.clone();
                    apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
                    next_state.users[index].step_up_mfa_grant = None;
                    sync_step_up_state(&mut next_state, &next_cache, now);
                    next_state.updated_at = Some(iso);
                    Self::sync_master_legacy(&mut next_state);
                    let mut next_attempts = inner.attempts.clone();
                    next_attempts.clear(&throttle_key);
                    let next_sessions = set_session_mfa_verified(
                        &inner.sessions,
                        Some(&session_id),
                        &workspace_id,
                        &user.username,
                        true,
                        now,
                    );
                    Self::revoke_devices_for_user(&mut next_state, &workspace_id, &user.username);
                    self.persist_both(&next_state, &next_attempts, &next_sessions, now)?;
                    inner.state = next_state;
                    inner.attempts = next_attempts;
                    inner.sessions = next_sessions;
                    inner.step_up_cache = next_cache;
                    return Ok(MfaRotateOutcome::TotpConfirmed(mfa_verify_outcome(
                        &activation,
                    )));
                }

                if !mfa.is_enabled() {
                    return Err(AuthError::Conflict {
                        message: "MFA não está ativado nesta conta.".to_string(),
                        code: None,
                    });
                }
                let account_label = if !user.email.trim().is_empty() {
                    user.email.as_str()
                } else {
                    user.username.as_str()
                };
                let original_last_step = mfa.replay_guard().last_used_step;

                let challenge = match Self::parse_second_factor(code_opt, recovery_opt) {
                    None => {
                        // O step-up `account:mfa` de uso único acabou de provar
                        // senha + segundo fator: cria o desafio `Rotate` oficial
                        // via `atrium_security::rotate_mfa_totp` sem rebaixar
                        // `totpLastUsedStep` (evitando colisão de janela de 30s).
                        let encrypted = mfa.encrypted_totp().ok_or(AuthError::Internal)?;
                        let secret = SecretString::new(
                            decrypt_text(&self.key, encrypted).map_err(|_| AuthError::Internal)?,
                        );
                        let current_step = totp_counter_at(now);
                        let synthetic_code = SecretString::new(
                            generate_totp(secret.expose_secret(), current_step)
                                .map_err(|_| AuthError::Internal)?,
                        );
                        let mut temp_mfa = atrium_security::MfaConfig::from_persisted(
                            true,
                            Some(encrypted.clone()),
                            mfa.recovery_salt().map(str::to_string),
                            mfa.recovery_hashes().to_vec(),
                            current_step.checked_sub(1),
                            mfa.pending_enroll().cloned(),
                        )
                        .map_err(|_| AuthError::Internal)?;
                        let challenge = rotate_mfa_totp(
                            &mut temp_mfa,
                            &self.key,
                            self.session_secret.expose_secret(),
                            &user.id,
                            &workspace_id,
                            account_label,
                            DEFAULT_MFA_ISSUER,
                            MfaSecondFactor::Totp(synthetic_code.expose_secret()),
                            now,
                        )
                        .map_err(map_security_error)?;
                        let preserved_step =
                            match (original_last_step, temp_mfa.replay_guard().last_used_step) {
                                (Some(a), Some(b)) => Some(a.max(b)),
                                (a, b) => a.or(b),
                            };
                        mfa = atrium_security::MfaConfig::from_persisted(
                            true,
                            temp_mfa.encrypted_totp().cloned(),
                            temp_mfa.recovery_salt().map(str::to_string),
                            temp_mfa.recovery_hashes().to_vec(),
                            preserved_step,
                            temp_mfa.pending_enroll().cloned(),
                        )
                        .map_err(|_| AuthError::Internal)?;
                        challenge
                    }
                    Some(sf) => {
                        if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
                            return Err(throttled_from(error));
                        }
                        let clean_code;
                        let sf_clean = match sf {
                            MfaSecondFactor::Totp(raw) => {
                                clean_code = strip_whitespace(raw);
                                MfaSecondFactor::Totp(&clean_code)
                            }
                            MfaSecondFactor::RecoveryCode(raw) => {
                                MfaSecondFactor::RecoveryCode(raw)
                            }
                        };
                        match rotate_mfa_totp(
                            &mut mfa,
                            &self.key,
                            self.session_secret.expose_secret(),
                            &user.id,
                            &workspace_id,
                            account_label,
                            DEFAULT_MFA_ISSUER,
                            sf_clean,
                            now,
                        ) {
                            Ok(challenge) => challenge,
                            Err(SecurityError::Unauthenticated) => {
                                // Permite o mesmo passo TOTP consumido pelo próprio
                                // `step-up account:mfa` desta sessão na janela de 30s,
                                // sem jamais abrir replay no login ou em outra sessão.
                                let same_grant_step = if let MfaSecondFactor::Totp(digits) =
                                    sf_clean
                                {
                                    user.step_up_mfa_grant.as_ref().and_then(|grant| {
                                        let grant_valid =
                                            constant_time_eq_str(&grant.session_id, &session_id)
                                                && now >= grant.issued_at_ms
                                                && now <= grant.expires_at_ms
                                                && now.saturating_sub(grant.issued_at_ms)
                                                    <= STEP_UP_MAX_TTL_MS;
                                        if !grant_valid {
                                            return None;
                                        }
                                        let encrypted = mfa.encrypted_totp()?;
                                        let secret = SecretString::new(
                                            decrypt_text(&self.key, encrypted).ok()?,
                                        );
                                        let matched =
                                            match_totp_step(secret.expose_secret(), digits, now)?;
                                        (matched == grant.step).then_some(matched)
                                    })
                                } else {
                                    None
                                };
                                if let Some(matched_step) = same_grant_step {
                                    let encrypted =
                                        mfa.encrypted_totp().ok_or(AuthError::Internal)?;
                                    let mut temp_mfa = atrium_security::MfaConfig::from_persisted(
                                        true,
                                        Some(encrypted.clone()),
                                        mfa.recovery_salt().map(str::to_string),
                                        mfa.recovery_hashes().to_vec(),
                                        matched_step.checked_sub(1),
                                        mfa.pending_enroll().cloned(),
                                    )
                                    .map_err(|_| AuthError::Internal)?;
                                    let challenge = rotate_mfa_totp(
                                        &mut temp_mfa,
                                        &self.key,
                                        self.session_secret.expose_secret(),
                                        &user.id,
                                        &workspace_id,
                                        account_label,
                                        DEFAULT_MFA_ISSUER,
                                        sf_clean,
                                        now,
                                    )
                                    .map_err(map_security_error)?;
                                    let preserved_step = match (
                                        original_last_step,
                                        temp_mfa.replay_guard().last_used_step,
                                    ) {
                                        (Some(a), Some(b)) => Some(a.max(b)),
                                        (a, b) => a.or(b),
                                    };
                                    mfa = atrium_security::MfaConfig::from_persisted(
                                        true,
                                        temp_mfa.encrypted_totp().cloned(),
                                        temp_mfa.recovery_salt().map(str::to_string),
                                        temp_mfa.recovery_hashes().to_vec(),
                                        preserved_step,
                                        temp_mfa.pending_enroll().cloned(),
                                    )
                                    .map_err(|_| AuthError::Internal)?;
                                    challenge
                                } else {
                                    self.record_failures_locked(
                                        &mut inner,
                                        &[throttle_key.as_str()],
                                        now,
                                    )?;
                                    return Err(AuthError::UnauthorizedWithCode {
                                        message: "Código de autenticação inválido.".to_string(),
                                        code: "INVALID_MFA_CODE",
                                    });
                                }
                            }
                            Err(error) => return Err(map_security_error(error)),
                        }
                    }
                };
                let mut next_cache = inner.step_up_cache.clone();
                consume_step_up_proof(
                    &mut next_cache,
                    self.session_secret.expose_secret(),
                    step_up_token,
                    step_up_ctx,
                    now,
                )
                .map_err(map_security_error)?;
                let mut next_state = inner.state.clone();
                apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
                next_state.users[index].step_up_mfa_grant = None;
                sync_step_up_state(&mut next_state, &next_cache, now);
                next_state.updated_at = Some(iso);
                Self::sync_master_legacy(&mut next_state);
                let mut next_attempts = inner.attempts.clone();
                next_attempts.clear(&throttle_key);
                self.persist_both(&next_state, &next_attempts, &inner.sessions, now)?;
                inner.state = next_state;
                inner.attempts = next_attempts;
                inner.step_up_cache = next_cache;
                Ok(MfaRotateOutcome::TotpChallenge(mfa_challenge_dto(
                    &challenge,
                )))
            }
            MfaRotateAction::Confirm => Err(AuthError::Validation(
                "Ação de confirmação inválida.".to_string(),
            )),
        }
    }

    fn issue_step_up(
        &self,
        session_token: &str,
        input: StepUpIssueInput,
        ctx: &AuthContext,
    ) -> Result<StepUpIssuedDto, AuthError> {
        let scope = StepUpScope::parse(input.scope.trim()).map_err(map_security_error)?;
        let (throttle_key, snapshot_user) = {
            let mut inner = self.lock_inner()?;
            let now = self.now_ms();
            let (index, _) =
                Self::require_active_session_user_index(&mut inner, session_token, now)?;
            let user = inner.state.users[index].clone();
            let throttle_key =
                atrium_security::reauth_key(ctx.remote_address.as_deref(), &user.username);
            if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
                return Err(throttled_from(error));
            }
            (throttle_key, user)
        };

        let supplied_password = input
            .password
            .as_ref()
            .map(SecretString::expose_secret)
            .filter(|value| !value.is_empty());
        let password_checked = supplied_password.map(|password| {
            verify_password(password, &snapshot_user.salt, &snapshot_user.password_hash)
        });

        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
            return Err(throttled_from(error));
        }
        let user = inner.state.users[index].clone();
        let mut mfa = build_mfa_config(&user)?;
        match password_checked {
            Some(password_ok) => {
                if !password_ok
                    || !constant_time_eq_str(&user.salt, &snapshot_user.salt)
                    || !constant_time_eq_str(&user.password_hash, &snapshot_user.password_hash)
                {
                    self.record_failures_locked(&mut inner, &[throttle_key.as_str()], now)?;
                    return Err(AuthError::UnauthorizedWithCode {
                        message: "Credenciais de reautenticação inválidas.".to_string(),
                        code: "INVALID_CREDENTIALS",
                    });
                }
            }
            None => {
                if !mfa.is_enabled() {
                    self.record_failures_locked(&mut inner, &[throttle_key.as_str()], now)?;
                    return Err(AuthError::UnauthorizedWithCode {
                        message: "Credenciais de reautenticação inválidas.".to_string(),
                        code: "INVALID_CREDENTIALS",
                    });
                }
            }
        }
        let mut state_changed = false;
        let mut consumed_totp_step: Option<u64> = None;
        if mfa.is_enabled() {
            let code_opt = input
                .code
                .as_ref()
                .map(SecretString::expose_secret)
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let recovery_opt = input
                .recovery_code
                .as_ref()
                .map(SecretString::expose_secret)
                .map(str::trim)
                .filter(|value| !value.is_empty());
            if code_opt.is_none() && recovery_opt.is_none() {
                return Err(AuthError::MfaRequired);
            }
            let prev_step = mfa.replay_guard().last_used_step;
            if Self::verify_second_factor_clean(&mut mfa, &self.key, code_opt, recovery_opt, now)
                .is_err()
            {
                self.record_failures_locked(&mut inner, &[throttle_key.as_str()], now)?;
                return Err(AuthError::UnauthorizedWithCode {
                    message: "Código de autenticação inválido.".to_string(),
                    code: "INVALID_CREDENTIALS",
                });
            }
            let next_step = mfa.replay_guard().last_used_step;
            if next_step != prev_step {
                consumed_totp_step = next_step;
            }
            state_changed = true;
        }

        let session_id = SessionStore::key_for_token(session_token);
        let proof = issue_step_up_proof(
            self.session_secret.expose_secret(),
            StepUpContext {
                session_id: &session_id,
                user_id: &user.id,
                workspace_id: &workspace_id,
                scope,
            },
            STEP_UP_RECOMMENDED_TTL_MS,
            now,
        )
        .map_err(map_security_error)?;

        let mut next_sessions = clone_session_store(&inner.sessions, now);
        next_sessions.mark_step_up(session_token, now);
        let mut next_attempts = inner.attempts.clone();
        let had_attempts = next_attempts.get(&throttle_key).is_some();
        next_attempts.clear(&throttle_key);
        let mut next_state = inner.state.clone();
        let new_grant = if scope == StepUpScope::AccountMfa {
            consumed_totp_step.map(|step| StoredStepUpMfaGrant {
                session_id: session_id.clone(),
                step,
                issued_at_ms: now,
                expires_at_ms: proof.expires_at_ms(),
            })
        } else {
            None
        };
        let grant_changed =
            next_state.users[index].step_up_mfa_grant.is_some() || new_grant.is_some();
        if state_changed || grant_changed {
            let iso = self.iso_now();
            if state_changed {
                apply_mfa_config(&mut next_state.users[index], &mfa, &iso);
            }
            next_state.users[index].step_up_mfa_grant = new_grant;
            next_state.updated_at = Some(iso);
            Self::sync_master_legacy(&mut next_state);
        }
        if state_changed || grant_changed || had_attempts {
            self.persist_both(&next_state, &next_attempts, &next_sessions, now)?;
        } else {
            self.persist_sessions_only(&next_state, &next_sessions, now)?;
        }
        inner.state = next_state;
        inner.attempts = next_attempts;
        inner.sessions = next_sessions;
        Ok(StepUpIssuedDto {
            step_up_token: SecretString::new(proof.expose_token()),
            scope: proof.scope().as_str().to_string(),
            expires_at_ms: proof.expires_at_ms(),
        })
    }

    fn change_password(
        &self,
        session_token: &str,
        input: PasswordChangeDtoInput,
        ctx: &AuthContext,
    ) -> Result<PasswordChangeOutcome, AuthError> {
        let (throttle_key, snapshot_user) = {
            let mut inner = self.lock_inner()?;
            let now = self.now_ms();
            let (index, _) =
                Self::require_active_session_user_index(&mut inner, session_token, now)?;
            let user = inner.state.users[index].clone();
            let throttle_key =
                atrium_security::password_change_key(&user.username, ctx.remote_address.as_deref());
            if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
                return Err(throttled_from(error));
            }
            (throttle_key, user)
        };

        // scrypt fora do mutex global (verificação da senha atual e hash da nova).
        let current_ok = verify_password(
            input.current_password.expose_secret(),
            &snapshot_user.salt,
            &snapshot_user.password_hash,
        );
        let prepared_hash = if current_ok {
            validate_password_strength(input.new_password.expose_secret())
                .map_err(map_security_error)?;
            if constant_time_eq_str(
                input.current_password.expose_secret(),
                input.new_password.expose_secret(),
            ) {
                return Err(AuthError::Validation(
                    "A nova senha deve ser diferente da senha atual.".to_string(),
                ));
            }
            let salt = SecretString::new(generate_salt_base64());
            let hash = hash_password(input.new_password.expose_secret(), salt.expose_secret())
                .map_err(|_| AuthError::Internal)?;
            Some((salt, SecretString::new(hash)))
        } else {
            None
        };

        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
            return Err(throttled_from(error));
        }
        let user = inner.state.users[index].clone();
        let Some((new_salt, new_hash)) = prepared_hash else {
            self.record_failures_locked(&mut inner, &[throttle_key.as_str()], now)?;
            return Err(AuthError::UnauthorizedWithCode {
                message: "Senha atual inválida.".to_string(),
                code: "INVALID_CREDENTIALS",
            });
        };
        if !constant_time_eq_str(&user.salt, &snapshot_user.salt)
            || !constant_time_eq_str(&user.password_hash, &snapshot_user.password_hash)
        {
            self.record_failures_locked(&mut inner, &[throttle_key.as_str()], now)?;
            return Err(AuthError::UnauthorizedWithCode {
                message: "Senha atual inválida.".to_string(),
                code: "INVALID_CREDENTIALS",
            });
        }

        let iso = self.iso_now();
        let mut next_state = inner.state.clone();
        {
            let stored = &mut next_state.users[index];
            stored.salt = new_salt.expose_secret().to_string();
            stored.password_hash = new_hash.expose_secret().to_string();
            stored.step_up_mfa_grant = None;
            stored.updated_at = Some(iso.clone());
        }
        next_state
            .password_resets
            .retain(|reset| reset.user_id != user.id);
        next_state.updated_at = Some(iso);
        Self::sync_master_legacy(&mut next_state);

        let mut next_sessions = clone_session_store(&inner.sessions, now);
        let mfa_verified = next_sessions
            .authenticate(session_token, now)
            .is_some_and(|session| session.mfa_verified);
        let session = Self::rotate_user_sessions(
            &inner.roles,
            &mut next_sessions,
            &next_state.users[index],
            &workspace_id,
            mfa_verified,
            now,
        )?;
        Self::revoke_devices_for_user(&mut next_state, &workspace_id, &user.username);
        let mut next_attempts = inner.attempts.clone();
        next_attempts.clear(&throttle_key);
        self.persist_both(&next_state, &next_attempts, &next_sessions, now)?;
        inner.state = next_state;
        inner.attempts = next_attempts;
        inner.sessions = next_sessions;
        Ok(PasswordChangeOutcome {
            sessions_revoked: session.other_sessions_revoked,
            session,
        })
    }

    fn forgot_password(
        &self,
        input: PasswordForgotDtoInput,
        ctx: &AuthContext,
    ) -> Result<String, AuthError> {
        let normalized = input.identifier.trim().to_ascii_lowercase();
        let ip = atrium_security::remote_address_key(ctx.remote_address.as_deref());
        // B-04: três barreiras (par IP+identificador, IP isolado, identificador
        // entre IPs), sem vazar PII em `loginAttempts` e com teto global.
        let id_hash = if normalized.is_empty() {
            "_".to_string()
        } else {
            sha256_hex(normalized.as_bytes())[..24].to_string()
        };
        let key_pair = format!("pwdForgot:{ip}:{id_hash}");
        let key_addr = format!("address:{ip}");
        let key_id = format!("pwdForgotId:{id_hash}");
        let key_refs = [key_pair.as_str(), key_addr.as_str(), key_id.as_str()];
        let message_to_deliver: Option<PasswordResetMessage> = {
            let mut inner = self.lock_inner()?;
            let now = self.now_ms();
            if let Err(error) = inner.attempts.assert_allowed_keys(&key_refs, now) {
                return Err(throttled_from(error));
            }
            let new_keys = key_refs
                .iter()
                .filter(|key| inner.attempts.get(key).is_none())
                .count();
            if inner.attempts.len().saturating_add(new_keys) > LOGIN_ATTEMPT_MAX_ENTRIES {
                return Err(AuthError::Throttled {
                    message: SESSION_THROTTLE_MESSAGE.to_string(),
                    retry_after_secs: Some(60),
                });
            }
            let mut next_attempts = inner.attempts.clone();
            for key in &key_refs {
                next_attempts.register_login_attempt(key, now);
            }
            let workspace_id = inner.state.default_workspace_id.clone();
            let candidate_email = if normalized.is_empty() {
                None
            } else {
                inner.state.users.iter().find_map(|user| {
                    let user_ws = Self::effective_workspace_id(&inner.state, user);
                    let matches = user.username.trim().to_ascii_lowercase() == normalized
                        || (!user.email.trim().is_empty()
                            && user.email.trim().to_ascii_lowercase() == normalized);
                    if user_ws == workspace_id
                        && matches
                        && user.status == "active"
                        && !user.email.trim().is_empty()
                    {
                        Some(user.email.clone())
                    } else {
                        None
                    }
                })
            };

            let mut next_state = inner.state.clone();
            let mut issued_delivery = None;
            if let Some(email) = candidate_email {
                if let Ok(mut accounts) =
                    build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)
                {
                    if let Ok(mut outcome) = accounts.request_password_reset(
                        self.session_secret.expose_secret(),
                        &email,
                        PASSWORD_RESET_DEFAULT_TTL_MS,
                        now,
                    ) {
                        if let Some(issued) = outcome.take_issued_for_delivery() {
                            let iso = self.iso_now();
                            apply_workspace_accounts(
                                &mut next_state,
                                &accounts,
                                &workspace_id,
                                &iso,
                            );
                            issued_delivery = Some(PasswordResetMessage {
                                user_id: issued.user_id().to_string(),
                                workspace_id: issued.workspace_id().to_string(),
                                email,
                                token: SecretString::new(issued.expose_token()),
                                expires_at_ms: issued.expires_at_ms(),
                            });
                        }
                    }
                }
            }
            if issued_delivery.is_none() {
                // Equalização de custo HMAC/SHA-256 contra enumeração por temporização.
                if let Ok(dummy_nonce) = random_token_base64url(32) {
                    let _ = sha256_base64url(dummy_nonce.as_bytes());
                    let _ = sign_setup_token(
                        self.session_secret.expose_secret(),
                        &SetupTokenPayload {
                            nonce: dummy_nonce,
                            expires_at_ms: now.saturating_add(PASSWORD_RESET_DEFAULT_TTL_MS),
                            purpose: None,
                        },
                    );
                }
            }
            self.persist_parts(&next_state, &next_attempts)?;
            inner.state = next_state;
            inner.attempts = next_attempts;
            issued_delivery
        };
        if let Some(message) = message_to_deliver {
            self.reset_delivery.deliver(message);
        }
        Ok(PASSWORD_RESET_PUBLIC_MESSAGE.to_string())
    }

    fn reset_password(
        &self,
        input: PasswordResetDtoInput,
        ctx: &AuthContext,
    ) -> Result<(), AuthError> {
        let ip = atrium_security::remote_address_key(ctx.remote_address.as_deref());
        let throttle_key = format!("pwdReset:{ip}");
        let token = input.token.expose_secret();
        let token_shape_ok = !token.is_empty()
            && token.len() <= MAX_PASSWORD_RESET_TOKEN_BYTES
            && !token
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace());

        // B-01: lock curto apenas para throttle, pré-checagem constante e snapshot.
        let (
            now,
            workspace_id,
            snapshot_reset,
            snapshot_user,
            mut accounts,
            mut temp_sessions,
            mut temp_devices,
        ) = {
            let mut inner = self.lock_inner()?;
            let now = self.now_ms();
            if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
                return Err(throttled_from(error));
            }
            let workspace_id = inner.state.default_workspace_id.clone();
            let matched = if token_shape_ok {
                let candidate_hash = SecretString::new(sha256_base64url(token.as_bytes()));
                let mut found: Option<(StoredPasswordReset, StoredUser)> = None;
                for reset in &inner.state.password_resets {
                    let hash_eq =
                        constant_time_eq_str(&reset.token_hash, candidate_hash.expose_secret());
                    let active_user = inner.state.users.iter().find(|user| {
                        user.id == reset.user_id
                            && Self::effective_workspace_id(&inner.state, user) == workspace_id
                            && user.status == "active"
                    });
                    if hash_eq && reset.workspace_id == workspace_id && now < reset.expires_at_ms {
                        if let Some(user) = active_user {
                            found = Some((reset.clone(), user.clone()));
                        }
                    }
                }
                found
            } else {
                None
            };
            let Some((snapshot_reset, snapshot_user)) = matched else {
                self.record_failures_locked(&mut inner, &[throttle_key.as_str()], now)?;
                return Err(AuthError::UnauthorizedWithCode {
                    message: "Token de redefinição inválido ou expirado.".to_string(),
                    code: "INVALID_RESET_TOKEN",
                });
            };
            let accounts =
                build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)?;
            let temp_sessions = clone_session_store(&inner.sessions, now);
            let temp_devices: Vec<TrustedDevice> = inner
                .state
                .trusted_devices
                .iter()
                .map(TrustedDevicePersisted::to_device)
                .collect();
            (
                now,
                workspace_id,
                snapshot_reset,
                snapshot_user,
                accounts,
                temp_sessions,
                temp_devices,
            )
        };

        // scrypt + verificação HMAC executam FORA do mutex global (`B-01`).
        let reset_result = match accounts.confirm_password_reset(
            &mut temp_sessions,
            &mut temp_devices,
            self.session_secret.expose_secret(),
            token,
            input.new_password.expose_secret(),
            now,
        ) {
            Ok(result) => result,
            Err(SecurityError::Unauthenticated) => {
                let mut inner = self.lock_inner()?;
                let fail_now = self.now_ms().max(now);
                self.record_failures_locked(&mut inner, &[throttle_key.as_str()], fail_now)?;
                return Err(AuthError::UnauthorizedWithCode {
                    message: "Token de redefinição inválido ou expirado.".to_string(),
                    code: "INVALID_RESET_TOKEN",
                });
            }
            Err(error) => return Err(map_security_error(error)),
        };

        let Some(updated_account) = accounts.account(&reset_result.user_id) else {
            return Err(AuthError::Internal);
        };
        let new_salt = SecretString::new(updated_account.salt_base64());
        let new_hash = SecretString::new(updated_account.password_hash_base64());

        // Readquire o mutex e revalida TOCTOU contra corridas concorrentes.
        let mut inner = self.lock_inner()?;
        let commit_now = self.now_ms().max(now);
        if let Err(error) = inner.attempts.assert_allowed(&throttle_key, commit_now) {
            return Err(throttled_from(error));
        }
        let reset_still_valid = inner.state.password_resets.iter().any(|reset| {
            reset.user_id == snapshot_reset.user_id
                && reset.workspace_id == workspace_id
                && commit_now < reset.expires_at_ms
                && constant_time_eq_str(&reset.token_hash, &snapshot_reset.token_hash)
                && constant_time_eq_str(&reset.nonce_hash, &snapshot_reset.nonce_hash)
        });
        let Some(target_index) = inner
            .state
            .users
            .iter()
            .position(|user| user.id == snapshot_user.id)
        else {
            return Err(AuthError::UnauthorizedWithCode {
                message: "Token de redefinição inválido ou expirado.".to_string(),
                code: "INVALID_RESET_TOKEN",
            });
        };
        let live_user = &inner.state.users[target_index];
        let user_still_valid = live_user.status == "active"
            && Self::effective_workspace_id(&inner.state, live_user) == workspace_id
            && constant_time_eq_str(&live_user.salt, &snapshot_user.salt)
            && constant_time_eq_str(&live_user.password_hash, &snapshot_user.password_hash);
        if !reset_still_valid || !user_still_valid {
            return Err(AuthError::UnauthorizedWithCode {
                message: "Token de redefinição inválido ou expirado.".to_string(),
                code: "INVALID_RESET_TOKEN",
            });
        }

        let iso = self.iso_now();
        let mut next_state = inner.state.clone();
        let target_username = next_state.users[target_index].username.clone();
        {
            let stored = &mut next_state.users[target_index];
            stored.salt = new_salt.expose_secret().to_string();
            stored.password_hash = new_hash.expose_secret().to_string();
            stored.step_up_mfa_grant = None;
            stored.updated_at = Some(iso.clone());
        }
        next_state
            .password_resets
            .retain(|reset| reset.user_id != snapshot_user.id);
        next_state.updated_at = Some(iso);
        Self::sync_master_legacy(&mut next_state);

        let mut next_sessions = clone_session_store(&inner.sessions, commit_now);
        next_sessions.revoke_all_for_user_in_workspace(&workspace_id, &target_username, None);
        Self::revoke_devices_for_user(&mut next_state, &workspace_id, &target_username);
        self.persist_both(&next_state, &inner.attempts, &next_sessions, commit_now)?;
        inner.state = next_state;
        inner.sessions = next_sessions;
        Ok(())
    }

    fn list_users(
        &self,
        session_token: &str,
        _ctx: &AuthContext,
    ) -> Result<Vec<AdminUserDto>, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (actor_index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let actor = &inner.state.users[actor_index];
        if !Self::actor_has_any_permission(
            &inner,
            actor,
            &workspace_id,
            &[
                "office.principal",
                "office.manage",
                "members.manage",
                "members.invite",
            ],
        ) {
            return Err(AuthError::Forbidden(
                "Você não tem permissão para listar contas do escritório.".to_string(),
            ));
        }
        Ok(inner
            .state
            .users
            .iter()
            .filter(|user| Self::effective_workspace_id(&inner.state, user) == workspace_id)
            .map(admin_user_dto)
            .collect())
    }

    fn list_invites(
        &self,
        session_token: &str,
        _ctx: &AuthContext,
    ) -> Result<Vec<AdminInviteDto>, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (actor_index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let actor = &inner.state.users[actor_index];
        if !Self::actor_has_any_permission(
            &inner,
            actor,
            &workspace_id,
            &[
                "office.principal",
                "office.manage",
                "members.manage",
                "members.invite",
            ],
        ) {
            return Err(AuthError::Forbidden(
                "Você não tem permissão para listar convites do escritório.".to_string(),
            ));
        }
        let accounts = build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)?;
        Ok(accounts
            .public_invites()
            .iter()
            .map(admin_invite_dto)
            .collect())
    }

    fn create_invite(
        &self,
        session_token: &str,
        input: CreateInviteDtoInput,
        _ctx: &AuthContext,
    ) -> Result<CreatedInviteDto, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (actor_index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let actor_id = inner.state.users[actor_index].id.clone();
        let (legacy_role, office_role_id) =
            resolve_role_pair(&input.role, input.office_role_id.as_deref());
        let mut accounts =
            build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)?;
        let issued = accounts
            .create_invite(
                &inner.roles,
                self.session_secret.expose_secret(),
                CreateInviteInput {
                    actor_user_id: &actor_id,
                    email: &input.email,
                    role: &legacy_role,
                    office_role_id: &office_role_id,
                    member_kind: input.member_kind.as_deref(),
                    permission_overrides: &input.permission_overrides,
                    requires_approval: input.requires_approval,
                    ttl_ms: input.ttl_ms.unwrap_or(INVITE_DEFAULT_TTL_MS),
                },
                now,
            )
            .map_err(map_security_error)?;
        let iso = self.iso_now();
        let mut next_state = inner.state.clone();
        apply_workspace_accounts(&mut next_state, &accounts, &workspace_id, &iso);
        self.persist_parts(&next_state, &inner.attempts)?;
        inner.state = next_state;
        Ok(CreatedInviteDto {
            invite: admin_invite_dto(&issued.invite),
            invite_token: SecretString::new(issued.expose_token()),
        })
    }

    fn revoke_invite(
        &self,
        session_token: &str,
        invite_id: &str,
        _ctx: &AuthContext,
    ) -> Result<(), AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (actor_index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let actor = &inner.state.users[actor_index];
        let actor_id = actor.id.clone();
        if !Self::actor_has_any_permission(
            &inner,
            actor,
            &workspace_id,
            &["members.invite", "members.manage"],
        ) {
            return Err(AuthError::Conflict {
                message: SecurityError::RoleEscalation.to_string(),
                code: Some("ROLE_ESCALATION"),
            });
        }
        if !inner
            .state
            .invites
            .iter()
            .any(|invite| invite.id == invite_id && invite.workspace_id == workspace_id)
        {
            return Err(AuthError::NotFound {
                message: "Convite não encontrado.".to_string(),
                code: Some("INVITE_NOT_FOUND"),
            });
        }
        let mut accounts =
            build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)?;
        accounts
            .revoke_invite(&inner.roles, &actor_id, invite_id, now)
            .map_err(map_security_error)?;
        let iso = self.iso_now();
        let mut next_state = inner.state.clone();
        apply_workspace_accounts(&mut next_state, &accounts, &workspace_id, &iso);
        self.persist_parts(&next_state, &inner.attempts)?;
        inner.state = next_state;
        Ok(())
    }

    fn accept_invite(
        &self,
        input: AcceptInviteDtoInput,
        ctx: &AuthContext,
    ) -> Result<AcceptedInviteUserDto, AuthError> {
        let ip = atrium_security::remote_address_key(ctx.remote_address.as_deref());
        let throttle_key = format!("inviteAccept:{ip}");
        let token = input.invite_token.expose_secret();
        let token_shape_ok = !token.is_empty()
            && token.len() <= MAX_INVITE_TOKEN_BYTES
            && !token
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace());

        // B-01: lock curto apenas para throttle, pré-checagem constante e snapshot.
        let (now, workspace_id, snapshot_invite, email_to_use, roles_snapshot, mut accounts) = {
            let mut inner = self.lock_inner()?;
            let now = self.now_ms();
            if let Err(error) = inner.attempts.assert_allowed(&throttle_key, now) {
                return Err(throttled_from(error));
            }
            let workspace_id = inner.state.default_workspace_id.clone();
            let matched = if token_shape_ok {
                let candidate_hash = SecretString::new(sha256_base64url(token.as_bytes()));
                let mut found: Option<StoredInvite> = None;
                for invite in &inner.state.invites {
                    let hash_eq =
                        constant_time_eq_str(&invite.token_hash, candidate_hash.expose_secret());
                    if hash_eq
                        && invite.workspace_id == workspace_id
                        && invite.status == InviteStatus::Pending
                        && now < invite.expires_at_ms
                    {
                        found = Some(invite.clone());
                    }
                }
                found
            } else {
                None
            };
            let Some(snapshot_invite) = matched else {
                self.record_failures_locked(&mut inner, &[throttle_key.as_str()], now)?;
                return Err(AuthError::UnauthorizedWithCode {
                    message: "Convite inválido ou expirado.".to_string(),
                    code: "INVALID_INVITE",
                });
            };
            let email_to_use = input
                .email
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| snapshot_invite.email.clone());
            let accounts =
                build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)?;
            let roles_snapshot = inner.roles.clone();
            (
                now,
                workspace_id,
                snapshot_invite,
                email_to_use,
                roles_snapshot,
                accounts,
            )
        };

        // scrypt + verificação HMAC executam FORA do mutex global (`B-01`).
        let public_account = match accounts.accept_invite(
            &roles_snapshot,
            self.session_secret.expose_secret(),
            token,
            AcceptInviteInput {
                user_id: None,
                username: &input.username,
                display_name: &input.display_name,
                email: &email_to_use,
                password: input.password.expose_secret(),
            },
            now,
        ) {
            Ok(account) => account,
            Err(SecurityError::Unauthenticated) => {
                let mut inner = self.lock_inner()?;
                let fail_now = self.now_ms().max(now);
                self.record_failures_locked(&mut inner, &[throttle_key.as_str()], fail_now)?;
                return Err(AuthError::UnauthorizedWithCode {
                    message: "Convite inválido ou expirado.".to_string(),
                    code: "INVALID_INVITE",
                });
            }
            Err(error) => return Err(map_security_error(error)),
        };

        let Some(created_record) = accounts.account(&public_account.id) else {
            return Err(AuthError::Internal);
        };
        let new_user_salt = SecretString::new(created_record.salt_base64());
        let new_user_hash = SecretString::new(created_record.password_hash_base64());

        // Readquire o mutex e revalida TOCTOU (convite, unicidade, papel e teto).
        let mut inner = self.lock_inner()?;
        let commit_now = self.now_ms().max(now);
        if let Err(error) = inner.attempts.assert_allowed(&throttle_key, commit_now) {
            return Err(throttled_from(error));
        }
        let Some(invite_index) = inner.state.invites.iter().position(|invite| {
            invite.id == snapshot_invite.id
                && invite.workspace_id == workspace_id
                && invite.status == InviteStatus::Pending
                && commit_now < invite.expires_at_ms
                && constant_time_eq_str(&invite.token_hash, &snapshot_invite.token_hash)
                && constant_time_eq_str(&invite.nonce_hash, &snapshot_invite.nonce_hash)
        }) else {
            return Err(AuthError::UnauthorizedWithCode {
                message: "Convite inválido ou expirado.".to_string(),
                code: "INVALID_INVITE",
            });
        };
        inner
            .roles
            .assert_member_kind_matches_role(
                created_record.office_role_id(),
                created_record.member_kind(),
                &workspace_id,
            )
            .map_err(map_security_error)?;
        let ws_account_count = inner
            .state
            .users
            .iter()
            .filter(|user| Self::effective_workspace_id(&inner.state, user) == workspace_id)
            .count();
        if ws_account_count >= MAX_ACCOUNTS_PER_WORKSPACE {
            return Err(AuthError::Conflict {
                message: "Limite de contas do workspace atingido.".to_string(),
                code: None,
            });
        }
        if inner.state.users.iter().any(|existing| {
            existing.id == created_record.id()
                || existing.username.trim().to_ascii_lowercase() == created_record.username()
                || (!existing.email.trim().is_empty()
                    && existing.email.trim().to_ascii_lowercase() == created_record.email())
        }) {
            return Err(AuthError::Conflict {
                message: "Já existe uma conta cadastrada com estes dados.".to_string(),
                code: None,
            });
        }

        let created_iso =
            format_iso8601_ms(created_record.created_at_ms().min(i64::MAX as u64) as i64);
        let updated_iso = format_iso8601_ms(commit_now.min(i64::MAX as u64) as i64);
        let new_user = StoredUser {
            id: created_record.id().to_string(),
            username: created_record.username().to_string(),
            display_name: created_record.display_name().to_string(),
            email: created_record.email().to_string(),
            oab: String::new(),
            oab_uf: String::new(),
            judicial_monitoring_enabled: false,
            workspace_id: created_record.workspace_id().to_string(),
            role: created_record.role().to_string(),
            office_role_id: created_record.office_role_id().to_string(),
            status: security_account::account_status_to_public(created_record.status()).to_string(),
            mfa_enabled: Some(false),
            salt: new_user_salt.expose_secret().to_string(),
            password_hash: new_user_hash.expose_secret().to_string(),
            encrypted_totp: None,
            recovery_salt: None,
            recovery_hashes: Vec::new(),
            totp_last_used_step: None,
            pending_mfa_enroll: None,
            step_up_mfa_grant: None,
            permission_overrides: created_record.permission_overrides().to_vec(),
            member_kind: Some(created_record.member_kind().to_string()),
            is_principal: false,
            team_ids: Vec::new(),
            created_at: Some(created_iso),
            updated_at: Some(updated_iso.clone()),
            extra: Map::new(),
        };
        let mut next_state = inner.state.clone();
        next_state.users.push(new_user);
        next_state.invites[invite_index].status = InviteStatus::Accepted;
        next_state.invites[invite_index].accepted_by_user_id =
            Some(created_record.id().to_string());
        next_state.invites[invite_index].accepted_at_ms = Some(commit_now);
        next_state.updated_at = Some(updated_iso);
        self.persist_parts(&next_state, &inner.attempts)?;
        inner.state = next_state;
        Ok(accepted_user_dto(&public_account))
    }

    fn change_user_status(
        &self,
        session_token: &str,
        target_user_id: &str,
        status: &str,
        _ctx: &AuthContext,
    ) -> Result<AdminUserDto, AuthError> {
        let desired = status.trim().to_ascii_lowercase();
        if !matches!(desired.as_str(), "active" | "suspended" | "inactive") {
            return Err(AuthError::Validation(
                "Status inválido. Use active, suspended ou inactive.".to_string(),
            ));
        }
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (actor_index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let actor = inner.state.users[actor_index].clone();
        if !Self::actor_has_any_permission(&inner, &actor, &workspace_id, &["members.manage"]) {
            return Err(AuthError::Conflict {
                message: SecurityError::RoleEscalation.to_string(),
                code: Some("ROLE_ESCALATION"),
            });
        }
        let Some(target_index) = inner
            .state
            .users
            .iter()
            .position(|user| user.id == target_user_id)
        else {
            return Err(AuthError::NotFound {
                message: "Conta não encontrada.".to_string(),
                code: Some("USER_NOT_FOUND"),
            });
        };
        let target_snapshot = inner.state.users[target_index].clone();
        let target_ws = Self::effective_workspace_id(&inner.state, &target_snapshot);
        if target_ws != workspace_id {
            return Err(AuthError::WorkspaceMismatch);
        }

        let iso = self.iso_now();
        let mut next_state = inner.state.clone();
        let mut next_sessions = clone_session_store(&inner.sessions, now);

        match desired.as_str() {
            "active" => {
                let mut accounts =
                    build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)?;
                let current_status = stored_status_to_account(&target_snapshot.status);
                match current_status {
                    atrium_security::AccountStatus::PendingApproval => {
                        accounts
                            .approve_account(&inner.roles, &actor.id, target_user_id, now)
                            .map_err(map_security_error)?;
                    }
                    atrium_security::AccountStatus::Suspended
                    | atrium_security::AccountStatus::Disabled => {
                        accounts
                            .reactivate_account(&inner.roles, &actor.id, target_user_id, now)
                            .map_err(map_security_error)?;
                    }
                    atrium_security::AccountStatus::Active => {
                        return Err(AuthError::Conflict {
                            message: "A conta já está ativa.".to_string(),
                            code: None,
                        });
                    }
                }
                apply_workspace_accounts(&mut next_state, &accounts, &workspace_id, &iso);
            }
            "suspended" => {
                let mut accounts =
                    build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)?;
                let mut next_devices: Vec<TrustedDevice> = next_state
                    .trusted_devices
                    .iter()
                    .map(TrustedDevicePersisted::to_device)
                    .collect();
                accounts
                    .suspend_account(
                        &inner.roles,
                        &mut next_sessions,
                        &mut next_devices,
                        &actor.id,
                        target_user_id,
                        now,
                    )
                    .map_err(map_security_error)?;
                apply_workspace_accounts(&mut next_state, &accounts, &workspace_id, &iso);
                next_state.users[target_index].step_up_mfa_grant = None;
                next_state.trusted_devices = next_devices
                    .iter()
                    .map(TrustedDevicePersisted::from_device)
                    .collect();
                Self::revoke_devices_for_user(
                    &mut next_state,
                    &workspace_id,
                    &target_snapshot.username,
                );
            }
            "inactive" => {
                if actor.id == target_user_id {
                    return Err(AuthError::Conflict {
                        message: "Você não pode desativar a própria conta.".to_string(),
                        code: None,
                    });
                }
                let target_office_role = Self::effective_office_role(&target_snapshot);
                let target_is_principal =
                    Self::effective_is_principal(&target_snapshot, &target_office_role);
                assert_principal_mutation_allowed(
                    target_is_principal,
                    &target_snapshot.role,
                    Some(&target_office_role),
                    Some("inactive"),
                    None,
                )
                .map_err(map_security_error)?;
                let active_masters = inner
                    .state
                    .users
                    .iter()
                    .filter(|user| {
                        Self::effective_workspace_id(&inner.state, user) == workspace_id
                            && user.status == "active"
                            && user.role == "master_admin"
                    })
                    .count();
                if target_snapshot.role == "master_admin" && active_masters <= 1 {
                    return Err(map_security_error(SecurityError::PrincipalProtected(
                        atrium_security::PRINCIPAL_PROTECTION_MESSAGE,
                    )));
                }
                let actor_office_role = Self::effective_office_role(&actor);
                let actor_has_principal = inner.roles.has_permission(
                    &actor_office_role,
                    &actor.permission_overrides,
                    "office.principal",
                    &workspace_id,
                );
                if target_snapshot.role == "admin" && !actor_has_principal {
                    return Err(map_security_error(SecurityError::RoleEscalation));
                }
                inner
                    .roles
                    .assert_can_grant_role(
                        &actor_office_role,
                        &actor.permission_overrides,
                        Some(&target_office_role),
                        &target_snapshot.permission_overrides,
                        &workspace_id,
                    )
                    .map_err(map_security_error)?;
                next_state.users[target_index].status = "inactive".to_string();
                next_state.users[target_index].step_up_mfa_grant = None;
                next_state.users[target_index].updated_at = Some(iso.clone());
                next_state
                    .password_resets
                    .retain(|reset| reset.user_id != target_user_id);
                next_state.updated_at = Some(iso);
                next_sessions.revoke_all_for_user_in_workspace(
                    &workspace_id,
                    &target_snapshot.username,
                    None,
                );
                Self::revoke_devices_for_user(
                    &mut next_state,
                    &workspace_id,
                    &target_snapshot.username,
                );
            }
            _ => {
                return Err(AuthError::Validation(
                    "Status inválido. Use active, suspended ou inactive.".to_string(),
                ));
            }
        }
        Self::sync_master_legacy(&mut next_state);
        self.persist_both(&next_state, &inner.attempts, &next_sessions, now)?;
        let dto = admin_user_dto(&next_state.users[target_index]);
        inner.state = next_state;
        inner.sessions = next_sessions;
        Ok(dto)
    }

    fn change_user_role(
        &self,
        session_token: &str,
        target_user_id: &str,
        input: ChangeUserRoleDtoInput,
        _ctx: &AuthContext,
    ) -> Result<AdminUserDto, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (actor_index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let actor = inner.state.users[actor_index].clone();
        if !Self::actor_has_any_permission(&inner, &actor, &workspace_id, &["members.manage"]) {
            return Err(AuthError::Conflict {
                message: SecurityError::RoleEscalation.to_string(),
                code: Some("ROLE_ESCALATION"),
            });
        }
        if actor.id == target_user_id {
            return Err(map_security_error(SecurityError::RoleEscalation));
        }
        let Some(target_index) = inner
            .state
            .users
            .iter()
            .position(|user| user.id == target_user_id)
        else {
            return Err(AuthError::NotFound {
                message: "Conta não encontrada.".to_string(),
                code: Some("USER_NOT_FOUND"),
            });
        };
        let target_snapshot = inner.state.users[target_index].clone();
        // I-02: validação explícita de pertencimento ao workspace.
        let target_ws = Self::effective_workspace_id(&inner.state, &target_snapshot);
        if target_ws != workspace_id {
            return Err(AuthError::WorkspaceMismatch);
        }
        let (next_role, next_office_role_id) =
            resolve_role_pair(&input.role, input.office_role_id.as_deref());
        let next_overrides = input
            .permission_overrides
            .unwrap_or_else(|| target_snapshot.permission_overrides.clone());
        assert_no_exclusive_principal_permission(&next_overrides).map_err(map_security_error)?;

        // I-01: quando `memberKind` é omitido e o tipo atual conflita com o novo
        // papel (`lawyer` <-> `staff`), deriva automaticamente o tipo compatível.
        let target_office_role = Self::effective_office_role(&target_snapshot);
        let derived_member_kind = if input.member_kind.is_none() {
            let current_kind = inner.roles.default_member_kind(
                target_snapshot.member_kind.as_deref(),
                &target_office_role,
                &target_snapshot.oab,
                &workspace_id,
            );
            inner
                .roles
                .assert_member_kind_matches_role(&next_office_role_id, current_kind, &workspace_id)
                .is_err()
                .then(|| {
                    inner
                        .roles
                        .default_member_kind(
                            None,
                            &next_office_role_id,
                            &target_snapshot.oab,
                            &workspace_id,
                        )
                        .to_string()
                })
        } else {
            None
        };
        let next_member_kind = input
            .member_kind
            .as_deref()
            .or(derived_member_kind.as_deref());

        let mut accounts =
            build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)?;
        let mut next_sessions = clone_session_store(&inner.sessions, now);
        accounts
            .change_account_role(
                &inner.roles,
                &mut next_sessions,
                RoleChangeInput {
                    actor_user_id: &actor.id,
                    target_user_id,
                    next_role: &next_role,
                    next_office_role_id: &next_office_role_id,
                    next_permission_overrides: &next_overrides,
                    next_member_kind,
                },
                now,
            )
            .map_err(map_security_error)?;
        let iso = self.iso_now();
        let mut next_state = inner.state.clone();
        apply_workspace_accounts(&mut next_state, &accounts, &workspace_id, &iso);
        next_state.users[target_index].step_up_mfa_grant = None;
        // B-05: revoga dispositivos confiáveis do usuário cujo papel mudou.
        Self::revoke_devices_for_user(&mut next_state, &workspace_id, &target_snapshot.username);
        Self::sync_master_legacy(&mut next_state);
        self.persist_both(&next_state, &inner.attempts, &next_sessions, now)?;
        let dto = admin_user_dto(&next_state.users[target_index]);
        inner.state = next_state;
        inner.sessions = next_sessions;
        Ok(dto)
    }

    fn transfer_ownership(
        &self,
        session_token: &str,
        step_up_token: &str,
        target_user_id: &str,
        _ctx: &AuthContext,
    ) -> Result<OwnershipTransferDto, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (actor_index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let actor = inner.state.users[actor_index].clone();
        let actor_office_role = Self::effective_office_role(&actor);
        if !Self::effective_is_principal(&actor, &actor_office_role) {
            return Err(map_security_error(SecurityError::PrincipalTransferRequired));
        }
        // I-02: checagem explícita de existência (404) e workspace (403).
        let Some(target_index) = inner
            .state
            .users
            .iter()
            .position(|user| user.id == target_user_id)
        else {
            return Err(AuthError::NotFound {
                message: "Conta de destino não encontrada.".to_string(),
                code: Some("USER_NOT_FOUND"),
            });
        };
        let target_snapshot = inner.state.users[target_index].clone();
        let target_ws = Self::effective_workspace_id(&inner.state, &target_snapshot);
        if target_ws != workspace_id {
            return Err(AuthError::WorkspaceMismatch);
        }
        let actor_id = actor.id.clone();
        let session_id = SessionStore::key_for_token(session_token);
        let mut accounts =
            build_workspace_accounts(&inner.state, &inner.roles, &workspace_id, now)?;
        let mut next_sessions = clone_session_store(&inner.sessions, now);
        let mut next_cache = inner.step_up_cache.clone();
        let transferred = accounts
            .transfer_ownership(
                &mut next_sessions,
                &mut next_cache,
                self.session_secret.expose_secret(),
                OwnershipTransferInput {
                    actor_user_id: &actor_id,
                    actor_session_id: &session_id,
                    target_user_id,
                    step_up_token,
                },
                now,
            )
            .map_err(map_security_error)?;
        let iso = self.iso_now();
        let mut next_state = inner.state.clone();
        apply_workspace_accounts(&mut next_state, &accounts, &workspace_id, &iso);
        next_state.users[actor_index].step_up_mfa_grant = None;
        next_state.users[target_index].step_up_mfa_grant = None;
        sync_step_up_state(&mut next_state, &next_cache, now);
        Self::sync_master_legacy(&mut next_state);
        // B-05: revoga dispositivos confiáveis de AMBOS (antigo e novo titular).
        Self::revoke_devices_for_user(
            &mut next_state,
            &workspace_id,
            &transferred.previous_owner.username,
        );
        Self::revoke_devices_for_user(
            &mut next_state,
            &workspace_id,
            &transferred.new_owner.username,
        );
        self.persist_both(&next_state, &inner.attempts, &next_sessions, now)?;
        inner.state = next_state;
        inner.sessions = next_sessions;
        inner.step_up_cache = next_cache;
        Ok(OwnershipTransferDto {
            previous_owner_id: transferred.previous_owner.id,
            new_owner_id: transferred.new_owner.id,
        })
    }

    fn consume_step_up(
        &self,
        session_token: &str,
        step_up_token: &str,
        scope: &str,
        _ctx: &AuthContext,
    ) -> Result<(), AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let (index, workspace_id) =
            Self::require_active_session_user_index(&mut inner, session_token, now)?;
        let user_id = inner.state.users[index].id.clone();
        let parsed_scope =
            StepUpScope::parse(scope.trim()).map_err(|_| AuthError::StepUpRequired)?;
        let session_id = SessionStore::key_for_token(session_token);
        let step_up_ctx = StepUpContext {
            session_id: &session_id,
            user_id: &user_id,
            workspace_id: &workspace_id,
            scope: parsed_scope,
        };
        let mut next_cache = inner.step_up_cache.clone();
        consume_step_up_proof(
            &mut next_cache,
            self.session_secret.expose_secret(),
            step_up_token,
            step_up_ctx,
            now,
        )
        .map_err(|error| match error {
            SecurityError::Throttled { retry_after_secs } => AuthError::Throttled {
                message: SESSION_THROTTLE_MESSAGE.to_string(),
                retry_after_secs: Some(retry_after_secs),
            },
            _ => AuthError::StepUpRequired,
        })?;
        let mut next_state = inner.state.clone();
        sync_step_up_state(&mut next_state, &next_cache, now);
        self.persist_parts(&next_state, &inner.attempts)?;
        inner.state = next_state;
        inner.step_up_cache = next_cache;
        Ok(())
    }
}
