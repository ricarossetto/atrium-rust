//! Adaptador real de autenticação e segurança: [`atrium_security`].
//!
//! Persiste `security.json` no diretório de dados (0600, escrita atômica),
//! usando scrypt (`SENDA_PASSWORD`), sessões com TTL/inatividade/revogação,
//! CSRF em tempo constante, TOTP RFC 6238 com anti-replay persistido, códigos
//! de recuperação de uso único, dispositivo confiável, RBAC (`RoleCatalog`) e
//! throttle persistido nos mesmos `loginAttempts` do Senda. O hash de senha e
//! o segredo TOTP cifrado nunca aparecem em respostas ou logs.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use atrium_security::{
    add_trusted_device, consume_recovery_code, decrypt_text, encrypt_text, find_trusted_device,
    generate_recovery_codes, generate_salt_base64, generate_totp_secret, hash_password,
    random_token_base64url, sign_setup_token, verify_password, verify_setup_token, AesGcmPayload,
    CustomOfficeRole, EncryptionKey, LoginAttempts, NewSession, RoleCatalog, SecurityError,
    Session, SessionStore, SetupTokenPayload, TotpReplayGuard, TrustedDevice,
};
use atrium_storage::atomic::atomic_write_json_pretty;
use atrium_storage::{format_iso8601_ms, parse_iso8601_ms};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ports::{
    AuthContext, AuthError, AuthService, AuthStatus, AuthUser, Clock, LoginInput, LoginOutcome,
    SessionInfo, SetupBeginOutcome, SetupInput, SetupVerifyInput,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(flatten)]
    extra: Map<String, Value>,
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
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(default)]
    pending: Option<PendingSetup>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(flatten)]
    extra: Map<String, Value>,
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
    if state.trusted_devices.len() > 10 {
        let excess = state.trusted_devices.len() - 10;
        state.trusted_devices.drain(0..excess);
    }
}

fn load_state(path: &Path, now_ms: u64) -> Result<(SecurityState, LoginAttempts), AuthError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((SecurityState::fresh(), LoginAttempts::new()));
        }
        Err(_) => return Err(AuthError::Internal),
    };
    let value: Value = serde_json::from_str(&text).map_err(|_| AuthError::Internal)?;
    if !value.is_object() {
        return Err(AuthError::Internal);
    }
    let mut state: SecurityState =
        serde_json::from_value(value.clone()).map_err(|_| AuthError::Internal)?;
    let (attempts, _) = LoginAttempts::hydrate_from_security_state(&value, now_ms);
    normalize_state(&mut state, now_ms);
    Ok((state, attempts))
}

struct AuthInner {
    state: SecurityState,
    sessions: SessionStore,
    attempts: LoginAttempts,
    roles: RoleCatalog,
    trusted_sessions: HashMap<String, String>,
}

/// Serviço real de autenticação e sessão apoiado em `atrium-security`.
pub struct SecurityAuthService {
    security_path: PathBuf,
    key: Arc<EncryptionKey>,
    session_secret: Vec<u8>,
    clock: Arc<dyn Clock>,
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
    /// Abre (ou cria em memória) o `security.json` do diretório de dados.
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
        let now_ms = clock.now_unix_ms();
        let (state, attempts) = load_state(&security_path, now_ms)?;
        let mut roles = RoleCatalog::new();
        roles.register_roles(&state.office_roles);
        Ok(Self {
            security_path,
            key: Arc::new(key),
            session_secret,
            clock,
            inner: Mutex::new(AuthInner {
                state,
                sessions: SessionStore::new(),
                attempts,
                roles,
                trusted_sessions: HashMap::new(),
            }),
        })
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

    fn persist_parts(
        &self,
        state: &SecurityState,
        attempts: &LoginAttempts,
    ) -> Result<(), AuthError> {
        let mut value = serde_json::to_value(state).map_err(|_| AuthError::Internal)?;
        attempts
            .write_to_security_state(&mut value)
            .map_err(|_| AuthError::Internal)?;
        atomic_write_json_pretty(&self.security_path, &value).map_err(|_| AuthError::Internal)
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
            user.username == normalized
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
                        .position(|user| user.username == normalized)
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
        }
    }

    fn session_info_for(inner: &AuthInner, session: &Session) -> Option<SessionInfo> {
        let normalized = session.username.trim().to_ascii_lowercase();
        let index = inner
            .state
            .users
            .iter()
            .position(|user| user.username == normalized)?;
        let user = &inner.state.users[index];
        if user.status != "active" {
            return None;
        }
        let workspace_id = Self::effective_workspace_id(&inner.state, user);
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
    ) -> Option<(usize, String, String)> {
        let token = token.filter(|value| !value.is_empty())?;
        let devices: Vec<TrustedDevice> = state
            .trusted_devices
            .iter()
            .map(TrustedDevicePersisted::to_device)
            .collect();
        let found = find_trusted_device(&devices, token, user_agent, now_ms)?;
        let index = devices.iter().position(|device| device.id == found.id)?;
        let persisted = &state.trusted_devices[index];
        Some((
            index,
            persisted.username.clone(),
            persisted.token_hash.clone(),
        ))
    }

    fn resolve_trusted_locked(
        inner: &mut AuthInner,
        ctx: &AuthContext,
        now_ms: u64,
    ) -> Option<(String, SessionInfo)> {
        let (_, username, token_hash) = Self::find_trusted_index(
            &inner.state,
            ctx.trusted_token.as_deref(),
            &ctx.user_agent,
            now_ms,
        )?;
        let normalized = username.trim().to_ascii_lowercase();
        let user = inner
            .state
            .users
            .iter()
            .find(|candidate| candidate.username == normalized)
            .cloned()?;
        if user.status != "active" {
            return None;
        }
        let workspace_id = Self::effective_workspace_id(&inner.state, &user);
        let workspace = Self::workspace_for(&inner.state, &workspace_id)?.clone();
        if workspace.status != "active" {
            return None;
        }
        if let Some(existing_token) = inner.trusted_sessions.get(&token_hash).cloned() {
            if let Some(info) = Self::resolve_token_locked(inner, &existing_token, now_ms) {
                if info.user.username == user.username {
                    return Some((existing_token, info));
                }
            }
            inner.trusted_sessions.remove(&token_hash);
        }
        let office_role_id = Self::effective_office_role(&user);
        let permissions = inner.roles.resolve_permissions(
            &office_role_id,
            &user.permission_overrides,
            &workspace_id,
        );
        let is_principal = Self::effective_is_principal(&user, &office_role_id);
        let created = inner
            .sessions
            .create(
                NewSession {
                    user_id: user.id.clone(),
                    username: user.username.clone(),
                    role: user.role.clone(),
                    office_role_id,
                    workspace_id,
                    permissions,
                    is_principal,
                    team_ids: user.team_ids.clone(),
                    mfa_verified: false,
                    trusted_device: true,
                },
                now_ms,
            )
            .ok()?;
        inner
            .trusted_sessions
            .insert(token_hash, created.token.clone());
        let info = Self::session_info_for(inner, &created.session)?;
        Some((created.token, info))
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
        if let Some((_, info)) = Self::resolve_trusted_locked(inner, ctx, now_ms) {
            return AuthStatus {
                configured,
                authenticated: true,
                user: Some(info.user),
                csrf_token: Some(info.csrf_token),
                mfa_required: false,
                trusted_device: true,
            };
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
            &self.session_secret,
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
            &self.session_secret,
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
        self.persist_parts(&next_state, &inner.attempts)?;
        inner.state = next_state;

        let office_role_id = Self::effective_office_role(&user);
        let permissions = inner.roles.resolve_permissions(
            &office_role_id,
            &user.permission_overrides,
            &workspace_id,
        );
        let is_principal = Self::effective_is_principal(&user, &office_role_id);
        let created = inner
            .sessions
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
        let public = Self::public_user(&user, permissions);
        Ok(LoginOutcome {
            token: created.token,
            csrf_token: created.session.csrf_token.clone(),
            user: public,
            recovery_codes,
            trusted_token: None,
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
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let normalized = input.username.trim().to_ascii_lowercase();
        let index = Self::find_user_index(&inner.state, &normalized);
        let resolved_username = index
            .map(|position| inner.state.users[position].username.to_ascii_lowercase())
            .unwrap_or_else(|| normalized.clone());
        let keys = atrium_security::login_keys(ctx.remote_address.as_deref(), &resolved_username);
        let key_refs = [
            keys.attempt.as_str(),
            keys.account.as_str(),
            keys.address.as_str(),
        ];
        if let Err(error) = inner.attempts.assert_allowed_keys(&key_refs, now) {
            return Err(throttled_from(error));
        }

        let Some(index) = index else {
            // Usuário inexistente: custo de scrypt equivalente ao de uma
            // verificação real, falha registrada e mesma resposta genérica.
            let _ = hash_password(&input.password, &generate_salt_base64());
            self.record_failures_locked(&mut inner, &key_refs, now)?;
            return Err(AuthError::InvalidCredentials);
        };
        let user = inner.state.users[index].clone();
        // Verifica a credencial antes de qualquer decisão sobre status/MFA,
        // para não permitir enumeração de contas sem senha válida.
        if !verify_password(&input.password, &user.salt, &user.password_hash) {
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
        let mut second_factor_ok = !has_mfa;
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
            let Some(candidate) = candidate else {
                return Err(AuthError::MfaRequired);
            };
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
            } else {
                if let Some(salt) = user.recovery_salt.as_deref() {
                    if !user.recovery_hashes.is_empty() {
                        let mut hashes = user.recovery_hashes.clone();
                        if consume_recovery_code(candidate, salt, &mut hashes) {
                            updated_recovery_hashes = hashes;
                            ok = true;
                        }
                    }
                }
            }
            if !ok {
                self.record_failures_locked(&mut inner, &key_refs, now)?;
                return Err(AuthError::InvalidCredentials);
            }
            second_factor_ok = true;
        }

        let workspace_id = Self::effective_workspace_id(&inner.state, &user);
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
        next_state.updated_at = Some(iso.clone());
        Self::sync_master_legacy(&mut next_state);

        let mut trusted_token = None;
        if input.trust_browser {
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
        self.persist_parts(&next_state, &next_attempts)?;
        inner.state = next_state;
        inner.attempts = next_attempts;

        let office_role_id = Self::effective_office_role(&user);
        let permissions = inner.roles.resolve_permissions(
            &office_role_id,
            &user.permission_overrides,
            &workspace_id,
        );
        let is_principal = Self::effective_is_principal(&user, &office_role_id);
        let created = inner
            .sessions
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
                    mfa_verified: has_mfa && second_factor_ok,
                    trusted_device: false,
                },
                now,
            )
            .map_err(|_| AuthError::Internal)?;
        let public = Self::public_user(&user, permissions);
        Ok(LoginOutcome {
            token: created.token,
            csrf_token: created.session.csrf_token.clone(),
            user: public,
            recovery_codes: Vec::new(),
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
        Self::resolve_trusted_locked(&mut inner, ctx, now)
    }

    fn logout(&self, session_token: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.sessions.revoke(session_token);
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
        let mut removed_token_hash = None;
        let mut next_state = inner.state.clone();
        if let Some((index, _, token_hash)) = Self::find_trusted_index(
            &inner.state,
            ctx.trusted_token.as_deref(),
            &ctx.user_agent,
            now,
        ) {
            next_state.trusted_devices.remove(index);
            next_state.updated_at = Some(self.iso_now());
            removed_token_hash = Some(token_hash);
            self.persist_parts(&next_state, &inner.attempts)?;
            inner.state = next_state;
        }
        inner.sessions.revoke(session_token);
        inner
            .trusted_sessions
            .retain(|_, value| value != session_token);
        if let Some(token_hash) = removed_token_hash {
            inner.trusted_sessions.remove(&token_hash);
        }
        Ok(())
    }

    fn revoke_trusted_device(&self, ctx: &AuthContext) -> bool {
        self.try_revoke_trusted_device(ctx).unwrap_or(false)
    }

    fn try_revoke_trusted_device(&self, ctx: &AuthContext) -> Result<bool, AuthError> {
        let mut inner = self.lock_inner()?;
        let now = self.now_ms();
        let Some((index, _, token_hash)) = Self::find_trusted_index(
            &inner.state,
            ctx.trusted_token.as_deref(),
            &ctx.user_agent,
            now,
        ) else {
            return Ok(false);
        };
        let mut next_state = inner.state.clone();
        next_state.trusted_devices.remove(index);
        next_state.updated_at = Some(self.iso_now());
        self.persist_parts(&next_state, &inner.attempts)?;
        inner.state = next_state;
        inner.trusted_sessions.remove(&token_hash);
        Ok(true)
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
}
