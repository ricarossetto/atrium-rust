//! Auxiliares coesos de persistência cifrada de sessões (`sessions.enc.json`),
//! conversão entre `SecurityState` e `atrium_security::{MfaConfig, StepUpReplayCache, WorkspaceAccounts}`
//! e mapeamento de erros/DTOs com redação estrita de segredos.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;

use atrium_security::{
    base64url_decode, base64url_encode, open_sessions_snapshot_bytes, retain_trusted_devices,
    seal_sessions_snapshot_bytes, AccountRecord, AccountStatus, AesGcmPayload, EncryptionKey,
    InviteRecord, InviteStatus, MfaConfig, MfaEnrollPurpose, PendingMfaEnroll,
    PendingPasswordReset, PersistedAccountInput, PersistedInviteInput, RoleCatalog, SecretString,
    SecurityError, Session, SessionStore, StepUpReplayCache, TrustedDevice, WorkspaceAccounts,
    MAX_SNAPSHOT_BYTES, TRUSTED_DEVICE_MAX_AGE_MS,
};
use atrium_storage::atomic::{atomic_write_bytes, read_bytes_limited_no_symlink};
use atrium_storage::{format_iso8601_ms, parse_iso8601_ms};
use serde::{Deserialize, Serialize};
use serde_json::Map;

use crate::ports::{
    AcceptedInviteUserDto, AdminInviteDto, AdminUserDto, AuthError, MfaEnrollChallengeDto,
    MfaVerifyOutcome,
};
use crate::security_adapter::{
    quarantine_corrupt_security_file, SecurityState, StoredUser, TrustedDevicePersisted,
    MAX_SECURITY_FILE_BYTES,
};

const REDACTED: &str = "<redigido>";
const SESSION_THROTTLE_MESSAGE: &str = "Muitas tentativas. Aguarde antes de tentar novamente.";

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StoredPendingMfaEnroll {
    pub(super) purpose: MfaEnrollPurpose,
    pub(super) user_id: String,
    pub(super) workspace_id: String,
    pub(super) encrypted_totp: AesGcmPayload,
    pub(super) nonce_hash: String,
    #[serde(alias = "issuedAtMs")]
    pub(super) issued_at: u64,
    #[serde(alias = "expiresAtMs")]
    pub(super) expires_at: u64,
    #[serde(default)]
    pub(super) verification_attempts: u32,
}

impl StoredPendingMfaEnroll {
    pub(super) fn from_pending(pending: &PendingMfaEnroll) -> Self {
        Self {
            purpose: pending.purpose(),
            user_id: pending.user_id().to_string(),
            workspace_id: pending.workspace_id().to_string(),
            encrypted_totp: pending.encrypted_totp().clone(),
            nonce_hash: pending.nonce_hash().to_string(),
            issued_at: pending.issued_at_ms(),
            expires_at: pending.expires_at_ms(),
            verification_attempts: pending.verification_attempts(),
        }
    }

    pub(super) fn to_pending(&self) -> Result<PendingMfaEnroll, AuthError> {
        PendingMfaEnroll::from_persisted(
            self.purpose,
            self.user_id.clone(),
            self.workspace_id.clone(),
            self.encrypted_totp.clone(),
            self.nonce_hash.clone(),
            self.issued_at,
            self.expires_at,
            self.verification_attempts,
        )
        .map_err(|_| AuthError::Internal)
    }
}

impl fmt::Debug for StoredPendingMfaEnroll {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPendingMfaEnroll")
            .field("purpose", &self.purpose)
            .field("user_id", &self.user_id)
            .field("workspace_id", &self.workspace_id)
            .field("encrypted_totp", &REDACTED)
            .field("nonce_hash", &REDACTED)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("verification_attempts", &self.verification_attempts)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StoredInvite {
    pub(super) id: String,
    pub(super) workspace_id: String,
    pub(super) email: String,
    pub(super) role: String,
    pub(super) office_role_id: String,
    pub(super) member_kind: String,
    #[serde(default)]
    pub(super) permission_overrides: Vec<String>,
    #[serde(default)]
    pub(super) requires_approval: bool,
    pub(super) status: InviteStatus,
    pub(super) invited_by_user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) accepted_by_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) accepted_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) revoked_by_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) revoked_at_ms: Option<u64>,
    pub(super) nonce_hash: String,
    pub(super) token_hash: String,
    pub(super) created_at_ms: u64,
    pub(super) expires_at_ms: u64,
}

impl StoredInvite {
    pub(super) fn from_record(record: &InviteRecord) -> Self {
        Self {
            id: record.id().to_string(),
            workspace_id: record.workspace_id().to_string(),
            email: record.email().to_string(),
            role: record.role().to_string(),
            office_role_id: record.office_role_id().to_string(),
            member_kind: record.member_kind().to_string(),
            permission_overrides: record.permission_overrides().to_vec(),
            requires_approval: record.requires_approval(),
            status: record.status(),
            invited_by_user_id: record.invited_by_user_id().to_string(),
            accepted_by_user_id: record.accepted_by_user_id().map(str::to_string),
            accepted_at_ms: record.accepted_at_ms(),
            revoked_by_user_id: record.revoked_by_user_id().map(str::to_string),
            revoked_at_ms: record.revoked_at_ms(),
            nonce_hash: record.nonce_hash().to_string(),
            token_hash: record.token_hash().to_string(),
            created_at_ms: record.created_at_ms(),
            expires_at_ms: record.expires_at_ms(),
        }
    }

    pub(super) fn to_record(&self) -> Result<InviteRecord, AuthError> {
        InviteRecord::from_persisted(PersistedInviteInput {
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
            accepted_by_user_id: self.accepted_by_user_id.clone(),
            accepted_at_ms: self.accepted_at_ms,
            revoked_by_user_id: self.revoked_by_user_id.clone(),
            revoked_at_ms: self.revoked_at_ms,
            nonce_hash: self.nonce_hash.clone(),
            token_hash: self.token_hash.clone(),
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
        })
        .map_err(|_| AuthError::Internal)
    }
}

impl fmt::Debug for StoredInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredInvite")
            .field("id", &self.id)
            .field("workspace_id", &self.workspace_id)
            .field("email", &self.email)
            .field("role", &self.role)
            .field("office_role_id", &self.office_role_id)
            .field("status", &self.status)
            .field("nonce_hash", &REDACTED)
            .field("token_hash", &REDACTED)
            .field("created_at_ms", &self.created_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StoredPasswordReset {
    pub(super) user_id: String,
    pub(super) workspace_id: String,
    pub(super) nonce_hash: String,
    pub(super) token_hash: String,
    pub(super) issued_at_ms: u64,
    pub(super) expires_at_ms: u64,
}

impl StoredPasswordReset {
    pub(super) fn from_pending(reset: &PendingPasswordReset) -> Self {
        Self {
            user_id: reset.user_id().to_string(),
            workspace_id: reset.workspace_id().to_string(),
            nonce_hash: reset.nonce_hash().to_string(),
            token_hash: reset.token_hash().to_string(),
            issued_at_ms: reset.issued_at_ms(),
            expires_at_ms: reset.expires_at_ms(),
        }
    }

    pub(super) fn to_pending(&self) -> Result<PendingPasswordReset, AuthError> {
        PendingPasswordReset::from_persisted(
            self.user_id.clone(),
            self.workspace_id.clone(),
            self.nonce_hash.clone(),
            self.token_hash.clone(),
            self.issued_at_ms,
            self.expires_at_ms,
        )
        .map_err(|_| AuthError::Internal)
    }
}

impl fmt::Debug for StoredPasswordReset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPasswordReset")
            .field("user_id", &self.user_id)
            .field("workspace_id", &self.workspace_id)
            .field("nonce_hash", &REDACTED)
            .field("token_hash", &REDACTED)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StoredStepUpEntry {
    pub(super) nonce_hash: String,
    pub(super) expires_at_ms: u64,
}

impl fmt::Debug for StoredStepUpEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredStepUpEntry")
            .field("nonce_hash", &REDACTED)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StoredStepUpMfaGrant {
    pub(super) session_id: String,
    pub(super) step: u64,
    pub(super) issued_at_ms: u64,
    pub(super) expires_at_ms: u64,
}

impl fmt::Debug for StoredStepUpMfaGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredStepUpMfaGrant")
            .field("session_id", &REDACTED)
            .field("step", &REDACTED)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

pub(super) fn strip_whitespace(raw: &str) -> String {
    raw.chars().filter(|ch| !ch.is_whitespace()).collect()
}

pub(super) fn is_exact_b64url_32(value: &str) -> bool {
    base64url_decode(value)
        .map(|decoded| decoded.len() == 32 && base64url_encode(&decoded) == value)
        .unwrap_or(false)
}

pub(super) fn public_status_str(status: &str) -> String {
    match status.trim().to_ascii_lowercase().as_str() {
        "active" => "active".to_string(),
        "pending_approval" => "pending_approval".to_string(),
        "suspended" => "suspended".to_string(),
        "inactive" | "disabled" => "inactive".to_string(),
        _ => "inactive".to_string(),
    }
}

pub(super) fn account_status_to_public(status: AccountStatus) -> &'static str {
    match status {
        AccountStatus::Active => "active",
        AccountStatus::PendingApproval => "pending_approval",
        AccountStatus::Suspended => "suspended",
        AccountStatus::Disabled => "inactive",
    }
}

pub(super) fn stored_status_to_account(status: &str) -> AccountStatus {
    match status.trim().to_ascii_lowercase().as_str() {
        "active" => AccountStatus::Active,
        "pending_approval" => AccountStatus::PendingApproval,
        "suspended" => AccountStatus::Suspended,
        "inactive" | "disabled" => AccountStatus::Disabled,
        _ => AccountStatus::Disabled,
    }
}

pub(super) fn resolve_role_pair(
    raw_role: &str,
    explicit_office_role_id: Option<&str>,
) -> (String, String) {
    let role_trimmed = raw_role.trim().to_ascii_lowercase();
    if let Some(office) = explicit_office_role_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let legacy = if role_trimmed.is_empty() {
            "collaborator".to_string()
        } else {
            role_trimmed
        };
        return (legacy, office.to_string());
    }
    match role_trimmed.as_str() {
        "master_admin" | "office_principal" => {
            ("master_admin".to_string(), "office_principal".to_string())
        }
        "admin" | "office_manager" => ("admin".to_string(), "office_manager".to_string()),
        "collaborator" | "" => ("collaborator".to_string(), "associate".to_string()),
        other => ("collaborator".to_string(), other.to_string()),
    }
}

pub(super) fn build_mfa_config(user: &StoredUser) -> Result<MfaConfig, AuthError> {
    let pending = match &user.pending_mfa_enroll {
        Some(stored) => Some(stored.to_pending()?),
        None => None,
    };
    let enabled = user.has_active_mfa();
    MfaConfig::from_persisted(
        enabled,
        user.encrypted_totp.clone(),
        user.recovery_salt.clone(),
        user.recovery_hashes.clone(),
        user.totp_last_used_step,
        pending,
    )
    .map_err(|_| AuthError::Internal)
}

pub(super) fn apply_mfa_config(user: &mut StoredUser, mfa: &MfaConfig, iso: &str) {
    user.mfa_enabled = Some(mfa.is_enabled());
    user.encrypted_totp = mfa.encrypted_totp().cloned();
    user.recovery_salt = mfa.recovery_salt().map(str::to_string);
    user.recovery_hashes = mfa.recovery_hashes().to_vec();
    user.totp_last_used_step = mfa.replay_guard().last_used_step;
    user.pending_mfa_enroll = mfa
        .pending_enroll()
        .map(StoredPendingMfaEnroll::from_pending);
    user.updated_at = Some(iso.to_string());
}

pub(super) fn hydrate_step_up_cache(
    state: &mut SecurityState,
    now_ms: u64,
) -> Result<StepUpReplayCache, AuthError> {
    let entries: Vec<(String, u64)> = state
        .step_up_consumed
        .iter()
        .map(|entry| (entry.nonce_hash.clone(), entry.expires_at_ms))
        .collect();
    let cache = StepUpReplayCache::hydrate(entries, now_ms).map_err(|_| AuthError::Internal)?;
    sync_step_up_state(state, &cache, now_ms);
    Ok(cache)
}

pub(super) fn sync_step_up_state(
    state: &mut SecurityState,
    cache: &StepUpReplayCache,
    now_ms: u64,
) {
    let mut entries: Vec<StoredStepUpEntry> = cache
        .active_entries(now_ms)
        .into_iter()
        .map(|(nonce_hash, expires_at_ms)| StoredStepUpEntry {
            nonce_hash,
            expires_at_ms,
        })
        .collect();
    entries.sort_by(|left, right| left.nonce_hash.cmp(&right.nonce_hash));
    state.step_up_consumed = entries;
}

pub(super) fn validate_and_prune_security_extensions(
    state: &mut SecurityState,
    now_ms: u64,
) -> Result<StepUpReplayCache, AuthError> {
    for user in &mut state.users {
        if let Some(pending) = &user.pending_mfa_enroll {
            let parsed = pending.to_pending()?;
            if parsed.expires_at_ms() <= now_ms {
                user.pending_mfa_enroll = None;
            }
        }
        if let Some(grant) = &user.step_up_mfa_grant {
            if grant.expires_at_ms <= now_ms || grant.issued_at_ms > now_ms {
                user.step_up_mfa_grant = None;
            }
        }
    }
    for invite in &state.invites {
        let _ = invite.to_record()?;
    }
    let mut active_resets = Vec::with_capacity(state.password_resets.len());
    for reset in &state.password_resets {
        let parsed = reset.to_pending()?;
        if parsed.expires_at_ms() > now_ms {
            active_resets.push(reset.clone());
        }
    }
    state.password_resets = active_resets;
    hydrate_step_up_cache(state, now_ms)
}

fn synthetic_placeholder_email(user_id: &str) -> String {
    let hash = atrium_security::sha256_hex(user_id.as_bytes());
    format!("u-{}@sem-email.local.invalid", &hash[..16])
}

fn parse_user_timestamp(value: Option<&str>, fallback_ms: u64) -> u64 {
    value
        .and_then(parse_iso8601_ms)
        .filter(|ms| *ms > 0)
        .map(|ms| ms as u64)
        .unwrap_or(fallback_ms)
        .max(1)
}

fn account_legacy_role(user: &StoredUser, is_principal: bool) -> String {
    if is_principal {
        return "master_admin".to_string();
    }
    match user.role.trim().to_ascii_lowercase().as_str() {
        "admin" => "admin".to_string(),
        "master_admin" => "master_admin".to_string(),
        _ => "collaborator".to_string(),
    }
}

pub(super) fn build_workspace_accounts(
    state: &SecurityState,
    roles: &RoleCatalog,
    workspace_id: &str,
    now_ms: u64,
) -> Result<WorkspaceAccounts, AuthError> {
    let mut accounts = WorkspaceAccounts::new(workspace_id).map_err(map_security_error)?;
    for user in &state.users {
        let user_ws = if user.workspace_id.trim().is_empty() {
            state.default_workspace_id.as_str()
        } else {
            user.workspace_id.as_str()
        };
        if user_ws != workspace_id {
            continue;
        }
        let is_principal = user.is_principal
            || user.role == "master_admin"
            || user.office_role_id == "office_principal";
        let office_role_id = if is_principal {
            "office_principal".to_string()
        } else if user.office_role_id.trim().is_empty() {
            "associate".to_string()
        } else {
            user.office_role_id.clone()
        };
        let role = account_legacy_role(user, is_principal);
        let member_kind = roles
            .default_member_kind(
                user.member_kind.as_deref(),
                &office_role_id,
                "",
                workspace_id,
            )
            .to_string();
        let email = if user.email.trim().is_empty() {
            synthetic_placeholder_email(&user.id)
        } else {
            user.email.clone()
        };
        let created_at_ms = parse_user_timestamp(user.created_at.as_deref(), now_ms);
        let updated_at_ms =
            parse_user_timestamp(user.updated_at.as_deref(), created_at_ms).max(created_at_ms);
        let mfa = build_mfa_config(user)?;
        let record = AccountRecord::from_persisted(PersistedAccountInput {
            id: user.id.clone(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            email,
            workspace_id: workspace_id.to_string(),
            role,
            office_role_id,
            member_kind,
            is_principal,
            permission_overrides: user.permission_overrides.clone(),
            team_ids: user.team_ids.clone(),
            status: stored_status_to_account(&user.status),
            salt_base64: user.salt.clone(),
            password_hash_base64: user.password_hash.clone(),
            mfa,
            created_at_ms,
            updated_at_ms,
        })
        .map_err(|_| AuthError::Internal)?;
        accounts
            .insert_account(record)
            .map_err(map_security_error)?;
    }
    for stored_invite in &state.invites {
        if stored_invite.workspace_id != workspace_id {
            continue;
        }
        let invite = stored_invite.to_record()?;
        accounts
            .insert_invite(invite, now_ms)
            .map_err(map_security_error)?;
    }
    for stored_reset in &state.password_resets {
        if stored_reset.workspace_id != workspace_id {
            continue;
        }
        let reset = stored_reset.to_pending()?;
        if reset.expires_at_ms() > now_ms {
            accounts
                .insert_password_reset(reset, now_ms)
                .map_err(map_security_error)?;
        }
    }
    Ok(accounts)
}

pub(super) fn apply_workspace_accounts(
    state: &mut SecurityState,
    accounts: &WorkspaceAccounts,
    workspace_id: &str,
    iso: &str,
) {
    let mut existing_ids: HashSet<String> = HashSet::new();
    for user in &mut state.users {
        let user_ws = if user.workspace_id.trim().is_empty() {
            state.default_workspace_id.as_str()
        } else {
            user.workspace_id.as_str()
        };
        if user_ws != workspace_id {
            continue;
        }
        existing_ids.insert(user.id.clone());
        if let Some(record) = accounts.account(&user.id) {
            let role_changed = record.office_role_id() != user.office_role_id
                || record.is_principal() != user.is_principal
                || matches!(
                    user.role.as_str(),
                    "master_admin" | "admin" | "collaborator"
                );
            if role_changed {
                user.role = record.role().to_string();
            }
            user.office_role_id = record.office_role_id().to_string();
            user.member_kind = Some(record.member_kind().to_string());
            user.is_principal = record.is_principal();
            user.permission_overrides = record.permission_overrides().to_vec();
            user.status = account_status_to_public(record.status()).to_string();
            user.salt = record.salt_base64().to_string();
            user.password_hash = record.password_hash_base64().to_string();
            apply_mfa_config(user, record.mfa(), iso);
        }
    }
    for record in accounts.accounts_for_persistence() {
        if existing_ids.contains(record.id()) {
            continue;
        }
        let created_iso = format_iso8601_ms(record.created_at_ms().min(i64::MAX as u64) as i64);
        let updated_iso = format_iso8601_ms(record.updated_at_ms().min(i64::MAX as u64) as i64);
        state.users.push(StoredUser {
            id: record.id().to_string(),
            username: record.username().to_string(),
            display_name: record.display_name().to_string(),
            email: record.email().to_string(),
            oab: String::new(),
            oab_uf: String::new(),
            judicial_monitoring_enabled: false,
            workspace_id: record.workspace_id().to_string(),
            role: record.role().to_string(),
            office_role_id: record.office_role_id().to_string(),
            status: account_status_to_public(record.status()).to_string(),
            mfa_enabled: Some(record.mfa().is_enabled()),
            salt: record.salt_base64().to_string(),
            password_hash: record.password_hash_base64().to_string(),
            encrypted_totp: record.mfa().encrypted_totp().cloned(),
            recovery_salt: record.mfa().recovery_salt().map(str::to_string),
            recovery_hashes: record.mfa().recovery_hashes().to_vec(),
            totp_last_used_step: record.mfa().replay_guard().last_used_step,
            pending_mfa_enroll: record
                .mfa()
                .pending_enroll()
                .map(StoredPendingMfaEnroll::from_pending),
            step_up_mfa_grant: None,
            permission_overrides: record.permission_overrides().to_vec(),
            member_kind: Some(record.member_kind().to_string()),
            is_principal: record.is_principal(),
            team_ids: record.team_ids().to_vec(),
            created_at: Some(created_iso),
            updated_at: Some(updated_iso),
            extra: Map::new(),
        });
    }
    let mut invites: Vec<StoredInvite> = state
        .invites
        .iter()
        .filter(|invite| invite.workspace_id != workspace_id)
        .cloned()
        .collect();
    invites.extend(
        accounts
            .invites_for_persistence()
            .map(StoredInvite::from_record),
    );
    state.invites = invites;

    let mut resets: Vec<StoredPasswordReset> = state
        .password_resets
        .iter()
        .filter(|reset| reset.workspace_id != workspace_id)
        .cloned()
        .collect();
    resets.extend(
        accounts
            .password_resets_for_persistence()
            .map(StoredPasswordReset::from_pending),
    );
    state.password_resets = resets;
    state.updated_at = Some(iso.to_string());
}

pub(super) fn clone_session_store(store: &SessionStore, now_ms: u64) -> SessionStore {
    let mut cloned = SessionStore::new();
    let _ = cloned.restore_snapshot(store.snapshot(), now_ms);
    cloned
}

pub(super) fn session_keys_set(store: &SessionStore) -> HashSet<String> {
    store.snapshot().into_iter().map(|(key, _)| key).collect()
}

pub(super) fn set_session_mfa_verified(
    store: &SessionStore,
    target_key: Option<&str>,
    workspace_id: &str,
    username: &str,
    mfa_verified: bool,
    now_ms: u64,
) -> SessionStore {
    let entries: Vec<(String, Session)> = store
        .snapshot()
        .into_iter()
        .map(|(key, mut session)| {
            let matches = match target_key {
                Some(expected) => key == expected,
                None => {
                    session.workspace_id == workspace_id
                        && session
                            .username
                            .trim()
                            .eq_ignore_ascii_case(username.trim())
                }
            };
            if matches {
                session.mfa_verified = mfa_verified;
            }
            (key, session)
        })
        .collect();
    let mut next = SessionStore::new();
    let _ = next.restore_snapshot(entries, now_ms);
    next
}

pub(super) fn filter_valid_devices_for_snapshot(
    devices: &[TrustedDevicePersisted],
    workspace_id: &str,
    now_ms: u64,
) -> Vec<TrustedDevice> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for persisted in devices {
        let device = persisted.to_device();
        if device.workspace_id != workspace_id
            || device.id.is_empty()
            || device.username.is_empty()
            || !is_exact_b64url_32(&device.token_hash)
            || !is_exact_b64url_32(&device.user_agent_hash)
            || device.created_at_ms == 0
            || device.created_at_ms > now_ms
            || device.expires_at_ms <= now_ms
            || device.expires_at_ms <= device.created_at_ms
            || device.expires_at_ms.saturating_sub(device.created_at_ms) > TRUSTED_DEVICE_MAX_AGE_MS
        {
            continue;
        }
        if seen.insert(device.token_hash.clone()) {
            result.push(device);
        }
    }
    retain_trusted_devices(&mut result, now_ms);
    result
}

/// Sela sessões e dispositivos confiáveis sob a invariante single-workspace por
/// `data_dir` (`state.default_workspace_id`). Qualquer sessão/dispositivo fora
/// desse workspace falha fechado na autenticação/selagem (`WORKSPACE_MISMATCH`).
pub(super) fn seal_sessions_for_disk(
    key: &EncryptionKey,
    state: &SecurityState,
    sessions: &SessionStore,
    now_ms: u64,
) -> Result<Vec<u8>, AuthError> {
    let workspace_id = &state.default_workspace_id;
    let devices = filter_valid_devices_for_snapshot(&state.trusted_devices, workspace_id, now_ms);
    let mut clean_sessions = clone_session_store(sessions, now_ms);
    clean_sessions.cleanup(now_ms);
    seal_sessions_snapshot_bytes(key, workspace_id, &clean_sessions, &devices, now_ms)
        .map_err(map_security_error)
}

pub(super) fn load_sessions_snapshot(
    path: &Path,
    key: &EncryptionKey,
    state: &mut SecurityState,
    now_ms: u64,
) -> Result<SessionStore, AuthError> {
    let Some(bytes) =
        read_bytes_limited_no_symlink(path, MAX_SNAPSHOT_BYTES).map_err(|_| AuthError::Internal)?
    else {
        return Ok(SessionStore::new());
    };
    if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
        quarantine_corrupt_security_file(path, "sessions-corrupt", "enc.json", &bytes);
        return Err(AuthError::Internal);
    }
    let opened =
        match open_sessions_snapshot_bytes(&bytes, key, &state.default_workspace_id, now_ms) {
            Ok(opened) => opened,
            Err(error) => {
                quarantine_corrupt_security_file(path, "sessions-corrupt", "enc.json", &bytes);
                return Err(map_security_error(error));
            }
        };

    // Invariante single-workspace: apenas contas ativas do `default_workspace_id`
    // podem hidratar sessões/dispositivos de `sessions.enc.json`, com normalização
    // de caixa em ambos os lados (`S-02` e `I-04`).
    let default_ws = state.default_workspace_id.as_str();
    let active_users: HashMap<String, (&str, &str)> = state
        .users
        .iter()
        .filter(|user| user.status == "active")
        .filter_map(|user| {
            let ws = if user.workspace_id.trim().is_empty() {
                default_ws
            } else {
                user.workspace_id.as_str()
            };
            (ws == default_ws).then(|| {
                (
                    user.username.trim().to_ascii_lowercase(),
                    (user.id.as_str(), ws),
                )
            })
        })
        .collect();
    let active_workspaces: HashSet<&str> = state
        .workspaces
        .iter()
        .filter(|ws| ws.status == "active")
        .map(|ws| ws.id.as_str())
        .collect();

    let valid_sessions: Vec<(String, Session)> = opened
        .sessions
        .snapshot()
        .into_iter()
        .filter(|(_, session)| {
            let normalized = session.username.trim().to_ascii_lowercase();
            match active_users.get(&normalized) {
                Some(&(user_id, user_ws)) => {
                    (session.user_id.is_empty() || session.user_id == user_id)
                        && session.workspace_id == user_ws
                        && active_workspaces.contains(user_ws)
                }
                None => false,
            }
        })
        .collect();
    let mut store = SessionStore::new();
    let _ = store.restore_snapshot(valid_sessions, now_ms);

    let snapshot_device_hashes: HashSet<String> = opened
        .trusted_devices
        .into_iter()
        .filter(|device| {
            let normalized = device.username.trim().to_ascii_lowercase();
            match active_users.get(&normalized) {
                Some(&(_, user_ws)) => {
                    device.workspace_id == user_ws && active_workspaces.contains(user_ws)
                }
                None => false,
            }
        })
        .map(|device| device.token_hash)
        .collect();
    state
        .trusted_devices
        .retain(|device| snapshot_device_hashes.contains(&device.token_hash));
    Ok(store)
}

pub(super) fn persist_security_and_sessions(
    security_path: &Path,
    sessions_path: &Path,
    security_bytes: &[u8],
    sessions_bytes: &[u8],
) -> Result<(), AuthError> {
    // Distingue explicitamente NotFound (Ok(None)) de qualquer erro de leitura/E/S
    // antes de gravar, evitando remover um security.json pré-existente no rollback.
    let previous_security = read_bytes_limited_no_symlink(security_path, MAX_SECURITY_FILE_BYTES)
        .map_err(|_| AuthError::Internal)?;
    atomic_write_bytes(security_path, security_bytes).map_err(|_| AuthError::Internal)?;
    if atomic_write_bytes(sessions_path, sessions_bytes).is_err() {
        match previous_security {
            Some(prev) => {
                let _ = atomic_write_bytes(security_path, &prev);
            }
            None => {
                let _ = fs::remove_file(security_path);
            }
        }
        return Err(AuthError::Internal);
    }
    Ok(())
}

pub(super) fn map_security_error(error: SecurityError) -> AuthError {
    match error {
        SecurityError::Unauthenticated => AuthError::InvalidCredentials,
        SecurityError::StepUpRequired => AuthError::StepUpRequired,
        SecurityError::WorkspaceMismatch => AuthError::WorkspaceMismatch,
        SecurityError::RoleEscalation => AuthError::Conflict {
            message: error.to_string(),
            code: Some("ROLE_ESCALATION"),
        },
        SecurityError::PrincipalTransferRequired => AuthError::Conflict {
            message: error.to_string(),
            code: Some("PRINCIPAL_TRANSFER_REQUIRED"),
        },
        SecurityError::PrincipalProtected(_) | SecurityError::AccountConflict(_) => {
            AuthError::Conflict {
                message: error.to_string(),
                code: error.error_code(),
            }
        }
        SecurityError::Throttled { retry_after_secs } => AuthError::Throttled {
            message: SESSION_THROTTLE_MESSAGE.to_string(),
            retry_after_secs: Some(retry_after_secs),
        },
        SecurityError::InvalidInput(message) => AuthError::Validation(message),
        _ => AuthError::Internal,
    }
}

pub(super) fn admin_user_dto(user: &StoredUser) -> AdminUserDto {
    let office_role_id = if user.office_role_id.trim().is_empty() {
        super::strict_legacy_office_role(&user.role).to_string()
    } else {
        user.office_role_id.clone()
    };
    let is_principal =
        user.is_principal || user.role == "master_admin" || office_role_id == "office_principal";
    AdminUserDto {
        id: user.id.clone(),
        username: user.username.clone(),
        display_name: user.display_name.clone(),
        email: user.email.clone(),
        role: user.role.clone(),
        office_role_id,
        status: public_status_str(&user.status),
        mfa_enabled: user.has_active_mfa(),
        is_principal,
        created_at: user.created_at.clone().unwrap_or_default(),
    }
}

pub(super) fn admin_invite_dto(invite: &atrium_security::PublicInvite) -> AdminInviteDto {
    AdminInviteDto {
        id: invite.id.clone(),
        email: invite.email.clone(),
        role: invite.role.clone(),
        office_role_id: invite.office_role_id.clone(),
        status: invite.status.to_string(),
        expires_at: invite.expires_at_ms,
        created_at: invite.created_at_ms,
    }
}

pub(super) fn accepted_user_dto(account: &atrium_security::PublicAccount) -> AcceptedInviteUserDto {
    AcceptedInviteUserDto {
        id: account.id.clone(),
        username: account.username.clone(),
        display_name: account.display_name.clone(),
        email: account.email.clone(),
        role: account.role.clone(),
        office_role_id: account.office_role_id.clone(),
        status: account_status_to_public(account.status).to_string(),
    }
}

pub(super) fn mfa_challenge_dto(
    challenge: &atrium_security::MfaEnrollChallenge,
) -> MfaEnrollChallengeDto {
    MfaEnrollChallengeDto {
        enroll_token: SecretString::new(challenge.expose_enroll_token()),
        manual_secret: SecretString::new(challenge.expose_manual_secret()),
        otpauth_url: SecretString::new(challenge.expose_otpauth_uri()),
        expires_at_ms: challenge.expires_at_ms(),
    }
}

pub(super) fn mfa_verify_outcome(
    result: &atrium_security::MfaActivationResult,
) -> MfaVerifyOutcome {
    MfaVerifyOutcome {
        mfa_enabled: true,
        recovery_codes: result.recovery_codes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_remove_security_json_novo_quando_sessions_falha() {
        let temp = tempfile::tempdir().expect("tempdir");
        let sec_path = temp.path().join("security.json");
        let snap_path = temp.path().join("sessions.enc.json");
        fs::create_dir_all(&snap_path).expect("diretório bloqueando arquivo");
        assert!(!sec_path.exists());

        let result = persist_security_and_sessions(&sec_path, &snap_path, b"{}", b"{}");
        assert!(matches!(result, Err(AuthError::Internal)));
        assert!(
            !sec_path.exists(),
            "security.json recém-criado deve ser removido quando sessions.enc.json falha"
        );
    }

    /// `security.json` presente mas ilegível aborta antes de qualquer escrita.
    /// O teste cobre `sessions` gravável (não pode virar `Ok`) e bloqueado (o
    /// rollback não pode apagar o original).
    fn assert_leitura_falha_nao_altera_nada(prepare: impl Fn(&Path), original: &[u8]) {
        for sessions_blocked in [false, true] {
            let temp = tempfile::tempdir().expect("tempdir");
            let sec_path = temp.path().join("security.json");
            let snap_path = temp.path().join("sessions.enc.json");
            fs::write(&sec_path, original).expect("security original");
            prepare(&sec_path);
            if sessions_blocked {
                fs::create_dir(&snap_path).expect("bloqueio de sessions");
            }

            let result = persist_security_and_sessions(&sec_path, &snap_path, b"{}", b"{}");
            assert!(matches!(result, Err(AuthError::Internal)));

            let mut names: Vec<String> = fs::read_dir(temp.path())
                .expect("listar")
                .map(|e| e.expect("entrada").file_name().to_string_lossy().into())
                .collect();
            names.sort();
            let mut expected = vec!["security.json"];
            if sessions_blocked {
                expected.push("sessions.enc.json");
            }
            assert_eq!(names, expected, "nada pode ser criado nem removido");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o600)).expect("chmod");
            }
            assert!(
                fs::read(&sec_path).expect("reler original") == original,
                "security.json original deve permanecer intacto"
            );
        }
    }

    #[test]
    fn persist_aborta_antes_de_escrever_quando_security_excede_o_limite_de_leitura() {
        assert_leitura_falha_nao_altera_nada(|_| {}, &vec![b' '; MAX_SECURITY_FILE_BYTES + 1]);
    }

    #[cfg(unix)]
    #[test]
    fn persist_aborta_antes_de_escrever_quando_security_esta_sem_permissao() {
        use std::os::unix::fs::PermissionsExt;

        // Root ignora 0000; o teste do limite de leitura cobre esse ambiente.
        let probe = tempfile::NamedTempFile::new().expect("sonda");
        fs::set_permissions(probe.path(), fs::Permissions::from_mode(0o000)).expect("chmod");
        if fs::File::open(probe.path()).is_ok() {
            return;
        }
        assert_leitura_falha_nao_altera_nada(
            |path| {
                fs::set_permissions(path, fs::Permissions::from_mode(0o000)).expect("chmod 0000");
            },
            br#"{"original":true}"#,
        );
    }

    #[test]
    fn set_session_mfa_verified_compara_username_case_insensitive() {
        let now_ms = 1_780_000_000_000u64;
        let mut store = SessionStore::new();
        let _created = store
            .create(
                atrium_security::NewSession {
                    user_id: "u-1".to_string(),
                    username: "admin.teste".to_string(),
                    role: "master_admin".to_string(),
                    office_role_id: "office_principal".to_string(),
                    workspace_id: "ws-default".to_string(),
                    permissions: Vec::new(),
                    is_principal: true,
                    team_ids: Vec::new(),
                    mfa_verified: true,
                    trusted_device: false,
                },
                now_ms,
            )
            .expect("create session");
        let updated =
            set_session_mfa_verified(&store, None, "ws-default", "Admin.Teste", false, now_ms);
        let snapshot = updated.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert!(
            !snapshot[0].1.mfa_verified,
            "mfa_verified deve ser atualizado mesmo com divergência de caixa no username"
        );
    }
}
