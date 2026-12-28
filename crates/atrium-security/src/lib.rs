//! Primitivas de segurança do ATRIUM em Rust.
//!
//! Cobre AES-256-GCM e envelopes de estado/documento/credencial/backup
//! (compatíveis com `lib/security.mjs`, `lib/documents/document-storage-provider.mjs`,
//! `lib/email/email-service.mjs`, `lib/judicial/credential-manager.mjs` e
//! `server.mjs`), revisão opaca base64url e ETag por principal, sessão/CSRF,
//! TOTP RFC 6238 anti-replay, códigos de recuperação, RBAC do escritório,
//! throttle de autenticação persistido em `security.json`, lock de instância
//! única por diretório de dados, cofre de credenciais judiciais por workspace
//! (A1/PFX, OAB/UF, TOTP/otpauth/otpauth-migration/QR, sem vazamento de segredos), ciclo de vida
//! de MFA da conta, provas de step-up por escopo, gestão de contas (troca e
//! redefinição de senha, convites, aprovação, papéis e transferência de
//! titularidade) e snapshot cifrado persistente de sessões/dispositivos.
//!
//! Documentação de integração e formatos: `crates/atrium-security/docs/API.md`.
//!
//! A camada de segurança é independente de domínio e de HTTP; tempo é sempre
//! parâmetro explícito (`now_ms`) e a única primitiva com efeito em disco é o
//! lock de instância (arquivo em diretório temporário) e o auxiliar de
//! persistência de `loginAttempts` em `security.json`.
//!
//! ```no_run
//! use atrium_security::{EncryptionKey, Revision, StateEnvelope};
//!
//! # fn main() -> atrium_security::Result<()> {
//! let key = EncryptionKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")?;
//! let revision = Revision::generate();
//! let envelope = StateEnvelope::encrypt(
//!     &key,
//!     br#"{"schemaVersion":12}"#,
//!     12,
//!     "3.5.1",
//!     revision,
//!     "2026-01-01T00:00:00.000Z",
//! )?;
//! let plaintext = envelope.decrypt(&key)?;
//! assert_eq!(plaintext, br#"{"schemaVersion":12}"#);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod account;
pub mod crypto;
mod domain_token;
pub mod encoding;
pub mod error;
mod fs_hardening;
pub mod instance_lock;
pub mod judicial_credentials;
pub mod mfa;
pub mod otpauth_migration;
pub mod password;
pub mod rbac;
pub mod recovery;
pub mod session;
pub mod session_snapshot;
pub mod step_up;
pub mod throttle;
pub mod tokens;
pub mod totp;

pub use account::{
    AcceptInviteInput, AccountRecord, AccountStatus, AccountStatusChangeResult, CreateInviteInput,
    InviteRecord, InviteStatus, IssuedInvite, IssuedPasswordReset, NewAccountInput,
    OwnershipTransferInput, OwnershipTransferResult, PasswordChangeInput, PasswordChangeResult,
    PasswordResetRequestOutcome, PasswordResetResult, PendingPasswordReset, PersistedAccountInput,
    PersistedInviteInput, PublicAccount, PublicInvite, RoleChangeInput, RoleChangeResult,
    WorkspaceAccounts, INVITE_DEFAULT_TTL_MS, INVITE_MAX_TTL_MS, INVITE_TOKEN_DOMAIN,
    MAX_ACCOUNTS_PER_WORKSPACE, MAX_ACTIVE_INVITES, MAX_INVITE_TOKEN_BYTES,
    MAX_PASSWORD_RESET_TOKEN_BYTES, MAX_PENDING_PASSWORD_RESETS, MAX_TOTAL_INVITES,
    PASSWORD_RESET_DEFAULT_TTL_MS, PASSWORD_RESET_MAX_TTL_MS, PASSWORD_RESET_TOKEN_DOMAIN,
    PASSWORD_RESET_UNIFORM_MESSAGE,
};

pub use crypto::{
    create_encrypted_backup, decrypt_bytes, decrypt_bytes_with_aad, decrypt_bytes_zeroizing,
    decrypt_document_bytes, decrypt_encrypted_backup, decrypt_json, decrypt_text,
    decrypt_text_zeroizing, encrypt_bytes, encrypt_bytes_with_aad, encrypt_document_bytes,
    encrypt_json, encrypt_text, encrypt_with_nonce, encrypt_with_nonce_and_aad,
    is_legacy_tenant_revision, validate_senda_compatible_json, AesGcmPayload, BackupMetadata,
    EncryptedBackup, EncryptionKey, LegacyTenantStateEnvelope, StateEnvelope, VersionedEnvelope,
    ENCRYPTED_BACKUP_FORMAT, ENCRYPTED_BACKUP_FORMAT_V1, ENCRYPTED_BACKUP_FORMAT_V2,
    ENVELOPE_ALGORITHM, LEGACY_TENANT_REVISION_BYTES, MAX_SAFE_JS_INTEGER,
};
pub use encoding::{
    base32_decode, base32_encode, base64_decode, base64_encode, base64url_decode, base64url_encode,
    hex_lower,
};
pub use error::{Result, SecurityError, REVISION_CONFLICT_CODE};
pub use instance_lock::{
    cleanup_dead_instance_lock, instance_data_lock_path, instance_lock_hash, instance_lock_is_live,
    instance_lock_path, instance_takeover_path, lexical_absolute_path, process_is_alive,
    InstanceLock, InstanceLockOptions, INSTANCE_DATA_LOCK_FILE, INSTANCE_DATA_PID_FILE,
};
pub use judicial_credentials::{
    build_otpauth_uri, generate_credential_id, load_credential_envelope_file,
    open_credential_record, open_credential_record_bytes, open_credential_record_for,
    parse_otpauth_uri, parse_totp_qr_payload, reencrypt_credential_envelope, render_qr_svg,
    render_totp_qr_svg, render_totp_secret_qr_svg, save_credential_envelope_file,
    seal_credential_record, seal_credential_record_bytes, CertificateCredential,
    CertificateMetadata, CredentialMetadata, JudicialCredential, JudicialCredentialEnvelope,
    JudicialCredentialVault, NewJudicialCredential, SecretBytes, SecretString, TotpCredential,
    TotpUri, BRAZILIAN_UFS, CREDENTIAL_ENVELOPE_VERSION, CREDENTIAL_RECORD_KIND, CREDENTIAL_SCHEMA,
    CREDENTIAL_VAULT_KIND, MAX_CERTIFICATE_PASSWORD_BYTES, MAX_CREDENTIALS_PER_VAULT,
    MAX_CREDENTIAL_ID_CHARS, MAX_ENVELOPE_BYTES, MAX_HOLDER_NAME_CHARS, MAX_LABEL_CHARS,
    MAX_METADATA_FIELD_CHARS, MAX_OAB_DIGITS, MAX_OTPAUTH_URI_BYTES, MAX_PFX_BYTES,
    MAX_QR_PAYLOAD_BYTES, MAX_TIMESTAMP_CHARS, MAX_WORKSPACE_ID_CHARS, MIN_OAB_DIGITS,
    SUPPORTED_PORTALS,
};
pub use mfa::{
    begin_mfa_enroll, confirm_mfa_enroll, disable_mfa, regenerate_recovery_codes, rotate_mfa_totp,
    verify_mfa_second_factor, MfaActivationResult, MfaConfig, MfaEnrollChallenge, MfaEnrollPurpose,
    MfaSecondFactor, PendingMfaEnroll, PublicMfaStatus, DEFAULT_MFA_ISSUER, MAX_MFA_TOKEN_BYTES,
    MFA_ENROLL_TTL_MS, MFA_MAX_VERIFY_ATTEMPTS, MFA_TOKEN_DOMAIN,
};
pub use otpauth_migration::{
    parse_otpauth_migration_payload, parse_otpauth_migration_uri, select_migration_entry_by_index,
    select_migration_entry_by_issuer, MigrationAlgorithm, MigrationDigitCount, MigrationOtpEntry,
    MigrationOtpType, MigrationPayload, MAX_MIGRATION_ENTRIES, MAX_MIGRATION_PAYLOAD_BYTES,
    MAX_MIGRATION_SECRET_BYTES, MAX_MIGRATION_UNKNOWN_FIELDS, MAX_MIGRATION_URI_BYTES,
    MIN_MIGRATION_SECRET_BYTES,
};
pub use password::{
    derive_key_scrypt, derive_workspace_key, generate_salt_base64, hash_password,
    validate_password_strength, verify_password, ScryptParams,
};
pub use rbac::{
    assert_no_exclusive_principal_permission, assert_principal_mutation_allowed,
    factory_role_by_id, factory_roles, is_factory_office_role, is_office_permission,
    is_office_principal_member, is_secretary_allowed_search_type,
    is_secretary_workspace_restricted, legacy_role_to_office_role, permission_catalog,
    public_role_catalog, CustomOfficeRole, OfficeRole, PermissionInfo, PublicOfficeRole,
    RoleCatalog, MEMBER_KINDS, OFFICE_PERMISSIONS, PRINCIPAL_PROTECTION_MESSAGE,
    SECRETARY_ALLOWED_SEARCH_TYPES, SECRETARY_REDACTED_PROCESS_FIELDS,
    SECRETARY_RESTRICTED_COLLECTIONS,
};
pub use recovery::{
    consume_recovery_code, generate_recovery_codes, hash_recovery_code, is_recovery_code_format,
    normalize_recovery_code, validate_recovery_code_format, GeneratedRecoveryCodes,
    RECOVERY_CODE_COUNT,
};
pub use session::{
    add_trusted_device, assert_csrf, clear_cookie_header, clear_session_cookie_headers,
    clear_trusted_device_cookie_header, create_trusted_device, find_trusted_device,
    normalize_user_agent, retain_trusted_devices, session_cookie_header, sign_setup_token,
    sign_setup_token_with_env_secret, trusted_device_cookie_header, verify_setup_token,
    CreatedSession, NewSession, Session, SessionStore, SetupTokenPayload, TrustedDevice,
    LEGACY_SESSION_COOKIE_NAME, MAX_SETUP_TOKEN_BYTES, SESSION_COOKIE_NAME, SESSION_IDLE_MS,
    SESSION_MAX_AGE_MS, STEP_UP_TTL_MS, TRUSTED_DEVICES_MAX, TRUSTED_DEVICES_MAX_PER_ACCOUNT,
    TRUSTED_DEVICE_COOKIE_NAME, TRUSTED_DEVICE_MAX_AGE_MS,
};
pub use session_snapshot::{
    open_sessions_snapshot, open_sessions_snapshot_bytes, seal_sessions_snapshot,
    seal_sessions_snapshot_bytes, OpenedSessionsSnapshot, SessionsSnapshotEnvelope,
    MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_CIPHERTEXT_BASE64_BYTES, MAX_SNAPSHOT_PLAINTEXT_BYTES,
    MAX_SNAPSHOT_SESSIONS, MAX_SNAPSHOT_TRUSTED_DEVICES, SESSIONS_SNAPSHOT_SCHEMA,
    SESSIONS_SNAPSHOT_VERSION,
};
pub use step_up::{
    consume_step_up_proof, issue_step_up_proof, verify_step_up_proof,
    verify_step_up_proof_with_cache, StepUpContext, StepUpProof, StepUpReplayCache, StepUpScope,
    VerifiedStepUp, MAX_STEP_UP_CONSUMED_ENTRIES, MAX_STEP_UP_TOKEN_BYTES, STEP_UP_MAX_TTL_MS,
    STEP_UP_NONCE_BYTES, STEP_UP_RECOMMENDED_TTL_MS, STEP_UP_TOKEN_DOMAIN,
};
pub use throttle::{
    factory_reset_key, load_login_attempts_from_security_file, login_bucket_spec, login_keys,
    mfa_key, normalized_username, password_change_key, reauth_key, remote_address_key,
    save_login_attempts_to_security_file, setup_key, BucketSpec, LimitRecord, LoginAttempts,
    LoginKeys, LOGIN_ACCOUNT_MAX_FAILURES, LOGIN_ADDRESS_MAX_FAILURES, LOGIN_ATTEMPT_MAX_ENTRIES,
    LOGIN_BLOCK_MS, LOGIN_MAX_BLOCK_MS, LOGIN_MAX_FAILURES, LOGIN_WINDOW_MS,
    MAX_SECURITY_FILE_BYTES, SETUP_MAX_ATTEMPTS_PER_ADDRESS,
};
pub use tokens::{
    check_expected_revision, check_expected_revision_str, constant_time_eq, constant_time_eq_str,
    etag_matches, principal_tag, random_bytes, random_token_base64url, sha256_base64url,
    sha256_hex, state_etag, Revision, CSRF_TOKEN_BYTES, REVISION_BYTES, SALT_BYTES,
    SESSION_TOKEN_BYTES, SETUP_NONCE_BYTES, TRUSTED_DEVICE_ID_BYTES, TRUSTED_DEVICE_TOKEN_BYTES,
};
pub use totp::{
    generate_totp, generate_totp_secret, hotp, match_totp_step, now_unix_ms, totp_counter_at,
    verify_totp, TotpReplayGuard, TOTP_DIGITS, TOTP_SECRET_BYTES, TOTP_STEP_SECS,
};

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-security";
