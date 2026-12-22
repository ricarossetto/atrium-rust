//! Servidor HTTP do ATRIUM em Rust (axum + tokio).
//!
//! Expõe as rotas equivalentes do ATRIUM Senda (`/api/health`, `/api/version`,
//! autenticação, `/api/state`, etc.), CSP e estáticos com allowlist.
//!
//! # Integração real
//!
//! O roteador padrão ([`build_router`]) usa os crates reais do workspace:
//!
//! - `atrium-storage` ([`StorageStateRepository`]) para persistência cifrada
//!   AES-256-GCM, revisão/409, migrações 1→12, backup, quarentena e saúde;
//! - `atrium-security` ([`SecurityAuthService`]) para scrypt/senha,
//!   sessão/CSRF, TOTP/anti-replay/recuperação, RBAC, dispositivo confiável e
//!   throttle persistido em `security.json`;
//! - `atrium-core` ([`CoreStateValidator`]) para validação/sanitização do
//!   estado na fronteira HTTP.
//!
//! Os adaptadores de [`reference`] permanecem para testes unitários e para os
//! testes de contrato do `atrium-qa` que injetam portas em memória em
//! [`build_router_with_ports`].

pub mod app;
pub mod calculations_http;
pub mod config;
pub mod error;
pub mod http_limits;
pub mod judicial_diagnose;
pub mod judicial_vault;
pub mod ops;
pub mod ops_http;
pub mod ports;
pub mod reference;
pub mod security_adapter;
pub mod static_files;
pub mod storage_adapter;
pub mod timefmt;
pub mod updater_http;
pub mod validator;

pub use app::{
    build_router, build_router_with_ports, build_router_with_ports_and_judicial,
    principal_context_from_session, serve, AppState, BuildError, ServeError, API_CONTRACT_VERSION,
    API_STABILITY,
};
pub use atrium_security::EncryptionKey;
pub use atrium_storage::{WorkspaceLock, APP_STATE_FILE_NAME, DEFAULT_WORKSPACE_ID};
pub use config::{
    default_data_dir, default_static_dir, encryption_key_from_env, update_env_config_from_env,
    ConfigError, SecretText, ServerConfig,
};
pub use error::ApiError;
pub use http_limits::{serve_with_limits, HttpLimits};
pub use judicial_diagnose::{
    run_collector_diagnose, CollectorRuntime, DiagnoseCredentialSummary, DiagnoseRequest,
    DiagnoseResponse, DiagnoseStatus, DiagnosticStep, StepStatus, DIAGNOSE_PORTALS,
};
pub use judicial_vault::{
    mask_oab, vault_audit_path, vault_file_path, vault_totp_state_path, workspace_vault_dir,
    JudicialVaultService, PublicCredentialMetadata, UpsertCredentialInput, VaultAuditEntry,
    VaultError, CREDENTIALS_BODY_LIMIT, DEFAULT_MAX_VAULT_ENVELOPE_BYTES, MAX_ENVELOPE_BYTES,
    VAULT_AUDIT_FILE_NAME, VAULT_FILE_NAME, VAULT_TOTP_STATE_FILE_NAME,
};
pub use ports::{
    AcceptInviteDtoInput, AcceptedInviteUserDto, AdminInviteDto, AdminUserDto, AuthStatus,
    AuthUser, BackupEntryDto, BackupError, BackupRestoreDto, ChangeUserRoleDtoInput,
    CreateInviteDtoInput, CreatedInviteDto, LoginOutcome, MfaDisableInput, MfaEnrollChallengeDto,
    MfaRotateAction, MfaRotateInput, MfaRotateOutcome, MfaVerifyInput, MfaVerifyOutcome,
    NoopAuditPasswordResetDelivery, OwnershipTransferDto, PasswordChangeDtoInput,
    PasswordChangeOutcome, PasswordForgotDtoInput, PasswordResetDelivery, PasswordResetDtoInput,
    PasswordResetMessage, RotatedSession, SessionInfo, SetupInput, StateEnvelope, StateRepository,
    StateValidator, StepUpIssueInput, StepUpIssuedDto, SystemClock, TrustedDeviceDto,
    PASSWORD_RESET_PUBLIC_MESSAGE, SCHEMA_VERSION, SESSIONS_SNAPSHOT_FILE_NAME, STATE_FILE_NAME,
};
pub use reference::{
    inspect_state_file, FileStateRepository, InMemoryStateRepository, ReferenceAuthService,
    StateFileSummary,
};
pub use security_adapter::SecurityAuthService;
pub use static_files::StaticPathError;
pub use storage_adapter::StorageStateRepository;
pub use updater_http::{SystemUpdateStatusDto, UpdateManager, EMBEDDED_RELEASE_PUBLIC_KEYS};
pub use validator::CoreStateValidator;

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-server";

/// Nome do arquivo de autenticação de referência no diretório de dados.
pub const AUTH_FILE_NAME_REF: &str = ports::AUTH_FILE_NAME;
