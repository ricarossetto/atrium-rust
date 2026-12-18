//! Servidor HTTP do ATRIUM em Rust (axum + tokio).
//!
//! Expõe as rotas equivalentes do ATRIUM Senda (`/api/health`, `/api/version`,
//! autenticação, `/api/state`, etc.), CSP e estáticos com allowlist.
//!
//! # Integração futura
//!
//! Este crate não depende dos crates irmãos ainda não implementados. As
//! fronteiras estão declaradas em [`ports`] e preenchidas aqui por
//! adaptadores de referência ([`reference`]):
//!
//! - `atrium-storage` substituirá [`ports::StateRepository`]
//!   (persistência cifrada, migrações e backup);
//! - `atrium-security` substituirá [`ports::AuthService`]
//!   (hash forte de senha, TOTP, RBAC fino, throttle persistido);
//! - `atrium-core` fornecerá o [`ports::StateValidator`] de domínio.
//!
//! Ver `SERVER-RELATORIO.md` na entrega desta etapa para o mapa completo.

pub mod app;
pub mod config;
pub mod error;
pub mod ports;
pub mod reference;
pub mod static_files;
pub mod timefmt;

pub use app::{
    build_router, build_router_with_ports, serve, AppState, BuildError, ServeError,
    API_CONTRACT_VERSION, API_STABILITY,
};
pub use config::{default_data_dir, default_static_dir, ConfigError, ServerConfig};
pub use error::ApiError;
pub use ports::{
    AuthStatus, AuthUser, LoginOutcome, SessionInfo, SetupInput, StateEnvelope, StateRepository,
    StateValidator, SystemClock, SCHEMA_VERSION, STATE_FILE_NAME,
};
pub use reference::{
    inspect_state_file, FileStateRepository, InMemoryStateRepository, ReferenceAuthService,
    StateFileSummary,
};
pub use static_files::StaticPathError;

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-server";

/// Nome do arquivo de autenticação de referência no diretório de dados.
pub const AUTH_FILE_NAME_REF: &str = ports::AUTH_FILE_NAME;
