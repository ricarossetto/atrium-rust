//! Observabilidade do store: status, integridade e detalhes de recuperação.
//!
//! Espelha o contrato de `/api/health` e de `/api/state` do Senda:
//! - `storeStatus`: `INITIALIZING`, `NEW_INSTALL`, `READY`,
//!   `RECOVERY_REQUIRED` ou `FUTURE_SCHEMA_ERROR`;
//! - `storeIntegrity`: `ok` para `READY`/`INITIALIZING`, `degraded` nos
//!   demais estados (inclusive `NEW_INSTALL`).

use serde::{Deserialize, Serialize};

/// Estado observável do store de um workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoreStatus {
    /// Store criado, ainda sem `init()`/leitura.
    #[default]
    Initializing,
    /// `app-state.json` ausente (instalação nova).
    NewInstall,
    /// Estado atual aberto, validado e pronto.
    Ready,
    /// Arquivo corrompido/ilegível ou falha de migração; escrita bloqueada.
    RecoveryRequired,
    /// Estado gravado por versão mais nova do schema; leitura bloqueada.
    FutureSchemaError,
}

impl StoreStatus {
    /// Texto usado por `/api/health` (`storeStatus`) e `/api/state`.
    pub fn as_str(&self) -> &'static str {
        match self {
            StoreStatus::Initializing => "INITIALIZING",
            StoreStatus::NewInstall => "NEW_INSTALL",
            StoreStatus::Ready => "READY",
            StoreStatus::RecoveryRequired => "RECOVERY_REQUIRED",
            StoreStatus::FutureSchemaError => "FUTURE_SCHEMA_ERROR",
        }
    }

    /// Integridade correspondente (`ok`/`degraded`).
    pub fn integrity(&self) -> StoreIntegrity {
        match self {
            StoreStatus::Ready | StoreStatus::Initializing => StoreIntegrity::Ok,
            StoreStatus::NewInstall
            | StoreStatus::RecoveryRequired
            | StoreStatus::FutureSchemaError => StoreIntegrity::Degraded,
        }
    }
}

impl std::fmt::Display for StoreStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Integridade resumida do store (`storeIntegrity` do `/api/health`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreIntegrity {
    /// Estado pronto ou inicializando.
    Ok,
    /// Instalação nova, recuperação exigida ou schema futuro.
    Degraded,
}

impl StoreIntegrity {
    /// Texto do contrato HTTP (`ok` ou `degraded`).
    pub fn as_str(&self) -> &'static str {
        match self {
            StoreIntegrity::Ok => "ok",
            StoreIntegrity::Degraded => "degraded",
        }
    }
}

impl std::fmt::Display for StoreIntegrity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Motivos de quarentena/recuperação reproduzidos do Senda.
pub mod reasons {
    /// JSON do `app-state.json` inválido.
    pub const JSON_PARSE_ERROR: &str = "ARQUIVO_JSON_CORROMPIDO";
    /// Envelope inválido, chave errada ou falha ao abrir o payload.
    pub const DECRYPTION_ERROR: &str = "FALHA_DESCRIPTOGRAFIA";
    /// Falha ao gravar o backup automático pré-migração.
    pub const PRE_MIGRATION_BACKUP_FAILED: &str = "PRE_MIGRATION_BACKUP_FAILED";
    /// Falha ao executar as migrações no boot.
    pub const MIGRATION_FAILED: &str = "MIGRATION_FAILED";
    /// Falha ao gravar o estado migrado no boot.
    pub const STARTUP_MIGRATION_SAVE_FAILED: &str = "STARTUP_MIGRATION_SAVE_FAILED";
    /// Estado no schema corrente não passou na validação.
    pub const VALIDATION_FAILED: &str = "VALIDATION_FAILED";
    /// Estado gravado por schema mais novo que o suportado (422).
    pub const FUTURE_SCHEMA: &str = "FUTURE_SCHEMA";
}

/// Detalhes de recuperação/quarentena expostos em `recoveryDetails`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryDetails {
    /// Código estável do motivo (ver [`reasons`]).
    pub reason: String,
    /// Caminho relativo do arquivo preservado em `recovery/`, quando houver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Mensagem sanitizada do erro observado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Instante do evento em ISO 8601 UTC.
    pub at: String,
    /// Schema encontrado (somente `FUTURE_SCHEMA`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found_version: Option<u32>,
    /// Schema suportado (somente `FUTURE_SCHEMA`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<u32>,
    /// Mensagem apresentável (somente `FUTURE_SCHEMA`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl RecoveryDetails {
    /// Constrói detalhes simples com motivo e instante.
    pub fn new(reason: impl Into<String>, at: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            at: at.into(),
            ..Self::default()
        }
    }

    /// Acrescenta o arquivo preservado em `recovery/`.
    pub fn with_file(mut self, file: impl Into<String>) -> Self {
        self.file = Some(file.into());
        self
    }

    /// Acrescenta a mensagem de erro sanitizada.
    pub fn with_error(mut self, error: impl Into<String>) -> Self {
        self.error = Some(error.into());
        self
    }
}

/// Snapshot observável do store, devolvido por [`crate::StateStore::health`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreHealth {
    /// Status enumérico.
    pub status: StoreStatus,
    /// Detalhes de recuperação, quando em `RECOVERY_REQUIRED`/`FUTURE_SCHEMA_ERROR`.
    pub recovery_details: Option<RecoveryDetails>,
    /// Instante da última migração de schema bem-sucedida.
    pub last_migration_at: Option<String>,
}

impl Default for StoreHealth {
    fn default() -> Self {
        Self {
            status: StoreStatus::Initializing,
            recovery_details: None,
            last_migration_at: None,
        }
    }
}

impl StoreHealth {
    /// Texto de `storeStatus` para `/api/health` e `/api/state`.
    pub fn store_status(&self) -> &'static str {
        self.status.as_str()
    }

    /// Texto de `storeIntegrity` para `/api/health`.
    pub fn store_integrity(&self) -> &'static str {
        self.status.integrity().as_str()
    }

    /// `true` quando o store está pronto para leitura/escrita normal.
    pub fn is_ready(&self) -> bool {
        self.status == StoreStatus::Ready
    }

    /// `true` quando a escrita deve ser bloqueada até restauração explícita.
    pub fn is_write_blocked(&self) -> bool {
        matches!(
            self.status,
            StoreStatus::RecoveryRequired | StoreStatus::FutureSchemaError
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapeamento_de_status_e_integridade() {
        assert_eq!(StoreStatus::Ready.as_str(), "READY");
        assert_eq!(StoreStatus::Ready.integrity(), StoreIntegrity::Ok);
        assert_eq!(StoreIntegrity::Ok.as_str(), "ok");
        assert_eq!(
            StoreStatus::NewInstall.integrity(),
            StoreIntegrity::Degraded
        );
        assert_eq!(
            StoreStatus::RecoveryRequired.integrity(),
            StoreIntegrity::Degraded
        );
        assert_eq!(
            StoreStatus::FutureSchemaError.integrity(),
            StoreIntegrity::Degraded
        );
        assert_eq!(StoreStatus::Initializing.integrity(), StoreIntegrity::Ok);
        let health = StoreHealth {
            status: StoreStatus::RecoveryRequired,
            recovery_details: Some(RecoveryDetails::new(
                reasons::JSON_PARSE_ERROR,
                "2026-01-01T00:00:00.000Z",
            )),
            last_migration_at: None,
        };
        assert_eq!(health.store_status(), "RECOVERY_REQUIRED");
        assert_eq!(health.store_integrity(), "degraded");
        assert!(health.is_write_blocked());
        assert!(!health.is_ready());
    }
}
