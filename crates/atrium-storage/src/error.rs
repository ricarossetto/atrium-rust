//! Erros tipados do armazenamento (mensagens em português do Brasil).
//!
//! Os códigos HTTP seguem o contrato do Senda:
//! - 400: entrada/envelope/backup inválido, workspace inválido;
//! - 409: conflito de revisão (com `current_revision` para recarga segura);
//! - 413: payload/arquivo acima do limite de transporte;
//! - 422: schema futuro (estado, migração ou backup);
//! - 423: escrita bloqueada em modo de recuperação;
//! - 500: estado corrompido, falha criptográfica ou de E/S.

use crate::health::RecoveryDetails;
use atrium_core::CoreError;
use atrium_security::SecurityError;
use std::fmt;

/// Resultado das operações de armazenamento.
pub type Result<T> = std::result::Result<T, StorageError>;

/// Erro tipado do crate `atrium-storage`.
#[derive(Debug)]
pub enum StorageError {
    /// Identificador de workspace fora do padrão aceito (`ws-default` ou UUID
    /// `ws-...`). Mensagem do Senda: `Identificador de escritório inválido.`
    InvalidWorkspaceId(String),
    /// Caminho resolvido escaparia de `workspaces/`.
    InvalidWorkspacePath(String),
    /// Estado de entrada inválido para gravação (não é objeto JSON).
    InvalidState(String),
    /// Estado/editado no schema corrente viola as regras de domínio (HTTP 400
    /// quando o chamador é o cliente, 500 quando vem do disco).
    CorruptedState(String),
    /// Schema mais novo que o suportado (`> 12`): HTTP 422.
    FutureSchema {
        /// Versão encontrada nos dados.
        found: u32,
        /// Versão corrente suportada (12).
        current: u32,
    },
    /// Estado existente presente, porém ilegível/indecifrável no disco.
    StateUnreadable,
    /// Store em modo de recuperação/schema futuro: escrita exige restauração
    /// explícita (HTTP 423).
    RecoveryRequired(Box<RecoveryDetails>),
    /// Revisão esperada ausente/divergente da vigente (HTTP 409).
    RevisionConflict {
        /// Revisão oficial vigente, para o cliente recarregar com segurança.
        current_revision: Option<String>,
    },
    /// Payload ou arquivo acima do limite de transporte do Senda (HTTP 413).
    PayloadTooLarge {
        /// Limite configurado em bytes.
        limit_bytes: usize,
    },
    /// Backup inválido, adulterado, de outro escritório ou sem integridade.
    BackupInvalid(String),
    /// Arquivo de backup/pre-migração não encontrado no diretório do workspace.
    BackupNotFound(String),
    /// Nome de arquivo inválido ou tentativa de travessia de diretório.
    InvalidFileName(String),
    /// Erro de domínio não mapeado nos casos acima.
    Core(CoreError),
    /// Erro de primitivas de segurança (criptografia/chave/lock).
    Security(SecurityError),
    /// Falha de E/S com contexto da operação.
    Io {
        /// Operação lógica (`ler`, `gravar`, `renomear`, `criar diretório`...).
        operation: &'static str,
        /// Detalhe da falha do sistema operacional.
        message: String,
    },
    /// Mutex interno de serialização envenenado por panic anterior.
    LockPoisoned,
}

impl StorageError {
    /// Código HTTP sugerido para a fronteira HTTP.
    pub fn status_code(&self) -> u16 {
        match self {
            StorageError::InvalidWorkspaceId(_)
            | StorageError::InvalidWorkspacePath(_)
            | StorageError::InvalidState(_)
            | StorageError::BackupInvalid(_)
            | StorageError::BackupNotFound(_)
            | StorageError::InvalidFileName(_) => 400,
            StorageError::FutureSchema { .. } => 422,
            StorageError::RevisionConflict { .. } => 409,
            StorageError::PayloadTooLarge { .. } => 413,
            StorageError::RecoveryRequired(_) => 423,
            StorageError::CorruptedState(_)
            | StorageError::StateUnreadable
            | StorageError::Io { .. }
            | StorageError::LockPoisoned => 500,
            StorageError::Core(error) => error.status_code(),
            StorageError::Security(error) => error.status_code(),
        }
    }

    /// Código de erro de contrato, quando a rota HTTP do Senda define um.
    ///
    /// O 409 de `/api/state` não possui código no Senda; rotas de processo
    /// podem usar `atrium_security::REVISION_CONFLICT_CODE`.
    pub fn error_code(&self) -> Option<&'static str> {
        match self {
            StorageError::Security(error) => error.error_code(),
            _ => None,
        }
    }

    /// `true` para [`StorageError::FutureSchema`] (HTTP 422).
    pub fn is_future_schema(&self) -> bool {
        matches!(self, StorageError::FutureSchema { .. })
    }

    /// `true` para conflito de revisão (HTTP 409).
    pub fn is_revision_conflict(&self) -> bool {
        matches!(self, StorageError::RevisionConflict { .. })
    }

    /// Revisão vigente devolvida no conflito, quando houver.
    pub fn current_revision(&self) -> Option<&str> {
        match self {
            StorageError::RevisionConflict { current_revision } => current_revision.as_deref(),
            _ => None,
        }
    }

    /// Constrói um erro de E/S.
    pub fn io(operation: &'static str, error: impl fmt::Display) -> Self {
        StorageError::Io {
            operation,
            message: error.to_string(),
        }
    }

    /// Constrói um erro de backup inválido.
    pub fn backup(message: impl Into<String>) -> Self {
        StorageError::BackupInvalid(message.into())
    }

    /// Constrói um erro de estado corrompido.
    pub fn corrupted(message: impl Into<String>) -> Self {
        StorageError::CorruptedState(message.into())
    }

    /// Mapeia erros de domínio preservando os contratos observáveis do Senda.
    pub fn from_core(error: CoreError) -> Self {
        match error {
            CoreError::FutureSchema { found, current } => {
                StorageError::FutureSchema { found, current }
            }
            CoreError::Corrupted(message) => StorageError::CorruptedState(message),
            CoreError::InvalidState(message) => StorageError::InvalidState(message),
            CoreError::Json(message) => StorageError::CorruptedState(format!(
                "Falha ao processar o JSON do estado: {message}"
            )),
            other => StorageError::Core(other),
        }
    }

    /// Mensagem de erro de backup vindo das primitivas de segurança/JSON.
    pub fn from_backup_security(error: SecurityError) -> Self {
        match error {
            SecurityError::InvalidBackup(message) | SecurityError::InvalidInput(message) => {
                StorageError::BackupInvalid(message)
            }
            other => StorageError::BackupInvalid(format!("Falha ao processar o backup: {other}")),
        }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::InvalidWorkspaceId(_) => {
                formatter.write_str("Identificador de escritório inválido.")
            }
            StorageError::InvalidWorkspacePath(_) => {
                formatter.write_str("Diretório de escritório inválido.")
            }
            StorageError::InvalidState(message) | StorageError::CorruptedState(message) => {
                formatter.write_str(message)
            }
            StorageError::FutureSchema { found, current } => write!(
                formatter,
                "Estes dados foram criados por uma versão mais nova do ATRIUM \
                 (schema {found} > {current}). Atualize o ATRIUM para abrir este banco de dados."
            ),
            StorageError::StateUnreadable => {
                formatter.write_str("O estado criptografado não pôde ser aberto.")
            }
            StorageError::RecoveryRequired(_) => formatter.write_str(
                "O sistema está em Modo de Recuperação. Não é permitido sobrescrever \
                 dados corrompidos sem restauração prévia.",
            ),
            StorageError::RevisionConflict { .. } => formatter.write_str(
                "Os dados foram atualizados em outra aba ou pelo importador. \
                 Recarregue a Central antes de salvar.",
            ),
            StorageError::PayloadTooLarge { .. } => {
                formatter.write_str("Carga maior que o limite permitido.")
            }
            StorageError::BackupInvalid(message) => formatter.write_str(message),
            StorageError::BackupNotFound(name) => {
                write!(formatter, "Arquivo de backup não encontrado: {name}.")
            }
            StorageError::InvalidFileName(name) => {
                write!(formatter, "Nome de arquivo inválido: {name}.")
            }
            StorageError::Core(error) => write!(formatter, "{error}"),
            StorageError::Security(error) => write!(formatter, "{error}"),
            StorageError::Io { operation, message } => {
                write!(
                    formatter,
                    "Falha de entrada/saída ao {operation}: {message}"
                )
            }
            StorageError::LockPoisoned => formatter
                .write_str("A fila de gravação do estado está indisponível (trava interna)."),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StorageError::Core(error) => Some(error),
            StorageError::Security(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for StorageError {
    fn from(error: CoreError) -> Self {
        Self::from_core(error)
    }
}

impl From<SecurityError> for StorageError {
    fn from(error: SecurityError) -> Self {
        Self::Security(error)
    }
}

impl From<std::io::Error> for StorageError {
    fn from(error: std::io::Error) -> Self {
        StorageError::Io {
            operation: "executar operação de arquivo",
            message: error.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_e_mensagens_do_senda() {
        let conflict = StorageError::RevisionConflict {
            current_revision: Some("rev-1".into()),
        };
        assert_eq!(conflict.status_code(), 409);
        assert_eq!(conflict.current_revision(), Some("rev-1"));
        assert!(conflict.to_string().contains("atualizados em outra aba"));

        let future = StorageError::FutureSchema {
            found: 99,
            current: 12,
        };
        assert_eq!(future.status_code(), 422);
        assert!(future.is_future_schema());
        assert!(future.to_string().contains("schema 99 > 12"));

        let too_large = StorageError::PayloadTooLarge { limit_bytes: 16 };
        assert_eq!(too_large.status_code(), 413);
        assert_eq!(too_large.to_string(), "Carga maior que o limite permitido.");

        let invalid = StorageError::from_core(CoreError::Corrupted("x".into()));
        assert_eq!(invalid.status_code(), 500);
        let invalid_input = StorageError::from_core(CoreError::InvalidState("y".into()));
        assert_eq!(invalid_input.status_code(), 400);
    }
}
