//! Erros tipados do núcleo de domínio.
//!
//! Todas as mensagens são em português do Brasil. O código de status HTTP
//! associado espelha o contrato do Senda (`lib/state-migrations.mjs`):
//! schema futuro é recusado com 422; estado corrompido é erro interno (500);
//! conflitos de tratamento/escopo são 409.

use std::fmt;

/// Resultado das operações do núcleo.
pub type Result<T> = std::result::Result<T, CoreError>;

/// Erro do domínio/contratos do ATRIUM.
#[derive(Debug, Clone, PartialEq)]
pub enum CoreError {
    /// Estado JSON inválido (não é objeto, versão inválida etc.).
    InvalidState(String),
    /// Estado corrompido ou fora dos limites de segurança (equivalente a
    /// `CorruptedStateError` do Senda, status 500).
    Corrupted(String),
    /// Schema mais novo do que o suportado (status 422).
    FutureSchema {
        /// Versão encontrada nos dados.
        found: u32,
        /// Versão atual suportada.
        current: u32,
    },
    /// Registro de cálculo salvo inválido ou acima do limite de caracteres.
    Calculation(String),
    /// Número CNJ inválido.
    Cnj(String),
    /// Transição de tratamento de publicação inválida (status 409).
    Treatment(String),
    /// Conflito de fusão de publicações, por exemplo tratamento divergente
    /// ou escopos diferentes (status 409).
    MergeConflict(String),
    /// Serialização/desserialização JSON.
    Json(String),
}

impl CoreError {
    /// Código de status HTTP correspondente, para a camada de servidor.
    pub fn status_code(&self) -> u16 {
        match self {
            CoreError::FutureSchema { .. } => 422,
            CoreError::Calculation(_) => 422,
            CoreError::Cnj(_) => 400,
            CoreError::Treatment(_) | CoreError::MergeConflict(_) => 409,
            CoreError::InvalidState(_) => 400,
            CoreError::Json(_) => 400,
            CoreError::Corrupted(_) => 500,
        }
    }

    /// Cria um erro de estado corrompido.
    pub fn corrupted(msg: impl Into<String>) -> Self {
        CoreError::Corrupted(msg.into())
    }

    /// Cria um erro de estado inválido.
    pub fn invalid(msg: impl Into<String>) -> Self {
        CoreError::InvalidState(msg.into())
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::InvalidState(m) => write!(f, "{m}"),
            CoreError::Corrupted(m) => write!(f, "{m}"),
            CoreError::FutureSchema { found, current } => write!(
                f,
                "Estes dados foram criados por uma versão mais nova do ATRIUM \
                 (schema {found} > {current}). Atualize o ATRIUM para abrir este banco de dados."
            ),
            CoreError::Calculation(m) => write!(f, "{m}"),
            CoreError::Cnj(m) => write!(f, "{m}"),
            CoreError::Treatment(m) => write!(f, "{m}"),
            CoreError::MergeConflict(m) => write!(f, "{m}"),
            CoreError::Json(m) => write!(f, "Falha ao processar o JSON do estado: {m}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<serde_json::Error> for CoreError {
    fn from(e: serde_json::Error) -> Self {
        CoreError::Json(e.to_string())
    }
}
