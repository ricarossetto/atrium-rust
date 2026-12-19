//! Erro HTTP consistente: JSON `{ "message": ..., "code": ...? }` em português.
//!
//! Mensagens internas e detalhes de filesystem nunca são devolvidos ao cliente;
//! falhas inesperadas viram `500` genérico (o detalhe fica no `stderr` do servidor).

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// Erro tipado das rotas HTTP.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
    code: Option<String>,
    extra: serde_json::Map<String, serde_json::Value>,
    retry_after: Option<u64>,
}

impl ApiError {
    /// Cria um erro com status e mensagem em português.
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            code: None,
            extra: serde_json::Map::new(),
            retry_after: None,
        }
    }

    /// `400` — requisição inválida.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    /// `401` — sessão ausente ou inválida.
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    /// `403` — sessão sem CSRF válido ou sem permissão.
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    /// `404` — rota ou arquivo não encontrado.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    /// `409` — conflito de revisão (lost update evitado).
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    /// `413` — carga acima do limite aceito.
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, message)
    }

    /// `415` — mídia não suportada (ex.: `Content-Type` não JSON).
    pub fn unsupported_media_type(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, message)
    }

    /// `422` — conteúdo compreendido, mas semanticamente recusado (ex.: schema futuro).
    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, message)
    }

    /// `423` — operação bloqueada em modo de recuperação/schema futuro.
    pub fn locked(message: impl Into<String>) -> Self {
        Self::new(StatusCode::LOCKED, message)
    }

    /// `429` — excesso de tentativas com `Retry-After` opcional.
    pub fn too_many_requests(message: impl Into<String>, retry_after_secs: Option<u64>) -> Self {
        let mut error = Self::new(StatusCode::TOO_MANY_REQUESTS, message);
        error.retry_after = retry_after_secs;
        error
    }

    /// `500` genérico, sem vazar detalhe interno.
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Erro interno do servidor. Tente novamente em instantes.",
        )
    }

    /// Anexa um código público estável ao corpo (campo opcional, como no Senda).
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Anexa um campo extra seguro ao corpo (ex.: `currentRevision` em `409`).
    pub fn with_field(mut self, key: &str, value: serde_json::Value) -> Self {
        self.extra.insert(key.to_string(), value);
        self
    }

    /// Define o cabeçalho `Retry-After` para respostas `429`.
    pub fn with_retry_after(mut self, retry_after_secs: Option<u64>) -> Self {
        self.retry_after = retry_after_secs;
        self
    }

    /// Status HTTP do erro.
    pub fn status(&self) -> StatusCode {
        self.status
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.status.as_u16(), self.message)
    }
}

impl std::error::Error for ApiError {}

impl From<crate::ports::AuthError> for ApiError {
    fn from(error: crate::ports::AuthError) -> Self {
        match error {
            crate::ports::AuthError::AlreadyConfigured => ApiError::conflict(
                "A instalação já foi configurada. Faça login com a conta do responsável.",
            )
            .with_code("ALREADY_CONFIGURED"),
            crate::ports::AuthError::InvalidCredentials => {
                ApiError::unauthorized("Usuário ou senha inválidos.")
                    .with_code("INVALID_CREDENTIALS")
            }
            crate::ports::AuthError::MfaRequired => {
                ApiError::unauthorized("Informe o código do autenticador para continuar.")
                    .with_code("MFA_REQUIRED")
                    .with_field("mfaRequired", json!(true))
            }
            crate::ports::AuthError::Validation(message) => ApiError::bad_request(message),
            crate::ports::AuthError::Unauthorized(message) => ApiError::unauthorized(message),
            crate::ports::AuthError::UnauthorizedWithCode { message, code } => {
                ApiError::unauthorized(message).with_code(code)
            }
            crate::ports::AuthError::Forbidden(message) => ApiError::forbidden(message),
            crate::ports::AuthError::StepUpRequired => ApiError::forbidden(
                "Confirme sua identidade novamente para concluir esta ação sensível.",
            )
            .with_code("STEP_UP_REQUIRED"),
            crate::ports::AuthError::WorkspaceMismatch => ApiError::forbidden(
                "O conteúdo pertence a outro escritório e não pode ser acessado neste workspace.",
            )
            .with_code("WORKSPACE_MISMATCH"),
            crate::ports::AuthError::NotFound { message, code } => {
                let error = ApiError::not_found(message);
                match code {
                    Some(code) => error.with_code(code),
                    None => error,
                }
            }
            crate::ports::AuthError::Conflict { message, code } => {
                let error = ApiError::conflict(message);
                match code {
                    Some(code) => error.with_code(code),
                    None => error,
                }
            }
            crate::ports::AuthError::Throttled {
                message,
                retry_after_secs,
            } => ApiError::too_many_requests(message, retry_after_secs)
                .with_code("TOO_MANY_ATTEMPTS"),
            crate::ports::AuthError::NotImplemented(message) => {
                ApiError::new(StatusCode::NOT_IMPLEMENTED, message).with_code("NOT_IMPLEMENTED")
            }
            crate::ports::AuthError::Internal => ApiError::internal(),
        }
    }
}

impl From<crate::ports::StateRepositoryError> for ApiError {
    fn from(error: crate::ports::StateRepositoryError) -> Self {
        match error {
            crate::ports::StateRepositoryError::Conflict { current_revision } => {
                let message = "Os dados foram atualizados em outra aba ou por outro processo. \
                               Recarregue a Central antes de salvar.";
                let mut api_error = ApiError::conflict(message).with_code("REVISION_CONFLICT");
                if let Some(revision) = current_revision {
                    api_error = api_error.with_field("currentRevision", json!(revision));
                }
                api_error
            }
            crate::ports::StateRepositoryError::FutureSchema {
                found_version,
                current_version,
            } => ApiError::unprocessable(format!(
                "Estes dados foram criados por uma versão mais nova do ATRIUM \
                 (schema {found_version} > {current_version}). Atualize o ATRIUM."
            ))
            .with_code("FUTURE_SCHEMA"),
            crate::ports::StateRepositoryError::InvalidState(message) => {
                ApiError::bad_request(message)
            }
            crate::ports::StateRepositoryError::PayloadTooLarge { .. } => {
                ApiError::payload_too_large("Carga maior que o limite permitido.")
            }
            crate::ports::StateRepositoryError::RecoveryRequired => ApiError::locked(
                "O sistema está em Modo de Recuperação. Não é permitido sobrescrever \
                 dados corrompidos sem restauração prévia.",
            ),
            crate::ports::StateRepositoryError::Corrupt => ApiError::internal(),
            crate::ports::StateRepositoryError::Io => ApiError::internal(),
        }
    }
}

impl From<crate::ports::BackupError> for ApiError {
    fn from(error: crate::ports::BackupError) -> Self {
        match error {
            crate::ports::BackupError::Unavailable => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Serviço de backups indisponível neste armazenamento.",
            )
            .with_code("BACKUPS_UNAVAILABLE"),
            crate::ports::BackupError::InvalidName(message) => {
                ApiError::bad_request(message).with_code("INVALID_BACKUP_NAME")
            }
            crate::ports::BackupError::NotFound => {
                ApiError::not_found("Backup não encontrado.").with_code("BACKUP_NOT_FOUND")
            }
            crate::ports::BackupError::Invalid(message) => {
                ApiError::bad_request(message).with_code("INVALID_BACKUP")
            }
            crate::ports::BackupError::WorkspaceMismatch => ApiError::forbidden(
                "O backup pertence a outro escritório e não pode ser restaurado neste workspace.",
            )
            .with_code("WORKSPACE_MISMATCH"),
            crate::ports::BackupError::PayloadTooLarge => {
                ApiError::payload_too_large("O backup excede o limite aceito pelo servidor.")
                    .with_code("PAYLOAD_TOO_LARGE")
            }
            crate::ports::BackupError::FutureSchema {
                found_version,
                current_version,
            } => ApiError::unprocessable(format!(
                "Este backup foi criado por uma versão mais nova do ATRIUM \
                 (schema {found_version} > {current_version}). Atualize o ATRIUM."
            ))
            .with_code("FUTURE_SCHEMA"),
            crate::ports::BackupError::RecoveryRequired => ApiError::locked(
                "O sistema está em Modo de Recuperação e não permite criar backups agora.",
            )
            .with_code("RECOVERY_REQUIRED"),
            crate::ports::BackupError::Io => ApiError::internal(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = serde_json::Map::new();
        body.insert("message".to_string(), json!(self.message));
        if let Some(code) = self.code {
            body.insert("code".to_string(), json!(code));
        }
        for (key, value) in self.extra {
            body.insert(key, value);
        }
        let mut response = (self.status, Json(serde_json::Value::Object(body))).into_response();
        if let Some(retry_after) = self.retry_after {
            if let Ok(value) = HeaderValue::from_str(&retry_after.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        response
    }
}
