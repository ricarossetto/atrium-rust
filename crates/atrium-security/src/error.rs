//! Erro tipado único das primitivas de segurança.
//!
//! As mensagens seguem o texto em português usado pelo Senda nas fronteiras
//! equivalentes. Decriptografia falha sempre com a mesma mensagem genérica:
//! nenhum detalhe (qual campo, qual etapa) vaza para quem tentou abrir o
//! conteúdo — chave errada e adulteração são indistinguíveis de fora.

use thiserror::Error;

/// Código de contrato de rotas de acesso a processo para conflito de revisão
/// (`REVISION_CONFLICT`, 409). O 409 genérico de `/api/state` no Senda não
/// devolve código próprio; `SecurityError::error_code()` mantém `None` para
/// `RevisionConflict` e a rota de processo pode usar esta constante.
pub const REVISION_CONFLICT_CODE: &str = "REVISION_CONFLICT";

/// Erro retornado pelas primitivas criptográficas, de sessão, RBAC, throttle
/// e de lock de instância.
#[derive(Debug, Error)]
pub enum SecurityError {
    /// Chave errada, tag adulterada ou payload corrompido. Mensagem única.
    #[error(
        "Não foi possível abrir o conteúdo criptografado. Verifique a chave e tente novamente."
    )]
    DecryptionFailed,

    /// Falha ao cifrar (por exemplo, payload acima do limite do GCM).
    #[error("Não foi possível criptografar o conteúdo.")]
    EncryptionFailed,

    /// Chave de criptografia fora dos 32 bytes exigidos (`AUTH_ENCRYPTION_KEY`).
    #[error("AUTH_ENCRYPTION_KEY deve conter exatamente 32 bytes em base64.")]
    InvalidEncryptionKey,

    /// Segredo de sessão curto demais (mínimo de 32 bytes em base64url).
    #[error("AUTH_SESSION_SECRET deve ter ao menos 32 bytes em base64url.")]
    InvalidSessionSecret,

    /// Envelope sem os campos obrigatórios ou com codificação inválida.
    #[error("Envelope criptografado inválido.")]
    InvalidEnvelope,

    /// `version` do envelope externo diferente da esperada.
    #[error("Versão de envelope criptografado não suportada.")]
    UnsupportedEnvelopeVersion,

    /// `algorithm` do envelope externo diferente de `aes-256-gcm`.
    #[error("Algoritmo de envelope criptografado não suportado.")]
    UnsupportedAlgorithm,

    /// Entrada inválida com mensagem específica em português.
    #[error("{0}")]
    InvalidInput(String),

    /// Sessão ausente, inválida ou vencida (HTTP 401).
    #[error("Faça login para acessar a Central.")]
    Unauthenticated,

    /// Revisão esperada não confere com a atual (conflito otimista, HTTP 409).
    #[error("Os dados foram atualizados em outra aba ou pelo importador. Recarregue a Central antes de salvar.")]
    RevisionConflict,

    /// Revisão fora do formato base64url de 18 bytes.
    #[error("Revisão em formato inválido.")]
    InvalidRevision,

    /// Token CSRF ausente ou diferente do token da sessão (HTTP 403).
    #[error("Validação de segurança da sessão ausente ou inválida.")]
    CsrfInvalid,

    /// Ação sensível exige prova de step-up recente e válida para o escopo (HTTP 403).
    #[error("Confirme sua identidade novamente para concluir esta ação sensível.")]
    StepUpRequired,

    /// Conteúdo pertence a outro escritório/workspace (HTTP 403).
    #[error("O conteúdo pertence a outro escritório e não pode ser acessado neste workspace.")]
    WorkspaceMismatch,

    /// Conflito de estado ou unicidade na gestão de conta/convite (HTTP 409).
    #[error("{0}")]
    AccountConflict(String),

    /// Bloqueio temporário por excesso de tentativas (HTTP 429).
    #[error("Muitas tentativas. Aguarde antes de tentar novamente.")]
    Throttled {
        /// Segundos até o fim do bloqueio (`Retry-After`).
        retry_after_secs: u64,
    },

    /// Formato de backup inválido, de outro escritório ou com checksum divergente.
    #[error("{0}")]
    InvalidBackup(String),

    /// Credencial judicial inválida (campo, formato, limite ou segredo
    /// inconsistente). A mensagem é sempre sanitizada e nunca ecoa segredos.
    #[error("{0}")]
    InvalidCredential(String),

    /// Cofre/registro de credenciais judiciais pertence a outro workspace.
    #[error("As credenciais judiciais pertencem a outro escritório e não podem ser abertas neste workspace.")]
    CredentialWorkspaceMismatch,

    /// Titular do escritório protegido contra desativação, remoção ou rebaixamento.
    #[error("{0}")]
    PrincipalProtected(&'static str),

    /// Titularidade só muda pela transferência oficial (HTTP 409).
    #[error("A titularidade do escritório é exclusiva de um único titular e só muda pela transferência oficial de titularidade.")]
    PrincipalTransferRequired,

    /// Ator tentou conceder papel ou permissão acima do que possui (HTTP 409).
    #[error("Esta ação foi recusada porque o papel ou a permissão excede o que você pode conceder. Peça a um gestor ou ao titular do escritório para fazer a concessão.")]
    RoleEscalation,

    /// Outra instância viva mantém o lock do diretório de dados.
    #[error("ATRIUM já está em execução neste diretório de dados (PID {holder_pid}). Encerrando para evitar perda de dados.")]
    InstanceLocked {
        /// PID do processo que segura o lock.
        holder_pid: i64,
    },

    /// Lock existe, mas o conteúdo não traz um PID positivo verificável.
    #[error("Trava de instância sem PID verificável; recuperação automática recusada.")]
    InstanceLockUnverifiable,

    /// Recuperação de lock órfão não pôde ser serializada (takeover ocupado).
    #[error("Não foi possível recuperar a trava de instância: {0}")]
    InstanceLockUnavailable(String),

    /// Falha de E/S ao ler, gravar ou remover arquivo de segurança.
    #[error("Falha ao acessar arquivo de segurança: {0}")]
    SecurityIo(String),
}

impl SecurityError {
    /// Código HTTP sugerido para a fronteira HTTP, quando aplicável.
    ///
    /// Espelha as convenções do Senda: 409 para conflito de revisão, 403 para
    /// CSRF, 429 para throttle, 401 para sessão ausente/expirada e 400 para
    /// entradas/envelopes inválidos. A camada HTTP pode remapear
    /// `DecryptionFailed` (no Senda, o backup usa 400 genérico e o estado usa
    /// 500 "não pôde ser aberto").
    pub fn status_code(&self) -> u16 {
        match self {
            SecurityError::Unauthenticated => 401,
            SecurityError::CsrfInvalid
            | SecurityError::StepUpRequired
            | SecurityError::WorkspaceMismatch
            | SecurityError::CredentialWorkspaceMismatch => 403,
            SecurityError::RevisionConflict
            | SecurityError::AccountConflict(_)
            | SecurityError::PrincipalProtected(_)
            | SecurityError::PrincipalTransferRequired
            | SecurityError::RoleEscalation => 409,
            SecurityError::Throttled { .. } => 429,
            SecurityError::DecryptionFailed
            | SecurityError::EncryptionFailed
            | SecurityError::InstanceLocked { .. }
            | SecurityError::InstanceLockUnverifiable
            | SecurityError::InstanceLockUnavailable(_)
            | SecurityError::SecurityIo(_) => 500,
            SecurityError::InvalidEncryptionKey
            | SecurityError::InvalidSessionSecret
            | SecurityError::InvalidEnvelope
            | SecurityError::UnsupportedEnvelopeVersion
            | SecurityError::UnsupportedAlgorithm
            | SecurityError::InvalidInput(_)
            | SecurityError::InvalidRevision
            | SecurityError::InvalidBackup(_)
            | SecurityError::InvalidCredential(_) => 400,
        }
    }

    /// Código de erro de contrato esperado por rotas HTTP específicas do Senda.
    ///
    /// A rota pode devolver `{ "code": ... }` junto da mensagem. Variantes sem
    /// código retornam `None`, como o 409 de proteção do titular sem código
    /// próprio no Senda e o 409 de `/api/state` (`RevisionConflict`); rotas de
    /// acesso a processo podem usar [`REVISION_CONFLICT_CODE`] para o 409 de
    /// revisão.
    pub fn error_code(&self) -> Option<&'static str> {
        match self {
            SecurityError::RoleEscalation => Some("ROLE_ESCALATION"),
            SecurityError::PrincipalTransferRequired => Some("PRINCIPAL_TRANSFER_REQUIRED"),
            SecurityError::StepUpRequired => Some("STEP_UP_REQUIRED"),
            SecurityError::WorkspaceMismatch => Some("WORKSPACE_MISMATCH"),
            _ => None,
        }
    }
}

/// Atalho para `Result<T, SecurityError>`.
pub type Result<T> = std::result::Result<T, SecurityError>;
