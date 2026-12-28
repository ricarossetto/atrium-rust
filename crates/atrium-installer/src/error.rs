//! Tipos de erro do instalador e do auto-updater do ATRIUM.

use std::path::PathBuf;

use thiserror::Error;

/// Resultado padrão das operações do crate `atrium-installer`.
pub type Result<T> = std::result::Result<T, InstallerError>;

/// Erros estruturados de instalação, empacotamento, verificação e atualização.
#[derive(Debug, Error)]
pub enum InstallerError {
    /// Erro de entrada/saída de sistema de arquivos.
    #[error("erro de E/S em {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Erro de serialização ou desserialização JSON.
    #[error("erro ao processar JSON ({context}): {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    /// Caminho inseguro (symlink, travessia `..`, caminho absoluto em arquivo compactado, etc.).
    #[error("caminho inseguro rejeitado ({reason}): {path}")]
    UnsafePath { path: String, reason: String },

    /// Falha na validação de manifesto de release (fail-closed).
    #[error("manifesto de release inválido: {0}")]
    InvalidManifest(String),

    /// Falha criptográfica (geração de chaves, assinatura ou verificação Ed25519).
    #[error("falha criptográfica: {0}")]
    Crypto(String),

    /// Falha de integridade SHA-256 ou formato de pacote `.zip`.
    #[error("pacote de release inválido: {0}")]
    Archive(String),

    /// Erro de rede/HTTP durante consulta de manifesto ou download de artefato.
    #[error("erro de rede ao acessar {url}: {reason}")]
    Network { url: String, reason: String },

    /// Plataforma não suportada ou identificador desconhecido.
    #[error("plataforma não suportada: {0}")]
    UnsupportedPlatform(String),

    /// Estado de instalação ausente, corrompido ou incompatível.
    #[error("estado de instalação inválido: {0}")]
    InvalidState(String),

    /// Trava de instância existente impediu a operação com segurança (falha fechada).
    #[error("trava de instância em {data_dir}: {reason}. Nada foi alterado")]
    InstanceLock { data_dir: PathBuf, reason: String },

    /// Nenhuma instalação do ATRIUM encontrada no diretório informado.
    #[error(
        "Nenhuma instalação do ATRIUM encontrada em {0}. Instale o ATRIUM antes de continuar."
    )]
    NotInstalled(PathBuf),

    /// Falha na sonda de saúde (health-probe) da nova versão antes da promoção.
    #[error("sonda de saúde da versão {version} falhou: {reason}")]
    HealthProbeFailed { version: String, reason: String },

    /// Instalação antiga em uma pasta em que o instalador não grava. Nada foi alterado.
    #[error(
        "{reason}. Esta instalação não será alterada: nada foi mudado e o ATRIUM continua \
         abrindo na versão atual. Para voltar a atualizar, feche o ATRIUM, copie os arquivos do \
         cofre, inclusive o atrium.env, para uma pasta própria e instale em outra pasta própria, \
         informando as duas com --data-dir e --install-dir"
    )]
    ProtectedInstallation { reason: String },

    /// Falha de configuração ou argumentos inválidos.
    #[error("configuração inválida: {0}")]
    Config(String),
}

impl InstallerError {
    /// Constrói `InstallerError::Io` associando o caminho relevante.
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Constrói `InstallerError::Json` com contexto descritivo.
    pub(crate) fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Json {
            context: context.into(),
            source,
        }
    }
}
