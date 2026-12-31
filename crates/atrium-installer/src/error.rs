//! Tipos de erro do instalador e do auto-updater do ATRIUM.

use std::fmt;
use std::path::PathBuf;

/// Resultado padrão das operações do crate `atrium-installer`.
pub type Result<T> = std::result::Result<T, InstallerError>;

/// Remove userinfo, query e fragmento de uma URL antes de exibir/registrar.
/// Serve para não vazar parâmetros temporários (ex.: tokens de redirecionamentos
/// do GitHub Releases) em logs ou caixas de diálogo.
pub fn sanitize_url_for_display(raw: &str) -> String {
    let cleaned: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    let without_query_or_fragment = cleaned.split(['?', '#']).next().unwrap_or("");
    if let Some(scheme_end) = without_query_or_fragment.find("://") {
        let authority_start = scheme_end + 3;
        let rest = &without_query_or_fragment[authority_start..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at) = authority.rfind('@') {
            let host = &authority[at + 1..];
            return format!(
                "{}{}{}",
                &without_query_or_fragment[..authority_start],
                host,
                &rest[authority_end..]
            );
        }
    }
    without_query_or_fragment.to_string()
}

fn find_http_url_start(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    for index in 0..bytes.len() {
        for scheme in [b"http://".as_slice(), b"https://".as_slice()] {
            if index + scheme.len() <= bytes.len()
                && bytes[index..index + scheme.len()].eq_ignore_ascii_case(scheme)
            {
                return Some(index);
            }
        }
    }
    None
}

fn is_url_text_delimiter(c: char) -> bool {
    // Parêntese, apóstrofo, vírgula e colchete podem fazer parte do path/query
    // ou de IPv6; só whitespace e delimitadores fortes encerram a URL. O corte
    // de query/fragmento remove o segredo mesmo que a URL continue no texto.
    c.is_whitespace() || matches!(c, '"' | '<' | '>')
}

/// Sanitiza URLs embutidas em texto livre (ex.: mensagens de erro de rede),
/// removendo userinfo, query e fragmento antes de log/exibição. Reconhece
/// esquemas em qualquer caixa e URLs com pontuação/IPv6.
pub fn sanitize_urls_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = find_http_url_start(rest) {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail.find(is_url_text_delimiter).unwrap_or(tail.len());
        out.push_str(&sanitize_url_for_display(&tail[..end]));
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// Erros estruturados de instalação, empacotamento, verificação e atualização.
#[derive(Debug)]
pub enum InstallerError {
    /// Erro de entrada/saída de sistema de arquivos.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    /// Erro de serialização ou desserialização JSON.
    Json {
        context: String,
        source: serde_json::Error,
    },

    /// Caminho inseguro (symlink, travessia `..`, caminho absoluto em arquivo compactado, etc.).
    UnsafePath { path: String, reason: String },

    /// Falha na validação de manifesto de release (fail-closed).
    InvalidManifest(String),

    /// Falha criptográfica (geração de chaves, assinatura ou verificação Ed25519).
    Crypto(String),

    /// Falha de integridade SHA-256 ou formato de pacote `.zip`.
    Archive(String),

    /// Erro de rede/HTTP durante consulta de manifesto ou download de artefato.
    Network { url: String, reason: String },

    /// Plataforma não suportada ou identificador desconhecido.
    UnsupportedPlatform(String),

    /// Estado de instalação ausente, corrompido ou incompatível.
    InvalidState(String),

    /// Trava de instância existente impediu a operação com segurança (falha fechada).
    InstanceLock { data_dir: PathBuf, reason: String },

    /// Nenhuma instalação do ATRIUM encontrada no diretório informado.
    NotInstalled(PathBuf),

    /// Falha na sonda de saúde (health-probe) da nova versão antes da promoção.
    HealthProbeFailed { version: String, reason: String },

    /// Instalação antiga em uma pasta em que o instalador não grava. Nada foi alterado.
    ProtectedInstallation { reason: String },

    /// Falha de configuração ou argumentos inválidos.
    Config(String),
}

impl fmt::Display for InstallerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InstallerError::Io { path, source } => {
                write!(f, "erro de E/S em {}: {source}", path.display())
            }
            InstallerError::Json { context, source } => {
                write!(f, "erro ao processar JSON ({context}): {source}")
            }
            InstallerError::UnsafePath { path, reason } => {
                write!(f, "caminho inseguro rejeitado ({reason}): {path}")
            }
            InstallerError::InvalidManifest(message) => {
                write!(f, "manifesto de release inválido: {message}")
            }
            InstallerError::Crypto(message) => write!(f, "falha criptográfica: {message}"),
            InstallerError::Archive(message) => {
                write!(f, "pacote de release inválido: {message}")
            }
            InstallerError::Network { url, reason } => write!(
                f,
                "erro de rede ao acessar {}: {}",
                sanitize_url_for_display(url),
                sanitize_urls_in_text(reason)
            ),
            InstallerError::UnsupportedPlatform(platform) => {
                write!(f, "plataforma não suportada: {platform}")
            }
            InstallerError::InvalidState(message) => {
                write!(f, "estado de instalação inválido: {message}")
            }
            InstallerError::InstanceLock { data_dir, reason } => write!(
                f,
                "trava de instância em {}: {reason}. Nada foi alterado",
                data_dir.display()
            ),
            InstallerError::NotInstalled(path) => write!(
                f,
                "Nenhuma instalação do ATRIUM encontrada em {}. Instale o ATRIUM antes de continuar.",
                path.display()
            ),
            InstallerError::HealthProbeFailed { version, reason } => {
                write!(f, "sonda de saúde da versão {version} falhou: {reason}")
            }
            InstallerError::ProtectedInstallation { reason } => write!(
                f,
                "{reason}. Esta instalação não será alterada: nada foi mudado e o ATRIUM continua abrindo na versão atual. Para voltar a atualizar, feche o ATRIUM, copie os arquivos do cofre, inclusive o atrium.env, para uma pasta própria e instale em outra pasta própria, informando as duas com --data-dir e --install-dir"
            ),
            InstallerError::Config(message) => write!(f, "configuração inválida: {message}"),
        }
    }
}

impl std::error::Error for InstallerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            InstallerError::Io { source, .. } => Some(source),
            InstallerError::Json { source, .. } => Some(source),
            _ => None,
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_url_remove_userinfo_query_e_fragmento() {
        assert_eq!(
            sanitize_url_for_display(
                "https://user:senha@example.com:8443/path/blob?token=segredo&x=1#frag"
            ),
            "https://example.com:8443/path/blob"
        );
        assert_eq!(
            sanitize_url_for_display("https://github.com/org/repo/releases/download/v1/a?X-Amz=1"),
            "https://github.com/org/repo/releases/download/v1/a"
        );
        assert_eq!(
            sanitize_url_for_display("http://127.0.0.1:8080/feed.json?token=abc#x"),
            "http://127.0.0.1:8080/feed.json"
        );
        assert_eq!(
            sanitize_url_for_display("sem-esquema/caminho?token=1#frag"),
            "sem-esquema/caminho"
        );
        assert_eq!(
            sanitize_url_for_display("https://example.com"),
            "https://example.com"
        );
    }

    #[test]
    fn sanitize_urls_in_text_remove_query_fragmento_e_userinfo() {
        let text = "falha em https://user:pw@example.com/a/b?token=abc#x e em http://127.0.0.1:9/c?k=v: fim";
        let out = sanitize_urls_in_text(text);
        assert!(out.contains("https://example.com/a/b"), "{out}");
        assert!(out.contains("http://127.0.0.1:9/c"), "{out}");
        assert!(!out.contains("pw"), "{out}");
        assert!(!out.contains("token"), "{out}");
        assert!(!out.contains("abc"), "{out}");
        assert!(!out.contains("k=v"), "{out}");
    }

    #[test]
    fn sanitize_urls_in_text_cobre_virgula_ipv6_e_caixa_do_esquema() {
        let text = "falha em https://example.test/a,b?token=TESTE#frag, e HTTPS://user:senha@[2001:db8::1]:8443/x,y?k=SEGREDO#z; HTTP://host/p?z=OUTRO.";
        let out = sanitize_urls_in_text(text);
        assert!(out.contains("https://example.test/a,b"), "{out}");
        assert!(out.contains("HTTPS://[2001:db8::1]:8443/x,y"), "{out}");
        assert!(out.contains("HTTP://host/p"), "{out}");
        for secret in ["TESTE", "frag", "senha", "SEGREDO", "OUTRO", "token", "k="] {
            assert!(!out.contains(secret), "vazou {secret}: {out}");
        }
    }

    #[test]
    fn sanitize_urls_in_text_cobre_parenteses_apostrofo_ipv6_e_caixa() {
        let text = "erro https://example.test/x(y)?token=TESTE e https://example.test/o'reilly?k=SEGREDO#f e HTTPS://[2001:db8::1]/a(b)?z=OUTRO";
        let out = sanitize_urls_in_text(text);
        assert!(out.contains("https://example.test/x(y)"), "{out}");
        assert!(out.contains("https://example.test/o'reilly"), "{out}");
        assert!(out.contains("HTTPS://[2001:db8::1]/a(b)"), "{out}");
        for secret in ["TESTE", "SEGREDO", "OUTRO", "token", "k=", "z=", "#f"] {
            assert!(!out.contains(secret), "vazou {secret}: {out}");
        }
    }

    #[test]
    fn display_de_network_sanitiza_reason_com_url() {
        let err = InstallerError::Network {
            url: "https://example.test/feed?token=URLSEGREDO".to_string(),
            reason: "falhou em https://example.test/x(y)?token=TESTE e https://example.test/o'reilly?k=SEGREDO"
                .to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("https://example.test/feed"), "{text}");
        assert!(text.contains("https://example.test/x(y)"), "{text}");
        for secret in ["URLSEGREDO", "TESTE", "SEGREDO"] {
            assert!(!text.contains(secret), "vazou {secret}: {text}");
        }
    }

    #[test]
    fn sanitize_url_for_display_cobre_esquema_maiusculo_e_ipv6() {
        assert_eq!(
            sanitize_url_for_display("HTTPS://user:senha@[2001:db8::1]:8443/a,b?token=TESTE#frag"),
            "HTTPS://[2001:db8::1]:8443/a,b"
        );
    }

    #[test]
    fn display_de_network_sanitiza_url_e_nao_vaza_query() {
        let err = InstallerError::Network {
            url: "https://user:senha@example.com/feed.json?token=segredo#frag".to_string(),
            reason: "HTTP 500".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("https://example.com/feed.json"), "{text}");
        assert!(!text.contains("senha"), "{text}");
        assert!(!text.contains("segredo"), "{text}");
        assert!(!text.contains("frag"), "{text}");
    }
}
