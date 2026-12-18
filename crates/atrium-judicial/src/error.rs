//! Erros tipados das integrações judiciais e redação de segredos.
//!
//! Todas as mensagens são em português do Brasil e nunca devem conter
//! segredos (chave de acesso eproc, token do Domicílio, chave DataJud),
//! dados de partes ou conteúdo judicial. Os pontos de construção de
//! requisição recebem segredos apenas em memória, para montar cabeçalhos
//! e corpos; nenhum tipo de erro carrega esses valores.

use serde_json::Value;

/// Remove de `texto` cada ocorrência dos segredos informados (e de suas
/// formas percentualmente codificadas mais comuns), substituindo por `***`.
/// Espelha `redactSecretsInText`/`redactEprocSecrets` do Senda.
pub fn redact_secrets(texto: &str, segredos: &[&str]) -> String {
    let mut resultado = texto.to_string();
    for segredo in segredos {
        let segredo = segredo.trim();
        if segredo.is_empty() {
            continue;
        }
        resultado = resultado.replace(segredo, "***");
        for codificado in [
            crate::http::percent_encode_component(segredo),
            crate::http::encode_uri_component(segredo),
            crate::http::form_encode_component(segredo),
        ] {
            if codificado != segredo {
                resultado = resultado.replace(&codificado, "***");
                let minusculo = codificado.to_ascii_lowercase();
                if minusculo != codificado {
                    resultado = resultado.replace(&minusculo, "***");
                }
            }
        }
    }
    resultado
}

/// Limite de tamanho de uma mensagem de erro pública do crate.
pub const ERROR_MESSAGE_MAX_CHARS: usize = 300;

/// Normaliza uma mensagem de erro externa: colapsa espaços, redacta os
/// segredos informados e limita o tamanho. Nunca deve receber conteúdo
/// judicial completo — apenas mensagens-curta de falha.
pub fn sanitize_error_message(mensagem: &str, segredos: &[&str]) -> String {
    let redigida = redact_secrets(mensagem, segredos);
    crate::text::collapse_whitespace(&redigida, ERROR_MESSAGE_MAX_CHARS)
}

/// Erros das integrações judiciais somente leitura.
#[derive(Debug, thiserror::Error)]
pub enum JudicialError {
    /// JSON inválido ou estrutura inesperada de uma fonte.
    #[error("Não foi possível interpretar a resposta de {fonte}: {detalhe}")]
    Parse {
        /// Nome público da fonte (ex.: "DJEN", "DataJud").
        fonte: &'static str,
        /// Detalhe sanitizado, sem dados sensíveis.
        detalhe: String,
    },
    /// Número CNJ inválido (formato ou dígito verificador).
    #[error("Número de processo (CNJ) inválido.")]
    InvalidCnj,
    /// Janela de datas inválida ou acima do limite da fonte.
    #[error("{0}")]
    InvalidWindow(String),
    /// Termo monitorado inválido (OAB/UF ou número de processo).
    #[error("{0}")]
    InvalidTerm(String),
    /// Portal/fonte desconhecido ou sem caminho público declarado.
    #[error("Fonte judicial desconhecida ou sem consulta pública declarada.")]
    UnknownSource,
    /// Endpoint fora da allowlist oficial ou não-HTTPS.
    #[error("Endpoint fora da lista oficial permitida para consulta.")]
    EndpointNotAllowed,
    /// Falha de transporte classificada, sem segredos na mensagem.
    #[error("{0}")]
    Transport(String),
    /// Escrita em portal proibida por desenho (somente leitura).
    #[error("Operação de escrita em portal judicial não é permitida; esta integração é somente leitura.")]
    WriteForbidden,
    /// Sessão/credencial ausente para a consulta.
    #[error("Sessão judicial não configurada para esta consulta.")]
    NotAuthenticated,
}

impl JudicialError {
    /// Constrói um erro de interpretação com detalhe já sanitizado pelo chamador.
    pub fn parse(fonte: &'static str, detalhe: impl Into<String>) -> Self {
        Self::Parse {
            fonte,
            detalhe: sanitize_error_message(&detalhe.into(), &[]),
        }
    }
}

/// Atalho para extrair um campo textual tolerante de um `Value` JSON.
/// Não expõe erros ao chamador: campo ausente vira string vazia.
pub(crate) fn json_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

/// Lê a primeira chave presente (entre `chaves`) de um objeto JSON.
pub(crate) fn json_field<'a>(objeto: &'a Value, chaves: &[&str]) -> Option<&'a Value> {
    chaves.iter().find_map(|chave| objeto.get(chave))
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn redacao_remove_segredo_e_forma_codificada() {
        let texto = redact_secrets(
            "falha chave segredo-123 url?k=segredo-123",
            &["segredo-123"],
        );
        assert!(!texto.contains("segredo-123"));
        assert!(texto.contains("***"));
    }

    #[test]
    fn sanitizacao_limita_e_colapsa() {
        let longa = "a  \n\t b ".repeat(400);
        let limpa = sanitize_error_message(&longa, &[]);
        assert!(limpa.chars().count() <= ERROR_MESSAGE_MAX_CHARS);
        assert!(!limpa.contains('\n'));
    }
}
