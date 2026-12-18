//! Sinal textual de sigilo e mascaramento local de nomes para listas judiciais.
//!
//! `looks_like_secrecy_signal` espelha `lib/judicial/secrecy-signal.mjs` do
//! Senda: é conservador e nunca deve receber o HTML ou o texto inteiro de uma
//! página — apenas o texto de uma linha/rótulo (ex.: coluna de nível de sigilo
//! ou linha do processo).
//!
//! As funções de mascaramento são helpers locais e documentados: a autoridade
//! de privacidade e de segredo de justiça no estado oficial continua sendo o
//! `atrium-core`; aqui ficam apenas primitivas para que parsers e testes não
//! exponham nomes quando a fonte sinalizar sigilo.

use std::sync::LazyLock;

use regex::Regex;

static NEGACAO_SIGILO: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)sem\s+sigilo|n[aã]o\s+sigilos|sigilo\s*:?\s*(?:n[aã]o|0|nenhum|p[uú]blico)")
        .ok()
});

static SINAL_SIGILO: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)segredo de justi[cç]a|processo\s+sigiloso|\bsigilo\s*:?\s*(?:sim|s\b|1)|n[ií]vel de sigilo\s*:?\s*[1-9]",
    )
    .ok()
});

/// Decide se um texto de linha/rótulo indica processo sigiloso. É conservador:
/// "Sem sigilo (Nível 0)", "não sigiloso" e "Sigilo: Não/0/Público" **não**
/// são sinal; apenas "Segredo de Justiça", "processo sigiloso" ou nível
/// explícito ≥ 1 são.
pub fn looks_like_secrecy_signal(valor: &str) -> bool {
    let texto = crate::text::collapse_whitespace(valor, usize::MAX / 2);
    if texto.is_empty() {
        return false;
    }
    if NEGACAO_SIGILO
        .as_ref()
        .map(|re| re.is_match(&texto))
        .unwrap_or(false)
    {
        return false;
    }
    SINAL_SIGILO
        .as_ref()
        .map(|re| re.is_match(&texto))
        .unwrap_or(false)
}

/// Mascara um nome pessoal para exibição em contexto de sigilo, preservando
/// apenas as iniciais de cada palavra (ex.: "Advogada Teste" → "A*** T***").
///
/// É um helper local: o `atrium-core` é a autoridade de privacidade do estado
/// oficial e deve ser integrado no lugar deste mascaramento quando disponível.
pub fn mask_name_for_secrecy(nome: &str) -> String {
    let texto = crate::text::collapse_whitespace(nome, 300);
    if texto.is_empty() {
        return String::new();
    }
    texto
        .split(' ')
        .filter(|parte| !parte.is_empty())
        .map(|parte| {
            let inicial: String = parte
                .chars()
                .next()
                .map(|c| c.to_uppercase().collect())
                .unwrap_or_default();
            format!("{inicial}***")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Mascara um documento (CPF/CNPJ) para exibição em contexto de sigilo,
/// mantendo apenas os quatro últimos caracteres alfanuméricos.
pub fn mask_document_for_secrecy(documento: &str) -> String {
    let limpo: String = documento
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();
    if limpo.is_empty() {
        return String::new();
    }
    let ultimos: String = limpo
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("***{ultimos}")
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn sinais_negativos_de_nivel_zero() {
        for texto in [
            "Sem Sigilo (Nível 0)",
            "Sem sigilo",
            "Processo não sigiloso",
            "Sigilo: Não",
            "Sigilo: 0",
            "Nível de sigilo: 0 (Público)",
            "",
        ] {
            assert!(
                !looks_like_secrecy_signal(texto),
                "esperava falso para {texto:?}"
            );
        }
    }

    #[test]
    fn sinais_positivos_explicitos() {
        for texto in [
            "Segredo de Justiça",
            "Processo sigiloso",
            "Sigilo: Sim",
            "Sigilo: S",
            "Nível de sigilo: 2",
            "0000001-58.2099.8.21.0000 Cliente Teste Sigilo: 1",
        ] {
            assert!(
                looks_like_secrecy_signal(texto),
                "esperava verdadeiro para {texto:?}"
            );
        }
        assert!(!looks_like_secrecy_signal(
            "0000001-58.2099.8.21.0000 Cliente Teste Sem Sigilo"
        ));
    }

    #[test]
    fn mascaramento_de_nome_e_documento() {
        assert_eq!(mask_name_for_secrecy("Advogada Teste"), "A*** T***");
        assert_eq!(mask_name_for_secrecy("  "), "");
        assert_eq!(mask_document_for_secrecy("000.000.000-00"), "***0000");
        assert_eq!(mask_document_for_secrecy(""), "");
    }
}
