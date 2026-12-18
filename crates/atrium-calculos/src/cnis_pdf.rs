//! Portão de qualidade de texto de CNIS (extraído de PDF). Porta pura de
//! `avaliarQualidadeTexto` de `lib/calc/cnis-pdf.mjs`; a extração binária de PDF
//! não é feita neste crate.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

/// Erro determinístico de CNIS PDF.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CnisPdfError(pub String);

fn cnpj_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}").expect("regex CNPJ"))
}

fn competencia_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(0[1-9]|1[0-2])/\d{4}\b").expect("regex competência"))
}

fn valor_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d{1,3}(?:\.\d{3})*,\d{2}").expect("regex valor"))
}

fn palavras_chave_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(de|da|do|das|dos|empresa|beneficio|contribuicao|remuneracao|relacoes|previdenciarias|segurado|competencia|indicador|vinculo|filiacao)\b")
            .expect("regex palavras-chave")
    })
}

/// Reproduz `normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()`
/// do Senda: decompõe qualquer caractere precomposto (inclusive ñ, å, etc.),
/// remove a faixa de marcas combinantes U+0300..U+036F e converte a caixa.
fn normalizar(texto: &str) -> String {
    texto
        .nfd()
        .filter(|ch| !(0x0300..=0x036F).contains(&(*ch as u32)))
        .collect::<String>()
        .to_lowercase()
}

/// Métricas do portão de qualidade.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricasQualidadeCnis {
    /// Caracteres.
    pub caracteres: usize,
    /// Caracteres de controle.
    pub caracteres_controle: usize,
    /// CNPJs reconhecidos.
    pub cnpj_reconhecidos: usize,
    /// Competências reconhecidas.
    pub competencias_reconhecidas: usize,
    /// Valores reconhecidos.
    pub valores_reconhecidos: usize,
    /// Palavras-chave por 100 tokens.
    pub palavras_chave_por100_tokens: f64,
}

/// Resultado do portão de qualidade.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualidadeTexto {
    /// Utilizável?
    pub utilizavel: bool,
    /// Motivos de reprovação.
    pub motivos: Vec<String>,
    /// Métricas.
    pub metricas: MetricasQualidadeCnis,
    /// Modo recomendado (`texto` ou `ocr`).
    pub modo_recomendado: String,
}

/// Avalia se o texto extraído é utilizável ou exige OCR.
pub fn avaliar_qualidade_texto(texto: Option<&str>) -> QualidadeTexto {
    let conteudo = texto.unwrap_or("");
    // JS `String.length` mede unidades UTF-16; replicamos para paridade de métrica.
    let caracteres = conteudo.encode_utf16().count();
    let caracteres_controle = conteudo
        .chars()
        .filter(|ch| {
            let code = *ch as u32;
            (code <= 0x08) || code == 0x0B || code == 0x0C || (0x0E..=0x1F).contains(&code)
        })
        .count();
    let normalizado = normalizar(conteudo);
    let tokens = normalizado.split_whitespace().count().max(1);
    let cnpj_reconhecidos = cnpj_re().find_iter(conteudo).count();
    let competencias_reconhecidas = competencia_re().find_iter(conteudo).count();
    let valores_reconhecidos = valor_re().find_iter(conteudo).count();
    let palavras_chave = palavras_chave_re().find_iter(&normalizado).count();
    let palavras_chave_por100_tokens =
        ((palavras_chave as f64 / tokens as f64) * 1000.0).round() / 10.0;
    let metricas = MetricasQualidadeCnis {
        caracteres,
        caracteres_controle,
        cnpj_reconhecidos,
        competencias_reconhecidas,
        valores_reconhecidos,
        palavras_chave_por100_tokens,
    };
    let mut motivos = Vec::new();
    if caracteres < 500 {
        motivos.push("Texto extraído insuficiente para leitura automática.".to_string());
    }
    if caracteres > 0 && (caracteres_controle as f64) > (caracteres as f64) * 0.05 {
        motivos.push(
            "Excesso de caracteres de controle: a fonte do PDF não expõe mapa Unicode utilizável."
                .to_string(),
        );
    }
    if palavras_chave_por100_tokens < 1.0 {
        motivos.push("Baixa densidade de palavras reconhecíveis no texto extraído.".to_string());
    }
    if competencias_reconhecidas == 0 && valores_reconhecidos == 0 {
        motivos
            .push("Nenhuma competência ou remuneração reconhecida no texto extraído.".to_string());
    }
    let utilizavel = motivos.is_empty();
    QualidadeTexto {
        utilizavel,
        motivos,
        metricas,
        modo_recomendado: if utilizavel { "texto" } else { "ocr" }.to_string(),
    }
}

#[allow(dead_code)]
fn _keep(error: CnisPdfError) -> String {
    error.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizacao_nfd_remove_diacriticos_e_caixa() {
        assert_eq!(
            normalizar("AñO Ångström BENEFÍCIO de\u{0303}"),
            "ano angstrom beneficio de"
        );
        assert_eq!(
            normalizar("Relações Previdenciárias"),
            "relacoes previdenciarias"
        );
    }

    #[test]
    fn metrica_caracteres_usa_unidades_utf16() {
        let texto = "😀".repeat(300);
        let resultado = avaliar_qualidade_texto(Some(&texto));
        assert_eq!(resultado.metricas.caracteres, 600);
    }
}
