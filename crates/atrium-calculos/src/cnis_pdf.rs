//! Portão de qualidade de texto de CNIS (extraído de PDF). Porta pura de
//! `avaliarQualidadeTexto` de `lib/calc/cnis-pdf.mjs`; a extração textual é
//! feita por `pdf-extract` (pure Rust: lopdf, cff-parser, etc.). Antes da
//! extração, a estrutura do PDF é pré-validada com `lopdf` (contagem de
//! páginas, MediaBox herdada de cada página e limites de descompressão) e a
//! chamada ao `pdf-extract` fica dentro de `catch_unwind` para que entradas
//! malformadas retornem erro tipado em vez de derrubar o processo.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use lopdf::{Dictionary, Document, Object};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

/// Erro determinístico de CNIS PDF.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CnisPdfError(pub String);

impl CnisPdfError {
    /// Cria erro com mensagem determinística em pt-BR.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Limites da extração textual de PDF (espelham as opções do Senda).
pub const MAX_BYTES_PDF: usize = 12_000_000;
pub const MAX_PAGINAS_PDF: usize = 400;
/// Teto de bytes descompactados no total e por stream (proteção contra
/// streams `FlateDecode` que expandem muito a partir de um PDF pequeno).
pub const MAX_BYTES_PDF_DESCOMPRIMIDOS: usize = 32 * 1024 * 1024;
pub const MAX_BYTES_PDF_STREAM: usize = 16 * 1024 * 1024;

/// Opções de extração (equivalem a `options.maxBytes`/`options.maxPaginas`
/// do Senda).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpcoesExtracaoPdf {
    pub max_bytes: usize,
    pub max_paginas: usize,
}

impl Default for OpcoesExtracaoPdf {
    fn default() -> Self {
        Self {
            max_bytes: MAX_BYTES_PDF,
            max_paginas: MAX_PAGINAS_PDF,
        }
    }
}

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

/// Extrato textual de um PDF (texto da primeira página em diante, unido
/// por linhas).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtratoPdfCnis {
    /// Total de páginas lidas.
    #[serde(rename = "totalPages", alias = "total_paginas", alias = "totalPaginas")]
    pub total_paginas: usize,
    /// Texto extraído das páginas.
    pub texto: String,
}

/// Resultado da análise de um PDF CNIS (extração + portão de qualidade).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalisarPdfCnis {
    /// Total de páginas lidas.
    #[serde(rename = "totalPages", alias = "total_paginas", alias = "totalPaginas")]
    pub total_paginas: usize,
    /// Texto extraído.
    pub texto: String,
    /// Portão de qualidade aplicado ao texto extraído.
    pub qualidade: QualidadeTexto,
    /// Modo recomendado (`texto` ou `ocr`).
    #[serde(alias = "modo_recomendado")]
    pub modo_recomendado: String,
}

enum ErroDescompressao {
    Invalido,
    Excedeu,
}

fn contar_ate(mut leitor: impl Read, limite: usize) -> Result<usize, ErroDescompressao> {
    let mut total = 0usize;
    let mut buf = [0u8; 8192];
    loop {
        let lidos = leitor
            .read(&mut buf)
            .map_err(|_| ErroDescompressao::Invalido)?;
        if lidos == 0 {
            return Ok(total);
        }
        total = total.saturating_add(lidos);
        if total > limite {
            return Err(ErroDescompressao::Excedeu);
        }
    }
}

fn verificar_flate(content: &[u8], limite: usize) -> Result<usize, ErroDescompressao> {
    let zlib = flate2::read::ZlibDecoder::new(content);
    match contar_ate(zlib, limite) {
        Ok(total) => Ok(total),
        Err(ErroDescompressao::Excedeu) => Err(ErroDescompressao::Excedeu),
        Err(ErroDescompressao::Invalido) => {
            let raw = flate2::read::DeflateDecoder::new(content);
            contar_ate(raw, limite)
        }
    }
}

fn objeto_resolvido<'a>(doc: &'a Document, mut objeto: &'a Object) -> Option<&'a Object> {
    for _ in 0..32 {
        match objeto {
            Object::Reference(id) => objeto = doc.get_object(*id).ok()?,
            _ => return Some(objeto),
        }
    }
    None
}

fn media_box_herdada_valida(doc: &Document, page: &Dictionary) -> bool {
    let mut atual = page;
    for _ in 0..32 {
        if let Ok(bruto) = atual.get(b"MediaBox") {
            return match objeto_resolvido(doc, bruto) {
                Some(Object::Array(valores)) => {
                    valores.len() == 4
                        && valores.iter().all(|valor| {
                            matches!(
                                objeto_resolvido(doc, valor),
                                Some(Object::Integer(_) | Object::Real(_))
                            )
                        })
                }
                _ => false,
            };
        }
        let Some(parent_id) = atual
            .get(b"Parent")
            .ok()
            .and_then(|parent| parent.as_reference().ok())
        else {
            return false;
        };
        let Ok(parent) = doc.get_dictionary(parent_id) else {
            return false;
        };
        atual = parent;
    }
    false
}

fn validar_streams(doc: &Document) -> Result<(), CnisPdfError> {
    if doc.is_encrypted() {
        // Streams cifrados não podem ser inspecionados sem a senha; o
        // pdf-extract tenta a decifração e continua protegido por catch_unwind.
        return Ok(());
    }
    let mut total_descomprimido = 0usize;
    for objeto in doc.objects.values() {
        let Object::Stream(stream) = objeto else {
            continue;
        };
        let filtros = match stream.filters() {
            Ok(filtros) => filtros,
            Err(_) => continue,
        };
        if filtros.first().copied() != Some(b"FlateDecode".as_slice()) {
            continue;
        }
        let restante = MAX_BYTES_PDF_DESCOMPRIMIDOS.saturating_sub(total_descomprimido);
        let limite = restante.min(MAX_BYTES_PDF_STREAM);
        match verificar_flate(&stream.content, limite) {
            Ok(tamanho) => {
                total_descomprimido = total_descomprimido.saturating_add(tamanho);
                if total_descomprimido > MAX_BYTES_PDF_DESCOMPRIMIDOS {
                    return Err(CnisPdfError::new("PDF excede o limite de descompressão."));
                }
            }
            Err(ErroDescompressao::Excedeu) => {
                return Err(CnisPdfError::new("PDF excede o limite de descompressão."));
            }
            Err(ErroDescompressao::Invalido) => {
                return Err(CnisPdfError::new(
                    "Não foi possível abrir o PDF: fluxo comprimido inválido.",
                ));
            }
        }
    }
    Ok(())
}

/// Pré-valida a estrutura do PDF com lopdf: documento abre, há páginas,
/// quantidade dentro do limite, cada página tem `/MediaBox` (direta ou
/// herdada) com 4 números e os streams FlateDecode respeitam o teto de
/// descompressão. Evita que entradas malformadas derrubem o processo via
/// `panic`/OOM do pdf-extract.
fn validar_pdf_estrutura(bytes: &[u8], max_paginas: usize) -> Result<(), CnisPdfError> {
    let doc = Document::load_mem(bytes).map_err(|_| {
        CnisPdfError::new("Não foi possível abrir o PDF: conteúdo inválido.".to_string())
    })?;
    let pages = doc.get_pages();
    if pages.is_empty() {
        return Err(CnisPdfError::new("PDF sem páginas legíveis."));
    }
    if pages.len() > max_paginas {
        return Err(CnisPdfError::new(format!(
            "PDF excede o limite de {max_paginas} páginas."
        )));
    }
    for objeto_id in pages.values() {
        let page = doc.get_dictionary(*objeto_id).map_err(|_| {
            CnisPdfError::new("Não foi possível abrir o PDF: página inválida.".to_string())
        })?;
        if !media_box_herdada_valida(&doc, page) {
            return Err(CnisPdfError::new(
                "Não foi possível abrir o PDF: MediaBox inválida.".to_string(),
            ));
        }
    }
    validar_streams(&doc)
}

fn extrair_paginas_seguro(
    bytes: &[u8],
    opcoes: &OpcoesExtracaoPdf,
) -> Result<Vec<String>, CnisPdfError> {
    let validacao = catch_unwind(AssertUnwindSafe(|| {
        validar_pdf_estrutura(bytes, opcoes.max_paginas)
    }));
    match validacao {
        Ok(resultado) => resultado?,
        Err(_) => {
            return Err(CnisPdfError::new(
                "Não foi possível abrir o PDF: conteúdo inválido.",
            ))
        }
    }
    let extraido = catch_unwind(AssertUnwindSafe(|| {
        pdf_extract::extract_text_from_mem_by_pages(bytes)
    }));
    match extraido {
        Ok(Ok(paginas)) => Ok(paginas),
        Ok(Err(erro)) => Err(CnisPdfError::new(format!(
            "Não foi possível abrir o PDF: {erro}"
        ))),
        Err(_) => Err(CnisPdfError::new(
            "Não foi possível abrir o PDF: conteúdo malformado.",
        )),
    }
}

/// Decodifica o payload base64 e extrai o texto das páginas do PDF com as
/// opções padrão (12 MB / 400 páginas).
pub fn extrair_texto_pdf_base64(base64: &str) -> Result<ExtratoPdfCnis, CnisPdfError> {
    extrair_texto_pdf_base64_com_opcoes(base64, &OpcoesExtracaoPdf::default())
}

/// Decodifica o payload base64 e extrai o texto das páginas do PDF,
/// aplicando os limites informados em `opcoes` antes de decodificar/extrair.
pub fn extrair_texto_pdf_base64_com_opcoes(
    base64: &str,
    opcoes: &OpcoesExtracaoPdf,
) -> Result<ExtratoPdfCnis, CnisPdfError> {
    let codificado = base64.trim();
    if codificado.is_empty() {
        return Err(CnisPdfError::new("Arquivo PDF vazio."));
    }
    let limite_base64 = opcoes
        .max_bytes
        .saturating_add(2)
        .checked_div(3)
        .unwrap_or(0)
        .saturating_mul(4);
    if codificado.len() > limite_base64 {
        return Err(CnisPdfError::new(format!(
            "PDF acima do limite de {} bytes.",
            opcoes.max_bytes
        )));
    }
    let bytes = match STANDARD.decode(codificado) {
        Ok(bytes) => bytes,
        Err(_) => return Err(CnisPdfError::new("Base64 inválido no campo base64.")),
    };
    if bytes.is_empty() {
        return Err(CnisPdfError::new("Arquivo PDF vazio."));
    }
    if bytes.len() > opcoes.max_bytes {
        return Err(CnisPdfError::new(format!(
            "PDF acima do limite de {} bytes.",
            opcoes.max_bytes
        )));
    }
    let paginas = extrair_paginas_seguro(&bytes, opcoes)?;
    if paginas.is_empty() {
        return Err(CnisPdfError::new("PDF sem páginas legíveis."));
    }
    if paginas.len() > opcoes.max_paginas {
        return Err(CnisPdfError::new(format!(
            "PDF excede o limite de {} páginas.",
            opcoes.max_paginas
        )));
    }
    let texto = paginas.join("\n");
    Ok(ExtratoPdfCnis {
        total_paginas: paginas.len(),
        texto,
    })
}

/// Extrai o texto de um PDF a partir do base64 e alimenta o portão de
/// qualidade textual.
pub fn analisar_pdf_cnis_base64(base64: &str) -> Result<AnalisarPdfCnis, CnisPdfError> {
    analisar_pdf_cnis_base64_com_opcoes(base64, &OpcoesExtracaoPdf::default())
}

/// Igual a `analisar_pdf_cnis_base64`, com opções de limites configuráveis.
pub fn analisar_pdf_cnis_base64_com_opcoes(
    base64: &str,
    opcoes: &OpcoesExtracaoPdf,
) -> Result<AnalisarPdfCnis, CnisPdfError> {
    let extraido = extrair_texto_pdf_base64_com_opcoes(base64, opcoes)?;
    let qualidade = avaliar_qualidade_texto(Some(&extraido.texto));
    Ok(AnalisarPdfCnis {
        total_paginas: extraido.total_paginas,
        texto: extraido.texto,
        modo_recomendado: qualidade.modo_recomendado.clone(),
        qualidade,
    })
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

    #[test]
    fn stream_flate_acima_do_limite_e_rejeitado_sem_descomprimir_tudo() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;

        let bloco = vec![b'a'; 1024 * 1024];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        for _ in 0..(MAX_BYTES_PDF_STREAM / bloco.len() + 1) {
            assert!(encoder.write_all(&bloco).is_ok());
        }
        let comprimido: Vec<u8> = encoder.finish().unwrap_or_default();
        assert!(matches!(
            verificar_flate(&comprimido, MAX_BYTES_PDF_STREAM),
            Err(ErroDescompressao::Excedeu)
        ));
    }
}
