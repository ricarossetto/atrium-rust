//! Portão de qualidade de texto de CNIS (extraído de PDF). Porta pura de
//! `avaliarQualidadeTexto` de `lib/calc/cnis-pdf.mjs`; a extração textual é
//! feita por `pdf-extract` (pure Rust: lopdf, cff-parser, etc.). Antes da
//! extração, a estrutura do PDF é pré-validada com `lopdf` (contagem de
//! páginas, MediaBox herdada de cada página e limites de descompressão) e a
//! chamada ao `pdf-extract` fica dentro de `catch_unwind` para que entradas
//! malformadas retornem erro tipado em vez de derrubar o processo.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use lopdf::{Dictionary, Document, Object, ObjectId};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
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
pub const MAX_REFS_CONTENTS_POR_PAGINA: usize = 256;
pub const MAX_REFS_CONTENTS_PDF: usize = 8_192;
/// Teto de bytes descompactados no total e por stream (proteção contra
/// streams `FlateDecode` que expandem muito a partir de um PDF pequeno).
pub const MAX_BYTES_PDF_DESCOMPRIMIDOS: usize = 32 * 1024 * 1024;
pub const MAX_BYTES_PDF_STREAM: usize = 16 * 1024 * 1024;
/// Teto específico de conteúdo efetivo de um `ObjStm` e de tokens no seu
/// índice (limita a quantidade de objetos que o `lopdf` materializa; a
/// contagem usa os mesmos `split_whitespace` UTF-8 do consumidor).
pub const MAX_BYTES_PDF_OBJSTM: usize = 1024 * 1024;
pub const MAX_TOKENS_OBJSTM_STREAM: usize = 4_000;
pub const MAX_TOKENS_OBJSTM_TOTAL: usize = 8_000;
/// Teto da linha Materializada por predictors PNG (`DecodeParms`).
pub const MAX_PREDICTOR_ROW_PDF: usize = 4 * 1024 * 1024;
/// Teto de bytes brutos de streams no conjunto do PDF (evita sobreposição
/// abusiva de objetos que o parse copia para a memória).
pub const MAX_BYTES_PDF_RAW_STREAMS: usize = 32 * 1024 * 1024;
pub const MAX_STREAMS_PDF: usize = 8_192;
/// Teto do conteúdo efetivo de um stream de xref (`/Type /XRef`).
pub const MAX_BYTES_PDF_XREF: usize = 1024 * 1024;
/// Tetos do pré-scan linear: tokens `obj`, objetos reconhecidos e entradas
/// de xref (stream e tabela clássica), seções e encadeamento `/Prev`.
pub const MAX_TOKENS_OBJ_PDF: usize = 100_000;
pub const MAX_OBJETOS_PDF: usize = 50_000;
pub const MAX_XREF_ENTRIES: usize = 16_000;
pub const MAX_XREF_SECTIONS: usize = 256;
const MAX_BYTES_DICIONARIO_PDF: usize = 64 * 1024;
const MAX_XREF_CADEIA_PDF: usize = 16;
const MAX_LENGTH_INDIRETO_DEPTH: usize = 8;
const MAX_PASS1_TRABALHO_FATOR: usize = 4;
const MAX_LINHA_XREF_PDF: usize = 512;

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

#[derive(Default)]
struct OrcamentoPdf {
    descomprimidos: usize,
    raw_streams: usize,
    tokens_objstm: usize,
}

impl OrcamentoPdf {
    fn restante(&self) -> usize {
        MAX_BYTES_PDF_DESCOMPRIMIDOS.saturating_sub(self.descomprimidos)
    }

    fn cobrar(&mut self, bytes: usize) -> Result<(), CnisPdfError> {
        self.descomprimidos = self.descomprimidos.saturating_add(bytes);
        if self.descomprimidos > MAX_BYTES_PDF_DESCOMPRIMIDOS {
            Err(CnisPdfError::new("PDF excede o limite de descompressão."))
        } else {
            Ok(())
        }
    }

    fn cobrar_raw(&mut self, bytes: usize) -> Result<(), CnisPdfError> {
        self.raw_streams = self.raw_streams.saturating_add(bytes);
        if self.raw_streams > MAX_BYTES_PDF_RAW_STREAMS {
            Err(CnisPdfError::new(
                "PDF excede o limite de bytes brutos de streams.",
            ))
        } else {
            Ok(())
        }
    }

    fn cobrar_tokens_objstm(&mut self, tokens: usize) -> Result<(), CnisPdfError> {
        self.tokens_objstm = self.tokens_objstm.saturating_add(tokens);
        if self.tokens_objstm > MAX_TOKENS_OBJSTM_TOTAL {
            Err(CnisPdfError::new(
                "PDF excede o limite de objetos em ObjStm.",
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FiltroPdf {
    Flate,
    Ascii85,
    Lzw,
    Outro,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FiltrosPdf {
    Nomes(Vec<Vec<u8>>),
    Complexo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValorNumerico {
    Inteiro(i64),
    Referencia(u64, u64),
    Outro,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TamanhoPdf {
    Inteiro(i64),
    Referencia(u64, u64),
    Outro,
}

#[derive(Default, Clone, Copy)]
struct PredictorPdf {
    predictor: Option<i64>,
    columns: Option<i64>,
    colors: Option<i64>,
    bits: Option<i64>,
}

#[derive(Default, Clone)]
struct InfoDictStream {
    filtros: Option<FiltrosPdf>,
    length: Option<TamanhoPdf>,
    predictor: Option<PredictorPdf>,
    first: Option<i64>,
    eh_objstm: bool,
    eh_xref: bool,
    w: Option<Vec<i64>>,
    w_presente: bool,
    index: Option<Vec<i64>>,
    index_presente: bool,
    size: Option<i64>,
    size_presente: bool,
    tem_encrypt: bool,
    prev: Option<i64>,
    prev_presente: bool,
    xrefstm: Option<i64>,
    xrefstm_presente: bool,
}

impl InfoDictStream {
    fn suspeito_xref(&self) -> bool {
        self.eh_xref || self.w_presente || self.index_presente
    }
}

fn tentar_decodificador(
    mut leitor: impl Read,
    limite: usize,
) -> (Vec<u8>, Result<(), ErroDescompressao>) {
    let mut saida = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match leitor.read(&mut buf) {
            Ok(0) => return (saida, Ok(())),
            Ok(lidos) => {
                if saida.len().saturating_add(lidos) > limite {
                    return (saida, Err(ErroDescompressao::Excedeu));
                }
                saida.extend_from_slice(&buf[..lidos]);
            }
            Err(_) => return (saida, Err(ErroDescompressao::Invalido)),
        }
    }
}

fn decode_flate_limitado(input: &[u8], limite: usize) -> Result<Vec<u8>, ErroDescompressao> {
    let (saida, resultado) = tentar_decodificador(flate2::read::ZlibDecoder::new(input), limite);
    match resultado {
        Ok(()) => Ok(saida),
        Err(ErroDescompressao::Excedeu) => Err(ErroDescompressao::Excedeu),
        Err(ErroDescompressao::Invalido) => {
            if !saida.is_empty() || input.len() <= 2 {
                return Ok(saida);
            }
            let (saida_raw, resultado_raw) =
                tentar_decodificador(flate2::read::DeflateDecoder::new(&input[2..]), limite);
            match resultado_raw {
                Ok(()) | Err(ErroDescompressao::Invalido) => Ok(saida_raw),
                Err(ErroDescompressao::Excedeu) => Err(ErroDescompressao::Excedeu),
            }
        }
    }
}

fn decode_ascii85_limitado(input: &[u8], limite: usize) -> Result<Vec<u8>, ErroDescompressao> {
    let dados = if input.len() >= 2 && &input[input.len() - 2..] == b"~>" {
        &input[..input.len() - 2]
    } else {
        input
    };
    let mut saida = Vec::new();
    let mut buffer: u32 = 0;
    let mut count: u32 = 0;
    for &ch in dados {
        if ch == b'z' {
            if count != 0 {
                return Err(ErroDescompressao::Invalido);
            }
            if saida.len().saturating_add(4) > limite {
                return Err(ErroDescompressao::Excedeu);
            }
            saida.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        if ch.is_ascii_whitespace() {
            continue;
        }
        if !(b'!'..=b'u').contains(&ch) {
            break;
        }
        buffer = buffer.checked_mul(85).ok_or(ErroDescompressao::Invalido)?;
        buffer = buffer
            .checked_add(u32::from(ch - b'!'))
            .ok_or(ErroDescompressao::Invalido)?;
        count += 1;
        if count == 5 {
            let bytes = buffer.to_be_bytes();
            if saida.len().saturating_add(4) > limite {
                return Err(ErroDescompressao::Excedeu);
            }
            saida.extend_from_slice(&bytes);
            buffer = 0;
            count = 0;
        }
    }
    if count > 0 {
        for _ in count..5 {
            buffer = buffer.checked_mul(85).ok_or(ErroDescompressao::Invalido)?;
            buffer = buffer.checked_add(84).ok_or(ErroDescompressao::Invalido)?;
        }
        let bytes = buffer.to_be_bytes();
        let quantidade = (count - 1) as usize;
        if saida.len().saturating_add(quantidade) > limite {
            return Err(ErroDescompressao::Excedeu);
        }
        saida.extend_from_slice(&bytes[..quantidade]);
    }
    Ok(saida)
}

fn filtros_de_nomes(nomes: &[Vec<u8>]) -> Vec<FiltroPdf> {
    nomes
        .iter()
        .map(|nome| match nome.as_slice() {
            b"FlateDecode" => FiltroPdf::Flate,
            b"ASCII85Decode" => FiltroPdf::Ascii85,
            b"LZWDecode" => FiltroPdf::Lzw,
            _ => FiltroPdf::Outro,
        })
        .collect()
}

fn executar_pipeline<'a>(
    filtros: &[FiltroPdf],
    content: &'a [u8],
    orcamento: &mut OrcamentoPdf,
    limite_max: usize,
) -> Result<Option<Cow<'a, [u8]>>, CnisPdfError> {
    if filtros.is_empty() {
        return Ok(Some(Cow::Owned(Vec::new())));
    }
    let mut atual: Cow<'a, [u8]> = Cow::Borrowed(content);
    for filtro in filtros {
        let limite = orcamento.restante().min(limite_max);
        match filtro {
            FiltroPdf::Flate => {
                let saida = decode_flate_limitado(&atual, limite)
                    .map_err(|_| CnisPdfError::new("PDF excede o limite de descompressão."))?;
                orcamento.cobrar(saida.len())?;
                atual = Cow::Owned(saida);
            }
            FiltroPdf::Ascii85 => match decode_ascii85_limitado(&atual, limite) {
                Ok(saida) => {
                    orcamento.cobrar(saida.len())?;
                    atual = Cow::Owned(saida);
                }
                Err(ErroDescompressao::Invalido) => return Ok(None),
                Err(ErroDescompressao::Excedeu) => {
                    return Err(CnisPdfError::new("PDF excede o limite de descompressão."))
                }
            },
            FiltroPdf::Lzw => {
                return Err(CnisPdfError::new("PDF usa filtro LZWDecode não suportado."))
            }
            FiltroPdf::Outro => return Ok(None),
        }
    }
    Ok(Some(atual))
}

const ERRO_PREDICTOR_INVALIDO: &str = "PDF com DecodeParms/predictor inválido.";

fn erro_predictor_invalido() -> CnisPdfError {
    CnisPdfError::new(ERRO_PREDICTOR_INVALIDO)
}

fn predizer_paeth(esquerda: u8, acima: u8, diagonal: u8) -> u8 {
    let esquerda_i = i16::from(esquerda);
    let acima_i = i16::from(acima);
    let diagonal_i = i16::from(diagonal);
    let estimativa = esquerda_i + acima_i - diagonal_i;
    let dist_esquerda = (estimativa - esquerda_i).abs();
    let dist_acima = (estimativa - acima_i).abs();
    let dist_diagonal = (estimativa - diagonal_i).abs();
    if dist_esquerda <= dist_acima && dist_esquerda <= dist_diagonal {
        esquerda
    } else if dist_acima <= dist_diagonal {
        acima
    } else {
        diagonal
    }
}

fn decodificar_linha_png(
    filtro: u8,
    bytes_por_pixel: usize,
    anterior: &[u8],
    atual: &mut [u8],
) -> Result<(), CnisPdfError> {
    let len = atual.len();
    let bpp = bytes_por_pixel.min(len);
    match filtro {
        0 => {}
        1 => {
            for i in bpp..len {
                atual[i] = atual[i].wrapping_add(atual[i - bpp]);
            }
        }
        2 => {
            for i in 0..len {
                atual[i] = atual[i].wrapping_add(anterior[i]);
            }
        }
        3 => {
            for i in 0..bpp {
                atual[i] = atual[i].wrapping_add(anterior[i] / 2);
            }
            for i in bpp..len {
                atual[i] = atual[i]
                    .wrapping_add((i16::from(atual[i - bpp]) + i16::from(anterior[i]) / 2) as u8);
            }
        }
        4 => {
            for i in 0..bpp {
                atual[i] = atual[i].wrapping_add(predizer_paeth(0, anterior[i], 0));
            }
            for i in bpp..len {
                atual[i] = atual[i].wrapping_add(predizer_paeth(
                    atual[i - bpp],
                    anterior[i],
                    anterior[i - bpp],
                ));
            }
        }
        _ => return Err(erro_predictor_invalido()),
    }
    Ok(())
}

fn aplicar_predictor_png(
    dados: Vec<u8>,
    params: &PredictorPdf,
    limite: usize,
) -> Result<Vec<u8>, CnisPdfError> {
    validar_predictor(params)?;
    let predictor = params.predictor.unwrap_or(1);
    if !(10..=15).contains(&predictor) {
        return Ok(dados);
    }
    let columns_i = params.columns.unwrap_or(1).max(1);
    let colors_i = params.colors.unwrap_or(1).max(1);
    let bits_i = params.bits.unwrap_or(8).max(8);
    let columns = usize::try_from(columns_i).map_err(|_| erro_predictor_invalido())?;
    let colors = usize::try_from(colors_i).map_err(|_| erro_predictor_invalido())?;
    let bits = usize::try_from(bits_i).map_err(|_| erro_predictor_invalido())?;
    let bytes_por_pixel = colors
        .checked_mul(bits)
        .ok_or_else(erro_predictor_invalido)?
        / 8;
    if bytes_por_pixel == 0 {
        return Err(erro_predictor_invalido());
    }
    let bytes_por_linha = bytes_por_pixel
        .checked_mul(columns)
        .ok_or_else(erro_predictor_invalido)?;
    if bytes_por_linha == 0 || bytes_por_linha > MAX_PREDICTOR_ROW_PDF {
        return Err(CnisPdfError::new(
            "PDF excede o limite de DecodeParms/predictor.",
        ));
    }
    let mut anterior = vec![0u8; bytes_por_linha];
    let mut atual = vec![0u8; bytes_por_linha];
    let mut saida = Vec::new();
    let mut pos = 0usize;
    while pos < dados.len() {
        let filtro = dados[pos];
        pos += 1;
        let fim = pos
            .checked_add(bytes_por_linha)
            .ok_or_else(erro_predictor_invalido)?;
        if fim > dados.len() {
            return Err(erro_predictor_invalido());
        }
        atual.copy_from_slice(&dados[pos..fim]);
        pos = fim;
        decodificar_linha_png(
            filtro,
            bytes_por_pixel.min(bytes_por_linha),
            &anterior,
            &mut atual,
        )?;
        if saida.len().saturating_add(bytes_por_linha) > limite {
            return Err(CnisPdfError::new(
                "PDF excede o limite de DecodeParms/predictor.",
            ));
        }
        saida.extend_from_slice(&atual);
        std::mem::swap(&mut anterior, &mut atual);
    }
    Ok(saida)
}

fn executar_pipeline_com_predictor(
    filtros: &[FiltroPdf],
    content: &[u8],
    predictor: Option<&PredictorPdf>,
    orcamento: &mut OrcamentoPdf,
    limite_max: usize,
) -> Result<Option<Vec<u8>>, CnisPdfError> {
    if filtros.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let mut atual = content.to_vec();
    for filtro in filtros {
        let limite = orcamento.restante().min(limite_max);
        match filtro {
            FiltroPdf::Flate => {
                let mut saida = decode_flate_limitado(&atual, limite)
                    .map_err(|_| CnisPdfError::new("PDF excede o limite de descompressão."))?;
                orcamento.cobrar(saida.len())?;
                if let Some(params) = predictor {
                    saida = aplicar_predictor_png(saida, params, limite_max)?;
                }
                atual = saida;
            }
            FiltroPdf::Ascii85 => match decode_ascii85_limitado(&atual, limite) {
                Ok(saida) => {
                    orcamento.cobrar(saida.len())?;
                    atual = saida;
                }
                Err(ErroDescompressao::Invalido) => return Ok(None),
                Err(ErroDescompressao::Excedeu) => {
                    return Err(CnisPdfError::new("PDF excede o limite de descompressão."))
                }
            },
            FiltroPdf::Lzw => {
                return Err(CnisPdfError::new("PDF usa filtro LZWDecode não suportado."))
            }
            FiltroPdf::Outro => return Ok(None),
        }
    }
    Ok(Some(atual))
}

fn validar_predictor(params: &PredictorPdf) -> Result<(), CnisPdfError> {
    let predictor = params.predictor.unwrap_or(1);
    if !(10..=15).contains(&predictor) {
        return Ok(());
    }
    let columns = params.columns.unwrap_or(1).max(1) as u128;
    let colors = params.colors.unwrap_or(1).max(1) as u128;
    let bits_spec = params.bits.unwrap_or(8).max(1) as u128;
    let bits_lopdf = params.bits.unwrap_or(8).max(8) as u128;
    let bits_spec_total = colors
        .checked_mul(bits_spec)
        .ok_or_else(erro_predictor_invalido)?
        .checked_mul(columns)
        .ok_or_else(erro_predictor_invalido)?;
    let bytes_spec = bits_spec_total.div_ceil(8);
    let bytes_por_pixel_lopdf = colors
        .checked_mul(bits_lopdf)
        .ok_or_else(erro_predictor_invalido)?
        / 8;
    let bytes_lopdf = bytes_por_pixel_lopdf
        .checked_mul(columns)
        .ok_or_else(erro_predictor_invalido)?;
    let bytes_por_linha = bytes_spec.max(bytes_lopdf);
    if bytes_por_linha == 0 || bytes_por_linha > MAX_PREDICTOR_ROW_PDF as u128 {
        return Err(CnisPdfError::new(
            "PDF excede o limite de DecodeParms/predictor.",
        ));
    }
    Ok(())
}

fn contar_tokens_objstm(index_block: &[u8]) -> Result<usize, CnisPdfError> {
    let texto = std::str::from_utf8(index_block)
        .map_err(|_| CnisPdfError::new("PDF com índice de ObjStm inválido."))?;
    if !texto.is_ascii() {
        return Err(CnisPdfError::new(
            "PDF com índice de ObjStm com separador não-PDF.",
        ));
    }
    if index_block.contains(&0x0B) {
        return Err(CnisPdfError::new(
            "PDF com índice de ObjStm com separador não-PDF.",
        ));
    }
    let mut total = 0usize;
    for token in texto.split_whitespace() {
        total = total.saturating_add(1);
        if total > MAX_TOKENS_OBJSTM_STREAM {
            return Err(CnisPdfError::new(
                "PDF excede o limite de objetos em ObjStm.",
            ));
        }
        if token.parse::<u32>().is_err() {
            return Err(CnisPdfError::new("PDF com índice de ObjStm inválido."));
        }
    }
    if !total.is_multiple_of(2) {
        return Err(CnisPdfError::new("PDF com índice de ObjStm inválido."));
    }
    Ok(total)
}

fn validar_indice_objstm(
    content: &[u8],
    first: Option<i64>,
    orcamento: &mut OrcamentoPdf,
) -> Result<ParesObjStm, CnisPdfError> {
    if content.len() > MAX_BYTES_PDF_OBJSTM {
        return Err(CnisPdfError::new("PDF excede o limite de ObjStm."));
    }
    let Some(first) = first else {
        return Err(CnisPdfError::new("PDF com ObjStm sem /First válido."));
    };
    if first < 0 {
        return Err(CnisPdfError::new("PDF com ObjStm com /First inválido."));
    }
    let primeira = usize::try_from(first)
        .map_err(|_| CnisPdfError::new("PDF com ObjStm com /First inválido."))?;
    if primeira > content.len() {
        return Err(CnisPdfError::new("PDF com ObjStm com /First inválido."));
    }
    let tokens = contar_tokens_objstm(&content[..primeira])?;
    orcamento.cobrar_tokens_objstm(tokens)?;
    let texto = std::str::from_utf8(&content[..primeira])
        .map_err(|_| CnisPdfError::new("PDF com índice de ObjStm inválido."))?;
    let tokens_vetor: Vec<&str> = texto.split_whitespace().collect();
    let mut pares = Vec::with_capacity(tokens / 2);
    let mut ids_vistos: HashSet<u32> = HashSet::new();
    let mut offsets_vistos: HashSet<usize> = HashSet::new();
    for par in tokens_vetor.as_chunks::<2>().0 {
        let id = par[0]
            .parse::<u32>()
            .map_err(|_| CnisPdfError::new("PDF com índice de ObjStm inválido."))?;
        let desloc = par[1]
            .parse::<usize>()
            .map_err(|_| CnisPdfError::new("PDF com índice de ObjStm inválido."))?;
        if !ids_vistos.insert(id) {
            return Err(CnisPdfError::new(
                "PDF com índice de ObjStm com id duplicado.",
            ));
        }
        let inicio = primeira
            .checked_add(desloc)
            .ok_or_else(|| CnisPdfError::new("PDF com índice de ObjStm inválido."))?;
        if inicio >= content.len() {
            return Err(CnisPdfError::new(
                "PDF com índice de ObjStm com offset inválido.",
            ));
        }
        if !offsets_vistos.insert(desloc) {
            return Err(CnisPdfError::new(
                "PDF com índice de ObjStm com offset duplicado.",
            ));
        }
        pares.push((id, desloc));
    }
    Ok(pares)
}

fn validar_objstm_bruto_fallback(
    content: &[u8],
    first: Option<i64>,
    orcamento: &mut OrcamentoPdf,
) -> Result<(usize, ParesObjStm), CnisPdfError> {
    let Some(first_i64) = first else {
        return Ok((0, Vec::new()));
    };
    let Ok(primeira) = usize::try_from(first_i64) else {
        return Ok((0, Vec::new()));
    };
    if primeira > content.len() {
        return Ok((0, Vec::new()));
    }
    let Some(index_block) = content.get(..primeira) else {
        return Ok((0, Vec::new()));
    };
    if std::str::from_utf8(index_block).is_err() {
        return Ok((0, Vec::new()));
    }
    let pares = validar_indice_objstm(content, Some(first_i64), orcamento)?;
    Ok((primeira, pares))
}

fn validar_objstm_efetivo(
    content: &[u8],
    first: Option<i64>,
    orcamento: &mut OrcamentoPdf,
) -> Result<(), CnisPdfError> {
    let _ = validar_indice_objstm(content, first, orcamento)?;
    Ok(())
}

fn is_pdf_whitespace(byte: u8) -> bool {
    matches!(byte, b'\0' | b'\t' | b'\n' | b'\r' | b'\x0C' | b' ')
}

fn is_pdf_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn is_pdf_regular(byte: u8) -> bool {
    !is_pdf_whitespace(byte) && !is_pdf_delimiter(byte)
}

#[derive(Clone, Copy)]
struct CursorPdf<'a> {
    bytes: &'a [u8],
    pos: usize,
    limite: usize,
}

impl<'a> CursorPdf<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self {
            bytes,
            pos,
            limite: bytes.len(),
        }
    }

    fn limitado(bytes: &'a [u8], pos: usize, limite: usize) -> Self {
        Self {
            bytes,
            pos,
            limite: limite.min(bytes.len()),
        }
    }

    fn rest(&self) -> &'a [u8] {
        if self.pos >= self.limite {
            &[]
        } else {
            &self.bytes[self.pos..self.limite]
        }
    }

    fn peek(&self) -> Option<u8> {
        if self.pos < self.limite {
            self.bytes.get(self.pos).copied()
        } else {
            None
        }
    }

    fn byte_seguinte_delimitado(&self) -> bool {
        self.pos.saturating_add(1) >= self.limite
            || !is_pdf_regular(self.bytes[self.pos.saturating_add(1)])
    }

    fn limite_atingido_antes_do_fim(&self) -> bool {
        self.limite < self.bytes.len() && self.pos >= self.limite
    }

    fn decisao_truncada_pelo_limite(&self) -> bool {
        if self.limite >= self.bytes.len() || self.pos >= self.limite {
            return false;
        }
        let resto = &self.bytes[self.pos..self.limite];
        if resto == b"<" {
            return self.bytes.get(self.limite) == Some(&b'<');
        }
        if resto.is_empty() || !resto.iter().all(|byte| is_pdf_regular(*byte)) {
            return false;
        }
        self.bytes
            .get(self.limite)
            .map(|byte| is_pdf_regular(*byte))
            .unwrap_or(false)
    }

    fn skip_ws_comments(&mut self) {
        loop {
            while let Some(byte) = self.peek() {
                if is_pdf_whitespace(byte) {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.peek() != Some(b'%') {
                return;
            }
            self.pos += 1;
            while let Some(byte) = self.peek() {
                if byte == b'\r' || byte == b'\n' {
                    break;
                }
                self.pos += 1;
            }
        }
    }

    fn token_regular(&mut self) -> Option<(usize, usize)> {
        let inicio = self.pos;
        while let Some(byte) = self.peek() {
            if is_pdf_regular(byte) {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == inicio {
            None
        } else {
            Some((inicio, self.pos))
        }
    }

    fn ler_nome(&mut self) -> Result<Vec<u8>, ()> {
        if self.peek() != Some(b'/') {
            return Err(());
        }
        self.pos += 1;
        let mut nome = Vec::new();
        while let Some(byte) = self.peek() {
            if byte == b'#' {
                if self.pos.saturating_add(2) >= self.limite {
                    break;
                }
                let h1 = hex_decimal(self.bytes[self.pos + 1]);
                let h2 = hex_decimal(self.bytes[self.pos + 2]);
                if let (Some(h1), Some(h2)) = (h1, h2) {
                    nome.push((h1 << 4) | h2);
                    self.pos += 3;
                    continue;
                }
                break;
            }
            if is_pdf_regular(byte) {
                nome.push(byte);
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(nome)
    }

    fn pular_hex(&mut self) -> Result<(), ()> {
        if self.peek() != Some(b'<') {
            return Err(());
        }
        self.pos += 1;
        while let Some(byte) = self.peek() {
            self.pos += 1;
            if byte == b'>' {
                return Ok(());
            }
        }
        Err(())
    }

    fn pular_literal(&mut self) -> Result<(), ()> {
        if self.peek() != Some(b'(') {
            return Err(());
        }
        self.pos += 1;
        let mut profundidade = 1usize;
        while let Some(byte) = self.peek() {
            self.pos += 1;
            match byte {
                b'\\' => {
                    if self.pos < self.limite {
                        self.pos += 1;
                    }
                }
                b'(' => profundidade = profundidade.saturating_add(1),
                b')' => {
                    profundidade = profundidade.saturating_sub(1);
                    if profundidade == 0 {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        Err(())
    }

    fn pular_token(&mut self) -> Result<(), ()> {
        let Some((inicio, fim)) = self.token_regular() else {
            return Err(());
        };
        let texto = std::str::from_utf8(&self.bytes[inicio..fim]).map_err(|_| ())?;
        if texto.parse::<i64>().is_ok() {
            let depois = self.pos;
            let mut eh_referencia = false;
            self.skip_ws_comments();
            if let Some((i2, f2)) = self.token_regular() {
                if std::str::from_utf8(&self.bytes[i2..f2])
                    .map_err(|_| ())?
                    .parse::<u64>()
                    .is_ok()
                {
                    self.skip_ws_comments();
                    if self.peek() == Some(b'R') && self.byte_seguinte_delimitado() {
                        self.pos += 1;
                        eh_referencia = true;
                    }
                }
            }
            if !eh_referencia {
                self.pos = depois;
            }
        }
        Ok(())
    }

    fn pular_valor(&mut self, profundidade: usize) -> Result<(), ()> {
        if profundidade == 0 {
            return Err(());
        }
        self.skip_ws_comments();
        match self.peek().ok_or(())? {
            b'<' => {
                if self.bytes.get(self.pos + 1) == Some(&b'<') {
                    self.pos += 2;
                    loop {
                        self.skip_ws_comments();
                        if self.rest().starts_with(b">>") {
                            self.pos += 2;
                            return Ok(());
                        }
                        if self.peek() != Some(b'/') {
                            return Err(());
                        }
                        let _ = self.ler_nome()?;
                        self.pular_valor(profundidade - 1)?;
                    }
                } else {
                    self.pular_hex()
                }
            }
            b'[' => {
                self.pos += 1;
                loop {
                    self.skip_ws_comments();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(());
                    }
                    if self.peek().is_none() {
                        return Err(());
                    }
                    self.pular_valor(profundidade - 1)?;
                }
            }
            b'(' => self.pular_literal(),
            b'/' => {
                let _ = self.ler_nome()?;
                Ok(())
            }
            b')' | b'>' | b']' | b'}' | b'{' => Err(()),
            _ => self.pular_token(),
        }
    }

    fn ler_valor_numerico(&mut self) -> Result<ValorNumerico, ()> {
        self.skip_ws_comments();
        let Some(byte) = self.peek() else {
            return Err(());
        };
        if byte.is_ascii_digit() || byte == b'+' || byte == b'-' || byte == b'.' {
            let Some((inicio, fim)) = self.token_regular() else {
                return Err(());
            };
            let texto = std::str::from_utf8(&self.bytes[inicio..fim]).map_err(|_| ())?;
            if texto.contains('.') {
                return Ok(ValorNumerico::Outro);
            }
            let Ok(primeiro) = texto.parse::<i64>() else {
                return Ok(ValorNumerico::Outro);
            };
            if primeiro >= 0 {
                let depois = self.pos;
                self.skip_ws_comments();
                let mut referencia = None;
                if let Some((i2, f2)) = self.token_regular() {
                    if let Ok(segundo) = std::str::from_utf8(&self.bytes[i2..f2])
                        .map_err(|_| ())?
                        .parse::<u64>()
                    {
                        self.skip_ws_comments();
                        if self.peek() == Some(b'R') && self.byte_seguinte_delimitado() {
                            self.pos += 1;
                            referencia = Some((primeiro as u64, segundo));
                        }
                    }
                }
                if let Some((numero, geracao)) = referencia {
                    return Ok(ValorNumerico::Referencia(numero, geracao));
                }
                self.pos = depois;
            }
            return Ok(ValorNumerico::Inteiro(primeiro));
        }
        self.pular_valor(64)?;
        Ok(ValorNumerico::Outro)
    }

    fn ler_inteiro_simples(&mut self) -> Result<Option<i64>, ()> {
        match self.ler_valor_numerico()? {
            ValorNumerico::Inteiro(valor) => Ok(Some(valor)),
            ValorNumerico::Referencia(_, _) | ValorNumerico::Outro => Ok(None),
        }
    }

    fn parse_filtros(&mut self) -> Result<FiltrosPdf, ()> {
        self.skip_ws_comments();
        match self.peek().ok_or(())? {
            b'/' => {
                let nome = self.ler_nome()?;
                Ok(FiltrosPdf::Nomes(vec![nome]))
            }
            b'[' => {
                self.pos += 1;
                let mut nomes = Vec::new();
                let mut complexo = false;
                loop {
                    self.skip_ws_comments();
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(if complexo {
                                FiltrosPdf::Complexo
                            } else {
                                FiltrosPdf::Nomes(nomes)
                            });
                        }
                        Some(b'/') if !complexo => {
                            if nomes.len() >= 64 {
                                return Err(());
                            }
                            nomes.push(self.ler_nome()?);
                        }
                        Some(_) => {
                            complexo = true;
                            self.pular_valor(64)?;
                        }
                        None => return Err(()),
                    }
                }
            }
            _ => {
                self.pular_valor(64)?;
                Ok(FiltrosPdf::Complexo)
            }
        }
    }

    fn parse_length(&mut self) -> Result<TamanhoPdf, ()> {
        match self.ler_valor_numerico()? {
            ValorNumerico::Inteiro(valor) => Ok(TamanhoPdf::Inteiro(valor)),
            ValorNumerico::Referencia(numero, geracao) => {
                Ok(TamanhoPdf::Referencia(numero, geracao))
            }
            ValorNumerico::Outro => Ok(TamanhoPdf::Outro),
        }
    }

    fn parse_type_pdf(&mut self) -> Result<Option<Vec<u8>>, ()> {
        self.skip_ws_comments();
        if self.peek() == Some(b'/') {
            Ok(Some(self.ler_nome()?))
        } else {
            self.pular_valor(64)?;
            Ok(None)
        }
    }

    fn parse_array_inteiros(&mut self, max_itens: usize) -> Result<Option<Vec<i64>>, ()> {
        self.skip_ws_comments();
        if self.peek() != Some(b'[') {
            self.pular_valor(64)?;
            return Ok(None);
        }
        self.pos += 1;
        let mut valores = Vec::new();
        let mut valido = true;
        loop {
            self.skip_ws_comments();
            match self.peek() {
                Some(b']') => {
                    self.pos += 1;
                    return Ok(if valido { Some(valores) } else { None });
                }
                None => return Err(()),
                Some(_) => match self.ler_valor_numerico()? {
                    ValorNumerico::Inteiro(valor) => {
                        if valores.len() < max_itens {
                            valores.push(valor);
                        } else {
                            valido = false;
                        }
                    }
                    ValorNumerico::Referencia(_, _) | ValorNumerico::Outro => valido = false,
                },
            }
        }
    }

    // `DecodeParms` como array ou referência indireta é ignorado tanto aqui
    // quanto pelo `lopdf`/`pdf-extract` (sem bypass de memória): não há
    // validação de predictor nesses formatos e o texto pode divergir.
    fn parse_decode_parms(&mut self) -> Result<Option<PredictorPdf>, ()> {
        self.skip_ws_comments();
        if !self.rest().starts_with(b"<<") {
            self.pular_valor(64)?;
            return Ok(None);
        }
        self.pos += 2;
        let mut params = PredictorPdf::default();
        loop {
            self.skip_ws_comments();
            if self.rest().starts_with(b">>") {
                self.pos += 2;
                return Ok(Some(params));
            }
            if self.peek() != Some(b'/') {
                return Err(());
            }
            let chave = self.ler_nome()?;
            self.skip_ws_comments();
            match chave.as_slice() {
                b"Predictor" => params.predictor = self.ler_inteiro_simples()?,
                b"Columns" => params.columns = self.ler_inteiro_simples()?,
                b"Colors" => params.colors = self.ler_inteiro_simples()?,
                b"BitsPerComponent" => params.bits = self.ler_inteiro_simples()?,
                _ => self.pular_valor(64)?,
            }
        }
    }

    fn parse_stream_dict(&mut self) -> Result<InfoDictStream, ()> {
        if !self.rest().starts_with(b"<<") {
            return Err(());
        }
        self.pos += 2;
        let mut info = InfoDictStream::default();
        loop {
            self.skip_ws_comments();
            if self.rest().starts_with(b">>") {
                self.pos += 2;
                return Ok(info);
            }
            if self.peek() != Some(b'/') {
                return Err(());
            }
            let chave = self.ler_nome()?;
            self.skip_ws_comments();
            match chave.as_slice() {
                b"Filter" => info.filtros = Some(self.parse_filtros()?),
                b"Length" => info.length = Some(self.parse_length()?),
                b"DecodeParms" => info.predictor = self.parse_decode_parms()?,
                b"First" => info.first = self.ler_inteiro_simples()?,
                b"Type" => {
                    let tipo = self.parse_type_pdf()?;
                    info.eh_objstm = tipo.as_deref() == Some(b"ObjStm");
                    info.eh_xref = tipo.as_deref() == Some(b"XRef");
                }
                b"W" => {
                    info.w_presente = true;
                    info.w = self.parse_array_inteiros(16)?;
                }
                b"Size" => {
                    info.size_presente = true;
                    info.size = self.ler_inteiro_simples()?;
                }
                b"Index" => {
                    info.index_presente = true;
                    info.index = self.parse_array_inteiros(MAX_XREF_SECTIONS * 2)?;
                }
                b"Encrypt" => {
                    info.tem_encrypt = true;
                    self.pular_valor(64)?;
                }
                b"Prev" => {
                    info.prev_presente = true;
                    info.prev = self.ler_inteiro_simples()?;
                }
                b"XRefStm" => {
                    info.xrefstm_presente = true;
                    info.xrefstm = self.ler_inteiro_simples()?;
                }
                _ => self.pular_valor(64)?,
            }
        }
    }
}

fn hex_decimal(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn token_especial(rest: &[u8], palavra: &[u8]) -> bool {
    rest.starts_with(palavra)
        && (rest.len() == palavra.len() || !is_pdf_regular(rest[palavra.len()]))
}

fn pular_string_literal_bytes(bytes: &[u8], inicio: usize) -> usize {
    let mut indice = inicio + 1;
    let mut profundidade = 1usize;
    while indice < bytes.len() {
        match bytes[indice] {
            b'\\' => {
                indice = indice.saturating_add(2);
                if indice > bytes.len() {
                    return bytes.len();
                }
            }
            b'(' => {
                profundidade = profundidade.saturating_add(1);
                indice += 1;
            }
            b')' => {
                profundidade = profundidade.saturating_sub(1);
                indice += 1;
                if profundidade == 0 {
                    return indice;
                }
            }
            _ => indice += 1,
        }
    }
    bytes.len()
}

/// Varre os bytes uma única vez em O(n), reconhecendo cabeçalhos
/// `num gen obj` (inclusive `num genobj`) sem retroceder sobre comentários.
fn varrer_tokens_objetos_pdf<F>(bytes: &[u8], mut ao_objeto: F) -> Result<(), CnisPdfError>
where
    F: FnMut(u64, u64, usize, usize) -> Result<Option<usize>, CnisPdfError>,
{
    let mut indice = 0usize;
    let mut ultimo_numero: Option<u64> = None;
    let mut penultimo_numero: Option<u64> = None;
    let mut ultimo_pos: Option<usize> = None;
    let mut penultimo_pos: Option<usize> = None;
    let mut tokens_obj = 0usize;
    let mut total_objetos = 0usize;
    while indice < bytes.len() {
        let byte = bytes[indice];
        if is_pdf_whitespace(byte) {
            indice += 1;
            continue;
        }
        if byte == b'%' {
            indice += 1;
            while indice < bytes.len() && bytes[indice] != b'\r' && bytes[indice] != b'\n' {
                indice += 1;
            }
            continue;
        }
        if byte == b'(' {
            indice = pular_string_literal_bytes(bytes, indice);
            ultimo_numero = None;
            penultimo_numero = None;
            ultimo_pos = None;
            penultimo_pos = None;
            continue;
        }
        if byte == b'<' {
            if bytes.get(indice + 1) == Some(&b'<') {
                indice += 2;
            } else {
                indice += 1;
                while indice < bytes.len() && bytes[indice] != b'>' {
                    indice += 1;
                }
                if indice < bytes.len() {
                    indice += 1;
                }
            }
            ultimo_numero = None;
            penultimo_numero = None;
            ultimo_pos = None;
            penultimo_pos = None;
            continue;
        }
        if byte == b'/' {
            indice += 1;
            while indice < bytes.len() && is_pdf_regular(bytes[indice]) {
                indice += 1;
            }
            ultimo_numero = None;
            penultimo_numero = None;
            ultimo_pos = None;
            penultimo_pos = None;
            continue;
        }
        if is_pdf_delimiter(byte) {
            indice += 1;
            ultimo_numero = None;
            penultimo_numero = None;
            ultimo_pos = None;
            penultimo_pos = None;
            continue;
        }
        let inicio = indice;
        while indice < bytes.len() && is_pdf_regular(bytes[indice]) {
            indice += 1;
        }
        let token = &bytes[inicio..indice];
        let prefixo_digitos = if token == b"obj" {
            None
        } else if token.len() > 3 && token.ends_with(b"obj") {
            let prefixo = &token[..token.len() - 3];
            if prefixo.iter().all(u8::is_ascii_digit) {
                Some(prefixo)
            } else {
                None
            }
        } else {
            None
        };
        let eh_token_obj = token == b"obj" || prefixo_digitos.is_some();
        if eh_token_obj {
            tokens_obj = tokens_obj.saturating_add(1);
            if tokens_obj > MAX_TOKENS_OBJ_PDF {
                return Err(CnisPdfError::new("PDF excede o limite de tokens obj."));
            }
            let cabecalho = if token == b"obj" {
                match (penultimo_numero, ultimo_numero, penultimo_pos) {
                    (Some(numero), Some(geracao), Some(inicio_cabecalho)) => {
                        Some((numero, geracao, inicio_cabecalho))
                    }
                    _ => None,
                }
            } else {
                match prefixo_digitos
                    .and_then(|prefixo| std::str::from_utf8(prefixo).ok())
                    .and_then(|texto| texto.parse::<u64>().ok())
                {
                    Some(geracao) => match (ultimo_numero, ultimo_pos) {
                        (Some(numero), Some(inicio_cabecalho)) => {
                            Some((numero, geracao, inicio_cabecalho))
                        }
                        _ => None,
                    },
                    None => None,
                }
            };
            ultimo_numero = None;
            penultimo_numero = None;
            ultimo_pos = None;
            penultimo_pos = None;
            if let Some((numero, geracao, inicio_cabecalho)) = cabecalho {
                if numero <= u64::from(u32::MAX) && geracao <= u64::from(u16::MAX) {
                    total_objetos = total_objetos.saturating_add(1);
                    if total_objetos > MAX_OBJETOS_PDF {
                        return Err(CnisPdfError::new("PDF excede o limite de objetos."));
                    }
                    if let Some(destino) = ao_objeto(numero, geracao, inicio_cabecalho, indice)? {
                        if destino > indice {
                            indice = destino;
                        }
                    }
                }
            }
            continue;
        }
        if !token.is_empty() && token.iter().all(u8::is_ascii_digit) {
            match std::str::from_utf8(token)
                .ok()
                .and_then(|texto| texto.parse::<u64>().ok())
            {
                Some(valor) => {
                    penultimo_numero = ultimo_numero;
                    penultimo_pos = ultimo_pos;
                    ultimo_numero = Some(valor);
                    ultimo_pos = Some(inicio);
                }
                None => {
                    penultimo_numero = None;
                    ultimo_numero = None;
                    penultimo_pos = None;
                    ultimo_pos = None;
                }
            }
        } else {
            penultimo_numero = None;
            ultimo_numero = None;
            penultimo_pos = None;
            ultimo_pos = None;
        }
    }
    Ok(())
}

fn ler_inteiro_objeto_em(bytes: &[u8], after_obj: usize) -> Option<i64> {
    let limite = after_obj.saturating_add(4096).min(bytes.len());
    let mut cursor = CursorPdf::limitado(bytes, after_obj, limite);
    cursor.skip_ws_comments();
    let byte = cursor.peek()?;
    if !(byte.is_ascii_digit() || byte == b'+' || byte == b'-') {
        return None;
    }
    let valor = match cursor.ler_valor_numerico().ok()? {
        ValorNumerico::Inteiro(valor) => valor,
        ValorNumerico::Referencia(_, _) | ValorNumerico::Outro => return None,
    };
    cursor.skip_ws_comments();
    let em_eof = cursor.pos >= bytes.len();
    if em_eof || token_especial(cursor.rest(), b"endobj") {
        Some(valor)
    } else {
        None
    }
}

fn ler_inteiro_direto_em(conteudo: &[u8], inicio: usize) -> Option<i64> {
    if inicio >= conteudo.len() {
        return None;
    }
    let mut cursor = CursorPdf::new(conteudo, inicio);
    while let Some(byte) = cursor.peek() {
        if is_pdf_whitespace(byte) {
            cursor.pos += 1;
        } else {
            break;
        }
    }
    let byte = cursor.peek()?;
    if !(byte.is_ascii_digit() || byte == b'+' || byte == b'-') {
        return None;
    }
    match cursor.ler_valor_numerico().ok()? {
        ValorNumerico::Inteiro(valor) => Some(valor),
        ValorNumerico::Referencia(_, _) | ValorNumerico::Outro => None,
    }
}

#[derive(Clone, Copy)]
struct CabecalhoObjeto {
    numero: u64,
    geracao: u64,
    after_obj: usize,
}

struct IntervalosPdf {
    ranges: Vec<(usize, usize)>,
}

impl IntervalosPdf {
    fn new(mut ranges: Vec<(usize, usize)>) -> Self {
        ranges.retain(|(inicio, fim)| fim > inicio);
        ranges.sort_unstable_by_key(|&(inicio, _)| inicio);
        let mut mesclados: Vec<(usize, usize)> = Vec::new();
        for (inicio, fim) in ranges {
            if let Some(ultimo) = mesclados.last_mut() {
                if inicio <= ultimo.1 {
                    ultimo.1 = ultimo.1.max(fim);
                    continue;
                }
            }
            mesclados.push((inicio, fim));
        }
        Self { ranges: mesclados }
    }

    fn contem(&self, offset: usize) -> bool {
        let idx = self.ranges.partition_point(|&(inicio, _)| inicio <= offset);
        if idx == 0 {
            return false;
        }
        let (_, fim) = self.ranges[idx - 1];
        offset < fim
    }

    fn fim_do_intervalo(&self, offset: usize) -> Option<usize> {
        let idx = self.ranges.partition_point(|&(inicio, _)| inicio <= offset);
        if idx == 0 {
            return None;
        }
        let (_, fim) = self.ranges[idx - 1];
        if offset < fim {
            Some(fim)
        } else {
            None
        }
    }
}

struct Pass1Pdf {
    cabecalhos: HashMap<usize, CabecalhoObjeto>,
    por_id: HashMap<(u64, u64), Vec<usize>>,
    intervalos: IntervalosPdf,
}

fn validar_trailers_linear(bytes: &[u8], intervalos: &IntervalosPdf) -> Result<(), CnisPdfError> {
    let mut indice = 0usize;
    while indice < bytes.len() {
        if let Some(fim) = intervalos.fim_do_intervalo(indice) {
            indice = fim;
            continue;
        }
        let byte = bytes[indice];
        if is_pdf_whitespace(byte) {
            indice += 1;
            continue;
        }
        if byte == b'%' {
            indice += 1;
            while indice < bytes.len() && bytes[indice] != b'\r' && bytes[indice] != b'\n' {
                indice += 1;
            }
            continue;
        }
        if byte == b'(' {
            indice = pular_string_literal_bytes(bytes, indice);
            continue;
        }
        if byte == b'<' {
            if bytes.get(indice + 1) == Some(&b'<') {
                indice += 2;
            } else {
                indice += 1;
                while indice < bytes.len() && bytes[indice] != b'>' {
                    indice += 1;
                }
                if indice < bytes.len() {
                    indice += 1;
                }
            }
            continue;
        }
        if byte == b'/' {
            indice += 1;
            while indice < bytes.len() && is_pdf_regular(bytes[indice]) {
                indice += 1;
            }
            continue;
        }
        if is_pdf_delimiter(byte) {
            indice += 1;
            continue;
        }
        let inicio = indice;
        while indice < bytes.len() && is_pdf_regular(bytes[indice]) {
            indice += 1;
        }
        let token = &bytes[inicio..indice];
        if token != b"trailer" {
            continue;
        }
        let limite = indice
            .saturating_add(MAX_BYTES_DICIONARIO_PDF)
            .min(bytes.len());
        let mut cursor = CursorPdf::limitado(bytes, indice, limite);
        cursor.skip_ws_comments();
        if !cursor.rest().starts_with(b"<<") {
            continue;
        }
        let info = cursor
            .parse_stream_dict()
            .map_err(|_| CnisPdfError::new("PDF malformado: dicionário de trailer inválido."))?;
        if info.tem_encrypt {
            return Err(CnisPdfError::new("PDF cifrado não é suportado."));
        }
        if cursor.pos > indice {
            indice = cursor.pos;
        }
    }
    Ok(())
}

struct StreamBruto {
    info: InfoDictStream,
    data_start: usize,
}

fn erro_limite_dicionario_stream() -> CnisPdfError {
    CnisPdfError::new("PDF excede o limite de dicionário/stream no pré-scan.")
}

fn extrair_stream_bruto(
    bytes: &[u8],
    after_obj: usize,
) -> Result<Option<StreamBruto>, CnisPdfError> {
    let limite = after_obj
        .saturating_add(MAX_BYTES_DICIONARIO_PDF)
        .min(bytes.len());
    let mut cursor = CursorPdf::limitado(bytes, after_obj, limite);
    cursor.skip_ws_comments();
    if cursor.limite_atingido_antes_do_fim() || cursor.decisao_truncada_pelo_limite() {
        return Err(erro_limite_dicionario_stream());
    }
    if !cursor.rest().starts_with(b"<<") {
        return Ok(None);
    }
    let info = cursor
        .parse_stream_dict()
        .map_err(|_| CnisPdfError::new("PDF malformado: dicionário de stream inválido."))?;
    if info.tem_encrypt {
        return Err(CnisPdfError::new("PDF cifrado não é suportado."));
    }
    cursor.skip_ws_comments();
    if cursor.limite_atingido_antes_do_fim() || cursor.decisao_truncada_pelo_limite() {
        return Err(erro_limite_dicionario_stream());
    }
    if !token_especial(cursor.rest(), b"stream") {
        return Ok(None);
    }
    cursor.pos += 6;
    // O token `stream` pode terminar exatamente no limite de 64 KiB; depois de
    // confirmado o token completo, o EOL pode ser lido no arquivo sem o teto
    // do cursor de dicionário.
    let mut eol_cursor = CursorPdf::new(bytes, cursor.pos);
    while matches!(
        eol_cursor.peek(),
        Some(b' ') | Some(b'\t') | Some(b'\0') | Some(b'\x0C')
    ) {
        eol_cursor.pos += 1;
    }
    match eol_cursor.peek() {
        Some(b'\r') => {
            eol_cursor.pos += 1;
            if eol_cursor.peek() == Some(b'\n') {
                eol_cursor.pos += 1;
            }
        }
        Some(b'\n') => eol_cursor.pos += 1,
        _ => return Err(CnisPdfError::new("PDF malformado: stream sem EOL válido.")),
    }
    Ok(Some(StreamBruto {
        info,
        data_start: eol_cursor.pos,
    }))
}

fn fim_estimado_stream_pass1(
    bytes: &[u8],
    stream: &StreamBruto,
    trabalho: &mut usize,
) -> Result<usize, CnisPdfError> {
    if let Some(TamanhoPdf::Inteiro(valor)) = stream.info.length {
        if valor >= 0 {
            if let Ok(tamanho) = usize::try_from(valor) {
                if let Some(fim) = stream.data_start.checked_add(tamanho) {
                    if fim <= bytes.len() {
                        return Ok(fim);
                    }
                }
            }
        }
    }
    let mut indice = stream.data_start;
    while indice + 9 <= bytes.len() {
        if *trabalho == 0 {
            return Err(CnisPdfError::new(
                "PDF excede o limite de trabalho do pré-scan.",
            ));
        }
        *trabalho -= 1;
        if &bytes[indice..indice + 9] == b"endstream"
            && (indice == 0
                || is_pdf_whitespace(bytes[indice - 1])
                || is_pdf_delimiter(bytes[indice - 1]))
            && (indice + 9 == bytes.len() || !is_pdf_regular(bytes[indice + 9]))
        {
            return Ok(indice + 9);
        }
        indice += 1;
    }
    Ok(bytes.len())
}

fn escanear_pass1(bytes: &[u8]) -> Result<Pass1Pdf, CnisPdfError> {
    let mut cabecalhos: HashMap<usize, CabecalhoObjeto> = HashMap::new();
    let mut por_id: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut total_streams = 0usize;
    let mut trabalho = bytes
        .len()
        .saturating_mul(MAX_PASS1_TRABALHO_FATOR)
        .saturating_add(64 * 1024);
    varrer_tokens_objetos_pdf(bytes, |numero, geracao, inicio_cabecalho, after_obj| {
        let cabecalho = CabecalhoObjeto {
            numero,
            geracao,
            after_obj,
        };
        cabecalhos.entry(inicio_cabecalho).or_insert(cabecalho);
        por_id
            .entry((numero, geracao))
            .or_default()
            .push(inicio_cabecalho);
        let Some(stream) = extrair_stream_bruto(bytes, after_obj)? else {
            return Ok(None);
        };
        total_streams = total_streams.saturating_add(1);
        if total_streams > MAX_STREAMS_PDF {
            return Err(CnisPdfError::new("PDF excede o limite de streams."));
        }
        let fim = fim_estimado_stream_pass1(bytes, &stream, &mut trabalho)?;
        ranges.push((stream.data_start, fim.min(bytes.len())));
        Ok(Some(fim))
    })?;
    Ok(Pass1Pdf {
        cabecalhos,
        por_id,
        intervalos: IntervalosPdf::new(ranges),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntradaXref {
    Normal { offset: usize, geracao: u16 },
    Comprimido { container: u32, indice: u16 },
}

enum EntradaXrefBruta {
    Livre,
    Normal { offset: u64, geracao: u64 },
    Comprimido { container: u64, indice: u64 },
}

struct XrefValidada {
    entradas: HashMap<u32, EntradaXref>,
    alvos: Vec<usize>,
}

fn buscar_ultimo(bytes: &[u8], padrao: &[u8], inicio: usize) -> Option<usize> {
    let fatia = bytes.get(inicio..)?;
    if fatia.len() < padrao.len() {
        return None;
    }
    fatia
        .windows(padrao.len())
        .rposition(|janela| janela == padrao)
        .map(|posicao| inicio + posicao)
}

fn eol_em(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes
        .get(pos..)
        .map(|resto| resto.starts_with(b"\r\n"))
        .unwrap_or(false)
    {
        Some(2)
    } else if matches!(bytes.get(pos), Some(b'\n') | Some(b'\r')) {
        Some(1)
    } else {
        None
    }
}

fn extrair_startxref(bytes: &[u8]) -> Result<usize, CnisPdfError> {
    let inicio_busca = bytes.len().saturating_sub(512);
    let eof_pos = buscar_ultimo(bytes, b"%%EOF", inicio_busca)
        .ok_or_else(|| CnisPdfError::new("PDF malformado: %%EOF ausente."))?;
    if eof_pos <= 25 {
        return Err(CnisPdfError::new("PDF malformado: startxref ausente."));
    }
    let xref_pos = buscar_ultimo(&bytes[..eof_pos], b"startxref", eof_pos - 25)
        .ok_or_else(|| CnisPdfError::new("PDF malformado: startxref ausente."))?;
    let mut pos = xref_pos;
    if !bytes
        .get(pos..)
        .map(|resto| resto.starts_with(b"startxref"))
        .unwrap_or(false)
    {
        return Err(CnisPdfError::new("PDF malformado: startxref inválido."));
    }
    pos += 9;
    if bytes.get(pos) == Some(&b' ') {
        pos += 1;
    }
    let Some(tamanho_eol) = eol_em(bytes, pos) else {
        return Err(CnisPdfError::new("PDF malformado: startxref inválido."));
    };
    pos += tamanho_eol;
    while bytes.get(pos) == Some(&b' ') {
        pos += 1;
    }
    let inicio_numero = pos;
    if matches!(bytes.get(pos), Some(b'+') | Some(b'-')) {
        pos += 1;
    }
    let inicio_digitos = pos;
    while matches!(bytes.get(pos), Some(byte) if byte.is_ascii_digit()) {
        pos += 1;
    }
    if pos == inicio_digitos {
        return Err(CnisPdfError::new("PDF malformado: startxref inválido."));
    }
    let texto = std::str::from_utf8(&bytes[inicio_numero..pos])
        .map_err(|_| CnisPdfError::new("PDF malformado: startxref inválido."))?;
    let valor = texto
        .parse::<i64>()
        .map_err(|_| CnisPdfError::new("PDF malformado: startxref inválido."))?;
    if valor < 0 {
        return Err(CnisPdfError::new("PDF malformado: startxref inválido."));
    }
    let alvo = usize::try_from(valor)
        .map_err(|_| CnisPdfError::new("PDF malformado: startxref inválido."))?;
    while bytes.get(pos) == Some(&b' ') {
        pos += 1;
    }
    let Some(tamanho_eol) = eol_em(bytes, pos) else {
        return Err(CnisPdfError::new("PDF malformado: startxref inválido."));
    };
    pos += tamanho_eol;
    if !bytes
        .get(pos..)
        .map(|resto| resto.starts_with(b"%%EOF"))
        .unwrap_or(false)
    {
        return Err(CnisPdfError::new("PDF malformado: startxref inválido."));
    }
    Ok(alvo)
}

fn ler_inteiro_decimal(bytes: &[u8], pos: &mut usize) -> Result<u64, CnisPdfError> {
    let inicio = *pos;
    while matches!(bytes.get(*pos), Some(byte) if byte.is_ascii_digit()) {
        *pos += 1;
    }
    if *pos == inicio {
        return Err(CnisPdfError::new("PDF malformado: xref clássica inválida."));
    }
    std::str::from_utf8(&bytes[inicio..*pos])
        .map_err(|_| CnisPdfError::new("PDF malformado: xref clássica inválida."))?
        .parse::<u64>()
        .map_err(|_| CnisPdfError::new("PDF malformado: xref clássica inválida."))
}

fn validar_normal_xref(
    numero: u32,
    offset_u64: u64,
    geracao_u64: u64,
    pass1: &Pass1Pdf,
) -> Result<EntradaXref, CnisPdfError> {
    if geracao_u64 > u64::from(u16::MAX) {
        return Err(CnisPdfError::new("PDF com xref com geração inválida."));
    }
    if offset_u64 == 0 || offset_u64 > u64::from(u32::MAX) {
        return Err(CnisPdfError::new("PDF com xref com offset inválido."));
    }
    let offset = usize::try_from(offset_u64)
        .map_err(|_| CnisPdfError::new("PDF com xref com offset inválido."))?;
    if pass1.intervalos.contem(offset) {
        return Err(CnisPdfError::new(
            "PDF com xref apontando para dentro de payload de stream.",
        ));
    }
    let Some(cabecalho) = pass1.cabecalhos.get(&offset) else {
        return Err(CnisPdfError::new(
            "PDF com xref com offset que não aponta para objeto visível.",
        ));
    };
    if cabecalho.numero != u64::from(numero) || cabecalho.geracao != geracao_u64 {
        return Err(CnisPdfError::new(
            "PDF com xref com número/geração divergente no offset.",
        ));
    }
    Ok(EntradaXref::Normal {
        offset,
        geracao: geracao_u64 as u16,
    })
}

fn validar_entrada_xref_bruta(
    id: u32,
    bruta: EntradaXrefBruta,
    pass1: &Pass1Pdf,
) -> Result<Option<EntradaXref>, CnisPdfError> {
    match bruta {
        EntradaXrefBruta::Livre => Ok(None),
        EntradaXrefBruta::Normal { offset, geracao } => {
            Ok(Some(validar_normal_xref(id, offset, geracao, pass1)?))
        }
        EntradaXrefBruta::Comprimido { container, indice } => {
            if container == 0 || container > u64::from(u32::MAX) {
                return Err(CnisPdfError::new(
                    "PDF com xref stream com container inválido.",
                ));
            }
            if indice > u64::from(u16::MAX) {
                return Err(CnisPdfError::new(
                    "PDF com xref stream com índice inválido.",
                ));
            }
            Ok(Some(EntradaXref::Comprimido {
                container: container as u32,
                indice: indice as u16,
            }))
        }
    }
}

fn ler_campo_xref(conteudo: &[u8], pos: &mut usize, largura: usize) -> Result<u64, CnisPdfError> {
    if largura == 0 {
        return Ok(0);
    }
    let fim = pos
        .checked_add(largura)
        .ok_or_else(|| CnisPdfError::new("PDF com xref stream truncado."))?;
    if fim > conteudo.len() {
        return Err(CnisPdfError::new("PDF com xref stream truncado."));
    }
    let mut valor = 0u64;
    for &byte in &conteudo[*pos..fim] {
        valor = (valor << 8) | u64::from(byte);
    }
    *pos = fim;
    Ok(valor)
}

fn decodificar_xref_stream_validado(
    info: &InfoDictStream,
    conteudo: &[u8],
) -> Result<Vec<(u32, EntradaXrefBruta)>, CnisPdfError> {
    if !info.eh_xref {
        return Err(CnisPdfError::new("PDF com xref stream sem /Type /XRef."));
    }
    if conteudo.len() > MAX_BYTES_PDF_XREF {
        return Err(CnisPdfError::new("PDF excede o limite de xref stream."));
    }
    let Some(larguras) = info
        .w
        .as_ref()
        .filter(|valores| valores.len() == 3 && valores.iter().all(|v| (0..=8).contains(v)))
    else {
        return Err(CnisPdfError::new(
            "PDF com xref stream de largura inválida.",
        ));
    };
    let largura_total: u128 = larguras.iter().map(|v| *v as u128).sum();
    if largura_total == 0 {
        return Err(CnisPdfError::new(
            "PDF com xref stream de largura inválida.",
        ));
    }
    if !info.size_presente {
        return Err(CnisPdfError::new("PDF com xref stream sem /Size."));
    }
    let Some(tamanho) = info.size else {
        return Err(CnisPdfError::new("PDF com xref stream de /Size inválido."));
    };
    if tamanho <= 0 || (tamanho as u128) > MAX_XREF_ENTRIES as u128 {
        return Err(CnisPdfError::new(
            "PDF excede o limite de entradas de xref.",
        ));
    }
    let pares: Vec<(i64, i64)> = if info.index_presente {
        let Some(indice) = info.index.as_ref() else {
            return Err(CnisPdfError::new("PDF com xref stream de /Index inválido."));
        };
        if indice.len() % 2 != 0 || indice.len() / 2 > MAX_XREF_SECTIONS {
            return Err(CnisPdfError::new("PDF com xref stream de /Index inválido."));
        }
        let mut pares = Vec::with_capacity(indice.len() / 2);
        let mut posicao = 0usize;
        while posicao + 1 < indice.len() {
            let inicio = indice[posicao];
            let quantidade = indice[posicao + 1];
            if inicio < 0 || quantidade < 0 {
                return Err(CnisPdfError::new("PDF com xref stream de /Index inválido."));
            }
            pares.push((inicio, quantidade));
            posicao += 2;
        }
        pares
    } else {
        vec![(0, tamanho)]
    };
    let mut total: u128 = 0;
    for (inicio, quantidade) in &pares {
        let inicio_u = *inicio as u128;
        let quantidade_u = *quantidade as u128;
        total = total
            .checked_add(quantidade_u)
            .ok_or_else(|| CnisPdfError::new("PDF excede o limite de entradas de xref."))?;
        if total > MAX_XREF_ENTRIES as u128
            || inicio_u > MAX_XREF_ENTRIES as u128
            || inicio_u.saturating_add(quantidade_u) > MAX_XREF_ENTRIES as u128
            || inicio_u.saturating_add(quantidade_u) > tamanho as u128
        {
            return Err(CnisPdfError::new(
                "PDF excede o limite de entradas de xref.",
            ));
        }
    }
    let necessario = total
        .checked_mul(largura_total)
        .ok_or_else(|| CnisPdfError::new("PDF com xref stream inválido."))?;
    if (conteudo.len() as u128) < necessario {
        return Err(CnisPdfError::new("PDF com xref stream truncado."));
    }
    let w0 = larguras[0] as usize;
    let w1 = larguras[1] as usize;
    let w2 = larguras[2] as usize;
    let mut cursor_conteudo = 0usize;
    let mut ids_vistos: HashSet<u32> = HashSet::new();
    let mut entradas = Vec::new();
    for (inicio, quantidade) in pares {
        let mut id_u64 = inicio as u64;
        for _ in 0..quantidade {
            if id_u64 > u64::from(u32::MAX) {
                return Err(CnisPdfError::new("PDF com xref stream de /Index inválido."));
            }
            let id = id_u64 as u32;
            if !ids_vistos.insert(id) {
                return Err(CnisPdfError::new(
                    "PDF com xref stream com entradas duplicadas.",
                ));
            }
            let tipo = if w0 == 0 {
                1u64
            } else {
                ler_campo_xref(conteudo, &mut cursor_conteudo, w0)?
            };
            let campo2 = ler_campo_xref(conteudo, &mut cursor_conteudo, w1)?;
            let campo3 = ler_campo_xref(conteudo, &mut cursor_conteudo, w2)?;
            let bruta = match tipo {
                0 => EntradaXrefBruta::Livre,
                1 => EntradaXrefBruta::Normal {
                    offset: campo2,
                    geracao: campo3,
                },
                2 => EntradaXrefBruta::Comprimido {
                    container: campo2,
                    indice: campo3,
                },
                _ => {
                    return Err(CnisPdfError::new(
                        "PDF com xref stream com tipo de entrada inválido.",
                    ))
                }
            };
            entradas.push((id, bruta));
            id_u64 = id_u64
                .checked_add(1)
                .ok_or_else(|| CnisPdfError::new("PDF com xref stream de /Index inválido."))?;
        }
    }
    Ok(entradas)
}

fn parse_xref_classica(
    bytes: &[u8],
    offset: usize,
    pass1: &Pass1Pdf,
) -> Result<(Vec<(u32, EntradaXref)>, InfoDictStream), CnisPdfError> {
    let mut pos = offset;
    if !bytes
        .get(pos..)
        .map(|resto| resto.starts_with(b"xref"))
        .unwrap_or(false)
    {
        return Err(CnisPdfError::new("PDF malformado: xref clássica inválida."));
    }
    pos += 4;
    while bytes.get(pos) == Some(&b' ') {
        pos += 1;
    }
    let Some(tamanho_eol) = eol_em(bytes, pos) else {
        return Err(CnisPdfError::new("PDF malformado: xref clássica inválida."));
    };
    pos += tamanho_eol;
    let mut total_entradas = 0usize;
    let mut vimos_secao = false;
    let mut vistos_ids: HashSet<u32> = HashSet::new();
    let mut maior_id: Option<u32> = None;
    let mut entradas = Vec::new();
    loop {
        while matches!(bytes.get(pos), Some(byte) if is_pdf_whitespace(*byte)) {
            pos += 1;
        }
        let Some(resto) = bytes.get(pos..) else {
            return Err(CnisPdfError::new("PDF malformado: xref clássica inválida."));
        };
        if token_especial(resto, b"trailer") {
            pos += 7;
            let limite = pos
                .saturating_add(MAX_BYTES_DICIONARIO_PDF)
                .min(bytes.len());
            let mut cursor = CursorPdf::limitado(bytes, pos, limite);
            cursor.skip_ws_comments();
            let info = cursor.parse_stream_dict().map_err(|_| {
                CnisPdfError::new("PDF malformado: dicionário de trailer inválido.")
            })?;
            if info.tem_encrypt {
                return Err(CnisPdfError::new("PDF cifrado não é suportado."));
            }
            if info.prev_presente && info.prev.is_none() {
                return Err(CnisPdfError::new("PDF com trailer /Prev inválido."));
            }
            if info.xrefstm_presente && info.xrefstm.is_none() {
                return Err(CnisPdfError::new("PDF com trailer /XRefStm inválido."));
            }
            if !info.size_presente {
                return Err(CnisPdfError::new("PDF com trailer sem /Size."));
            }
            let Some(tamanho) = info.size else {
                return Err(CnisPdfError::new("PDF com trailer com /Size inválido."));
            };
            if tamanho <= 0 || (tamanho as u128) > MAX_XREF_ENTRIES as u128 {
                return Err(CnisPdfError::new(
                    "PDF excede o limite de entradas de xref.",
                ));
            }
            if let Some(maximo) = maior_id {
                if u64::from(maximo) >= tamanho as u64 {
                    return Err(CnisPdfError::new(
                        "PDF com xref clássica com objeto fora de /Size.",
                    ));
                }
            }
            if !vimos_secao {
                return Err(CnisPdfError::new(
                    "PDF malformado: xref clássica sem seções.",
                ));
            }
            return Ok((entradas, info));
        }
        let inicio_secao = pos;
        while matches!(bytes.get(pos), Some(byte) if byte.is_ascii_digit()) {
            pos += 1;
        }
        if pos == inicio_secao {
            return Err(CnisPdfError::new("PDF malformado: xref clássica inválida."));
        }
        let inicio_num = std::str::from_utf8(&bytes[inicio_secao..pos])
            .map_err(|_| CnisPdfError::new("PDF malformado: xref clássica inválida."))?;
        let inicio = inicio_num
            .parse::<u64>()
            .map_err(|_| CnisPdfError::new("PDF malformado: xref clássica inválida."))?;
        if !matches!(bytes.get(pos), Some(b' ') | Some(b'\t')) {
            return Err(CnisPdfError::new("PDF malformado: xref clássica inválida."));
        }
        while matches!(bytes.get(pos), Some(b' ') | Some(b'\t')) {
            pos += 1;
        }
        let quantidade = ler_inteiro_decimal(bytes, &mut pos)?;
        while matches!(bytes.get(pos), Some(b' ') | Some(b'\t')) {
            pos += 1;
        }
        let Some(tamanho_eol) = eol_em(bytes, pos) else {
            return Err(CnisPdfError::new("PDF malformado: xref clássica inválida."));
        };
        pos += tamanho_eol;
        if inicio > u64::from(u32::MAX) || quantidade > MAX_XREF_ENTRIES as u64 {
            return Err(CnisPdfError::new(
                "PDF excede o limite de entradas de xref.",
            ));
        }
        if inicio
            .checked_add(quantidade)
            .map(|fim| fim > MAX_XREF_ENTRIES as u64)
            .unwrap_or(true)
        {
            return Err(CnisPdfError::new(
                "PDF excede o limite de entradas de xref.",
            ));
        }
        total_entradas = total_entradas.saturating_add(quantidade as usize);
        if total_entradas > MAX_XREF_ENTRIES {
            return Err(CnisPdfError::new(
                "PDF excede o limite de entradas de xref.",
            ));
        }
        vimos_secao = true;
        for indice in 0..quantidade {
            let inicio_linha = pos;
            while pos < bytes.len() && bytes[pos] != b'\r' && bytes[pos] != b'\n' {
                pos += 1;
                if pos.saturating_sub(inicio_linha) > MAX_LINHA_XREF_PDF {
                    return Err(CnisPdfError::new(
                        "PDF malformado: linha de xref clássica inválida.",
                    ));
                }
            }
            if pos >= bytes.len() {
                return Err(CnisPdfError::new("PDF malformado: xref clássica truncada."));
            }
            let Some(tamanho_eol) = eol_em(bytes, pos) else {
                return Err(CnisPdfError::new("PDF malformado: xref clássica truncada."));
            };
            let linha = &bytes[inicio_linha..pos];
            pos += tamanho_eol;
            let mut campos = linha
                .split(|byte| *byte == b' ' || *byte == b'\t')
                .filter(|campo| !campo.is_empty());
            let Some(campo_offset) = campos.next() else {
                return Err(CnisPdfError::new(
                    "PDF malformado: entrada de xref clássica inválida.",
                ));
            };
            let Some(campo_geracao) = campos.next() else {
                return Err(CnisPdfError::new(
                    "PDF malformado: entrada de xref clássica inválida.",
                ));
            };
            let Some(campo_flag) = campos.next() else {
                return Err(CnisPdfError::new(
                    "PDF malformado: entrada de xref clássica inválida.",
                ));
            };
            if campos.next().is_some()
                || !campo_offset.iter().all(u8::is_ascii_digit)
                || !campo_geracao.iter().all(u8::is_ascii_digit)
            {
                return Err(CnisPdfError::new(
                    "PDF malformado: entrada de xref clássica inválida.",
                ));
            }
            let offset_entrada = std::str::from_utf8(campo_offset)
                .map_err(|_| {
                    CnisPdfError::new("PDF malformado: entrada de xref clássica inválida.")
                })?
                .parse::<u64>()
                .map_err(|_| {
                    CnisPdfError::new("PDF malformado: entrada de xref clássica inválida.")
                })?;
            let geracao = std::str::from_utf8(campo_geracao)
                .map_err(|_| {
                    CnisPdfError::new("PDF malformado: entrada de xref clássica inválida.")
                })?
                .parse::<u64>()
                .map_err(|_| {
                    CnisPdfError::new("PDF malformado: entrada de xref clássica inválida.")
                })?;
            if offset_entrada > u64::from(u32::MAX) || geracao > u64::from(u16::MAX) {
                return Err(CnisPdfError::new(
                    "PDF malformado: entrada de xref clássica inválida.",
                ));
            }
            let id_u64 = inicio
                .checked_add(indice)
                .ok_or_else(|| CnisPdfError::new("PDF malformado: xref clássica inválida."))?;
            if id_u64 > u64::from(u32::MAX) {
                return Err(CnisPdfError::new(
                    "PDF malformado: entrada de xref clássica inválida.",
                ));
            }
            let id = id_u64 as u32;
            if !vistos_ids.insert(id) {
                return Err(CnisPdfError::new(
                    "PDF com xref clássica com entradas duplicadas.",
                ));
            }
            maior_id = Some(maior_id.map_or(id, |atual| atual.max(id)));
            match campo_flag {
                b"n" => {
                    let entrada = validar_normal_xref(id, offset_entrada, geracao, pass1)?;
                    entradas.push((id, entrada));
                }
                b"f" => {}
                _ => {
                    return Err(CnisPdfError::new(
                        "PDF malformado: entrada de xref clássica inválida.",
                    ))
                }
            }
        }
    }
}

fn parse_xref_stream_obj(
    bytes: &[u8],
    offset: usize,
    pass1: &Pass1Pdf,
    orcamento_xref: &mut OrcamentoPdf,
) -> Result<(Vec<(u32, EntradaXref)>, InfoDictStream), CnisPdfError> {
    let cabecalho =
        pass1.cabecalhos.get(&offset).copied().ok_or_else(|| {
            CnisPdfError::new("PDF com xref stream em offset não visível ou oculto.")
        })?;
    if pass1.intervalos.contem(offset) {
        return Err(CnisPdfError::new(
            "PDF com xref stream apontando para dentro de payload de stream.",
        ));
    }
    let Some(stream) = extrair_stream_bruto(bytes, cabecalho.after_obj)? else {
        return Err(CnisPdfError::new("PDF com xref stream inválido."));
    };
    if !stream.info.eh_xref {
        return Err(CnisPdfError::new("PDF com xref stream sem /Type /XRef."));
    }
    if stream.info.tem_encrypt {
        return Err(CnisPdfError::new("PDF cifrado não é suportado."));
    }
    let comprimento = match stream.info.length {
        Some(TamanhoPdf::Inteiro(valor)) if valor >= 0 => usize::try_from(valor)
            .map_err(|_| CnisPdfError::new("PDF malformado: comprimento de stream inválido."))?,
        Some(TamanhoPdf::Referencia(_, _)) => {
            return Err(CnisPdfError::new(
                "PDF com xref stream com /Length indireto não suportado.",
            ))
        }
        _ => {
            return Err(CnisPdfError::new(
                "PDF com xref stream sem comprimento válido.",
            ))
        }
    };
    let fim = stream
        .data_start
        .checked_add(comprimento)
        .ok_or_else(|| CnisPdfError::new("PDF malformado: comprimento de stream inválido."))?;
    if fim > bytes.len() {
        return Err(CnisPdfError::new(
            "PDF malformado: stream fora dos limites do arquivo.",
        ));
    }
    let content = &bytes[stream.data_start..fim];
    if content.len() > MAX_BYTES_PDF_XREF {
        return Err(CnisPdfError::new("PDF excede o limite de xref stream."));
    }
    orcamento_xref.cobrar_raw(content.len())?;
    let conteudo_efetivo: Vec<u8> = match stream.info.filtros.as_ref() {
        None => content.to_vec(),
        Some(FiltrosPdf::Complexo) => {
            return Err(CnisPdfError::new("PDF com xref stream de filtro inválido."))
        }
        Some(FiltrosPdf::Nomes(nomes)) if nomes.is_empty() => content.to_vec(),
        Some(FiltrosPdf::Nomes(nomes)) => {
            if let Some(params) = &stream.info.predictor {
                validar_predictor(params)?;
            }
            let filtros = filtros_de_nomes(nomes);
            match executar_pipeline_com_predictor(
                &filtros,
                content,
                stream.info.predictor.as_ref(),
                orcamento_xref,
                MAX_BYTES_PDF_XREF,
            )? {
                Some(saida) => saida,
                None => return Err(CnisPdfError::new("PDF com xref stream de filtro inválido.")),
            }
        }
    };
    let brutas = decodificar_xref_stream_validado(&stream.info, &conteudo_efetivo)?;
    let mut entradas = Vec::with_capacity(brutas.len());
    for (id, bruta) in brutas {
        if let Some(entrada) = validar_entrada_xref_bruta(id, bruta, pass1)? {
            entradas.push((id, entrada));
        }
    }
    let info = stream.info;
    if info.prev_presente && info.prev.is_none() {
        return Err(CnisPdfError::new("PDF com xref stream com /Prev inválido."));
    }
    if info.xrefstm_presente && info.xrefstm.is_none() {
        return Err(CnisPdfError::new(
            "PDF com xref stream com /XRefStm inválido.",
        ));
    }
    Ok((entradas, info))
}

fn parse_xref_em(
    bytes: &[u8],
    offset: usize,
    pass1: &Pass1Pdf,
    orcamento_xref: &mut OrcamentoPdf,
) -> Result<(Vec<(u32, EntradaXref)>, InfoDictStream), CnisPdfError> {
    if offset >= bytes.len() {
        return Err(CnisPdfError::new(
            "PDF com xref/startxref fora dos limites do arquivo.",
        ));
    }
    if pass1.intervalos.contem(offset) {
        return Err(CnisPdfError::new(
            "PDF com xref/startxref apontando para dentro de payload de stream.",
        ));
    }
    let classico = bytes
        .get(offset..)
        .map(|resto| {
            resto.starts_with(b"xref")
                && resto
                    .get(4)
                    .map(|byte| is_pdf_whitespace(*byte))
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    if classico {
        parse_xref_classica(bytes, offset, pass1)
    } else {
        parse_xref_stream_obj(bytes, offset, pass1, orcamento_xref)
    }
}

fn mesclar_xref(
    destino: &mut HashMap<u32, EntradaXref>,
    entradas: Vec<(u32, EntradaXref)>,
) -> Result<(), CnisPdfError> {
    for (id, entrada) in entradas {
        destino.entry(id).or_insert(entrada);
        if destino.len() > MAX_XREF_ENTRIES {
            return Err(CnisPdfError::new(
                "PDF excede o limite de entradas de xref.",
            ));
        }
    }
    Ok(())
}

fn validar_xref_completa(
    bytes: &[u8],
    startxref: usize,
    pass1: &Pass1Pdf,
) -> Result<XrefValidada, CnisPdfError> {
    let mut orcamento_xref = OrcamentoPdf::default();
    let mut entradas: HashMap<u32, EntradaXref> = HashMap::new();
    let mut alvos = vec![startxref];
    let mut xrefstm_pendentes: Vec<i64> = Vec::new();
    let mut xrefstm_vistos: HashSet<i64> = HashSet::new();
    let (sec_ini, info_ini) = parse_xref_em(bytes, startxref, pass1, &mut orcamento_xref)?;
    mesclar_xref(&mut entradas, sec_ini)?;
    if info_ini.prev_presente && info_ini.prev.is_none() {
        return Err(CnisPdfError::new("PDF com trailer /Prev inválido."));
    }
    if info_ini.xrefstm_presente {
        let Some(valor) = info_ini.xrefstm else {
            return Err(CnisPdfError::new("PDF com trailer /XRefStm inválido."));
        };
        xrefstm_pendentes.push(valor);
    }
    let mut prev = info_ini.prev;
    let mut visitados_prev: HashSet<i64> = HashSet::new();
    let mut profundidade = 0usize;
    while let Some(atual) = prev {
        if atual < 0 || (atual as usize) >= bytes.len() {
            return Err(CnisPdfError::new(
                "PDF com /Prev fora dos limites do arquivo.",
            ));
        }
        if !visitados_prev.insert(atual) {
            break;
        }
        profundidade += 1;
        if profundidade > MAX_XREF_CADEIA_PDF {
            return Err(CnisPdfError::new("PDF excede o limite de cadeia de xref."));
        }
        let alvo = atual as usize;
        alvos.push(alvo);
        let (sec_prev, info_prev) = parse_xref_em(bytes, alvo, pass1, &mut orcamento_xref)?;
        mesclar_xref(&mut entradas, sec_prev)?;
        if info_prev.prev_presente && info_prev.prev.is_none() {
            return Err(CnisPdfError::new("PDF com trailer /Prev inválido."));
        }
        if info_prev.xrefstm_presente {
            let Some(valor) = info_prev.xrefstm else {
                return Err(CnisPdfError::new("PDF com trailer /XRefStm inválido."));
            };
            xrefstm_pendentes.push(valor);
        }
        prev = info_prev.prev;
    }
    for alvo_i64 in xrefstm_pendentes {
        if alvo_i64 < 0 || (alvo_i64 as usize) >= bytes.len() {
            return Err(CnisPdfError::new(
                "PDF com /XRefStm fora dos limites do arquivo.",
            ));
        }
        if !xrefstm_vistos.insert(alvo_i64) {
            continue;
        }
        if alvos.len() > MAX_XREF_CADEIA_PDF * 2 + 2 {
            return Err(CnisPdfError::new("PDF excede o limite de cadeia de xref."));
        }
        let alvo = alvo_i64 as usize;
        alvos.push(alvo);
        let (sec_xs, info_xs) = parse_xref_em(bytes, alvo, pass1, &mut orcamento_xref)?;
        if !info_xs.eh_xref {
            return Err(CnisPdfError::new(
                "PDF com /XRefStm que não aponta para xref stream.",
            ));
        }
        mesclar_xref(&mut entradas, sec_xs)?;
    }
    Ok(XrefValidada { entradas, alvos })
}

type ParesObjStm = Vec<(u32, usize)>;

struct ObjStmValidado {
    offset_cabecalho: usize,
    data_start: usize,
    comprimento: usize,
    conteudo: Vec<u8>,
    primeira: usize,
    pares: ParesObjStm,
}

struct EstadoValidacao<'a> {
    bytes: &'a [u8],
    pass1: &'a Pass1Pdf,
    xref: &'a HashMap<u32, EntradaXref>,
    orcamento: OrcamentoPdf,
    objstms: HashMap<u32, ObjStmValidado>,
    ids_normais: HashSet<u32>,
    ids_objstm: HashSet<u32>,
}

impl<'a> EstadoValidacao<'a> {
    fn new(bytes: &'a [u8], pass1: &'a Pass1Pdf, xref: &'a HashMap<u32, EntradaXref>) -> Self {
        let ids_normais = xref
            .iter()
            .filter_map(|(&id, entrada)| {
                matches!(entrada, EntradaXref::Normal { .. }).then_some(id)
            })
            .collect();
        Self {
            bytes,
            pass1,
            xref,
            orcamento: OrcamentoPdf::default(),
            objstms: HashMap::new(),
            ids_normais,
            ids_objstm: HashSet::new(),
        }
    }

    fn registrar_ids_objstm(&mut self, pares: &[(u32, usize)]) -> Result<(), CnisPdfError> {
        for (id, _) in pares {
            if self.ids_normais.contains(id) {
                return Err(CnisPdfError::new(
                    "PDF com id de objeto duplicado entre ObjStm e objeto normal.",
                ));
            }
            if !self.ids_objstm.insert(*id) {
                return Err(CnisPdfError::new(
                    "PDF com id de objeto duplicado entre containers ObjStm.",
                ));
            }
        }
        Ok(())
    }

    fn verificar_conflito_length(&self, numero: u64, geracao: u64) -> Result<(), CnisPdfError> {
        let Some(offsets) = self.pass1.por_id.get(&(numero, geracao)) else {
            return Ok(());
        };
        if offsets.len() <= 1 {
            return Ok(());
        }
        let mut valor_unico: Option<Option<i64>> = None;
        for offset in offsets {
            let Some(cabecalho) = self.pass1.cabecalhos.get(offset) else {
                return Err(CnisPdfError::new(
                    "PDF com /Length indireto ambíguo ou conflitante.",
                ));
            };
            let valor = ler_inteiro_objeto_em(self.bytes, cabecalho.after_obj);
            match valor_unico {
                None => valor_unico = Some(valor),
                Some(anterior) => {
                    if anterior != valor {
                        return Err(CnisPdfError::new(
                            "PDF com /Length indireto ambíguo ou conflitante.",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn resolver_tamanho(
        &mut self,
        info: &InfoDictStream,
        profundidade: usize,
        pilha: &mut Vec<u32>,
    ) -> Result<usize, CnisPdfError> {
        match info.length {
            Some(TamanhoPdf::Inteiro(valor)) if valor >= 0 => usize::try_from(valor)
                .map_err(|_| CnisPdfError::new("PDF malformado: comprimento de stream inválido.")),
            Some(TamanhoPdf::Referencia(numero, geracao)) => {
                if profundidade >= MAX_LENGTH_INDIRETO_DEPTH {
                    return Err(CnisPdfError::new(
                        "PDF com /Length indireto não resolvido com segurança.",
                    ));
                }
                let Ok(id) = u32::try_from(numero) else {
                    return Err(CnisPdfError::new(
                        "PDF com /Length indireto não resolvido com segurança.",
                    ));
                };
                self.verificar_conflito_length(numero, geracao)?;
                match self.xref.get(&id).copied() {
                    Some(EntradaXref::Normal {
                        offset,
                        geracao: geracao_xref,
                    }) if u64::from(geracao_xref) == geracao => {
                        let Some(cabecalho) = self.pass1.cabecalhos.get(&offset).copied() else {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto não resolvido com segurança.",
                            ));
                        };
                        if cabecalho.numero != numero || cabecalho.geracao != geracao {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto não resolvido com segurança.",
                            ));
                        }
                        let Some(valor) = ler_inteiro_objeto_em(self.bytes, cabecalho.after_obj)
                        else {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto não resolvido com segurança.",
                            ));
                        };
                        if valor < 0 {
                            return Err(CnisPdfError::new(
                                "PDF malformado: comprimento de stream inválido.",
                            ));
                        }
                        usize::try_from(valor).map_err(|_| {
                            CnisPdfError::new("PDF malformado: comprimento de stream inválido.")
                        })
                    }
                    Some(EntradaXref::Comprimido { container, indice }) => {
                        if geracao != 0 {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto não resolvido com segurança.",
                            ));
                        }
                        if self
                            .pass1
                            .por_id
                            .get(&(numero, geracao))
                            .map(|offsets| !offsets.is_empty())
                            .unwrap_or(false)
                        {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto ambíguo ou conflitante.",
                            ));
                        }
                        self.carregar_objstm(container, profundidade + 1, pilha)?;
                        let Some(objstm) = self.objstms.get(&container) else {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto não resolvido com segurança.",
                            ));
                        };
                        let Some((par_id, desloc)) = objstm.pares.get(indice as usize).copied()
                        else {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto não resolvido com segurança.",
                            ));
                        };
                        if par_id != id {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto ambíguo ou conflitante.",
                            ));
                        }
                        let Some(inicio) = objstm.primeira.checked_add(desloc) else {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto não resolvido com segurança.",
                            ));
                        };
                        let Some(valor) = ler_inteiro_direto_em(&objstm.conteudo, inicio) else {
                            return Err(CnisPdfError::new(
                                "PDF com /Length indireto não resolvido com segurança.",
                            ));
                        };
                        if valor < 0 {
                            return Err(CnisPdfError::new(
                                "PDF malformado: comprimento de stream inválido.",
                            ));
                        }
                        usize::try_from(valor).map_err(|_| {
                            CnisPdfError::new("PDF malformado: comprimento de stream inválido.")
                        })
                    }
                    _ => Err(CnisPdfError::new(
                        "PDF com /Length indireto não resolvido com segurança.",
                    )),
                }
            }
            _ => Err(CnisPdfError::new("PDF com stream sem comprimento válido.")),
        }
    }

    fn carregar_objstm(
        &mut self,
        container: u32,
        profundidade: usize,
        pilha: &mut Vec<u32>,
    ) -> Result<(), CnisPdfError> {
        if self.objstms.contains_key(&container) {
            return Ok(());
        }
        if profundidade >= MAX_LENGTH_INDIRETO_DEPTH {
            return Err(CnisPdfError::new(
                "PDF com ObjStm referenciado em profundidade excessiva.",
            ));
        }
        if pilha.contains(&container) {
            return Err(CnisPdfError::new("PDF com ObjStm referenciado em ciclo."));
        }
        let Some(EntradaXref::Normal { offset, geracao }) = self.xref.get(&container).copied()
        else {
            return Err(CnisPdfError::new(
                "PDF com objeto ObjStm não resolvido com segurança.",
            ));
        };
        if geracao != 0 {
            return Err(CnisPdfError::new(
                "PDF com objeto ObjStm não resolvido com segurança.",
            ));
        }
        let Some(cabecalho) = self.pass1.cabecalhos.get(&offset).copied() else {
            return Err(CnisPdfError::new(
                "PDF com objeto ObjStm não resolvido com segurança.",
            ));
        };
        if cabecalho.numero != u64::from(container) || cabecalho.geracao != 0 {
            return Err(CnisPdfError::new(
                "PDF com objeto ObjStm não resolvido com segurança.",
            ));
        }
        if self.pass1.intervalos.contem(offset) {
            return Err(CnisPdfError::new(
                "PDF com ObjStm apontando para dentro de payload de stream.",
            ));
        }
        let bytes = self.bytes;
        let Some(stream) = extrair_stream_bruto(bytes, cabecalho.after_obj)? else {
            return Err(CnisPdfError::new("PDF com objeto ObjStm inválido."));
        };
        if !stream.info.eh_objstm {
            return Err(CnisPdfError::new(
                "PDF com container xref que não é ObjStm.",
            ));
        }
        pilha.push(container);
        let resultado = self.resolver_tamanho(&stream.info, profundidade + 1, pilha);
        pilha.pop();
        let comprimento = resultado?;
        let fim = stream
            .data_start
            .checked_add(comprimento)
            .ok_or_else(|| CnisPdfError::new("PDF malformado: comprimento de stream inválido."))?;
        if fim > bytes.len() {
            return Err(CnisPdfError::new(
                "PDF malformado: stream fora dos limites do arquivo.",
            ));
        }
        let content = &bytes[stream.data_start..fim];
        if content.len() > MAX_BYTES_PDF_OBJSTM {
            return Err(CnisPdfError::new("PDF excede o limite de ObjStm."));
        }
        self.orcamento.cobrar_raw(content.len())?;
        let efetivo: Vec<u8> = match stream.info.filtros.as_ref() {
            None => content.to_vec(),
            Some(FiltrosPdf::Complexo) => {
                return Err(CnisPdfError::new("PDF com ObjStm de filtro inválido."))
            }
            Some(FiltrosPdf::Nomes(nomes)) if nomes.is_empty() => content.to_vec(),
            Some(FiltrosPdf::Nomes(nomes)) => {
                if let Some(params) = &stream.info.predictor {
                    validar_predictor(params)?;
                }
                let filtros = filtros_de_nomes(nomes);
                match executar_pipeline_com_predictor(
                    &filtros,
                    content,
                    stream.info.predictor.as_ref(),
                    &mut self.orcamento,
                    MAX_BYTES_PDF_OBJSTM,
                ) {
                    Ok(Some(saida)) => saida,
                    Ok(None) => {
                        return Err(CnisPdfError::new("PDF com ObjStm de filtro inválido."))
                    }
                    Err(erro) if erro.0 == ERRO_PREDICTOR_INVALIDO => {
                        let (primeira, pares) = validar_objstm_bruto_fallback(
                            content,
                            stream.info.first,
                            &mut self.orcamento,
                        )?;
                        self.registrar_ids_objstm(&pares)?;
                        self.objstms.insert(
                            container,
                            ObjStmValidado {
                                offset_cabecalho: offset,
                                data_start: stream.data_start,
                                comprimento,
                                conteudo: content.to_vec(),
                                primeira,
                                pares,
                            },
                        );
                        return Ok(());
                    }
                    Err(erro) => return Err(erro),
                }
            }
        };
        if efetivo.len() > MAX_BYTES_PDF_OBJSTM {
            return Err(CnisPdfError::new("PDF excede o limite de ObjStm."));
        }
        let pares = validar_indice_objstm(&efetivo, stream.info.first, &mut self.orcamento)?;
        self.registrar_ids_objstm(&pares)?;
        let primeira = usize::try_from(stream.info.first.unwrap_or(0))
            .map_err(|_| CnisPdfError::new("PDF com ObjStm com /First inválido."))?;
        self.objstms.insert(
            container,
            ObjStmValidado {
                offset_cabecalho: offset,
                data_start: stream.data_start,
                comprimento,
                conteudo: efetivo,
                primeira,
                pares,
            },
        );
        Ok(())
    }
}

fn validar_stream_com_tamanho(
    bytes: &[u8],
    data_start: usize,
    info: &InfoDictStream,
    orcamento: &mut OrcamentoPdf,
    length: usize,
) -> Result<(usize, Option<ParesObjStm>), CnisPdfError> {
    let fim = data_start
        .checked_add(length)
        .ok_or_else(|| CnisPdfError::new("PDF malformado: comprimento de stream inválido."))?;
    if fim > bytes.len() {
        return Err(CnisPdfError::new(
            "PDF malformado: stream fora dos limites do arquivo.",
        ));
    }
    let content = &bytes[data_start..fim];
    orcamento.cobrar_raw(content.len())?;
    if info.suspeito_xref() && content.len() > MAX_BYTES_PDF_XREF {
        return Err(CnisPdfError::new("PDF excede o limite de xref stream."));
    }
    if info.eh_objstm && content.len() > MAX_BYTES_PDF_OBJSTM {
        return Err(CnisPdfError::new("PDF excede o limite de ObjStm."));
    }
    let filtros_nomes: Option<Vec<FiltroPdf>> = match info.filtros.as_ref() {
        Some(FiltrosPdf::Nomes(nomes)) => Some(filtros_de_nomes(nomes)),
        _ => None,
    };
    let limite_max = if info.eh_objstm {
        MAX_BYTES_PDF_OBJSTM
    } else if info.suspeito_xref() {
        MAX_BYTES_PDF_XREF
    } else {
        MAX_BYTES_PDF_STREAM
    };
    let usa_predictor = info.eh_objstm || info.suspeito_xref();
    let mut predictor_falhou = false;
    let saida_nomes: Option<Option<Vec<u8>>> = if let Some(filtros) = &filtros_nomes {
        if !filtros.is_empty() {
            if let Some(params) = &info.predictor {
                validar_predictor(params)?;
            }
        }
        if usa_predictor {
            match executar_pipeline_com_predictor(
                filtros,
                content,
                info.predictor.as_ref(),
                orcamento,
                limite_max,
            ) {
                Ok(saida) => Some(saida),
                Err(erro) if info.eh_objstm && erro.0 == ERRO_PREDICTOR_INVALIDO => {
                    predictor_falhou = true;
                    None
                }
                Err(erro) => return Err(erro),
            }
        } else {
            let saida = executar_pipeline(filtros, content, orcamento, limite_max)?;
            Some(saida.map(|cow| cow.into_owned()))
        }
    } else {
        None
    };
    let mut pares_objstm: Option<Vec<(u32, usize)>> = None;
    if info.eh_objstm {
        if predictor_falhou {
            let (_, pares) = validar_objstm_bruto_fallback(content, info.first, orcamento)?;
            pares_objstm = Some(pares);
        } else {
            let efetivo: &[u8] = match info.filtros.as_ref() {
                Some(FiltrosPdf::Nomes(_)) => match &saida_nomes {
                    Some(Some(valor)) => valor.as_slice(),
                    _ => content,
                },
                _ => content,
            };
            let pares = validar_indice_objstm(efetivo, info.first, orcamento)?;
            pares_objstm = Some(pares);
        }
    }
    if info.suspeito_xref() {
        let efetivo_xref: &[u8] = match info.filtros.as_ref() {
            Some(FiltrosPdf::Complexo) => {
                return Err(CnisPdfError::new("PDF com xref stream de filtro inválido."))
            }
            Some(FiltrosPdf::Nomes(_)) => match &saida_nomes {
                Some(Some(valor)) => valor.as_slice(),
                _ => return Err(CnisPdfError::new("PDF com xref stream de filtro inválido.")),
            },
            _ => content,
        };
        let _ = decodificar_xref_stream_validado(info, efetivo_xref)?;
    }
    Ok((fim, pares_objstm))
}

fn validar_streams_bruto(bytes: &[u8]) -> Result<(), CnisPdfError> {
    let pass1 = escanear_pass1(bytes)?;
    validar_trailers_linear(bytes, &pass1.intervalos)?;
    let startxref = extrair_startxref(bytes)?;
    let xref_validada = validar_xref_completa(bytes, startxref, &pass1)?;
    let mut estado = EstadoValidacao::new(bytes, &pass1, &xref_validada.entradas);
    let mut total_streams = 0usize;
    let mut intervalos_finais: Vec<(usize, usize)> = Vec::new();
    varrer_tokens_objetos_pdf(bytes, |numero, geracao, inicio_cabecalho, after_obj| {
        let Some(stream) = extrair_stream_bruto(bytes, after_obj)? else {
            return Ok(None);
        };
        total_streams = total_streams.saturating_add(1);
        if total_streams > MAX_STREAMS_PDF {
            return Err(CnisPdfError::new("PDF excede o limite de streams."));
        }
        if stream.info.tem_encrypt {
            return Err(CnisPdfError::new("PDF cifrado não é suportado."));
        }
        if stream.info.eh_objstm {
            if let Ok(id) = u32::try_from(numero) {
                let pode_cache = matches!(
                    estado.xref.get(&id).copied(),
                    Some(EntradaXref::Normal { offset, geracao: 0 })
                        if offset == inicio_cabecalho && geracao == 0
                );
                if pode_cache {
                    estado.carregar_objstm(id, 0, &mut Vec::new())?;
                    let (offset_cache, data_start_cache, comprimento) = {
                        let Some(objstm) = estado.objstms.get(&id) else {
                            return Err(CnisPdfError::new("PDF com ObjStm não resolvido."));
                        };
                        (
                            objstm.offset_cabecalho,
                            objstm.data_start,
                            objstm.comprimento,
                        )
                    };
                    if offset_cache != inicio_cabecalho || data_start_cache != stream.data_start {
                        return Err(CnisPdfError::new("PDF com ObjStm inconsistente."));
                    }
                    let fim = stream.data_start.checked_add(comprimento).ok_or_else(|| {
                        CnisPdfError::new("PDF malformado: comprimento de stream inválido.")
                    })?;
                    if fim > bytes.len() {
                        return Err(CnisPdfError::new(
                            "PDF malformado: stream fora dos limites do arquivo.",
                        ));
                    }
                    intervalos_finais.push((stream.data_start, fim));
                    return Ok(Some(fim));
                }
            }
        }
        let comprimento = estado.resolver_tamanho(&stream.info, 0, &mut Vec::new())?;
        let (fim, pares_objstm) = validar_stream_com_tamanho(
            bytes,
            stream.data_start,
            &stream.info,
            &mut estado.orcamento,
            comprimento,
        )?;
        if let Some(pares) = pares_objstm {
            estado.registrar_ids_objstm(&pares)?;
        }
        intervalos_finais.push((stream.data_start, fim));
        Ok(Some(fim))
    })?;
    let intervalos_finais = IntervalosPdf::new(intervalos_finais);
    for alvo in &xref_validada.alvos {
        if intervalos_finais.contem(*alvo) {
            return Err(CnisPdfError::new(
                "PDF com xref/startxref apontando para dentro de payload de stream.",
            ));
        }
    }
    for entrada in xref_validada.entradas.values() {
        if let EntradaXref::Normal { offset, .. } = entrada {
            if intervalos_finais.contem(*offset) {
                return Err(CnisPdfError::new(
                    "PDF com xref apontando para dentro de payload de stream.",
                ));
            }
        }
    }
    let mut comprimidas: Vec<(u32, u32, u16)> = Vec::new();
    for (id, entrada) in &xref_validada.entradas {
        if let EntradaXref::Comprimido { container, indice } = entrada {
            comprimidas.push((*id, *container, *indice));
        }
    }
    for (id, container, indice) in comprimidas {
        let Some(EntradaXref::Normal { geracao, .. }) =
            xref_validada.entradas.get(&container).copied()
        else {
            return Err(CnisPdfError::new(
                "PDF com xref comprimida para container inválido.",
            ));
        };
        if geracao != 0 {
            return Err(CnisPdfError::new(
                "PDF com xref comprimida para container inválido.",
            ));
        }
        if !estado.objstms.contains_key(&container) {
            estado.carregar_objstm(container, 0, &mut Vec::new())?;
        }
        let Some(objstm) = estado.objstms.get(&container) else {
            return Err(CnisPdfError::new(
                "PDF com xref comprimida para container inválido.",
            ));
        };
        let Some((par_id, _)) = objstm.pares.get(indice as usize).copied() else {
            return Err(CnisPdfError::new(
                "PDF com xref comprimida com índice fora do ObjStm.",
            ));
        };
        if par_id != id {
            return Err(CnisPdfError::new("PDF com xref comprimida inconsistente."));
        }
    }
    Ok(())
}

const MAX_PROFUNDIDADE_RECURSOS_PDF: usize = 32;
const MAX_OPERACOES_CONTEUDO_PDF: usize = 100_000;
const MAX_TOKENS_CONTEUDO_PDF: usize = 200_000;
const MAX_OPERANDOS_POR_OPERACAO: usize = 4_096;
const MAX_NOS_RECURSOS_PDF: usize = 200_000;

struct StreamsParseadosDoc {
    tamanhos: HashMap<ObjectId, usize>,
    conteudos: HashMap<ObjectId, Vec<u8>>,
}

fn validar_streams_parseados(doc: &Document) -> Result<StreamsParseadosDoc, CnisPdfError> {
    let mut orcamento = OrcamentoPdf::default();
    let mut tamanhos: HashMap<ObjectId, usize> = HashMap::new();
    let mut conteudos: HashMap<ObjectId, Vec<u8>> = HashMap::new();
    for (id_objeto, objeto) in &doc.objects {
        let Object::Stream(stream) = objeto else {
            continue;
        };
        let filtros = match stream.filters() {
            Ok(filtros) if !filtros.is_empty() => filtros,
            Ok(_) => {
                tamanhos.insert(*id_objeto, 0);
                conteudos.insert(*id_objeto, Vec::new());
                continue;
            }
            Err(_) => {
                tamanhos.insert(*id_objeto, stream.content.len());
                continue;
            }
        };
        let nomes: Vec<Vec<u8>> = filtros.iter().map(|nome| nome.to_vec()).collect();
        let params = stream
            .dict
            .get(b"DecodeParms")
            .ok()
            .and_then(|valor| valor.as_dict().ok())
            .map(|params_dict| PredictorPdf {
                predictor: params_dict
                    .get(b"Predictor")
                    .ok()
                    .and_then(|valor| valor.as_i64().ok()),
                columns: params_dict
                    .get(b"Columns")
                    .ok()
                    .and_then(|valor| valor.as_i64().ok()),
                colors: params_dict
                    .get(b"Colors")
                    .ok()
                    .and_then(|valor| valor.as_i64().ok()),
                bits: params_dict
                    .get(b"BitsPerComponent")
                    .ok()
                    .and_then(|valor| valor.as_i64().ok()),
            });
        if let Some(params) = &params {
            validar_predictor(params)?;
        }
        orcamento.cobrar_raw(stream.content.len())?;
        let filtros = filtros_de_nomes(&nomes);
        let eh_objstm = stream.dict.has_type(b"ObjStm");
        let limite_max = if eh_objstm {
            MAX_BYTES_PDF_OBJSTM
        } else {
            MAX_BYTES_PDF_STREAM
        };
        let saida = executar_pipeline_com_predictor(
            &filtros,
            &stream.content,
            params.as_ref(),
            &mut orcamento,
            limite_max,
        )?;
        let tamanho = match saida {
            Some(valor) => {
                let tamanho = valor.len();
                conteudos.insert(*id_objeto, valor);
                tamanho
            }
            None => stream.content.len(),
        };
        if eh_objstm {
            let first = stream
                .dict
                .get(b"First")
                .ok()
                .and_then(|valor| valor.as_i64().ok());
            let efetivo: &[u8] = conteudos
                .get(id_objeto)
                .map(Vec::as_slice)
                .unwrap_or(stream.content.as_slice());
            validar_objstm_efetivo(efetivo, first, &mut orcamento)?;
        }
        tamanhos.insert(*id_objeto, tamanho);
    }
    Ok(StreamsParseadosDoc {
        tamanhos,
        conteudos,
    })
}

fn referencias_contents_limitadas(
    doc: &Document,
    page: &Dictionary,
) -> Result<Vec<ObjectId>, CnisPdfError> {
    let mut streams = Vec::new();
    let Ok(mut contents) = page.get(b"Contents") else {
        return Ok(streams);
    };
    let mut num_deref = 0usize;
    loop {
        match contents {
            Object::Reference(id) => match doc.objects.get(id) {
                None | Some(Object::Stream(_)) => {
                    if streams.len() >= MAX_REFS_CONTENTS_POR_PAGINA {
                        return Err(CnisPdfError::new(
                            "PDF excede o limite de referências em /Contents por página.",
                        ));
                    }
                    streams.push(*id);
                }
                Some(objeto) => {
                    num_deref += 1;
                    if num_deref < 128 {
                        contents = objeto;
                        continue;
                    }
                }
            },
            Object::Array(array) => {
                for conteudo in array {
                    if let Ok(id) = conteudo.as_reference() {
                        if streams.len() >= MAX_REFS_CONTENTS_POR_PAGINA {
                            return Err(CnisPdfError::new(
                                "PDF excede o limite de referências em /Contents por página.",
                            ));
                        }
                        streams.push(id);
                    }
                }
            }
            _ => {}
        }
        break;
    }
    Ok(streams)
}

fn validar_contents_paginas(
    doc: &Document,
    tamanhos: &HashMap<ObjectId, usize>,
    orcamento_conteudos: &mut OrcamentoPdf,
) -> Result<(), CnisPdfError> {
    let mut total_referencias = 0usize;
    for page_id in doc.get_pages().values() {
        let page = doc
            .get_dictionary(*page_id)
            .map_err(|_| CnisPdfError::new("Não foi possível abrir o PDF: página inválida."))?;
        let referencias = referencias_contents_limitadas(doc, page)?;
        if referencias.len() > MAX_REFS_CONTENTS_POR_PAGINA {
            return Err(CnisPdfError::new(
                "PDF excede o limite de referências em /Contents por página.",
            ));
        }
        total_referencias = total_referencias.saturating_add(referencias.len());
        if total_referencias > MAX_REFS_CONTENTS_PDF {
            return Err(CnisPdfError::new(
                "PDF excede o limite de referências em /Contents.",
            ));
        }
        for referencia in referencias {
            let Some(stream) = doc
                .get_object(referencia)
                .ok()
                .and_then(|objeto| objeto.as_stream().ok())
            else {
                continue;
            };
            let tamanho = tamanhos
                .get(&referencia)
                .copied()
                .unwrap_or(stream.content.len());
            orcamento_conteudos.cobrar(tamanho)?;
        }
    }
    Ok(())
}

fn erro_conteudo_pdf() -> CnisPdfError {
    CnisPdfError::new("PDF malformado: conteúdo de página inválido.")
}

fn contar_token_conteudo(tokens: &mut usize) -> Result<(), CnisPdfError> {
    *tokens = tokens.saturating_add(1);
    if *tokens > MAX_TOKENS_CONTEUDO_PDF {
        Err(CnisPdfError::new(
            "PDF excede o limite de tokens de conteúdo.",
        ))
    } else {
        Ok(())
    }
}

fn janela_inline_image(bytes: &[u8]) -> Option<(usize, usize)> {
    let inicio_bi = bytes.windows(2).position(|par| par == b"BI")?;
    let fim_ei = bytes[inicio_bi + 2..]
        .windows(2)
        .rposition(|par| par == b"EI")?;
    Some((inicio_bi, inicio_bi + 2 + fim_ei + 2))
}

/// Pré-contagem linear O(n) de tokens totais (operadores e operandos,
/// incluindo itens de arrays/dicionários e proteção conservadora para dados
/// binários de inline images) antes de `lopdf::content::Content::decode`.
fn contar_tokens_conteudo_limitado(bytes: &[u8], tokens: &mut usize) -> Result<(), CnisPdfError> {
    let mut janela_cache: Option<Option<(usize, usize)>> = None;
    let mut em_janela_inline = |pos: usize| {
        let janela = *janela_cache.get_or_insert_with(|| janela_inline_image(bytes));
        matches!(janela, Some((inicio, fim)) if pos >= inicio && pos < fim)
    };
    let mut pos = 0usize;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if is_pdf_whitespace(byte) {
            pos += 1;
            continue;
        }
        match byte {
            b'%' => {
                if em_janela_inline(pos) {
                    contar_token_conteudo(tokens)?;
                    pos += 1;
                } else {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos] != b'\r' && bytes[pos] != b'\n' {
                        pos += 1;
                    }
                }
            }
            b'(' => {
                contar_token_conteudo(tokens)?;
                if em_janela_inline(pos) {
                    pos += 1;
                } else {
                    pos = pular_string_literal_bytes(bytes, pos);
                }
            }
            b'<' => {
                contar_token_conteudo(tokens)?;
                if bytes.get(pos + 1) == Some(&b'<') {
                    pos += 2;
                } else if em_janela_inline(pos) {
                    pos += 1;
                } else {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos] != b'>' {
                        pos += 1;
                    }
                    if pos < bytes.len() {
                        pos += 1;
                    }
                }
            }
            b'>' => {
                contar_token_conteudo(tokens)?;
                if bytes.get(pos + 1) == Some(&b'>') {
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            b'/' => {
                let inicio = pos;
                contar_token_conteudo(tokens)?;
                pos += 1;
                if !em_janela_inline(inicio) {
                    while pos < bytes.len() && is_pdf_regular(bytes[pos]) {
                        pos += 1;
                    }
                }
            }
            b'[' | b']' | b')' | b'{' | b'}' => {
                contar_token_conteudo(tokens)?;
                pos += 1;
            }
            _ => {
                contar_token_conteudo(tokens)?;
                let resto = &bytes[pos..];
                if resto.starts_with(b"true") || resto.starts_with(b"null") {
                    pos += 4;
                } else if resto.starts_with(b"false") {
                    pos += 5;
                } else if byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.') {
                    let inicio = pos;
                    if matches!(byte, b'+' | b'-') {
                        pos += 1;
                    }
                    if pos < bytes.len() && bytes[pos].is_ascii_digit() {
                        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                            pos += 1;
                        }
                        if bytes.get(pos) == Some(&b'.') {
                            pos += 1;
                            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                                pos += 1;
                            }
                        }
                    } else if bytes.get(pos) == Some(&b'.')
                        && bytes.get(pos + 1).is_some_and(u8::is_ascii_digit)
                    {
                        pos += 1;
                        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                            pos += 1;
                        }
                    } else {
                        pos = inicio + 1;
                    }
                } else if byte.is_ascii_alphabetic() || matches!(byte, b'*' | b'\'' | b'"') {
                    while pos < bytes.len()
                        && (bytes[pos].is_ascii_alphabetic()
                            || matches!(bytes[pos], b'*' | b'\'' | b'"'))
                    {
                        pos += 1;
                    }
                } else {
                    pos += 1;
                }
            }
        }
    }
    Ok(())
}

fn primeiro_nome_operando(operation: &lopdf::content::Operation) -> Result<Vec<u8>, CnisPdfError> {
    let primeiro = operation
        .operands
        .first()
        .ok_or_else(|| CnisPdfError::new("PDF malformado: operando de conteúdo ausente."))?;
    let nome = primeiro
        .as_name()
        .map_err(|_| CnisPdfError::new("PDF malformado: operando de conteúdo inválido."))?;
    Ok(nome.to_vec())
}

fn resolver_dicionario_recursos<'a>(
    doc: &'a Document,
    objeto: &'a Object,
) -> Option<&'a Dictionary> {
    let mut atual = objeto;
    for _ in 0..MAX_PROFUNDIDADE_RECURSOS_PDF {
        match atual {
            Object::Reference(id) => atual = doc.get_object(*id).ok()?,
            Object::Dictionary(dicionario) => return Some(dicionario),
            _ => return None,
        }
    }
    None
}

fn resolver_stream_recursos<'a>(
    doc: &'a Document,
    objeto: &'a Object,
) -> Result<(Option<ObjectId>, &'a lopdf::Stream), CnisPdfError> {
    let mut atual = objeto;
    let mut id_stream: Option<ObjectId> = None;
    for _ in 0..MAX_PROFUNDIDADE_RECURSOS_PDF {
        match atual {
            Object::Reference(id) => {
                if id_stream == Some(*id) {
                    return Err(CnisPdfError::new("PDF com ciclo em referência de recurso."));
                }
                id_stream = Some(*id);
                atual = doc
                    .get_object(*id)
                    .map_err(|_| CnisPdfError::new("PDF com recurso referenciado ausente."))?;
            }
            Object::Stream(stream) => return Ok((id_stream, stream)),
            _ => return Err(CnisPdfError::new("PDF com recurso que não é stream.")),
        }
    }
    Err(CnisPdfError::new(
        "PDF excede a profundidade de referências de recurso.",
    ))
}

fn dicionario_recurso<'a>(
    doc: &'a Document,
    recursos: &'a Dictionary,
    chave: &[u8],
) -> Option<&'a Dictionary> {
    let objeto = recursos.get(chave).ok()?;
    resolver_dicionario_recursos(doc, objeto)
}

fn conteudo_efetivo_stream<'a>(
    doc: &'a Document,
    id_stream: Option<ObjectId>,
    stream: &'a lopdf::Stream,
    conteudos: &'a HashMap<ObjectId, Vec<u8>>,
) -> &'a [u8] {
    if let Some(id) = id_stream {
        if let Some(conteudo) = conteudos.get(&id) {
            return conteudo.as_slice();
        }
    }
    let _ = doc;
    stream.content.as_slice()
}

fn coletar_streams_recursos<'a>(
    doc: &'a Document,
    objeto: &'a Object,
    id_objeto: Option<ObjectId>,
    visitados: &mut HashSet<ObjectId>,
    profundidade: usize,
    nos: &mut usize,
    saida: &mut Vec<(Option<ObjectId>, &'a lopdf::Stream)>,
) -> Result<(), CnisPdfError> {
    if profundidade > MAX_PROFUNDIDADE_RECURSOS_PDF {
        return Err(CnisPdfError::new("PDF excede a profundidade de recursos."));
    }
    *nos = nos.saturating_add(1);
    if *nos > MAX_NOS_RECURSOS_PDF {
        return Err(CnisPdfError::new("PDF excede o limite de nós de recursos."));
    }
    match objeto {
        Object::Reference(id) => {
            if !visitados.insert(*id) {
                return Ok(());
            }
            let Some(alvo) = doc.get_object(*id).ok() else {
                return Err(CnisPdfError::new("PDF com referência de recurso ausente."));
            };
            coletar_streams_recursos(
                doc,
                alvo,
                Some(*id),
                visitados,
                profundidade + 1,
                nos,
                saida,
            )
        }
        Object::Stream(stream) => {
            saida.push((id_objeto, stream));
            Ok(())
        }
        Object::Dictionary(dicionario) => {
            for (_chave, valor) in dicionario.iter() {
                if matches!(
                    valor,
                    Object::Reference(_)
                        | Object::Dictionary(_)
                        | Object::Array(_)
                        | Object::Stream(_)
                ) {
                    coletar_streams_recursos(
                        doc,
                        valor,
                        None,
                        visitados,
                        profundidade + 1,
                        nos,
                        saida,
                    )?;
                }
            }
            Ok(())
        }
        Object::Array(array) => {
            for valor in array {
                if matches!(
                    valor,
                    Object::Reference(_)
                        | Object::Dictionary(_)
                        | Object::Array(_)
                        | Object::Stream(_)
                ) {
                    coletar_streams_recursos(
                        doc,
                        valor,
                        None,
                        visitados,
                        profundidade + 1,
                        nos,
                        saida,
                    )?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

struct EstadoRecursos<'a> {
    orcamento: &'a mut OrcamentoPdf,
    operacoes: usize,
    tokens: usize,
    nos: usize,
}

fn cobrar_streams_recursos<'a>(
    doc: &'a Document,
    tamanhos: &HashMap<ObjectId, usize>,
    estado: &mut EstadoRecursos<'_>,
    objeto: &'a Object,
) -> Result<(), CnisPdfError> {
    let mut visitados: HashSet<ObjectId> = HashSet::new();
    let mut streams: Vec<(Option<ObjectId>, &'a lopdf::Stream)> = Vec::new();
    coletar_streams_recursos(
        doc,
        objeto,
        None,
        &mut visitados,
        0,
        &mut estado.nos,
        &mut streams,
    )?;
    for (id_stream, stream) in streams {
        let tamanho = id_stream
            .and_then(|id| tamanhos.get(&id).copied())
            .unwrap_or(stream.content.len());
        estado.orcamento.cobrar(tamanho)?;
    }
    Ok(())
}

fn cobrar_stream_xobject(
    tamanhos: &HashMap<ObjectId, usize>,
    estado: &mut EstadoRecursos<'_>,
    id_stream: Option<ObjectId>,
    stream: &lopdf::Stream,
) -> Result<(), CnisPdfError> {
    let tamanho = id_stream
        .and_then(|id| tamanhos.get(&id).copied())
        .unwrap_or(stream.content.len());
    estado.orcamento.cobrar(tamanho)
}

fn verificar_ciclo_xobject_nao_form(
    doc: &Document,
    id_stream: Option<ObjectId>,
    stream: &lopdf::Stream,
    conteudos: &HashMap<ObjectId, Vec<u8>>,
    recursos_pai: &Dictionary,
    xobject_stack: &[ObjectId],
) -> Result<(), CnisPdfError> {
    let bytes = conteudo_efetivo_stream(doc, id_stream, stream, conteudos);
    if bytes.len() > 256 * 1024 || !bytes.windows(2).any(|par| par == b"Do") {
        return Ok(());
    }
    let Ok(content) = lopdf::content::Content::decode(bytes) else {
        return Ok(());
    };
    let recursos = recursos_do_form(doc, stream, Some(recursos_pai));
    for operation in &content.operations {
        if operation.operator != "Do" {
            continue;
        }
        let Some(nome) = operation
            .operands
            .first()
            .and_then(|operand| operand.as_name().ok())
        else {
            continue;
        };
        let Some(recursos) = recursos else {
            continue;
        };
        let Some(xobjects) = dicionario_recurso(doc, recursos, b"XObject") else {
            continue;
        };
        let Ok(objeto) = xobjects.get(nome) else {
            continue;
        };
        let Ok((id_alvo, _)) = resolver_stream_recursos(doc, objeto) else {
            continue;
        };
        if id_alvo.is_some_and(|id| xobject_stack.contains(&id)) {
            return Err(CnisPdfError::new("PDF com ciclo de XObject."));
        }
    }
    Ok(())
}

fn recursos_do_form<'a>(
    doc: &'a Document,
    stream: &'a lopdf::Stream,
    pai: Option<&'a Dictionary>,
) -> Option<&'a Dictionary> {
    if let Ok(valor) = stream.dict.get(b"Resources") {
        if let Some(dicionario) = resolver_dicionario_recursos(doc, valor) {
            return Some(dicionario);
        }
    }
    pai
}

fn recursos_herdados_validados<'a>(
    doc: &'a Document,
    page: &'a Dictionary,
) -> Result<Option<&'a Dictionary>, CnisPdfError> {
    let mut atual = page;
    let mut pais: HashSet<ObjectId> = HashSet::new();
    for _ in 0..MAX_PROFUNDIDADE_RECURSOS_PDF {
        if let Ok(valor) = atual.get(b"Resources") {
            if let Some(dicionario) = resolver_dicionario_recursos(doc, valor) {
                return Ok(Some(dicionario));
            }
        }
        let Some(parent_id) = atual
            .get(b"Parent")
            .ok()
            .and_then(|parent| parent.as_reference().ok())
        else {
            return Ok(None);
        };
        if !pais.insert(parent_id) {
            return Err(CnisPdfError::new(
                "PDF com ciclo em /Parent na herança de /Resources.",
            ));
        }
        let Ok(parent) = doc.get_dictionary(parent_id) else {
            return Ok(None);
        };
        atual = parent;
    }
    Err(CnisPdfError::new(
        "PDF excede a profundidade de herança de /Resources.",
    ))
}

#[allow(clippy::too_many_arguments)]
fn processar_stream_recursos<'a>(
    doc: &'a Document,
    tamanhos: &HashMap<ObjectId, usize>,
    conteudos: &'a HashMap<ObjectId, Vec<u8>>,
    estado: &mut EstadoRecursos<'_>,
    bytes: &[u8],
    recursos: Option<&'a Dictionary>,
    xobject_stack: &mut Vec<ObjectId>,
    fontes_carregadas: &mut HashSet<Vec<u8>>,
    profundidade: usize,
) -> Result<(), CnisPdfError> {
    contar_tokens_conteudo_limitado(bytes, &mut estado.tokens)?;
    let content = lopdf::content::Content::decode(bytes).map_err(|_| erro_conteudo_pdf())?;
    estado.operacoes = estado.operacoes.saturating_add(content.operations.len());
    if estado.operacoes > MAX_OPERACOES_CONTEUDO_PDF {
        return Err(CnisPdfError::new(
            "PDF excede o limite de operações de conteúdo.",
        ));
    }
    for operation in &content.operations {
        if operation.operands.len() > MAX_OPERANDOS_POR_OPERACAO {
            return Err(CnisPdfError::new(
                "PDF excede o limite de operandos por operação.",
            ));
        }
        match operation.operator.as_str() {
            "Do" => {
                let nome = primeiro_nome_operando(operation)?;
                let Some(recursos) = recursos else {
                    return Err(CnisPdfError::new("PDF com /XObject ausente em /Do."));
                };
                let xobjects = dicionario_recurso(doc, recursos, b"XObject")
                    .ok_or_else(|| CnisPdfError::new("PDF com /XObject ausente em /Do."))?;
                let objeto = xobjects
                    .get(&nome)
                    .map_err(|_| CnisPdfError::new("PDF com /Do para XObject inexistente."))?;
                let (id_stream, stream) = resolver_stream_recursos(doc, objeto)?;
                cobrar_stream_xobject(tamanhos, estado, id_stream, stream)?;
                let subtipo = stream
                    .dict
                    .get(b"Subtype")
                    .ok()
                    .and_then(|valor| objeto_resolvido(doc, valor))
                    .and_then(|valor| valor.as_name().ok())
                    .ok_or_else(|| {
                        CnisPdfError::new("PDF malformado: XObject sem /Subtype válido.")
                    })?;
                if subtipo != b"Form".as_slice() && subtipo != b"Image".as_slice() {
                    return Err(CnisPdfError::new(
                        "PDF malformado: /Subtype inválido em XObject.",
                    ));
                }
                if let Some(id) = id_stream {
                    if xobject_stack.contains(&id) {
                        return Err(CnisPdfError::new("PDF com ciclo de XObject."));
                    }
                }
                if profundidade >= MAX_PROFUNDIDADE_RECURSOS_PDF {
                    return Err(CnisPdfError::new("PDF excede a profundidade de XObject."));
                }
                if subtipo == b"Image".as_slice() {
                    if let Some(id) = id_stream {
                        xobject_stack.push(id);
                    }
                    let resultado = verificar_ciclo_xobject_nao_form(
                        doc,
                        id_stream,
                        stream,
                        conteudos,
                        recursos,
                        xobject_stack,
                    );
                    if id_stream.is_some() {
                        xobject_stack.pop();
                    }
                    resultado?;
                    continue;
                }
                let conteudo_xf = conteudo_efetivo_stream(doc, id_stream, stream, conteudos);
                let prox_recursos = recursos_do_form(doc, stream, Some(recursos));
                if let Some(id) = id_stream {
                    xobject_stack.push(id);
                }
                let resultado = processar_stream_recursos(
                    doc,
                    tamanhos,
                    conteudos,
                    estado,
                    conteudo_xf,
                    prox_recursos,
                    xobject_stack,
                    fontes_carregadas,
                    profundidade + 1,
                );
                if id_stream.is_some() {
                    xobject_stack.pop();
                }
                resultado?;
            }
            "Tf" => {
                let nome = primeiro_nome_operando(operation)?;
                if !fontes_carregadas.contains(&nome) {
                    let Some(recursos) = recursos else {
                        return Err(CnisPdfError::new("PDF com /Font ausente em Tf."));
                    };
                    let fontes = dicionario_recurso(doc, recursos, b"Font")
                        .ok_or_else(|| CnisPdfError::new("PDF com /Font ausente em Tf."))?;
                    let objeto = fontes
                        .get(&nome)
                        .map_err(|_| CnisPdfError::new("PDF com Tf para fonte inexistente."))?;
                    if resolver_dicionario_recursos(doc, objeto).is_none() {
                        return Err(CnisPdfError::new("PDF com fonte inválida em Tf."));
                    }
                    fontes_carregadas.insert(nome);
                    cobrar_streams_recursos(doc, tamanhos, estado, objeto)?;
                }
            }
            "cs" | "CS" => {
                let nome = primeiro_nome_operando(operation)?;
                if matches!(
                    nome.as_slice(),
                    b"DeviceGray" | b"DeviceRGB" | b"DeviceCMYK" | b"Pattern"
                ) {
                    continue;
                }
                let Some(recursos) = recursos else {
                    return Err(CnisPdfError::new("PDF com /ColorSpace ausente em cs/CS."));
                };
                let color_spaces = dicionario_recurso(doc, recursos, b"ColorSpace")
                    .ok_or_else(|| CnisPdfError::new("PDF com /ColorSpace ausente em cs/CS."))?;
                let objeto = color_spaces
                    .get(&nome)
                    .map_err(|_| CnisPdfError::new("PDF com cs/CS para ColorSpace inexistente."))?;
                cobrar_streams_recursos(doc, tamanhos, estado, objeto)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validar_recursos_paginas(
    doc: &Document,
    tamanhos: &HashMap<ObjectId, usize>,
    conteudos: &HashMap<ObjectId, Vec<u8>>,
    orcamento: &mut OrcamentoPdf,
) -> Result<(), CnisPdfError> {
    let mut estado = EstadoRecursos {
        orcamento,
        operacoes: 0,
        tokens: 0,
        nos: 0,
    };
    for page_id in doc.get_pages().values() {
        let page = doc
            .get_dictionary(*page_id)
            .map_err(|_| CnisPdfError::new("Não foi possível abrir o PDF: página inválida."))?;
        let recursos = recursos_herdados_validados(doc, page)?;
        let referencias = referencias_contents_limitadas(doc, page)?;
        let mut conteudo_pagina = Vec::new();
        for referencia in referencias {
            let Some(stream) = doc
                .get_object(referencia)
                .ok()
                .and_then(|objeto| objeto.as_stream().ok())
            else {
                continue;
            };
            let bytes = conteudo_efetivo_stream(doc, Some(referencia), stream, conteudos);
            if conteudo_pagina.len().saturating_add(bytes.len())
                > MAX_BYTES_PDF_DESCOMPRIMIDOS.saturating_add(MAX_REFS_CONTENTS_PDF)
            {
                return Err(CnisPdfError::new("PDF excede o limite de descompressão."));
            }
            conteudo_pagina.extend_from_slice(bytes);
            conteudo_pagina.push(b'\n');
        }
        let mut xobject_stack = Vec::new();
        let mut fontes_carregadas = HashSet::new();
        processar_stream_recursos(
            doc,
            tamanhos,
            conteudos,
            &mut estado,
            &conteudo_pagina,
            recursos,
            &mut xobject_stack,
            &mut fontes_carregadas,
            0,
        )?;
    }
    Ok(())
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

/// Pré-valida a estrutura do PDF: primeiro percorre os streams brutos (todos
/// os filtros, pipelines compostos, predictors, `ObjStm` e recusa de PDFs
/// cifrados/LZW) antes de qualquer descompressão do `lopdf`; depois abre o
/// documento com lopdf para checar páginas, `/MediaBox` (direta ou herdada),
/// revalidar os streams parseados e limitar as referências de `/Contents`
/// (quantidade e bytes descompactados por ocorrência) antes da extração.
/// Evita que entradas malformadas derrubem o processo via `panic`/OOM do
/// pdf-extract.
fn validar_pdf_estrutura(bytes: &[u8], max_paginas: usize) -> Result<(), CnisPdfError> {
    validar_streams_bruto(bytes)?;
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
    let parseados = validar_streams_parseados(&doc)?;
    let mut orcamento_extracao = OrcamentoPdf::default();
    validar_contents_paginas(&doc, &parseados.tamanhos, &mut orcamento_extracao)?;
    validar_recursos_paginas(
        &doc,
        &parseados.tamanhos,
        &parseados.conteudos,
        &mut orcamento_extracao,
    )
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
///
/// Neste crate, `lopdf` é compilado com `default-features = false` (sem
/// `rayon`). Consumidores externos cujo grafo de dependências unifique a
/// feature `rayon` do `lopdf` devem configurar `RAYON_NUM_THREADS` na
/// inicialização do binário, antes de criar threads, sem chamar
/// `std::env::set_var` em código de biblioteca multithread.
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
            decode_flate_limitado(&comprimido, MAX_BYTES_PDF_STREAM),
            Err(ErroDescompressao::Excedeu)
        ));
    }

    #[test]
    fn contar_tokens_objstm_conta_como_split_whitespace_e_rejeita_nbsp() {
        assert_eq!(contar_tokens_objstm(b"1 0 2 0 ").unwrap_or(0), 4);
        let erro = contar_tokens_objstm("1\u{00A0}0\u{00A0}".as_bytes()).unwrap_err();
        assert!(erro.0.contains("ObjStm"));
        let erro = contar_tokens_objstm("1\u{2003}0\u{2003}".as_bytes()).unwrap_err();
        assert!(erro.0.contains("ObjStm"));
        let mut acima = Vec::new();
        for indice in 0..(MAX_TOKENS_OBJSTM_STREAM / 2 + 1) {
            acima.extend_from_slice(format!("{indice} 0 ").as_bytes());
        }
        let erro = contar_tokens_objstm(&acima).unwrap_err();
        assert!(erro.0.contains("limite de objetos em ObjStm"));
    }

    #[test]
    fn validar_predictor_considera_bits_menores_que_8() {
        let ok = PredictorPdf {
            predictor: Some(12),
            columns: Some(2_000_000),
            colors: Some(1),
            bits: Some(1),
        };
        assert!(validar_predictor(&ok).is_ok());
        let no_limite = PredictorPdf {
            predictor: Some(12),
            columns: Some(MAX_PREDICTOR_ROW_PDF as i64),
            colors: Some(1),
            bits: Some(1),
        };
        assert!(validar_predictor(&no_limite).is_ok());
        let consumidor_33m = PredictorPdf {
            predictor: Some(12),
            columns: Some(33_000_000),
            colors: Some(1),
            bits: Some(1),
        };
        let erro = validar_predictor(&consumidor_33m).unwrap_err();
        assert!(erro.0.contains("predictor"));
        let acima_limite = PredictorPdf {
            predictor: Some(12),
            columns: Some(MAX_PREDICTOR_ROW_PDF as i64 + 1),
            colors: Some(1),
            bits: Some(1),
        };
        let erro = validar_predictor(&acima_limite).unwrap_err();
        assert!(erro.0.contains("predictor"));
    }

    #[test]
    fn contar_tokens_conteudo_limita_operandos_colados_e_inline_images() {
        let mut tokens = 0usize;
        assert!(contar_tokens_conteudo_limitado(
            b"BT /F1 12 Tf (Extrato CNIS 01/2024) Tj ET",
            &mut tokens
        )
        .is_ok());
        assert_eq!(tokens, 7);

        let mut tokens_colados = 0usize;
        assert!(contar_tokens_conteudo_limitado(b"/X1 0Do /F1 12Tf", &mut tokens_colados).is_ok());
        assert_eq!(tokens_colados, 6);

        let mut tokens_inline_valido = 0usize;
        assert!(contar_tokens_conteudo_limitado(
            b"BI /W 1 /H 1 /BPC 8 /CS /Gray ID A EI BT /F1 12 Tf (Extrato CNIS) Tj ET",
            &mut tokens_inline_valido
        )
        .is_ok());

        for caso in [
            "0 ".repeat(MAX_TOKENS_CONTEUDO_PDF + 1).into_bytes(),
            format!("[{}]", "0 ".repeat(MAX_TOKENS_CONTEUDO_PDF)).into_bytes(),
            "() ".repeat(MAX_TOKENS_CONTEUDO_PDF + 1).into_bytes(),
            "/A ".repeat(MAX_TOKENS_CONTEUDO_PDF + 1).into_bytes(),
            "true".repeat(MAX_TOKENS_CONTEUDO_PDF + 1).into_bytes(),
            "-1".repeat(MAX_TOKENS_CONTEUDO_PDF + 1).into_bytes(),
            format!(
                "BI /W 1 /H 1 /BPC 8 /CS /Gray ID (EI {} q",
                "0 ".repeat(MAX_TOKENS_CONTEUDO_PDF + 1)
            )
            .into_bytes(),
            format!(
                "BI /W 1 /H 1 /BPC 8 /CS /Gray ID %EI {} q",
                "0 ".repeat(MAX_TOKENS_CONTEUDO_PDF + 1)
            )
            .into_bytes(),
            format!(
                "BI /W 1 /H 1 /BPC 8 /CS /Gray ID <EI {} q",
                "0 ".repeat(MAX_TOKENS_CONTEUDO_PDF + 1)
            )
            .into_bytes(),
        ] {
            let mut contador = 0usize;
            let erro = contar_tokens_conteudo_limitado(&caso, &mut contador).unwrap_err();
            assert!(erro.0.contains("limite de tokens"), "{}", erro.0);
        }
    }
}
