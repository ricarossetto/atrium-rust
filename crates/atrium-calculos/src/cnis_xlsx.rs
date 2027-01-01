//! Leitura de planilha XLSX (primeira aba) a partir de base64.
//!
//! Implementação pura Rust: `base64` para decodificar o payload, validação
//! estrutural do ZIP/XML (limites de tamanho, descompressão, dimensões e
//! referências de células) e `calamine` para abrir o XLSX e ler células
//! (texto, número, data). Não há C, OpenSSL nem rede; apenas as primitivas de
//! planilha.

use crate::cnis_extrato::CnisExtratoError;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use calamine::{open_workbook_from_rs, Data, ExcelDateTime, Reader, Xlsx};
use chrono::Datelike;
use quick_xml::{events::Event, Reader as XmlReader};
use std::collections::{BTreeSet, HashSet};
use std::io::{Cursor, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Limites de entrada do XLSX (aplicados antes de decodificar/materializar).
pub const MAX_BYTES_XLSX: usize = 20 * 1024 * 1024;
/// Teto total de bytes descompactados do ZIP (proteção contra zip bomb).
pub const MAX_BYTES_XLSX_DESCOMPRIMIDOS: usize = 32 * 1024 * 1024;
/// Quantidade máxima de entradas no ZIP.
pub const MAX_ENTRADAS_XLSX: usize = 2_048;
/// Limites da primeira aba (alinham `MAX_LINHAS` de `cnis_planilha`).
pub const MAX_LINHAS_XLSX: usize = 5_000;
pub const MAX_COLUNAS_XLSX: usize = 1_024;
pub const MAX_CELULAS_XLSX: usize = 500_000;
pub const MAX_SHARED_STRINGS_XLSX: usize = 200_000;

fn limite_base64(max_bytes: usize) -> usize {
    (max_bytes.saturating_add(2) / 3).saturating_mul(4)
}

fn erro_xlsx_limite() -> CnisExtratoError {
    CnisExtratoError::new(format!("XLSX acima do limite de {} bytes.", MAX_BYTES_XLSX))
}

fn erro_xlsx_invalido(detalhe: impl AsRef<str>) -> CnisExtratoError {
    CnisExtratoError::new(format!(
        "O conteúdo não é um XLSX válido (zip/xml): {}",
        detalhe.as_ref()
    ))
}

/// Decodifica o payload base64, com erro tipado em pt-BR. Rejeita payload
/// grande antes de alocar e tolera espaços/quebras e alfabeto URL-safe
/// (aproximando `Buffer.from(base64, 'base64')` do Node).
pub fn decodificar_base64(base64: &str) -> Result<Vec<u8>, CnisExtratoError> {
    let limite = limite_base64(MAX_BYTES_XLSX);
    let mut significantes = 0usize;
    for byte in base64.bytes() {
        if !byte.is_ascii_whitespace() {
            significantes += 1;
            if significantes > limite {
                return Err(erro_xlsx_limite());
            }
        }
    }
    let limpo: Vec<u8> = base64
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if limpo.is_empty() {
        return Ok(Vec::new());
    }
    let decodificado = STANDARD
        .decode(&limpo)
        .or_else(|_| STANDARD_NO_PAD.decode(&limpo))
        .or_else(|_| URL_SAFE.decode(&limpo))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&limpo))
        .map_err(|_| CnisExtratoError::new("Base64 inválido no campo base64."))?;
    if decodificado.len() > MAX_BYTES_XLSX {
        return Err(erro_xlsx_limite());
    }
    Ok(decodificado)
}

/// Converte uma célula do XLSX em texto, espelhando os comportamentos do
/// Senda (`competenciaDeCelula`/`valorDeCelula` para números e datas):
/// - texto -> string;
/// - número em 20000..=60000 -> competência do mês da data (serial Excel);
/// - número de 6 dígitos (parte inteira) com mês 01..=12 -> competência
///   `AAAA-MM`;
/// - demais números positivos -> valor com 2 casas (`3000` -> `3000.00`).
fn celula_para_texto(celula: &Data) -> String {
    match celula {
        Data::String(s) => s.clone(),
        Data::Int(i) => celula_de_numero(*i as f64),
        Data::Float(f) => celula_de_numero(*f),
        Data::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Data::DateTime(dt) => celula_de_data(dt),
        _ => String::new(),
    }
}

fn celula_de_numero(n: f64) -> String {
    if !n.is_finite() {
        return String::new();
    }
    if (20000.0..=60000.0).contains(&n) {
        return competencia_de_serial(n).unwrap_or_default();
    }
    if (100_000.0..1_000_000.0).contains(&n) {
        let truncado = n.trunc() as i64;
        let mes = truncado % 100;
        if (1..=12).contains(&mes) {
            return format!("{}-{:02}", truncado / 100, mes);
        }
    }
    if n > 0.0 {
        format!("{n:.2}")
    } else {
        String::new()
    }
}

fn celula_de_data(dt: &ExcelDateTime) -> String {
    let n = dt.as_f64();
    if !(20000.0..=60000.0).contains(&n) {
        return String::new();
    }
    // `as_datetime` leva em conta a flag `is_1904` do livro.
    match dt.as_datetime() {
        Some(data) => format!("{:04}-{:02}", data.year(), data.month()),
        None => competencia_de_serial(n).unwrap_or_default(),
    }
}

fn competencia_de_serial(n: f64) -> Option<String> {
    let serial = n.round() as i64;
    let (ano, mes) = excel_serial_para_ano_mes(serial)?;
    Some(format!("{ano}-{mes:02}"))
}

/// Converte o serial numérico de uma data do Excel (base 1899-12-30)
/// para o par (ano, mês).
fn excel_serial_para_ano_mes(serial: i64) -> Option<(i32, u32)> {
    // 1970-01-01 = serial 25569 no Excel.
    let dias = serial.checked_sub(25569)?;
    let (ano, mes, _) = civil_da_dias(dias);
    if (1..=12).contains(&mes) {
        Some((ano, mes))
    } else {
        None
    }
}

/// Algoritmo civil de Howard Hinnant (dias desde 1970-01-01 -> (ano, mês, dia)).
fn civil_da_dias(dias: i64) -> (i32, u32, u32) {
    let z = dias + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dia = doy - (153 * mp + 2) / 5 + 1;
    let mes = if mp < 10 { mp + 3 } else { mp - 9 };
    let ano = if mes <= 2 { y + 1 } else { y };
    (ano as i32, mes as u32, dia as u32)
}

fn atributo(elemento: &quick_xml::events::BytesStart<'_>, nome: &[u8]) -> Option<String> {
    for atributo in elemento.attributes() {
        let atributo = atributo.ok()?;
        if atributo.key.as_ref() == nome {
            return Some(String::from_utf8_lossy(atributo.value.as_ref()).into_owned());
        }
    }
    None
}

fn parse_ref_a1(texto: &str) -> Result<(u32, u32), CnisExtratoError> {
    let texto = texto.trim();
    let bytes = texto.as_bytes();
    if bytes.is_empty() {
        return Err(erro_xlsx_invalido("referência de célula vazia"));
    }
    let mut coluna: u32 = 0;
    let mut indice = 0usize;
    while indice < bytes.len() && bytes[indice].is_ascii_alphabetic() {
        let letra = bytes[indice].to_ascii_uppercase() - b'A';
        coluna = coluna
            .checked_mul(26)
            .and_then(|valor| valor.checked_add(u32::from(letra) + 1))
            .ok_or_else(|| erro_xlsx_invalido("coluna fora do intervalo"))?;
        if coluna > 16_384 {
            return Err(erro_xlsx_invalido("coluna fora do intervalo"));
        }
        indice += 1;
    }
    if coluna == 0 || indice >= bytes.len() {
        return Err(erro_xlsx_invalido("referência de célula inválida"));
    }
    let mut linha: u32 = 0;
    while indice < bytes.len() {
        let byte = bytes[indice];
        if !byte.is_ascii_digit() {
            return Err(erro_xlsx_invalido("referência de célula inválida"));
        }
        linha = linha
            .checked_mul(10)
            .and_then(|valor| valor.checked_add(u32::from(byte - b'0')))
            .ok_or_else(|| erro_xlsx_invalido("linha fora do intervalo"))?;
        if linha > 1_048_576 {
            return Err(erro_xlsx_invalido("linha fora do intervalo"));
        }
        indice += 1;
    }
    if linha == 0 {
        return Err(erro_xlsx_invalido("referência de célula inválida"));
    }
    Ok((linha - 1, coluna - 1))
}

fn validar_intervalo_dimensao(inicio: (u32, u32), fim: (u32, u32)) -> Result<(), CnisExtratoError> {
    if inicio.0 > fim.0 || inicio.1 > fim.1 {
        return Err(CnisExtratoError::new(
            "Dimensão do XLSX invertida ou inválida.",
        ));
    }
    let linhas = u64::from(fim.0 - inicio.0) + 1;
    let colunas = u64::from(fim.1 - inicio.1) + 1;
    if linhas > MAX_LINHAS_XLSX as u64 || colunas > MAX_COLUNAS_XLSX as u64 {
        return Err(CnisExtratoError::new(
            "Planilha XLSX excede os limites de linhas ou colunas.",
        ));
    }
    if linhas.saturating_mul(colunas) > MAX_CELULAS_XLSX as u64 {
        return Err(CnisExtratoError::new(
            "Planilha XLSX excede o limite de células.",
        ));
    }
    Ok(())
}

fn validar_dimension(texto: &str) -> Result<(), CnisExtratoError> {
    let partes: Vec<&str> = texto.split(':').collect();
    match partes.as_slice() {
        [unica] => {
            let inicio = parse_ref_a1(unica)?;
            validar_intervalo_dimensao(inicio, inicio)
        }
        [inicio, fim] => {
            let inicio = parse_ref_a1(inicio)?;
            let fim = parse_ref_a1(fim)?;
            validar_intervalo_dimensao(inicio, fim)
        }
        _ => Err(erro_xlsx_invalido("dimensão com formato inválido")),
    }
}

struct CelulaAtual {
    shared: bool,
    lendo_valor: bool,
    valor: String,
}

struct ValidacaoPlanilha {
    shared_strings: usize,
    row_index: u32,
    col_index: u32,
    min_row: u32,
    max_row: u32,
    min_col: u32,
    max_col: u32,
    total_celulas: usize,
    celula: Option<CelulaAtual>,
}

impl ValidacaoPlanilha {
    fn new(shared_strings: usize) -> Self {
        Self {
            shared_strings,
            row_index: 0,
            col_index: 0,
            min_row: u32::MAX,
            max_row: 0,
            min_col: u32::MAX,
            max_col: 0,
            total_celulas: 0,
            celula: None,
        }
    }

    fn registrar_celula(&mut self, linha: u32, coluna: u32) -> Result<(), CnisExtratoError> {
        if linha as usize >= MAX_LINHAS_XLSX || coluna as usize >= MAX_COLUNAS_XLSX {
            return Err(CnisExtratoError::new(
                "Planilha XLSX excede os limites de linhas ou colunas.",
            ));
        }
        self.total_celulas = self.total_celulas.saturating_add(1);
        if self.total_celulas > MAX_CELULAS_XLSX {
            return Err(CnisExtratoError::new(
                "Planilha XLSX excede o limite de células.",
            ));
        }
        self.min_row = self.min_row.min(linha);
        self.max_row = self.max_row.max(linha);
        self.min_col = self.min_col.min(coluna);
        self.max_col = self.max_col.max(coluna);
        let linhas = u64::from(self.max_row - self.min_row) + 1;
        let colunas = u64::from(self.max_col - self.min_col) + 1;
        if linhas.saturating_mul(colunas) > MAX_CELULAS_XLSX as u64 {
            return Err(CnisExtratoError::new(
                "Planilha XLSX excede o limite de células da matriz.",
            ));
        }
        Ok(())
    }

    fn inicio(
        &mut self,
        elemento: &quick_xml::events::BytesStart<'_>,
        vazio: bool,
    ) -> Result<(), CnisExtratoError> {
        let nome = elemento.local_name();
        match nome.as_ref() {
            b"dimension" => {
                if let Some(referencia) = atributo(elemento, b"ref") {
                    validar_dimension(&referencia)?;
                }
            }
            b"row" => {
                if let Some(valor) = atributo(elemento, b"r") {
                    let linha: u32 = valor
                        .trim()
                        .parse()
                        .map_err(|_| erro_xlsx_invalido("índice de linha inválido"))?;
                    self.row_index = linha
                        .checked_sub(1)
                        .ok_or_else(|| erro_xlsx_invalido("índice de linha inválido"))?;
                }
                if vazio {
                    self.row_index = self.row_index.saturating_add(1);
                    self.col_index = 0;
                }
            }
            b"c" => {
                let posicao = if let Some(referencia) = atributo(elemento, b"r") {
                    let (linha, coluna) = parse_ref_a1(&referencia)?;
                    self.col_index = coluna;
                    (linha, coluna)
                } else {
                    (self.row_index, self.col_index)
                };
                self.registrar_celula(posicao.0, posicao.1)?;
                self.col_index = self.col_index.saturating_add(1);
                if vazio {
                    self.celula = None;
                } else {
                    let shared = atributo(elemento, b"t").as_deref() == Some("s");
                    self.celula = Some(CelulaAtual {
                        shared,
                        lendo_valor: false,
                        valor: String::new(),
                    });
                }
            }
            b"v" => {
                if vazio {
                    if let Some(celula) = &mut self.celula {
                        celula.lendo_valor = false;
                    }
                } else if let Some(celula) = &mut self.celula {
                    if celula.shared {
                        celula.lendo_valor = true;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn texto(&mut self, texto: &str) {
        if let Some(celula) = &mut self.celula {
            if celula.lendo_valor {
                celula.valor.push_str(texto);
            }
        }
    }

    fn fim(&mut self, nome: &[u8]) -> Result<(), CnisExtratoError> {
        match nome {
            b"v" => {
                if let Some(celula) = &mut self.celula {
                    celula.lendo_valor = false;
                }
            }
            b"c" => {
                if let Some(celula) = self.celula.take() {
                    if celula.shared {
                        let indice: usize =
                            celula.valor.trim().parse().map_err(|_| {
                                erro_xlsx_invalido("índice de sharedStrings inválido")
                            })?;
                        if indice >= self.shared_strings {
                            return Err(CnisExtratoError::new(
                                "XLSX referencia sharedString inexistente.",
                            ));
                        }
                    }
                }
            }
            b"row" => {
                self.row_index = self.row_index.saturating_add(1);
                self.col_index = 0;
            }
            _ => {}
        }
        Ok(())
    }
}

fn validar_xml_planilha(xml: &[u8], shared_strings: usize) -> Result<(), CnisExtratoError> {
    let mut leitor = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut estado = ValidacaoPlanilha::new(shared_strings);
    loop {
        buf.clear();
        let evento = leitor
            .read_event_into(&mut buf)
            .map_err(|_| erro_xlsx_invalido("estrutura XML inválida na planilha"))?;
        match evento {
            Event::Start(elemento) => estado.inicio(&elemento, false)?,
            Event::Empty(elemento) => estado.inicio(&elemento, true)?,
            Event::Text(texto) => {
                let texto = texto
                    .unescape()
                    .map_err(|_| erro_xlsx_invalido("entidade XML inválida na planilha"))?;
                estado.texto(&texto);
            }
            Event::End(elemento) => estado.fim(elemento.local_name().as_ref())?,
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(())
}

fn contar_shared_strings(xml: &[u8]) -> Result<usize, CnisExtratoError> {
    let mut leitor = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        buf.clear();
        let evento = leitor
            .read_event_into(&mut buf)
            .map_err(|_| erro_xlsx_invalido("estrutura XML inválida em sharedStrings"))?;
        match evento {
            Event::Start(elemento) | Event::Empty(elemento)
                if elemento.local_name().as_ref() == b"si" =>
            {
                total = total.saturating_add(1);
                if total > MAX_SHARED_STRINGS_XLSX {
                    return Err(CnisExtratoError::new(
                        "XLSX excede o limite de sharedStrings.",
                    ));
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(total)
}

fn targets_de_rels(xml: &[u8]) -> Result<Vec<String>, CnisExtratoError> {
    let mut leitor = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut targets = Vec::new();
    loop {
        buf.clear();
        let evento = leitor
            .read_event_into(&mut buf)
            .map_err(|_| erro_xlsx_invalido("estrutura XML inválida nos relacionamentos"))?;
        match evento {
            Event::Start(elemento) | Event::Empty(elemento)
                if elemento.local_name().as_ref() == b"Relationship" =>
            {
                if let Some(target) = atributo(&elemento, b"Target") {
                    targets.push(target);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(targets)
}

fn resolver_caminho_xlsx(base: &str, target: &str) -> String {
    let alvo = target.replace('\\', "/");
    let bruto = if let Some(resto) = alvo.strip_prefix('/') {
        resto.to_string()
    } else {
        format!("{base}{alvo}")
    };
    let mut partes: Vec<&str> = Vec::new();
    for parte in bruto.split('/') {
        match parte {
            "" | "." => {}
            ".." => {
                partes.pop();
            }
            outra => partes.push(outra),
        }
    }
    partes.join("/")
}

fn ler_entrada_xml(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    nome: &str,
) -> Result<Option<Vec<u8>>, CnisExtratoError> {
    let arquivo = match archive.by_name(nome) {
        Ok(arquivo) => arquivo,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(_) => return Err(erro_xlsx_invalido("entrada ZIP corrompida ou ilegível")),
    };
    let limite = u64::try_from(MAX_BYTES_XLSX_DESCOMPRIMIDOS).unwrap_or(u64::MAX);
    let mut limitado = arquivo.take(limite.saturating_add(1));
    let mut conteudo = Vec::new();
    limitado
        .read_to_end(&mut conteudo)
        .map_err(|_| erro_xlsx_invalido("falha ao descompactar entrada XML"))?;
    if conteudo.len() > MAX_BYTES_XLSX_DESCOMPRIMIDOS {
        return Err(CnisExtratoError::new(
            "XLSX excede o limite de descompressão.",
        ));
    }
    Ok(Some(conteudo))
}

/// Alinha em memória apenas os 4 bytes de horário/data MS-DOS do Local File
/// Header (offset +10..+14) para os do Central Directory (offset +12..+16) em
/// entradas não criptografadas quando há divergência real de timestamp.
///
/// Motivo: planilhas XLSX legítimas abertas pelo Excel (ex.: issue calamine
/// #844 / PR zip-rs/zip2 #1382, ainda aberto na 9.10.1) podem gravar um DOS
/// timestamp diferente entre LFH e CDFH (tipicamente em `_rels/.rels`) sem
/// divergir em nome, flags, compressão, tamanhos ou CRC. Alinhar só esses
/// 4 bytes dentro dos cabeçalhos já validados sem sobreposição permite rodar
/// `ZipArchive::validate_header_consistency()` até o fim — incluindo todos os
/// campos das demais entradas, detecção de sobreposição e varredura de
/// cabeçalhos locais ocultos fora do diretório central — sem depender de texto
/// de mensagem de erro.
fn alinhar_horarios_dos_lfh(
    bytes: &[u8],
    archive: &zip::ZipArchive<Cursor<&[u8]>>,
) -> Option<Vec<u8>> {
    const LFH_MAGIC: &[u8; 4] = b"PK\x03\x04";
    const CDFH_MAGIC: &[u8; 4] = b"PK\x01\x02";
    const LFH_FIXED_LEN: usize = 30;
    const LFH_TIME_RANGE: std::ops::Range<usize> = 10..14;
    const CDFH_TIME_RANGE: std::ops::Range<usize> = 12..16;

    let dir_start = usize::try_from(archive.central_directory_start()).ok()?;
    let mut patches: Vec<(usize, [u8; 4])> = Vec::new();

    for indice in 0..archive.len() {
        let entrada = archive.by_index_data(indice).ok()?;
        // Nunca alinha entradas criptografadas (ZipCrypto usa byte do DOS time).
        if entrada.encrypted() {
            continue;
        }
        let lfh = usize::try_from(entrada.header_start()).ok()?;
        let cdfh = usize::try_from(entrada.central_header_start()).ok()?;
        let lfh_end = lfh.checked_add(LFH_FIXED_LEN)?;
        if lfh_end > dir_start || cdfh < dir_start {
            return None;
        }
        if bytes.get(lfh..lfh + 4)? != LFH_MAGIC || bytes.get(cdfh..cdfh + 4)? != CDFH_MAGIC {
            return None;
        }
        let lfh_time = bytes.get(lfh + LFH_TIME_RANGE.start..lfh + LFH_TIME_RANGE.end)?;
        let cdfh_time = bytes.get(cdfh + CDFH_TIME_RANGE.start..cdfh + CDFH_TIME_RANGE.end)?;
        if lfh_time != cdfh_time {
            let novo: [u8; 4] = cdfh_time.try_into().ok()?;
            patches.push((lfh + LFH_TIME_RANGE.start, novo));
        }
    }

    if patches.is_empty() {
        return None;
    }

    let mut alinhado = bytes.to_vec();
    for (offset, novo) in patches {
        alinhado[offset..offset + 4].copy_from_slice(&novo);
    }
    Some(alinhado)
}

/// Executa a validação global completa de consistência de cabeçalhos ZIP
/// (duplicatas, paridade LFH/CDFH, sobreposição de faixas e cabeçalhos locais
/// ocultos fora do diretório central), tolerando apenas divergência de horário
/// MS-DOS em entradas não criptografadas sem interromper os controles globais.
fn validar_consistencia_zip_xlsx(
    bytes: &[u8],
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
) -> Result<(), CnisExtratoError> {
    if archive.validate_header_consistency().is_ok() {
        return Ok(());
    }
    if archive.has_duplicate_names() {
        return Err(erro_xlsx_invalido("entrada ZIP duplicada"));
    }
    if archive.has_overlapping_entries().unwrap_or(true) {
        return Err(erro_xlsx_invalido("entradas ZIP sobrepostas"));
    }
    let Some(alinhado) = alinhar_horarios_dos_lfh(bytes, archive) else {
        return Err(erro_xlsx_invalido("cabeçalhos ZIP inconsistentes"));
    };
    let mut archive_alinhado = zip::ZipArchive::new(Cursor::new(alinhado.as_slice()))
        .map_err(|_| erro_xlsx_invalido("arquivo ZIP corrompido ou truncado"))?;
    archive_alinhado
        .validate_header_consistency()
        .map_err(|_| erro_xlsx_invalido("cabeçalhos ZIP inconsistentes"))
}

/// Valida o contêiner ZIP (entradas, consistência global entre cabeçalho local
/// e central, sobreposição, entradas ocultas fora do diretório central, tamanho
/// declarado/efetivo e descompressão total) e o conteúdo das planilhas antes de
/// entregar os bytes ao calamine, impedindo panics/OOM por dimensão invertida,
/// células extremas, zip bomb ou sharedStrings fora de faixa.
fn validar_xlsx_com_limites(bytes: &[u8]) -> Result<(), CnisExtratoError> {
    let cursor = Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(cursor)
        .map_err(|_| erro_xlsx_invalido("arquivo ZIP corrompido ou truncado"))?;
    if archive.len() > MAX_ENTRADAS_XLSX {
        return Err(CnisExtratoError::new(
            "XLSX excede o limite de entradas do ZIP.",
        ));
    }
    validar_consistencia_zip_xlsx(bytes, &mut archive)?;
    let mut nomes: Vec<String> = Vec::with_capacity(archive.len());
    let mut vistos: HashSet<String> = HashSet::new();
    let mut total_descompactado: u64 = 0;
    let limite_total = MAX_BYTES_XLSX_DESCOMPRIMIDOS as u64;
    for indice in 0..archive.len() {
        let arquivo = archive
            .by_index(indice)
            .map_err(|_| erro_xlsx_invalido("entrada ZIP corrompida ou truncada"))?;
        let nome = arquivo
            .name()
            .map_err(|_| erro_xlsx_invalido("nome de entrada ZIP inválido"))?
            .into_owned();
        if !vistos.insert(nome.clone()) {
            return Err(erro_xlsx_invalido("entrada ZIP duplicada"));
        }
        if arquivo.size() > limite_total {
            return Err(CnisExtratoError::new(
                "XLSX excede o limite de descompressão.",
            ));
        }
        let mut leitor = arquivo;
        let mut buf = [0u8; 8192];
        loop {
            let lidos = leitor
                .read(&mut buf)
                .map_err(|_| erro_xlsx_invalido("falha ao descompactar entrada do ZIP"))?;
            if lidos == 0 {
                break;
            }
            total_descompactado = total_descompactado.saturating_add(lidos as u64);
            if total_descompactado > limite_total {
                return Err(CnisExtratoError::new(
                    "XLSX excede o limite de descompressão.",
                ));
            }
        }
        nomes.push(nome);
    }

    let shared_strings = match ler_entrada_xml(&mut archive, "xl/sharedStrings.xml")? {
        Some(xml) => contar_shared_strings(&xml)?,
        None => 0,
    };

    let mut planilhas: BTreeSet<String> = BTreeSet::new();
    for nome in &nomes {
        let minusculo = nome.to_ascii_lowercase();
        if minusculo.starts_with("xl/worksheets/") && minusculo.ends_with(".xml") {
            planilhas.insert(nome.clone());
        }
    }
    if let Some(rels) = ler_entrada_xml(&mut archive, "xl/_rels/workbook.xml.rels")? {
        for target in targets_de_rels(&rels)? {
            let resolvido = resolver_caminho_xlsx("xl/", &target);
            if resolvido.to_ascii_lowercase().ends_with(".xml") {
                planilhas.insert(resolvido);
            }
        }
    }
    for planilha in planilhas {
        if let Some(xml) = ler_entrada_xml(&mut archive, &planilha)? {
            validar_xml_planilha(&xml, shared_strings)?;
        }
    }
    Ok(())
}

/// Lê a primeira aba do XLSX e devolve a matriz de células (texto) — as
/// mesmas linhas/células do `sheet_to_json(..., { header: 1, raw: true })`
/// do Senda.
pub fn matriz_de_base64(base64: &str) -> Result<Vec<Vec<String>>, CnisExtratoError> {
    let bytes = decodificar_base64(base64)?;
    if bytes.is_empty() {
        return Err(erro_xlsx_invalido("arquivo vazio"));
    }
    validar_xlsx_com_limites(&bytes)?;
    let resultado = catch_unwind(AssertUnwindSafe(
        || -> Result<Vec<Vec<String>>, CnisExtratoError> {
            let mut workbook: Xlsx<Cursor<Vec<u8>>> =
                open_workbook_from_rs(Cursor::new(bytes.clone())).map_err(|erro| {
                    CnisExtratoError::new(format!(
                        "O conteúdo não é um XLSX válido (zip/xml): {erro}"
                    ))
                })?;
            let nomes = workbook.sheet_names();
            if nomes.is_empty() {
                return Err(CnisExtratoError::new(
                    "A planilha XLSX está vazia (nenhuma aba).",
                ));
            }
            let nome = nomes[0].clone();
            let range = workbook.worksheet_range(&nome).map_err(|erro| {
                CnisExtratoError::new(format!(
                    "A aba '{nome}' da planilha XLSX não pôde ser lida: {erro}"
                ))
            })?;
            if range.rows().count() > MAX_LINHAS_XLSX {
                return Err(CnisExtratoError::new(format!(
                    "Planilha excede {MAX_LINHAS_XLSX} linhas."
                )));
            }
            let mut linhas: Vec<Vec<String>> = Vec::new();
            for linha in range.rows() {
                let mut linha_texto: Vec<String> = Vec::new();
                for celula in linha.iter() {
                    linha_texto.push(celula_para_texto(celula));
                }
                linhas.push(linha_texto);
            }
            if linhas.is_empty() {
                return Err(CnisExtratoError::new("A aba da planilha XLSX está vazia."));
            }
            Ok(linhas)
        },
    ));
    match resultado {
        Ok(resultado) => resultado,
        Err(_) => Err(CnisExtratoError::new(
            "O XLSX contém estrutura inválida ou malformada.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use calamine::ExcelDateTimeType;

    #[test]
    fn serial_excel_para_ano_mes() {
        // 2024-01-01 = serial 45292; 2024-01-15 = serial 45306.
        assert_eq!(excel_serial_para_ano_mes(45292), Some((2024, 1)));
        assert_eq!(excel_serial_para_ano_mes(45306), Some((2024, 1)));
        assert_eq!(excel_serial_para_ano_mes(45292 + 31), Some((2024, 2)));
    }

    #[test]
    fn celula_de_data_do_excel_eh_competencia_do_mes() {
        // 2024-01-01 = serial 45292; 2024-01-15 = serial 45306.
        let dt = ExcelDateTime::new(45292.0, ExcelDateTimeType::DateTime, false);
        assert_eq!(celula_de_data(&dt), "2024-01");
        let dt = ExcelDateTime::new(45306.0, ExcelDateTimeType::DateTime, false);
        assert_eq!(celula_de_data(&dt), "2024-01");
        // sistema 1904: 2024-01-01 = 43830 no calendário de 1904.
        let dt = ExcelDateTime::new(43830.0, ExcelDateTimeType::DateTime, true);
        assert_eq!(celula_de_data(&dt), "2024-01");
        // serial fora do intervalo de competência -> vazio
        let dt = ExcelDateTime::new(19000.0, ExcelDateTimeType::DateTime, false);
        assert_eq!(celula_de_data(&dt), "");
    }

    #[test]
    fn celula_de_numero_espelha_competencia_e_valor() {
        assert_eq!(celula_de_numero(202401.0), "2024-01");
        assert_eq!(celula_de_numero(202401.9), "2024-01");
        assert_eq!(celula_de_numero(202413.0), "202413.00");
        assert_eq!(celula_de_numero(45300.0), "2024-01");
        assert_eq!(celula_de_numero(3000.0), "3000.00");
        assert_eq!(celula_de_numero(1234.5), "1234.50");
        assert_eq!(celula_de_numero(0.0), "");
        assert_eq!(celula_de_numero(-5.0), "");
        assert_eq!(celula_de_numero(f64::NAN), "");
    }

    #[test]
    fn referencias_e_dimensoes_rejeitam_invertida_e_extremos() {
        assert_eq!(parse_ref_a1("B2").ok(), Some((1, 1)));
        assert!(parse_ref_a1("XFD1048576").is_ok());
        assert!(parse_ref_a1("").is_err());
        assert!(parse_ref_a1("A0").is_err());
        assert!(validar_dimension("B2:A1").is_err());
        assert!(validar_dimension("A1:XFD1048576").is_err());
        assert!(validar_dimension("A1:E5").is_ok());
    }
}
