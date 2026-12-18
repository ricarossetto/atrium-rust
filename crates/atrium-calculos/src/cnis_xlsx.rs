//! Leitura de planilha XLSX (primeira aba) a partir de base64.
//!
//! Implementação pura Rust: `base64` para decodificar o payload e
//! `calamine` para abrir o ZIP/XLSX e ler células (texto, número, data).
//! Não há C, OpenSSL nem rede; apenas as primitivas de planilha.

use crate::cnis_extrato::CnisExtratoError;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use calamine::{open_workbook_from_rs, Data, ExcelDateTime, Reader, Xlsx};
use std::io::Cursor;

/// Decodifica o payload base64, com erro tipado em pt-BR.
pub fn decodificar_base64(base64: &str) -> Result<Vec<u8>, CnisExtratoError> {
    match STANDARD.decode(base64.trim()) {
        Ok(bytes) => Ok(bytes),
        Err(_) => Err(CnisExtratoError::new("Base64 inválido no campo base64.")),
    }
}

/// Converte uma célula do XLSX em texto, espelhando os comportamentos do
/// Senda (`competenciaDeCelula`/`valorDeCelula` para números e datas):
/// - texto -> string;
/// - número em 20000..=60000 -> competência do mês da data (serial Excel);
/// - número de 6 dígitos -> competência `AAAA-MM`;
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
    if n.fract() == 0.0 && (100000.0..=999999.0).contains(&n) {
        let n = n as i64;
        return format!("{}-{:02}", n / 100, n % 100);
    }
    if n > 0.0 {
        format!("{n:.2}")
    } else {
        String::new()
    }
}

fn celula_de_data(dt: &ExcelDateTime) -> String {
    let n = dt.as_f64();
    if (20000.0..=60000.0).contains(&n) {
        competencia_de_serial(n).unwrap_or_default()
    } else {
        String::new()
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

/// Lê a primeira aba do XLSX e devolve a matriz de células (texto) — as
/// mesmas linhas/células do `sheet_to_json(..., { header: 1, raw: true })`
/// do Senda.
pub fn matriz_de_base64(base64: &str) -> Result<Vec<Vec<String>>, CnisExtratoError> {
    let bytes = decodificar_base64(base64)?;
    let mut workbook: Xlsx<Cursor<Vec<u8>>> =
        open_workbook_from_rs(Cursor::new(bytes)).map_err(|e| {
            CnisExtratoError::new(format!("O conteúdo não é um XLSX válido (zip/xml): {e}"))
        })?;
    let nomes = workbook.sheet_names();
    if nomes.is_empty() {
        return Err(CnisExtratoError::new(
            "A planilha XLSX está vazia (nenhuma aba).",
        ));
    }
    let nome = nomes[0].clone();
    let range = workbook.worksheet_range(&nome).map_err(|e| {
        CnisExtratoError::new(format!(
            "A aba '{nome}' da planilha XLSX não pôde ser lida: {e}"
        ))
    })?;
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
        // serial fora do intervalo de competência -> vazio
        let dt = ExcelDateTime::new(19000.0, ExcelDateTimeType::DateTime, false);
        assert_eq!(celula_de_data(&dt), "");
    }

    #[test]
    fn celula_de_numero_espelha_competencia_e_valor() {
        assert_eq!(celula_de_numero(202401.0), "2024-01");
        assert_eq!(celula_de_numero(45300.0), "2024-01");
        assert_eq!(celula_de_numero(3000.0), "3000.00");
        assert_eq!(celula_de_numero(1234.5), "1234.50");
        assert_eq!(celula_de_numero(0.0), "");
        assert_eq!(celula_de_numero(-5.0), "");
        assert_eq!(celula_de_numero(f64::NAN), "");
    }
}
