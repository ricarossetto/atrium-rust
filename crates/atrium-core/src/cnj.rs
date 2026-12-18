//! Numeração única de processos (CNJ) — Resolução CNJ nº 65/2008.
//!
//! Port de `js/core/cnj.js` do Senda (ver `specs/cnj-numbering.md`):
//! formato `NNNNNNN-DD.AAAA.J.TR.OOOO` (20 dígitos), dígito verificador
//! Módulo 97 Base 10 (ISO 7064), tabelas de segmento/tribunal e derivação
//! de grau pela unidade de origem. Números com menos de 20 dígitos são
//! legados/provisórios e permanecem livres, sem formatação ou validação.

use crate::text::digits_only;
use serde::{Deserialize, Serialize};

/// Remove pontuação e mantém apenas dígitos.
pub fn clean_cnj(value: &str) -> String {
    digits_only(value)
}

/// Normalização para comparação/armazenamento de busca: apenas dígitos.
pub fn normalize_cnj(value: &str) -> String {
    clean_cnj(value)
}

/// Normaliza a lista de números anteriores (`originNumbers`): apara,
/// descarta vazios, formata números de 20 dígitos, preserva legados com até
/// 60 caracteres, deduplica e limita a 10 itens.
pub fn normalize_origin_numbers(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = if clean_cnj(trimmed).len() == 20 {
            format_cnj(trimmed)
        } else {
            trimmed.to_string()
        };
        if normalized.chars().count() > 60 {
            continue;
        }
        if !out.iter().any(|item| item == &normalized) {
            out.push(normalized);
        }
        if out.len() >= 10 {
            break;
        }
    }
    out
}

/// Sigla do tribunal derivada do número CNJ, quando conhecida.
pub fn resolve_court_from_cnj(value: &str) -> Option<String> {
    let segments = parse_segments(value)?;
    court_of(&segments.justice, &segments.tribunal).map(|(court, _)| court)
}

/// Formata 20 dígitos em `NNNNNNN-DD.AAAA.J.TR.OOOO`. Devolve a entrada
/// original quando não há 20 dígitos (números antigos permanecem livres).
pub fn format_cnj(value: &str) -> String {
    let digits = clean_cnj(value);
    if digits.len() != 20 {
        return value.to_string();
    }
    format!(
        "{}-{}.{}.{}.{}.{}",
        &digits[0..7],
        &digits[7..9],
        &digits[9..13],
        &digits[13..14],
        &digits[14..16],
        &digits[16..20]
    )
}

/// Dígito verificador (Módulo 97): `98 − ((18 dígitos sem DD) × 100 mod 97)`,
/// em dois dígitos (02 a 98). Devolve `None` quando a base não tem 18 dígitos.
pub fn compute_check_digits(digits_without_check: &str) -> Option<String> {
    let base = clean_cnj(digits_without_check);
    if base.len() != 18 {
        return None;
    }
    // (base × 100) mod 97 calculado dígito a dígito, sem números gigantes.
    let mut rem: u32 = 0;
    for ch in base.chars() {
        let d = ch.to_digit(10).unwrap_or(0);
        rem = (rem * 10 + d) % 97;
    }
    let dd = 98u32.saturating_sub(rem * 100 % 97);
    Some(format!("{dd:02}"))
}

/// Valida os 20 dígitos: formato, rejeição de zeros e dígito verificador.
pub fn is_valid_cnj(value: &str) -> bool {
    let digits = clean_cnj(value);
    if digits.len() != 20 || digits.chars().all(|c| c == '0') {
        return false;
    }
    let mut base = String::with_capacity(18);
    base.push_str(&digits[0..7]);
    base.push_str(&digits[9..20]);
    match compute_check_digits(&base) {
        Some(dd) => dd == digits[7..9],
        None => false,
    }
}

/// Verdadeiro quando o valor tem exatamente 20 dígitos (formato CNJ),
/// independentemente da validade do dígito verificador.
pub fn has_cnj_format(value: &str) -> bool {
    clean_cnj(value).len() == 20
}

/// Sugere a correção do dígito verificador; `None` quando o formato não é
/// CNJ, é só zeros ou o dígito já está correto.
pub fn suggest_correction(value: &str) -> Option<String> {
    let digits = clean_cnj(value);
    if digits.len() != 20 || digits.chars().all(|c| c == '0') {
        return None;
    }
    let mut base = String::with_capacity(18);
    base.push_str(&digits[0..7]);
    base.push_str(&digits[9..20]);
    let corrected = compute_check_digits(&base)?;
    if corrected == digits[7..9] {
        return None;
    }
    let mut fixed = String::with_capacity(20);
    fixed.push_str(&digits[0..7]);
    fixed.push_str(&corrected);
    fixed.push_str(&digits[9..20]);
    Some(format_cnj(&fixed))
}

/// Segmentos da justiça (J) da Resolução CNJ nº 65/2008.
pub fn segment_name(justice: &str) -> Option<&'static str> {
    match justice {
        "1" => Some("Supremo Tribunal Federal"),
        "2" => Some("Conselho Nacional de Justiça"),
        "3" => Some("Superior Tribunal de Justiça"),
        "4" => Some("Justiça Federal"),
        "5" => Some("Justiça do Trabalho"),
        "6" => Some("Justiça Eleitoral"),
        "7" => Some("Justiça Militar da União"),
        "8" => Some("Justiça dos Estados e do Distrito Federal e Territórios"),
        "9" => Some("Justiça Militar Estadual"),
        _ => None,
    }
}

/// Sigla curta do segmento (J).
pub fn segment_short(justice: &str) -> Option<&'static str> {
    match justice {
        "1" => Some("STF"),
        "2" => Some("CNJ"),
        "3" => Some("STJ"),
        "4" => Some("JF"),
        "5" => Some("JT"),
        "6" => Some("JE"),
        "7" => Some("JMU"),
        "8" => Some("JE-Estados"),
        "9" => Some("JME"),
        _ => None,
    }
}

/// UF pela ordem oficial dos tribunais de justiça/eleitorais (01–27).
fn uf_by_tribunal_code(code: &str) -> Option<&'static str> {
    match code {
        "01" => Some("AC"),
        "02" => Some("AL"),
        "03" => Some("AP"),
        "04" => Some("AM"),
        "05" => Some("BA"),
        "06" => Some("CE"),
        "07" => Some("DF"),
        "08" => Some("ES"),
        "09" => Some("GO"),
        "10" => Some("MA"),
        "11" => Some("MT"),
        "12" => Some("MS"),
        "13" => Some("MG"),
        "14" => Some("PA"),
        "15" => Some("PB"),
        "16" => Some("PR"),
        "17" => Some("PE"),
        "18" => Some("PI"),
        "19" => Some("RJ"),
        "20" => Some("RN"),
        "21" => Some("RS"),
        "22" => Some("RO"),
        "23" => Some("RR"),
        "24" => Some("SC"),
        "25" => Some("SE"),
        "26" => Some("SP"),
        "27" => Some("TO"),
        _ => None,
    }
}

/// Sigla e nome do tribunal a partir de `J.TR` (ex.: `8.21` → TJRS).
pub fn court_of(justice: &str, tribunal: &str) -> Option<(String, String)> {
    let fixed: Option<(&str, &str)> = match (justice, tribunal) {
        ("1", "00") => Some(("STF", "Supremo Tribunal Federal")),
        ("2", "00") => Some(("CNJ", "Conselho Nacional de Justiça")),
        ("3", "00") => Some(("STJ", "Superior Tribunal de Justiça")),
        ("4", "90") => Some(("CJF", "Conselho da Justiça Federal")),
        ("5", "00") => Some(("TST", "Tribunal Superior do Trabalho")),
        ("5", "90") => Some(("CSJT", "Conselho Superior da Justiça do Trabalho")),
        ("6", "00") => Some(("TSE", "Tribunal Superior Eleitoral")),
        ("7", "00") => Some(("STM", "Superior Tribunal Militar")),
        ("9", "13") => Some(("TJM-MG", "Tribunal de Justiça Militar de Minas Gerais")),
        ("9", "21") => Some(("TJM-RS", "Tribunal de Justiça Militar do Rio Grande do Sul")),
        ("9", "26") => Some(("TJM-SP", "Tribunal de Justiça Militar de São Paulo")),
        _ => None,
    };
    if let Some((court, name)) = fixed {
        return Some((court.to_string(), name.to_string()));
    }
    let region: u32 = tribunal.parse().ok()?;
    match justice {
        "4" if (1..=6).contains(&region) => Some((
            format!("TRF{region}"),
            format!("Tribunal Regional Federal da {region}ª Região"),
        )),
        "5" if (1..=24).contains(&region) => Some((
            format!("TRT{region}"),
            format!("Tribunal Regional do Trabalho da {region}ª Região"),
        )),
        "7" if (1..=12).contains(&region) => Some((
            format!("CJM-{region}"),
            format!("{region}ª Circunscrição Judiciária Militar"),
        )),
        "6" => {
            let uf = uf_by_tribunal_code(tribunal)?;
            Some((
                format!("TRE-{uf}"),
                format!("Tribunal Regional Eleitoral ({uf})"),
            ))
        }
        "8" => {
            let uf = uf_by_tribunal_code(tribunal)?;
            let court = if uf == "DF" {
                "TJDFT".to_string()
            } else {
                format!("TJ{uf}")
            };
            Some((court, format!("Tribunal de Justiça ({uf})")))
        }
        _ => None,
    }
}

/// Grau/competência derivados da unidade de origem (OOOO).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CnjDegree {
    /// `0000`: competência originária do tribunal.
    Originaria,
    /// `9999`: recurso em autos principais com competência delegada.
    Delegada,
    /// Inicia com `9` (demais): turma recursal.
    TurmaRecursal,
    /// Demais casos: primeiro grau.
    PrimeiroGrau,
}

impl CnjDegree {
    /// Rótulo em português para apresentação.
    pub fn label(&self) -> &'static str {
        match self {
            CnjDegree::Originaria => "Competência originária",
            CnjDegree::Delegada => "Recurso delegado",
            CnjDegree::TurmaRecursal => "Turma recursal",
            CnjDegree::PrimeiroGrau => "1º grau",
        }
    }
}

/// Partes decompostas de um número CNJ de 20 dígitos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CnjSegments {
    /// Sequencial (7 dígitos).
    pub sequential: String,
    /// Dígito verificador (2 dígitos).
    pub digit: String,
    /// Ano (4 dígitos).
    pub year: String,
    /// Segmento da justiça (1 dígito).
    pub justice: String,
    /// Tribunal (2 dígitos).
    pub tribunal: String,
    /// Unidade de origem (4 dígitos).
    pub origin: String,
    /// Chave `J.TR`.
    pub segment: String,
    /// Número formatado.
    pub formatted: String,
    /// Apenas dígitos (20).
    pub unmasked: String,
}

/// Decompõe o número nos seis campos; `None` sem 20 dígitos.
pub fn parse_segments(value: &str) -> Option<CnjSegments> {
    let digits = clean_cnj(value);
    if digits.len() != 20 {
        return None;
    }
    let sequential = digits[0..7].to_string();
    let digit = digits[7..9].to_string();
    let year = digits[9..13].to_string();
    let justice = digits[13..14].to_string();
    let tribunal = digits[14..16].to_string();
    let origin = digits[16..20].to_string();
    Some(CnjSegments {
        segment: format!("{justice}.{tribunal}"),
        formatted: format_cnj(&digits),
        unmasked: digits,
        sequential,
        digit,
        year,
        justice,
        tribunal,
        origin,
    })
}

/// Descritor completo: campos, nomes oficiais, tribunal, grau e validade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CnjDescription {
    /// Campos decompostos.
    #[serde(flatten)]
    pub segments: CnjSegments,
    /// Dígito verificador confere.
    pub valid: bool,
    /// Nome oficial do segmento.
    pub segment_name: Option<String>,
    /// Sigla do segmento.
    pub segment_short: Option<String>,
    /// Sigla do tribunal.
    pub court: Option<String>,
    /// Nome do tribunal.
    pub court_name: Option<String>,
    /// Grau/competência.
    pub degree: CnjDegree,
    /// Rótulo do grau em português.
    pub degree_label: String,
    /// Verdadeiro quando a unidade de origem é `9999` (delegada).
    pub delegated: bool,
    /// Unidade de origem (OOOO), igual a `origin`.
    pub unit_of_origin: String,
}

/// Descreve um número CNJ (equivalente a `describeCnj` do Senda).
pub fn describe(value: &str) -> Option<CnjDescription> {
    let segments = parse_segments(value)?;
    let (court, court_name) = match court_of(&segments.justice, &segments.tribunal) {
        Some((c, n)) => (Some(c.to_string()), Some(n)),
        None => (None, None),
    };
    let degree = if segments.origin == "0000" {
        CnjDegree::Originaria
    } else if segments.origin == "9999" {
        CnjDegree::Delegada
    } else if segments.origin.starts_with('9') {
        CnjDegree::TurmaRecursal
    } else {
        CnjDegree::PrimeiroGrau
    };
    Some(CnjDescription {
        delegated: segments.origin == "9999",
        unit_of_origin: segments.origin.clone(),
        degree_label: degree.label().to_string(),
        valid: is_valid_cnj(&segments.unmasked),
        segment_name: segment_name(&segments.justice).map(str::to_string),
        segment_short: segment_short(&segments.justice).map(str::to_string),
        court,
        court_name,
        degree,
        segments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Número sintético válido construído para os testes: base
    // 0000001 (sequencial) + 2024 + 8 + 21 (TJRS) + 0001; DV calculado.
    fn valid_sample() -> String {
        let base = "000000120248210001";
        let dd = compute_check_digits(base).expect("base de 18 dígitos");
        format_cnj(&format!("0000001{dd}20248210001"))
    }

    #[test]
    fn formata_e_valida() {
        let cnj = valid_sample();
        assert!(is_valid_cnj(&cnj), "CNJ sintético deve validar: {cnj}");
        assert_eq!(clean_cnj(&cnj).len(), 20);
        assert!(cnj.contains('-') && cnj.contains('.'));
        // DV trocado invalida e a correção sugere o número certo.
        let wrong = format!(
            "0000001{}20248210001",
            if cnj[8..10].starts_with("00") {
                "99"
            } else {
                "00"
            }
        );
        assert!(!is_valid_cnj(&wrong));
        assert_eq!(suggest_correction(&wrong).as_deref(), Some(cnj.as_str()));
        assert_eq!(suggest_correction(&cnj), None);
    }

    #[test]
    fn legado_permanece_livre() {
        assert_eq!(format_cnj("12345"), "12345");
        assert!(!is_valid_cnj("00000000000000000000"));
        assert!(!is_valid_cnj("123"));
        assert!(describe("123").is_none());
    }

    #[test]
    fn descritor_tjrs_e_grau() {
        let cnj = valid_sample();
        let d = describe(&cnj).expect("20 dígitos");
        assert_eq!(d.court.as_deref(), Some("TJRS"));
        assert_eq!(d.degree, CnjDegree::PrimeiroGrau);
        assert!(d.valid);
        assert_eq!(d.segments.justice, "8");
        assert_eq!(d.segments.tribunal, "21");
    }

    #[test]
    fn grau_pela_unidade_de_origem() {
        for (origin, expected) in [
            ("0000", CnjDegree::Originaria),
            ("9999", CnjDegree::Delegada),
            ("9001", CnjDegree::TurmaRecursal),
            ("0001", CnjDegree::PrimeiroGrau),
        ] {
            let raw = format!("0000001002024821{origin}");
            let digits = clean_cnj(&raw);
            assert_eq!(digits.len(), 20);
            let d = describe(&digits).expect("20 dígitos");
            assert_eq!(d.degree, expected, "origem {origin}");
        }
    }
}
