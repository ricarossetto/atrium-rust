//! Numeração CNJ (Resolução CNJ nº 65/2008): normalização, formatação,
//! dígito verificador módulo 97, segmentação e derivação de tribunal/grau.
//! Espelha `js/core/cnj.js` do Senda (fonte única de numeração), sem copiar
//! regras de apresentação além do necessário à integração.

use serde::{Deserialize, Serialize};

use crate::text::digits_only;

/// UF por código de tribunal dos TJs/TREs (01–27, ordem oficial; DF = 07).
pub const UF_BY_TRIBUNAL_CODE: [(&str, &str); 27] = [
    ("01", "AC"),
    ("02", "AL"),
    ("03", "AP"),
    ("04", "AM"),
    ("05", "BA"),
    ("06", "CE"),
    ("07", "DF"),
    ("08", "ES"),
    ("09", "GO"),
    ("10", "MA"),
    ("11", "MT"),
    ("12", "MS"),
    ("13", "MG"),
    ("14", "PA"),
    ("15", "PB"),
    ("16", "PR"),
    ("17", "PE"),
    ("18", "PI"),
    ("19", "RJ"),
    ("20", "RN"),
    ("21", "RS"),
    ("22", "RO"),
    ("23", "RR"),
    ("24", "SC"),
    ("25", "SE"),
    ("26", "SP"),
    ("27", "TO"),
];

/// Segmento da Justiça (campo J) e seu nome oficial.
pub fn segment_info(justice: &str) -> Option<(&'static str, &'static str)> {
    Some(match justice {
        "1" => ("Supremo Tribunal Federal", "STF"),
        "2" => ("Conselho Nacional de Justiça", "CNJ"),
        "3" => ("Superior Tribunal de Justiça", "STJ"),
        "4" => ("Justiça Federal", "JF"),
        "5" => ("Justiça do Trabalho", "JT"),
        "6" => ("Justiça Eleitoral", "JE"),
        "7" => ("Justiça Militar da União", "JMU"),
        "8" => (
            "Justiça dos Estados e do Distrito Federal e Territórios",
            "JE-Estados",
        ),
        "9" => ("Justiça Militar Estadual", "JME"),
        _ => return None,
    })
}

/// Remove qualquer pontuação e mantém apenas dígitos.
pub fn clean_cnj(value: &str) -> String {
    digits_only(value)
}

/// Formata 20 dígitos como `NNNNNNN-DD.AAAA.J.TR.OOOO`.
/// Sem 20 dígitos devolve a entrada original (números antigos permanecem livres).
pub fn format_cnj(value: &str) -> String {
    let digits = clean_cnj(value);
    if digits.len() != 20 {
        return value.to_string();
    }
    format_cnj_digits(&digits)
}

fn format_cnj_digits(digits: &str) -> String {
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

/// Dígito verificador (módulo 97) a partir dos 18 dígitos sem o DD.
/// Devolve dois dígitos (02–98) ou string vazia se a base não tem 18 dígitos.
pub fn compute_check_digits(digits_without_check: &str) -> String {
    let base = clean_cnj(digits_without_check);
    if base.len() != 18 {
        return String::new();
    }
    match base.parse::<u128>() {
        Ok(valor) => format!("{:02}", 98u128 - (valor * 100) % 97),
        Err(_) => String::new(),
    }
}

/// Valida formato (20 dígitos, não todos zero) e dígito verificador.
pub fn is_valid_cnj(value: &str) -> bool {
    let digits = clean_cnj(value);
    if digits.len() != 20 || digits.chars().all(|c| c == '0') {
        return false;
    }
    let base = format!("{}{}", &digits[0..7], &digits[9..20]);
    digits[7..9] == compute_check_digits(&base)
}

/// Sugere a correção do dígito verificador; `None` quando o formato não
/// permite correção ou o número já está correto.
pub fn suggest_cnj_correction(value: &str) -> Option<String> {
    let digits = clean_cnj(value);
    if digits.len() != 20 || digits.chars().all(|c| c == '0') {
        return None;
    }
    let base = format!("{}{}", &digits[0..7], &digits[9..20]);
    let corrigido = compute_check_digits(&base);
    if corrigido.is_empty() || corrigido == digits[7..9] {
        return None;
    }
    let mut nova = digits.clone();
    nova.replace_range(7..9, &corrigido);
    Some(format_cnj(&nova))
}

/// Grau/competência derivados exclusivamente da unidade de origem (OOOO).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CnjDegree {
    /// OOOO diferente de 0000/9999 e sem começar por 9: 1º grau.
    #[serde(rename = "primeiro_grau")]
    FirstDegree,
    /// OOOO = 0000: competência originária do tribunal.
    #[serde(rename = "originaria")]
    OriginalJurisdiction,
    /// OOOO = 9999: recurso em autos principais, competência delegada.
    #[serde(rename = "delegada")]
    DelegatedAppeal,
    /// OOOO com primeiro dígito 9 (exceto 9999): turma recursal.
    #[serde(rename = "turma_recursal")]
    RecursalPanel,
}

impl CnjDegree {
    /// Código estável (mesmos valores do descritor JS).
    pub fn code(&self) -> &'static str {
        match self {
            Self::FirstDegree => "primeiro_grau",
            Self::OriginalJurisdiction => "originaria",
            Self::DelegatedAppeal => "delegada",
            Self::RecursalPanel => "turma_recursal",
        }
    }

    /// Rótulo em português para apresentação.
    pub fn label(&self) -> &'static str {
        match self {
            Self::FirstDegree => "1º grau",
            Self::OriginalJurisdiction => "Competência originária",
            Self::DelegatedAppeal => "Recurso delegado",
            Self::RecursalPanel => "Turma recursal",
        }
    }
}

/// Seis campos do CNJ e derivados de tribunal/segmento/grau.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CnjInfo {
    pub sequential: String,
    pub check_digits: String,
    pub year: String,
    pub justice: String,
    pub tribunal: String,
    pub origin: String,
    /// Chave `J.TR` usada nas tabelas oficiais.
    pub segment: String,
    pub formatted: String,
    /// Vinte dígitos sem pontuação.
    pub unmasked: String,
    /// Dígito verificador confere (módulo 97).
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_short: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub court: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub court_name: Option<String>,
    pub degree: CnjDegree,
    /// `true` quando OOOO = 9999 (recurso delegado).
    pub delegated: bool,
    /// Unidade de origem (OOOO), como no número informado.
    pub unit_of_origin: String,
}

/// Decompõe os 20 dígitos e deriva segmento, tribunal e grau.
/// Devolve `None` quando não há exatamente 20 dígitos.
pub fn describe_cnj(value: &str) -> Option<CnjInfo> {
    let digits = clean_cnj(value);
    if digits.len() != 20 {
        return None;
    }
    let sequential = digits[0..7].to_string();
    let check = digits[7..9].to_string();
    let year = digits[9..13].to_string();
    let justice = digits[13..14].to_string();
    let tribunal = digits[14..16].to_string();
    let origin = digits[16..20].to_string();
    let segment = format!("{justice}.{tribunal}");
    let (segment_name, segment_short) = match segment_info(&justice) {
        Some((nome, curto)) => (Some(nome.to_string()), Some(curto.to_string())),
        None => (None, None),
    };
    let (court, court_name) = match tribunal_info(&justice, &tribunal) {
        Some((sigla, nome)) => (Some(sigla.to_string()), Some(nome.to_string())),
        None => (None, None),
    };
    let degree = if origin == "0000" {
        CnjDegree::OriginalJurisdiction
    } else if origin == "9999" {
        CnjDegree::DelegatedAppeal
    } else if origin.starts_with('9') {
        CnjDegree::RecursalPanel
    } else {
        CnjDegree::FirstDegree
    };
    Some(CnjInfo {
        formatted: format_cnj_digits(&digits),
        valid: is_valid_cnj(&digits),
        delegated: origin == "9999",
        unit_of_origin: origin.clone(),
        origin,
        segment,
        segment_name,
        segment_short,
        court,
        court_name,
        sequential,
        check_digits: check,
        year,
        justice,
        tribunal,
        unmasked: digits,
        degree,
    })
}

/// Sigla do tribunal a partir de J.TR (compatibilidade com `resolveCourtFromCnj`).
pub fn court_from_cnj(value: &str) -> Option<String> {
    describe_cnj(value).and_then(|info| info.court)
}

fn tribunal_info(justice: &str, tribunal: &str) -> Option<(String, String)> {
    // Siglas fixas dos tribunais superiores e conselhos.
    let fixa: Option<(&'static str, &'static str)> = match (justice, tribunal) {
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
    if let Some((sigla, nome)) = fixa {
        return Some((sigla.to_string(), nome.to_string()));
    }
    let numero: u32 = tribunal.parse().ok()?;
    match justice {
        "4" if (1..=6).contains(&numero) => Some((
            format!("TRF{numero}"),
            format!("Tribunal Regional Federal da {numero}ª Região"),
        )),
        "5" if (1..=24).contains(&numero) => Some((
            format!("TRT{numero}"),
            format!("Tribunal Regional do Trabalho da {numero}ª Região"),
        )),
        "7" if (1..=12).contains(&numero) => Some((
            format!("CJM-{numero}"),
            format!("{numero}ª Circunscrição Judiciária Militar"),
        )),
        "6" | "8" => {
            let uf = UF_BY_TRIBUNAL_CODE
                .iter()
                .find(|(codigo, _)| *codigo == tribunal)
                .map(|(_, uf)| *uf)?;
            if justice == "6" {
                Some((
                    format!("TRE-{uf}"),
                    format!("Tribunal Regional Eleitoral ({uf})"),
                ))
            } else if uf == "DF" {
                Some(("TJDFT".to_string(), "Tribunal de Justiça (DF)".to_string()))
            } else {
                Some((format!("TJ{uf}"), format!("Tribunal de Justiça ({uf})")))
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const VALIDO: &str = "0001234-18.2024.8.21.0001"; // TJRS fictício (sintético)

    #[test]
    fn digitos_formatacao_e_validacao() {
        assert_eq!(clean_cnj(VALIDO), "00012341820248210001");
        assert_eq!(format_cnj("00012341820248210001"), VALIDO);
        assert!(is_valid_cnj(VALIDO));
        assert!(is_valid_cnj("00012341820248210001"));
        assert!(!is_valid_cnj("00012341920248210001")); // DV trocado
        assert!(!is_valid_cnj("00000000000000000000"));
        assert!(!is_valid_cnj("123"));
        assert_eq!(format_cnj("número antigo 123"), "número antigo 123");
    }

    #[test]
    fn digitos_verificadores_e_correcao() {
        assert_eq!(compute_check_digits("000123420248210001"), "18");
        assert_eq!(compute_check_digits("curto"), "");
        assert_eq!(
            suggest_cnj_correction("0001234-99.2024.8.21.0001").as_deref(),
            Some(VALIDO)
        );
        assert_eq!(suggest_cnj_correction(VALIDO), None);
    }

    #[test]
    fn descricao_deriva_tribunal_e_grau() {
        let info = describe_cnj(VALIDO).unwrap();
        assert_eq!(info.court.as_deref(), Some("TJRS"));
        assert_eq!(info.segment_short.as_deref(), Some("JE-Estados"));
        assert_eq!(info.degree, CnjDegree::FirstDegree);
        assert!(!info.delegated);
        assert!(info.valid);

        let originaria = describe_cnj("0000042-26.2025.4.04.0000").unwrap();
        assert_eq!(originaria.degree, CnjDegree::OriginalJurisdiction);
        assert_eq!(originaria.court.as_deref(), Some("TRF4"));

        let df = describe_cnj("00313377420218070042").unwrap();
        assert_eq!(df.court.as_deref(), Some("TJDFT"));

        assert!(describe_cnj("123").is_none());
        assert_eq!(
            court_from_cnj("00056782820238210002").as_deref(),
            Some("TJRS")
        );
    }

    #[test]
    fn descritor_serializa_contrato_camel_case_e_graus() {
        let info = describe_cnj(VALIDO).unwrap();
        let valor = serde_json::to_value(&info).unwrap();
        assert_eq!(valor["sequential"], "0001234");
        assert_eq!(valor["checkDigits"], "18");
        assert_eq!(valor["year"], "2024");
        assert_eq!(valor["justice"], "8");
        assert_eq!(valor["tribunal"], "21");
        assert_eq!(valor["origin"], "0001");
        assert_eq!(valor["segment"], "8.21");
        assert_eq!(valor["formatted"], VALIDO);
        assert_eq!(valor["unmasked"], "00012341820248210001");
        assert_eq!(valor["valid"], true);
        assert_eq!(
            valor["segmentName"],
            "Justiça dos Estados e do Distrito Federal e Territórios"
        );
        assert_eq!(valor["segmentShort"], "JE-Estados");
        assert_eq!(valor["court"], "TJRS");
        assert_eq!(valor["courtName"], "Tribunal de Justiça (RS)");
        assert_eq!(valor["degree"], "primeiro_grau");
        assert_eq!(valor["delegated"], false);
        assert_eq!(valor["unitOfOrigin"], "0001");
        assert!(valor.get("check_digits").is_none());
        assert!(valor.get("segment_name").is_none());
        assert!(valor.get("court_name").is_none());
        assert!(valor.get("unit_of_origin").is_none());

        assert_eq!(
            serde_json::to_value(CnjDegree::FirstDegree).unwrap(),
            "primeiro_grau"
        );
        assert_eq!(
            serde_json::to_value(CnjDegree::OriginalJurisdiction).unwrap(),
            "originaria"
        );
        assert_eq!(
            serde_json::to_value(CnjDegree::DelegatedAppeal).unwrap(),
            "delegada"
        );
        assert_eq!(
            serde_json::to_value(CnjDegree::RecursalPanel).unwrap(),
            "turma_recursal"
        );
    }
}
