//! Datas de calendário puras (sem relógio de sistema nem fuso): análise
//! `AAAA-MM-DD`, `DD/MM/AAAA` e datetime brasileiro, aritmética de dias,
//! dia da semana e dias úteis nacionais para a derivação informativa da
//! data de publicação do DJEN (primeiro dia útil seguinte à
//! disponibilização), espelhando `lib/core/business-days.mjs` do Senda.
//!
//! A conversão civil usa o algoritmo de Howard Hinnant
//! (`days_from_civil`/`civil_from_days`), determinístico e sem tabelas de mês.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Data de calendário (ano, mês, dia), sempre válida.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateOnly {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl DateOnly {
    /// Constrói uma data validando os componentes (inclui ano bissexto).
    pub fn new(year: i32, month: u32, day: u32) -> Option<Self> {
        if !(1..=12).contains(&month) {
            return None;
        }
        let ultimo = days_in_month(year, month);
        if day < 1 || day > ultimo {
            return None;
        }
        Some(Self { year, month, day })
    }

    /// Analisa `AAAA-MM-DD` estrito (exatamente esse formato).
    pub fn parse_iso(valor: &str) -> Option<Self> {
        let texto = valor.trim();
        let partes: Vec<&str> = texto.split('-').collect();
        if partes.len() != 3 {
            return None;
        }
        if partes[0].len() != 4 || partes[1].len() != 2 || partes[2].len() != 2 {
            return None;
        }
        let year: i32 = partes[0].parse().ok()?;
        let month: u32 = partes[1].parse().ok()?;
        let day: u32 = partes[2].parse().ok()?;
        Self::new(year, month, day)
    }

    /// Analisa o início (10 primeiros caracteres) como `AAAA-MM-DD`,
    /// aceitando datetime ISO em seguida (como `dateOnly` do Senda).
    pub fn parse_iso_prefix(valor: &str) -> Option<Self> {
        let texto = valor.trim();
        let prefixo: String = texto.chars().take(10).collect();
        if prefixo.chars().count() != 10 {
            return None;
        }
        Self::parse_iso(&prefixo)
    }

    /// Analisa `DD/MM/AAAA` no início do texto (permite horário depois).
    pub fn parse_br(valor: &str) -> Option<Self> {
        let casamento = scan_br_date(valor)?;
        Self::new(casamento.0, casamento.1, casamento.2)
    }

    /// Analisa `AAAA-MM-DD`, datetime ISO ou `DD/MM/AAAA`, nessa ordem.
    pub fn parse_any(valor: &str) -> Option<Self> {
        Self::parse_iso_prefix(valor).or_else(|| Self::parse_br(valor))
    }

    /// Formata como `AAAA-MM-DD`.
    pub fn to_iso_string(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Dias desde 1970-01-01 (pode ser negativo).
    pub fn to_days(self) -> i64 {
        days_from_civil(self.year, self.month, self.day)
    }

    /// Data a partir de dias desde 1970-01-01.
    pub fn from_days(dias: i64) -> Self {
        let (year, month, day) = civil_from_days(dias);
        Self { year, month, day }
    }

    /// Soma `quantidade` dias (pode ser negativa).
    pub fn add_days(self, quantidade: i64) -> Self {
        Self::from_days(self.to_days() + quantidade)
    }

    /// Diferença em dias (`self - outro`).
    pub fn days_since(self, outro: DateOnly) -> i64 {
        self.to_days() - outro.to_days()
    }

    /// Dia da semana: 0 = domingo … 6 = sábado.
    pub fn weekday_sunday0(self) -> u32 {
        // 1970-01-01 foi quinta-feira (4 com domingo=0).
        (self.to_days() + 4).rem_euclid(7) as u32
    }

    /// `true` para sábado ou domingo.
    pub fn is_weekend(self) -> bool {
        matches!(self.weekday_sunday0(), 0 | 6)
    }
}

impl Serialize for DateOnly {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_iso_string())
    }
}

impl<'de> Deserialize<'de> for DateOnly {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let texto = String::deserialize(deserializer)?;
        DateOnly::parse_iso(&texto)
            .ok_or_else(|| serde::de::Error::custom("data de calendário inválida"))
    }
}

impl std::fmt::Display for DateOnly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_iso_string())
    }
}

/// Último dia do mês (considera bissexto).
pub fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Dias desde a epoch civil (Hinnant). `era` usa divisão euclidiana para
/// funcionar também com anos negativos.
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let ano = if m <= 2 { y - 1 } else { y } as i64;
    let era = ano.div_euclid(400);
    let yoe = ano - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let ano = if m <= 2 { y + 1 } else { y };
    (ano as i32, m, d)
}

/// Procura `DD/MM/AAAA` no início (após espaços) e devolve
/// `(ano, mês, dia)` sem validar o calendário.
pub fn scan_br_date(valor: &str) -> Option<(i32, u32, u32)> {
    let texto = valor.trim_start();
    let bytes = texto.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    let digitos = |inicio: usize, fim: usize| -> Option<u32> {
        let trecho = texto.get(inicio..fim)?;
        if trecho.chars().all(|c| c.is_ascii_digit()) {
            trecho.parse().ok()
        } else {
            None
        }
    };
    if bytes[2] != b'/' || bytes[5] != b'/' {
        return None;
    }
    let day = digitos(0, 2)?;
    let month = digitos(3, 5)?;
    let year: i32 = digitos(6, 10)? as i32;
    Some((year, month, day))
}

/// Todas as datas `DD/MM/AAAA` válidas encontradas no texto, em ordem.
pub fn find_br_dates(texto: &str) -> Vec<DateOnly> {
    let bytes: Vec<char> = texto.chars().collect();
    let mut encontradas = Vec::new();
    let mut i = 0;
    while i + 10 <= bytes.len() {
        if bytes[i + 2] == '/' && bytes[i + 5] == '/' {
            let dia: String = bytes[i..i + 2].iter().collect();
            let mes: String = bytes[i + 3..i + 5].iter().collect();
            let ano: String = bytes[i + 6..i + 10].iter().collect();
            if let (Ok(d), Ok(m), Ok(a)) =
                (dia.parse::<u32>(), mes.parse::<u32>(), ano.parse::<i32>())
            {
                // Fronteiras: não pode haver dígito grudado dos dois lados.
                let antes_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
                let depois_ok = i + 10 >= bytes.len() || !bytes[i + 10].is_ascii_digit();
                if antes_ok && depois_ok {
                    if let Some(data) = DateOnly::new(a, m, d) {
                        encontradas.push(data);
                    }
                }
            }
        }
        i += 1;
    }
    encontradas
}

/// Converte `DD/MM/AAAA[ HH:MM[:SS]]` para `AAAA-MM-DDTHH:MM:SS.000Z`,
/// como o parser de movimentos do eproc no Senda. Sem horário, usa meio-dia.
/// Devolve `None` quando não há data válida.
pub fn br_datetime_to_iso(valor: &str) -> Option<String> {
    let (year, month, day) = scan_br_date(valor)?;
    let data = DateOnly::new(year, month, day)?;
    let resto = valor.trim_start().get(10..).unwrap_or("");
    let mut hora = 12u32;
    let mut minuto = 0u32;
    let mut segundo = 0u32;
    let limpo = resto.trim_start();
    if limpo.len() >= 5 && limpo.as_bytes().get(2) == Some(&b':') {
        let hh = limpo.get(0..2);
        let mm = limpo.get(3..5);
        if let (Some(h), Some(m)) = (hh, mm) {
            if let (Ok(hv), Ok(mv)) = (h.parse::<u32>(), m.parse::<u32>()) {
                if hv <= 23 && mv <= 59 {
                    hora = hv;
                    minuto = mv;
                }
            }
        }
        if limpo.len() >= 8 && limpo.as_bytes().get(5) == Some(&b':') {
            if let Some(ss) = limpo.get(6..8) {
                if let Ok(sv) = ss.parse::<u32>() {
                    if sv <= 59 {
                        segundo = sv;
                    }
                }
            }
        }
    }
    Some(format!(
        "{}T{:02}:{:02}:{:02}.000Z",
        data.to_iso_string(),
        hora,
        minuto,
        segundo
    ))
}

/// Normaliza um instante textual para ISO quando possível:
/// `AAAA-MM-DDTHH...` é mantido (apenas a data é validada), `DD/MM/AAAA...`
/// é convertido; demais formatos retornam vazios.
pub fn normalize_datetime_to_iso(valor: &str) -> Option<String> {
    let texto = valor.trim();
    if texto.is_empty() {
        return None;
    }
    if let Some(data) = DateOnly::parse_iso_prefix(texto) {
        let _ = data;
        if texto.len() == 10 {
            return Some(format!("{}T12:00:00.000Z", texto));
        }
        return Some(texto.to_string());
    }
    br_datetime_to_iso(texto)
}

// ---------------------------------------------------------------------
// Dias úteis nacionais (derivação informativa da publicação)
// ---------------------------------------------------------------------

const FIXED_NATIONAL_HOLIDAYS: [&str; 9] = [
    "01-01", "04-21", "05-01", "09-07", "10-12", "11-02", "11-15", "11-20", "12-25",
];

/// Domingo de Páscoa pelo computus gregoriano (algoritmo de Meeus/Jones/Butcher,
/// o mesmo de `lib/core/business-days.mjs` do Senda).
fn easter_sunday(year: i32) -> DateOnly {
    let a = year % 19;
    let b = year.div_euclid(100);
    let c = year.rem_euclid(100);
    let d = b.div_euclid(4);
    let e = b.rem_euclid(4);
    let f = (b + 8).div_euclid(25);
    let g = (b - f + 1).div_euclid(3);
    let h = (19 * a + b - d - g + 15).rem_euclid(30);
    let i = c.div_euclid(4);
    let k = c.rem_euclid(4);
    let l = (32 + 2 * e + 2 * i - h - k).rem_euclid(7);
    let m = (a + 11 * h + 22 * l).div_euclid(451);
    let mes = (h + l - 7 * m + 114).div_euclid(31) as u32;
    let dia = ((h + l - 7 * m + 114).rem_euclid(31) + 1) as u32;
    DateOnly {
        year,
        month: mes,
        day: dia,
    }
}

/// Sexta-feira Santa (dois dias antes da Páscoa).
pub fn good_friday(year: i32) -> DateOnly {
    easter_sunday(year).add_days(-2)
}

/// `true` se a data cai em feriado nacional estatutário ou Sexta-feira Santa.
/// Feriados locais, pontos facultativos e recesso não são considerados.
pub fn is_national_holiday(data: DateOnly) -> bool {
    let mmdd = format!("{:02}-{:02}", data.month, data.day);
    if FIXED_NATIONAL_HOLIDAYS.contains(&mmdd.as_str()) {
        return true;
    }
    data == good_friday(data.year)
}

/// `true` para dia útil nacional (não fim de semana nem feriado nacional).
pub fn is_business_day(data: DateOnly) -> bool {
    !data.is_weekend() && !is_national_holiday(data)
}

/// Primeiro dia útil estritamente posterior à data informada.
pub fn next_business_day(data: DateOnly) -> DateOnly {
    let mut cursor = data.add_days(1);
    while !is_business_day(cursor) {
        cursor = cursor.add_days(1);
    }
    cursor
}

/// Nota pública exibida junto à derivação de publicação (mesmo texto do Senda).
pub const PUBLICATION_DERIVATION_NOTE: &str = "Primeiro dia útil seguinte à disponibilização (Lei 11.419/2006 e CPC, art. 224). Feriados locais, pontos facultativos e suspensões podem deslocar a data; conferir antes de qualquer prazo.";

/// Resultado da derivação informativa da data de publicação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationDerivation {
    /// Data de disponibilização informada pela fonte.
    pub available_at: Option<DateOnly>,
    /// Primeiro dia útil seguinte (data informativa, nunca prazo).
    pub published_at: Option<DateOnly>,
    /// `true` quando a publicação derivada difere da disponibilização.
    pub shifted: bool,
    /// Nota de conferência humana, quando há derivação.
    pub note: Option<String>,
}

/// Deriva a data de publicação a partir da disponibilização do DJEN.
pub fn derive_publication_date(available_at: &str) -> PublicationDerivation {
    match DateOnly::parse_any(available_at) {
        Some(data) => {
            let publicada = next_business_day(data);
            PublicationDerivation {
                shifted: publicada != data,
                available_at: Some(data),
                published_at: Some(publicada),
                note: Some(PUBLICATION_DERIVATION_NOTE.to_string()),
            }
        }
        None => PublicationDerivation {
            available_at: None,
            published_at: None,
            shifted: false,
            note: None,
        },
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn analise_iso_br_e_bordas() {
        assert_eq!(
            DateOnly::parse_iso("2024-02-29").unwrap().to_iso_string(),
            "2024-02-29"
        );
        assert!(DateOnly::parse_iso("2023-02-29").is_none());
        assert!(DateOnly::parse_iso("2024-13-01").is_none());
        assert_eq!(DateOnly::parse_br("05/03/2024 10:30").unwrap().day, 5);
        assert_eq!(DateOnly::parse_any("2024-03-05T22:00:00Z").unwrap().day, 5);
        assert!(DateOnly::parse_any("31/02/2024").is_none());
    }

    #[test]
    fn aritmetica_e_dia_da_semana() {
        let base = DateOnly::new(2024, 1, 1).unwrap(); // segunda-feira
        assert_eq!(base.weekday_sunday0(), 1);
        assert_eq!(base.add_days(31).to_iso_string(), "2024-02-01");
        assert_eq!(base.add_days(-1).to_iso_string(), "2023-12-31");
        assert_eq!(DateOnly::new(2024, 3, 5).unwrap().days_since(base), 64);
    }

    #[test]
    fn datetime_br_para_iso() {
        assert_eq!(
            br_datetime_to_iso("05/03/2024 10:30:15").as_deref(),
            Some("2024-03-05T10:30:15.000Z")
        );
        assert_eq!(
            br_datetime_to_iso("05/03/2024").as_deref(),
            Some("2024-03-05T12:00:00.000Z")
        );
        assert!(br_datetime_to_iso("sem data").is_none());
    }

    #[test]
    fn derivacao_de_publicacao_pula_fim_de_semana_e_feriado() {
        // 2024-03-28 é quinta-feira; 29/03/2024 foi Sexta-feira Santa,
        // logo a publicação derivada cai em 01/04/2024 (segunda-feira).
        let derivacao = derive_publication_date("2024-03-28");
        assert_eq!(
            derivacao.published_at.unwrap().to_iso_string(),
            "2024-04-01"
        );
        assert!(derivacao.shifted);
        // 01/01 é feriado nacional: disponibilização em 31/12/2023 (domingo)
        // publica-se em 02/01/2024.
        let ano_novo = derive_publication_date("2023-12-29"); // sexta-feira
        assert_eq!(ano_novo.published_at.unwrap().to_iso_string(), "2024-01-02");
        let invalida = derive_publication_date("não é data");
        assert!(invalida.published_at.is_none());
    }

    #[test]
    fn pascoa_e_feriados_conferem_com_o_oraculo_js() {
        // Datas da Páscoa e Sexta-feira Santa 2020–2030 conferidas com
        // `lib/core/business-days.mjs` do Senda (mesmo computus).
        let esperado = [
            (2020, 4, 12, 4, 10),
            (2021, 4, 4, 4, 2),
            (2022, 4, 17, 4, 15),
            (2023, 4, 9, 4, 7),
            (2024, 3, 31, 3, 29),
            (2025, 4, 20, 4, 18),
            (2026, 4, 5, 4, 3),
            (2027, 3, 28, 3, 26),
            (2028, 4, 16, 4, 14),
            (2029, 4, 1, 3, 30),
            (2030, 4, 21, 4, 19),
        ];
        for (ano, mes, dia, mes_santa, dia_santa) in esperado {
            let pascoa = easter_sunday(ano);
            assert_eq!((pascoa.month, pascoa.day), (mes, dia), "Páscoa de {ano}");
            let santa = good_friday(ano);
            assert_eq!(
                (santa.month, santa.day),
                (mes_santa, dia_santa),
                "Sexta-feira Santa de {ano}"
            );
            assert!(is_national_holiday(santa));
        }
        assert!(is_national_holiday(DateOnly::new(2024, 11, 20).unwrap()));
        assert!(!is_business_day(DateOnly::new(2024, 11, 20).unwrap()));
        assert!(is_business_day(DateOnly::new(2024, 11, 21).unwrap()));
    }

    #[test]
    fn prefixo_iso_com_multibyte_nao_panica() {
        assert!(DateOnly::parse_iso_prefix("áéíõú1234567890").is_none());
        assert!(DateOnly::parse_iso_prefix("2024-03-05T10:00:00Z").is_some());
        assert!(DateOnly::parse_iso_prefix("curto").is_none());
    }

    #[test]
    fn encontra_datas_br_no_texto() {
        let datas = find_br_dates("de 01/02/2024 até 29/02/2024 e 31/02/2024 inválida");
        assert_eq!(datas.len(), 2);
        assert_eq!(datas[1].to_iso_string(), "2024-02-29");
    }

    #[test]
    fn derivacao_serializa_contrato_camel_case() {
        let derivacao = derive_publication_date("2024-03-28");
        let valor = serde_json::to_value(&derivacao).unwrap();
        assert_eq!(valor["availableAt"], "2024-03-28");
        assert_eq!(valor["publishedAt"], "2024-04-01");
        assert_eq!(valor["shifted"], true);
        assert!(valor["note"].is_string());
        assert!(valor.get("available_at").is_none());
        assert!(valor.get("published_at").is_none());
    }
}
