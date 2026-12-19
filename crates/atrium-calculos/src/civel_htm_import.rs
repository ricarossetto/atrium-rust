//! Auditoria e reparo de planilhas `.htm` legadas e extração assistida de
//! parcelas. Espelha `lib/calc/civel-htm-import.mjs`.

use crate::calendar::parts_from_iso;
use crate::decimal::{parse_dec, to_fixed_string, Decimal, RoundingMode};
use crate::plural::plural;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Erro determinístico da importação HTM.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct HtmImportCivelError(pub String);

impl HtmImportCivelError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

fn script_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<script[\s\S]*?</script>").expect("regex script"))
}

fn style_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<style[\s\S]*?</style>").expect("regex style"))
}

fn tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"<[^>]+>").expect("regex tag"))
}

fn nbsp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)&nbsp;").expect("regex nbsp"))
}

fn amp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)&amp;").expect("regex amp"))
}

fn quot_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)&quot;").expect("regex quot"))
}

fn apos_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)&#39;").expect("regex apos"))
}

fn lt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)&lt;").expect("regex lt"))
}

fn gt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)&gt;").expect("regex gt"))
}

fn space_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").expect("regex espaço"))
}

fn charset_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)charset=([a-zA-Z0-9_-]+)").expect("regex charset"))
}

fn title_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>([\s\S]*?)</title>").expect("regex título"))
}

fn tr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<tr\b[^>]*>([\s\S]*?)</tr>").expect("regex tr"))
}

fn cell_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<t[hd]\b[^>]*>([\s\S]*?)</t[hd]>").expect("regex célula"))
}

fn br_date_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{2})/(\d{2})/(\d{4})\b").expect("regex data BR"))
}

fn money_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"-?(?:R\$\s*)?(\d{1,3}(?:\.\d{3})*,\d{2}|\d+,\d{2})").expect("regex valor")
    })
}

fn total_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(total|subtotal|consolidado|l[ií]quido)\b").expect("regex total")
    })
}

fn custa_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)custa|despesa").expect("regex custa"))
}

fn amort_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)amortiza|pagamento|abati|cr[eé]dito|desconto").expect("regex amortização")
    })
}

fn http_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)http://").expect("regex http"))
}

fn strip_tags(html: &str) -> String {
    let text = script_re().replace_all(html, " ");
    let text = style_re().replace_all(&text, " ");
    let text = tag_re().replace_all(&text, " ");
    let text = nbsp_re().replace_all(&text, " ");
    let text = amp_re().replace_all(&text, "&");
    let text = quot_re().replace_all(&text, "\"");
    let text = apos_re().replace_all(&text, "'");
    let text = lt_re().replace_all(&text, "<");
    let text = gt_re().replace_all(&text, ">");
    space_re().replace_all(&text, " ").trim().to_string()
}

fn normalize_br_date_to_iso(text: &str) -> Option<String> {
    let cap = br_date_re().captures(text)?;
    let dia = cap.get(1)?.as_str();
    let mes = cap.get(2)?.as_str();
    let ano = cap.get(3)?.as_str();
    let iso = format!("{ano}-{mes}-{dia}");
    parts_from_iso(&iso, "data").ok()?;
    Some(iso)
}

fn extract_money_candidate(text: &str) -> Option<String> {
    let cap = money_re().captures(text)?;
    let display = cap.get(0)?.as_str();
    let negative = display.starts_with('-');
    let raw = cap.get(1)?.as_str();
    let normalized = format!(
        "{}{}",
        if negative { "-" } else { "" },
        raw.replace('.', "").replace(',', ".")
    );
    let dec = parse_dec(&normalized).ok()?;
    let abs = if dec.is_negative() { dec.neg() } else { dec };
    if !abs.is_positive() {
        return None;
    }
    to_fixed_string(&abs, 2, RoundingMode::HalfUp).ok()
}

/// Linha de resumo (rótulo/valor).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinhaResumoHtm {
    /// Rótulo.
    pub rotulo: String,
    /// Valor.
    pub valor: String,
}

/// Item extraído de tabela HTM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemExtraidoHtm {
    /// Identificador.
    pub id: String,
    /// Espécie.
    pub especie: String,
    /// Descrição.
    pub descricao: String,
    /// Data ISO.
    pub data: String,
    /// Valor.
    pub valor: String,
    /// Data inicial de juros.
    pub juros_de: String,
}

/// Resultado da auditoria de planilha legada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditoriaHtm {
    /// Modalidade.
    pub modalidade: String,
    /// Título da página.
    pub page_title: String,
    /// Charset detectado.
    pub detected_charset_hint: Option<String>,
    /// URLs http legadas.
    pub detected_http_legacy_urls: usize,
    /// Afetada pelo bug de SSL pré-2023?
    pub affected_by_pre2023_ssl_bug: bool,
    /// Linhas de resumo (até 25).
    pub summary_rows: Vec<LinhaResumoHtm>,
    /// Itens extraídos.
    pub extracted_items: Vec<ItemExtraidoHtm>,
    /// Avisos.
    pub avisos: Vec<String>,
    /// HTML reparado.
    pub repaired_html: String,
}

/// Limite defensivo de tamanho do HTML de planilha legada (2 MiB).
pub const MAX_HTM_BYTES: usize = 2 * 1024 * 1024;

/// Audita e repara HTML de planilha legada.
pub fn audit_legacy_htm_sheet(raw_html: &str) -> Result<AuditoriaHtm, HtmImportCivelError> {
    if raw_html.len() > MAX_HTM_BYTES {
        return Err(HtmImportCivelError::new(
            "O conteúdo HTML da planilha excede o limite de 2 MiB.",
        ));
    }
    if raw_html.trim().is_empty() {
        return Err(HtmImportCivelError::new(
            "Informe o conteúdo HTML da planilha para análise.",
        ));
    }
    let mut avisos = Vec::new();
    let detected_http_legacy_urls = http_re().find_iter(raw_html).count();
    let affected_by_pre2023_ssl_bug = detected_http_legacy_urls > 0;
    if affected_by_pre2023_ssl_bug {
        let n = detected_http_legacy_urls as i64;
        avisos.push(format!(
            "Detectadas {} {} \"http://\" legadas (arquivos salvos antes de 01/06/2023). O HTML reparado converte automaticamente para \"https://\".",
            detected_http_legacy_urls,
            plural(n, "referência", "referências")
        ));
    }
    let detected_charset_hint = charset_re()
        .captures(raw_html)
        .and_then(|cap| cap.get(1).map(|m| m.as_str().to_lowercase()));
    if raw_html.contains("Ã¡") || raw_html.contains("Ã§") || raw_html.contains("Ã©") {
        avisos.push(
            "Possível divergência de acentuação (UTF-8 vs ISO-8859-1) detectada; confira as descrições antes de usar."
                .to_string(),
        );
    }
    let page_title = title_re()
        .captures(raw_html)
        .and_then(|cap| cap.get(1).map(|m| strip_tags(m.as_str())))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Planilha importada".to_string());
    let mut summary_rows = Vec::new();
    let mut extracted_items: Vec<ItemExtraidoHtm> = Vec::new();
    for row_cap in tr_re().captures_iter(raw_html) {
        let row_html = row_cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let mut cells = Vec::new();
        for cell_cap in cell_re().captures_iter(row_html) {
            let cleaned = strip_tags(cell_cap.get(1).map(|m| m.as_str()).unwrap_or(""));
            if !cleaned.is_empty() {
                cells.push(cleaned);
            }
        }
        if cells.len() == 2 && cells[0].chars().count() <= 80 && cells[1].chars().count() <= 80 {
            summary_rows.push(LinhaResumoHtm {
                rotulo: cells[0].clone(),
                valor: cells[1].clone(),
            });
        }
        if cells.len() >= 3 {
            let joined = cells.join(" | ");
            if let (Some(iso_date), Some(amount)) = (
                normalize_br_date_to_iso(&joined),
                extract_money_candidate(&joined),
            ) {
                let is_total = total_re().is_match(&cells[0]);
                if !is_total {
                    let is_custa = custa_re().is_match(&joined);
                    let is_amort = amort_re().is_match(&joined);
                    let descricao = cells
                        .iter()
                        .find(|cell| {
                            normalize_br_date_to_iso(cell).is_none()
                                && extract_money_candidate(cell).is_none()
                        })
                        .cloned()
                        .unwrap_or_else(|| format!("Parcela {}", extracted_items.len() + 1));
                    extracted_items.push(ItemExtraidoHtm {
                        id: format!("htm-{}", extracted_items.len() + 1),
                        especie: if is_custa {
                            "custas"
                        } else if is_amort {
                            "amortizacao"
                        } else {
                            "debito"
                        }
                        .to_string(),
                        descricao: descricao.chars().take(120).collect(),
                        data: iso_date.clone(),
                        valor: amount,
                        juros_de: iso_date,
                    });
                }
            }
        }
    }
    if extracted_items.is_empty() {
        avisos.push(
            "Nenhuma linha de parcela com Data (DD/MM/AAAA) e Valor (0,00) reconhecida automaticamente nas tabelas deste HTML."
                .to_string(),
        );
    }
    let repaired_html = if affected_by_pre2023_ssl_bug {
        http_re().replace_all(raw_html, "https://").to_string()
    } else {
        raw_html.to_string()
    };
    summary_rows.truncate(25);
    Ok(AuditoriaHtm {
        modalidade: "auditoria_htm".to_string(),
        page_title,
        detected_charset_hint,
        detected_http_legacy_urls,
        affected_by_pre2023_ssl_bug,
        summary_rows,
        extracted_items,
        avisos,
        repaired_html,
    })
}

#[allow(dead_code)]
fn _keep(value: Decimal) -> Decimal {
    value.abs()
}
