//! Planilha de CNIS (CSV) e modelo de download. Espelha a parte CSV de
//! `lib/calc/cnis-planilha.mjs`. A leitura binária XLSX em base64
//! (`cnis_xlsx`) também está disponível neste crate (dependência pura
//! Rust `calamine`/`base64`).

use crate::cnis::{normalizar_valor_monetario, remover_marcador_r};
use crate::cnis_extrato::{
    consolidar_cnis, CnisExtrato, CnisExtratoError, CompetenciaExtrato, VinculoExtrato,
};
use crate::decimal::{parse_dec, to_fixed_string, RoundingMode};
use crate::plural::plural;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const MAX_LINHAS: usize = 5_000;
const MAX_CARACTERES_CSV: usize = 800_000;

fn competencia_str_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{1,2})[/-](\d{4})$").expect("regex competência BR"))
}

fn competencia_ano_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{4})[/-](\d{1,2})$").expect("regex competência ano"))
}

fn competencia_data_br_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{2})/(\d{2})/(\d{4})$").expect("regex data BR"))
}

fn competencia_iso_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{4})-(\d{2})-\d{2}$").expect("regex data ISO"))
}

fn competencia_compacta_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{4})(\d{2})$").expect("regex competência compacta"))
}

fn valor_plain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d+(\.\d{1,2})?$").expect("regex valor simples"))
}

fn valor_milhar_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d{1,3}(\.\d{3})+$").expect("regex milhar"))
}

fn separador_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[,;|\s]+").expect("regex separador"))
}

fn indicator_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Z]{2,6}$").expect("regex indicador"))
}

fn sem_acento(valor: &str) -> String {
    let lower = valor.trim().to_lowercase();
    let mut out = String::with_capacity(lower.len());
    for ch in lower.chars() {
        let mapped = match ch {
            'á' | 'à' | 'â' | 'ã' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            other => other,
        };
        out.push(mapped);
    }
    out
}

/// Converte uma célula textual em competência AAAA-MM.
pub fn competencia_de_celula(celula: &str) -> Option<String> {
    let texto = celula.trim();
    if texto.is_empty() {
        return None;
    }
    if let Some(cap) = competencia_str_re().captures(texto) {
        let mes: u32 = cap.get(1)?.as_str().parse().ok()?;
        if (1..=12).contains(&mes) {
            let ano = cap.get(2)?.as_str();
            return Some(format!("{ano}-{mes:02}"));
        }
    }
    if let Some(cap) = competencia_ano_re().captures(texto) {
        let mes: u32 = cap.get(2)?.as_str().parse().ok()?;
        if (1..=12).contains(&mes) {
            let ano = cap.get(1)?.as_str();
            return Some(format!("{ano}-{mes:02}"));
        }
    }
    if let Some(cap) = competencia_data_br_re().captures(texto) {
        let mes: u32 = cap.get(2)?.as_str().parse().ok()?;
        if (1..=12).contains(&mes) {
            let ano = cap.get(3)?.as_str();
            return Some(format!("{ano}-{mes:02}"));
        }
    }
    if let Some(cap) = competencia_iso_re().captures(texto) {
        let mes: u32 = cap.get(2)?.as_str().parse().ok()?;
        if (1..=12).contains(&mes) {
            let ano = cap.get(1)?.as_str();
            return Some(format!("{ano}-{mes:02}"));
        }
    }
    if let Some(cap) = competencia_compacta_re().captures(texto) {
        let mes: u32 = cap.get(2)?.as_str().parse().ok()?;
        if (1..=12).contains(&mes) {
            let ano = cap.get(1)?.as_str();
            return Some(format!("{ano}-{mes:02}"));
        }
    }
    None
}

/// Converte uma célula de valor em string decimal de 2 casas.
pub fn valor_de_celula(celula: &str) -> Option<String> {
    let raw = celula.trim();
    if raw.is_empty() {
        return None;
    }
    let mut texto = remover_marcador_r(raw);
    texto = texto
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>();
    if texto.is_empty() {
        return None;
    }
    if is_br_comma(&texto) || is_plain_comma(&texto) {
        return normalizar_valor_monetario(&texto).ok();
    }
    if valor_plain_re().is_match(&texto) {
        return parse_dec(&texto)
            .ok()
            .and_then(|d| to_fixed_string(&d, 2, RoundingMode::HalfUp).ok());
    }
    if valor_milhar_re().is_match(&texto) {
        return Some(format!("{}.00", texto.replace('.', "")));
    }
    None
}

fn is_br_comma(text: &str) -> bool {
    let Some((integer, fraction)) = text.split_once(',') else {
        return false;
    };
    if fraction.len() != 2 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let groups: Vec<&str> = integer.split('.').collect();
    !groups.is_empty()
        && groups[0].len() <= 3
        && groups[0].bytes().all(|b| b.is_ascii_digit())
        && groups[1..]
            .iter()
            .all(|g| g.len() == 3 && g.bytes().all(|b| b.is_ascii_digit()))
}

fn is_plain_comma(text: &str) -> bool {
    let Some((integer, fraction)) = text.split_once(',') else {
        return false;
    };
    !integer.is_empty()
        && integer.bytes().all(|b| b.is_ascii_digit())
        && fraction.len() == 2
        && fraction.bytes().all(|b| b.is_ascii_digit())
}

/// Entrada da planilha (conteúdo CSV).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CnisPlanilhaInput {
    /// Conteúdo CSV.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Conteúdo XLSX em base64 (lido como ZIP/XLSX em `matriz_de_base64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

fn split_delimited(line: &str, delimiter: char) -> Vec<String> {
    line.split(delimiter)
        .map(|part| {
            let mut value = part.trim();
            if let Some(rest) = value.strip_prefix('"') {
                value = rest;
            } else if let Some(rest) = value.strip_prefix('\'') {
                value = rest;
            }
            if let Some(rest) = value.strip_suffix('"') {
                value = rest;
            } else if let Some(rest) = value.strip_suffix('\'') {
                value = rest;
            }
            value.trim().to_string()
        })
        .collect()
}

fn matriz_csv(content: &str) -> Result<Vec<Vec<String>>, CnisExtratoError> {
    if content.chars().count() > MAX_CARACTERES_CSV {
        return Err(CnisExtratoError::new(
            "CSV acima do limite de 800 mil caracteres.",
        ));
    }
    let linhas: Vec<&str> = content
        .split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .collect();
    if linhas.is_empty() {
        return Err(CnisExtratoError::new("Arquivo de texto vazio."));
    }
    let delimiter = if linhas[0].contains(';') {
        ';'
    } else if linhas[0].contains('\t') {
        '\t'
    } else {
        ','
    };
    Ok(linhas
        .into_iter()
        .map(|linha| split_delimited(linha, delimiter))
        .collect())
}

/// Lê a planilha CSV e consolida o extrato.
pub fn parse_cnis_planilha(
    input: &CnisPlanilhaInput,
    origem_ocr: bool,
) -> Result<CnisExtrato, CnisExtratoError> {
    let matriz = if let Some(base64) = &input.base64 {
        crate::cnis_xlsx::matriz_de_base64(base64)?
    } else if let Some(content) = &input.content {
        matriz_csv(content)?
    } else {
        return Err(CnisExtratoError::new(
            "Envie a planilha como base64 (XLSX) ou conteúdo CSV.",
        ));
    };
    if matriz.is_empty() {
        return Err(CnisExtratoError::new(
            "A planilha não contém dados legíveis.",
        ));
    }
    if matriz.len() > MAX_LINHAS {
        return Err(CnisExtratoError::new(format!(
            "Planilha excede {MAX_LINHAS} linhas."
        )));
    }
    let mut cabecalho: Option<usize> = None;
    #[derive(Clone, Copy)]
    struct Colunas {
        competencia: usize,
        valor: usize,
        cnpj: Option<usize>,
        empregador: Option<usize>,
        indicador: Option<usize>,
    }
    let mut colunas: Option<Colunas> = None;
    for (indice, linha_raw) in matriz.iter().enumerate().take(matriz.len().min(20)) {
        let linha: Vec<String> = linha_raw.iter().map(|c| sem_acento(c)).collect();
        let coluna_competencia = linha.iter().position(|cell| {
            matches!(
                cell.as_str(),
                "competencia" | "mes" | "periodo" | "referencia" | "compet"
            )
        });
        let coluna_valor = linha.iter().position(|cell| {
            matches!(
                cell.as_str(),
                "remuneracao"
                    | "salario"
                    | "salario de contribuicao"
                    | "valor"
                    | "contribuicao"
                    | "base"
            ) || cell.starts_with("remuneracao")
                || cell.starts_with("salario")
                || cell.starts_with("valor")
                || cell.starts_with("contribuicao")
        });
        if let (Some(comp), Some(valor)) = (coluna_competencia, coluna_valor) {
            cabecalho = Some(indice);
            colunas = Some(Colunas {
                competencia: comp,
                valor,
                cnpj: linha.iter().position(|c| c == "cnpj"),
                empregador: linha.iter().position(|c| {
                    matches!(c.as_str(), "empregador" | "empresa" | "fonte" | "vinculo")
                }),
                indicador: linha.iter().position(|c| c.starts_with("indicador")),
            });
            break;
        }
    }
    let Some(cabecalho) = cabecalho else {
        return Err(CnisExtratoError::new(
            "Não encontrei colunas de competência e remuneração no cabeçalho da planilha.",
        ));
    };
    let Colunas {
        competencia: col_comp,
        valor: col_valor,
        cnpj: col_cnpj,
        empregador: col_empregador,
        indicador: col_indicador,
    } = colunas.ok_or_else(|| CnisExtratoError::new("Colunas ausentes."))?;
    /// Vínculo em construção.
    struct VinculoBuilder {
        cnpj: Option<String>,
        empregador: String,
        competencias: Vec<CompetenciaExtrato>,
    }
    let mut vinculos: BTreeMap<String, VinculoBuilder> = BTreeMap::new();
    let mut avisos: Vec<String> = Vec::new();
    let mut ignoradas = 0usize;
    for linha in matriz.iter().skip(cabecalho + 1) {
        let competencia = linha
            .get(col_comp)
            .and_then(|cell| competencia_de_celula(cell));
        let salario = linha.get(col_valor).and_then(|cell| valor_de_celula(cell));
        let (Some(competencia), Some(salario)) = (competencia, salario) else {
            if linha.iter().any(|cell| !cell.trim().is_empty()) {
                ignoradas += 1;
            }
            continue;
        };
        let cnpj_bruto = col_cnpj
            .and_then(|idx| linha.get(idx))
            .map(|cell| {
                cell.chars()
                    .filter(|c| c.is_ascii_digit())
                    .collect::<String>()
            })
            .unwrap_or_default();
        let empregador = col_empregador
            .and_then(|idx| linha.get(idx))
            .map(|cell| cell.trim().to_string())
            .unwrap_or_default();
        let chave_nome = if empregador.is_empty() {
            None
        } else {
            Some(format!("nome:{}", empregador.to_lowercase()))
        };
        let mut chave = if !cnpj_bruto.is_empty() {
            format!("cnpj:{cnpj_bruto}")
        } else if let Some(nome) = &chave_nome {
            nome.clone()
        } else {
            "planilha".to_string()
        };
        if !cnpj_bruto.is_empty() {
            if let Some(nome_chave) = &chave_nome {
                if let Some(existente) = vinculos.get(nome_chave) {
                    if existente.cnpj.is_none() {
                        let mut movido = vinculos.remove(nome_chave).unwrap_or(VinculoBuilder {
                            cnpj: None,
                            empregador: empregador.clone(),
                            competencias: Vec::new(),
                        });
                        movido.cnpj = Some(cnpj_bruto.clone());
                        if let Some(destino) = vinculos.get_mut(&chave) {
                            destino.competencias.extend(movido.competencias);
                        } else {
                            vinculos.insert(chave.clone(), movido);
                        }
                    }
                }
            }
        }
        if cnpj_bruto.is_empty() && chave_nome.is_some() {
            let por_nome = vinculos
                .iter()
                .find(|(_, item)| {
                    item.cnpj.is_some()
                        && item.empregador.to_lowercase() == empregador.to_lowercase()
                })
                .map(|(key, _)| key.clone());
            if let Some(found) = por_nome {
                chave = found;
            }
        }
        if !vinculos.contains_key(&chave) {
            vinculos.insert(
                chave.clone(),
                VinculoBuilder {
                    cnpj: if cnpj_bruto.is_empty() {
                        None
                    } else {
                        Some(cnpj_bruto)
                    },
                    empregador: if empregador.is_empty() {
                        "Vínculo da planilha".to_string()
                    } else {
                        empregador
                    },
                    competencias: Vec::new(),
                },
            );
        }
        let indicadores = col_indicador
            .and_then(|idx| linha.get(idx))
            .map(|cell| {
                separador_re()
                    .split(cell)
                    .map(|parte| parte.trim().to_uppercase())
                    .filter(|parte| indicator_re().is_match(parte))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if let Some(vinculo) = vinculos.get_mut(&chave) {
            vinculo.competencias.push(CompetenciaExtrato {
                competencia,
                salario,
                indicadores,
            });
        }
    }
    if ignoradas > 0 {
        let n = ignoradas as i64;
        avisos.push(format!(
            "{ignoradas} {} sem competência ou remuneração foram ignoradas.",
            plural(n, "linha", "linhas")
        ));
    }
    let lista: Vec<VinculoExtrato> = vinculos
        .into_values()
        .map(|item| {
            let mut periodos: Vec<String> = item
                .competencias
                .iter()
                .map(|c| c.competencia.clone())
                .collect();
            periodos.sort();
            VinculoExtrato {
                cnpj: item.cnpj,
                empregador: item.empregador,
                tipo_filiacao: None,
                inicio: periodos.first().cloned(),
                fim: periodos.last().cloned(),
                competencias: item.competencias,
            }
        })
        .collect();
    consolidar_cnis(
        lista,
        Vec::new(),
        avisos,
        if origem_ocr { "ocr" } else { "planilha" },
    )
}

/// Lê uma planilha XLSX a partir do campo `base64` e consolida o extrato.
pub fn parse_cnis_planilha_xlsx(
    input: &CnisPlanilhaInput,
) -> Result<CnisExtrato, CnisExtratoError> {
    if input.base64.is_none() {
        return Err(CnisExtratoError::new(
            "A planilha XLSX requer o campo base64.",
        ));
    }
    if input.content.is_some() {
        return Err(CnisExtratoError::new(
            "A planilha XLSX não aceita conteúdo CSV junto com base64.",
        ));
    }
    parse_cnis_planilha(input, false)
}

/// Atalho para leitura XLSX em base64: decodifica, lê a primeira aba e
/// consolida o extrato.
pub fn parse_cnis_xlsx_base64(base64: &str) -> Result<CnisExtrato, CnisExtratoError> {
    let input = CnisPlanilhaInput {
        content: None,
        base64: Some(base64.to_string()),
    };
    parse_cnis_planilha_xlsx(&input)
}

/// Modelo CSV de competências e remunerações para download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnisModelo {
    /// Cabeçalho.
    pub cabecalho: Vec<String>,
    /// Linhas de exemplo sintéticas.
    pub linhas: Vec<Vec<String>>,
}

/// Modelo de planilha com dados sintéticos.
pub fn planilha_cnis_modelo() -> CnisModelo {
    CnisModelo {
        cabecalho: vec![
            "Competência".into(),
            "Remuneração".into(),
            "CNPJ".into(),
            "Empregador".into(),
            "Indicador".into(),
        ],
        linhas: vec![
            vec![
                "01/2024".into(),
                "2.000,00".into(),
                "11.111.111/0001-11".into(),
                "Empresa Exemplo Alfa Ltda".into(),
                "".into(),
            ],
            vec![
                "02/2024".into(),
                "2.000,00".into(),
                "11.111.111/0001-11".into(),
                "Empresa Exemplo Alfa Ltda".into(),
                "".into(),
            ],
            vec![
                "03/2024".into(),
                "2.500,00".into(),
                "22.222.222/0001-22".into(),
                "Empresa Exemplo Beta S.A.".into(),
                "PEXT".into(),
            ],
        ],
    }
}
