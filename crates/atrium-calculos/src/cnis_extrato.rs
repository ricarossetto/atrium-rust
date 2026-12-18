//! Extração estruturada de CNIS: vínculos, competências, indicadores,
//! benefícios, lacunas e concomitâncias. Espelha `lib/calc/cnis-extrato.mjs`.

use crate::calendar::periods_in_range;
use crate::cnis::normalizar_valor_monetario;
use crate::plural::plural;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// Erro determinístico do extrato CNIS.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CnisExtratoError(pub String);

impl CnisExtratoError {
    /// Cria erro com mensagem determinística.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

const INDICADORES_IGNORADOS: &[&str] = &[
    "CNPJ",
    "NIT",
    "PIS",
    "PASEP",
    "CPF",
    "RG",
    "UF",
    "SIM",
    "NAO",
    "NB",
    "DIB",
    "DCB",
    "DID",
    "DER",
    "RMI",
    "DV",
    "IDENT",
    "EMPREGADOR",
    "BENEFICIO",
    "REMUNERACAO",
    "COMPETENCIA",
    "TOTAL",
];

fn cnpj_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2})\b").expect("regex CNPJ"))
}

fn data_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{2})/(\d{2})/(\d{4})\b").expect("regex data"))
}

fn competencia_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(0[1-9]|1[0-2])/(\d{4})\b").expect("regex competência"))
}

fn valor_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(\d{1,3}(?:\.\d{3})*,\d{2}|\d+,\d{2})").expect("regex valor"))
}

fn indicador_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([A-Z]{2,6})\b").expect("regex indicador"))
}

fn numero_beneficio_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{3}\.\d{3}\.\d{3}-\d)\b").expect("regex NB"))
}

fn rotulo_cnpj_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^cnpj[:\s-]*").expect("regex rótulo CNPJ"))
}

fn sem_acento(valor: &str) -> String {
    let lower = valor.to_lowercase();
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

fn datas_da_linha(linha: &str) -> Vec<String> {
    data_re()
        .captures_iter(linha)
        .filter_map(|cap| {
            let dia = cap.get(1)?.as_str();
            let mes = cap.get(2)?.as_str();
            let ano = cap.get(3)?.as_str();
            Some(format!("{ano}-{mes}-{dia}"))
        })
        .collect()
}

fn detectar_secao(linha: &str) -> Option<&'static str> {
    let alvo = sem_acento(linha);
    if alvo.contains("relacoes previdenciarias") {
        return Some("vinculos");
    }
    if alvo.contains("remuneracoes") {
        return Some("remuneracoes");
    }
    if alvo.contains("beneficios") {
        return Some("beneficios");
    }
    if alvo.contains("dados cadastrais") || alvo.contains("identificacao do segurado") {
        return Some("cadastro");
    }
    None
}

fn colapsar_espacos(text: &str) -> String {
    let mut out = String::new();
    let mut last_space = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
            }
            last_space = true;
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out
}

fn nome_empregador(linha: &str, cnpj: &str) -> String {
    let sem_cnpj = colapsar_espacos(&linha.replacen(cnpj, " ", 1))
        .trim()
        .to_string();
    let sem_rotulo = rotulo_cnpj_re().replace(&sem_cnpj, "").trim().to_string();
    let sem_datas = colapsar_espacos(&data_re().replace_all(&sem_rotulo, " "))
        .trim()
        .to_string();
    sem_datas.trim_end_matches([';', '|']).trim().to_string()
}

fn extrair_indicadores(linha: &str, valor: &str) -> Vec<String> {
    let sem_valor = linha.replacen(valor, " ", 1);
    let mut indicadores = Vec::new();
    for cap in indicador_re().captures_iter(&sem_valor) {
        if let Some(codigo) = cap.get(1) {
            let code = codigo.as_str();
            if !INDICADORES_IGNORADOS.contains(&code) && !indicadores.iter().any(|i| i == code) {
                indicadores.push(code.to_string());
            }
        }
    }
    indicadores
}

/// Competência de um vínculo no extrato.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompetenciaExtrato {
    /// Competência AAAA-MM.
    pub competencia: String,
    /// Salário.
    pub salario: String,
    /// Indicadores encontrados.
    pub indicadores: Vec<String>,
}

/// Vínculo extraído.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VinculoExtrato {
    /// CNPJ normalizado (apenas dígitos).
    pub cnpj: Option<String>,
    /// Empregador.
    pub empregador: String,
    /// Tipo de filiação.
    pub tipo_filiacao: Option<String>,
    /// Início do vínculo.
    pub inicio: Option<String>,
    /// Fim do vínculo.
    pub fim: Option<String>,
    /// Competências.
    pub competencias: Vec<CompetenciaExtrato>,
}

/// Benefício extraído.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeneficioExtrato {
    /// Número do benefício.
    pub numero: Option<String>,
    /// Início.
    pub inicio: Option<String>,
    /// Fim.
    pub fim: Option<String>,
    /// Valor.
    pub valor: Option<String>,
    /// Linha original recortada.
    pub linha: String,
}

/// Competência consolidada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompetenciaConsolidada {
    /// Competência AAAA-MM.
    pub competencia: String,
    /// Salário.
    pub salario: String,
    /// Indicadores.
    pub indicadores: Vec<String>,
    /// Índice do vínculo.
    pub vinculo_index: usize,
}

/// Indicador de pendência com origem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IndicadorExtrato {
    /// Código.
    pub codigo: String,
    /// Competência.
    pub competencia: String,
    /// Índice do vínculo.
    pub vinculo_index: usize,
}

/// Concomitância entre vínculos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcomitanciaExtrato {
    /// Competência.
    pub competencia: String,
    /// Índices dos vínculos.
    pub vinculos: Vec<usize>,
}

/// Resumo do extrato.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumoExtrato {
    /// Vínculos.
    pub vinculos: usize,
    /// Competências.
    pub competencias: usize,
    /// Benefícios.
    pub beneficios: usize,
    /// Indicadores.
    pub indicadores: usize,
    /// Lacunas.
    pub lacunas: usize,
    /// Concomitâncias.
    pub concomitancias: usize,
    /// Primeira competência.
    pub primeira_competencia: Option<String>,
    /// Última competência.
    pub ultima_competencia: Option<String>,
}

/// Resultado consolidado do extrato.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnisExtrato {
    /// Modo (`texto`, `planilha`, `ocr`).
    pub modo: String,
    /// Vínculos.
    pub vinculos: Vec<VinculoExtrato>,
    /// Benefícios.
    pub beneficios: Vec<BeneficioExtrato>,
    /// Competências consolidadas.
    pub competencias: Vec<CompetenciaConsolidada>,
    /// Indicadores.
    pub indicadores: Vec<IndicadorExtrato>,
    /// Lacunas.
    pub lacunas: Vec<String>,
    /// Concomitâncias.
    pub concomitancias: Vec<ConcomitanciaExtrato>,
    /// Resumo.
    pub resumo: ResumoExtrato,
    /// Avisos.
    pub avisos: Vec<String>,
}

/// Consolida vínculos e benefícios em um extrato auditável.
pub fn consolidar_cnis(
    mut vinculos: Vec<VinculoExtrato>,
    beneficios: Vec<BeneficioExtrato>,
    avisos: Vec<String>,
    origem: &str,
) -> Result<CnisExtrato, CnisExtratoError> {
    let mut todas: Vec<CompetenciaConsolidada> = Vec::new();
    let mut avisos_consolidados = avisos;
    for (indice, vinculo) in vinculos.iter_mut().enumerate() {
        vinculo
            .competencias
            .sort_by(|a, b| a.competencia.cmp(&b.competencia));
        let mut vistos = BTreeSet::new();
        let mut filtradas = Vec::new();
        for item in vinculo.competencias.clone() {
            if !vistos.insert(item.competencia.clone()) {
                let rotulo = vinculo
                    .cnpj
                    .clone()
                    .unwrap_or_else(|| (indice + 1).to_string());
                avisos_consolidados.push(format!(
                    "Competência duplicada {} no vínculo {}; mantida uma ocorrência.",
                    item.competencia, rotulo
                ));
                continue;
            }
            todas.push(CompetenciaConsolidada {
                competencia: item.competencia.clone(),
                salario: item.salario.clone(),
                indicadores: item.indicadores.clone(),
                vinculo_index: indice,
            });
            filtradas.push(item);
        }
        vinculo.competencias = filtradas;
    }
    let mut por_competencia: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for item in &todas {
        por_competencia
            .entry(item.competencia.clone())
            .or_default()
            .insert(item.vinculo_index);
    }
    let concomitancias: Vec<ConcomitanciaExtrato> = por_competencia
        .iter()
        .filter(|(_, indices)| indices.len() > 1)
        .map(|(competencia, indices)| ConcomitanciaExtrato {
            competencia: competencia.clone(),
            vinculos: indices.iter().copied().collect(),
        })
        .collect();
    let mut lacunas = Vec::new();
    if !todas.is_empty() {
        let mut periodos: Vec<String> = todas.iter().map(|item| item.competencia.clone()).collect();
        periodos.sort();
        let presentes: BTreeSet<String> = periodos.iter().cloned().collect();
        let janela = periods_in_range(&periodos[0], &periodos[periodos.len() - 1])
            .map_err(|e| CnisExtratoError::new(e.to_string()))?;
        if janela.len() <= 720 {
            for periodo in janela {
                if !presentes.contains(&periodo) {
                    lacunas.push(periodo);
                }
            }
        } else {
            avisos_consolidados.push(
                "Janela de competências acima de 60 anos; lacunas não foram detalhadas."
                    .to_string(),
            );
        }
    }
    let indicadores: Vec<IndicadorExtrato> = todas
        .iter()
        .flat_map(|item| {
            item.indicadores.iter().map(|codigo| IndicadorExtrato {
                codigo: codigo.clone(),
                competencia: item.competencia.clone(),
                vinculo_index: item.vinculo_index,
            })
        })
        .collect();
    if origem == "ocr" {
        avisos_consolidados.insert(
            0,
            "Leitura por OCR: confira cada competência e remuneração antes de aplicar.".to_string(),
        );
    }
    if !indicadores.is_empty() {
        let n = indicadores.len() as i64;
        avisos_consolidados.push(format!(
            "{} {} de pendência encontrados; a conferência é manual e nenhum período é corrigido automaticamente.",
            indicadores.len(),
            plural(n, "indicador", "indicadores")
        ));
    }
    if !concomitancias.is_empty() {
        let n = concomitancias.len() as i64;
        avisos_consolidados.push(format!(
            "{} {} {} entre vínculos; confira antes de somar tempo.",
            concomitancias.len(),
            plural(n, "competência", "competências"),
            plural(n, "concomitante", "concomitantes")
        ));
    }
    if !lacunas.is_empty() {
        let n = lacunas.len() as i64;
        avisos_consolidados.push(format!(
            "{} {} sem contribuição na janela; confira se há período a regularizar.",
            lacunas.len(),
            plural(n, "mês", "meses")
        ));
    }
    if todas.is_empty() {
        return Err(CnisExtratoError::new(
            "Nenhuma competência com remuneração foi reconhecida no documento.",
        ));
    }
    todas.sort_by(|a, b| a.competencia.cmp(&b.competencia));
    let primeira = todas.first().map(|item| item.competencia.clone());
    let ultima = todas.last().map(|item| item.competencia.clone());
    let resumo = ResumoExtrato {
        vinculos: vinculos.len(),
        competencias: todas.len(),
        beneficios: beneficios.len(),
        indicadores: indicadores.len(),
        lacunas: lacunas.len(),
        concomitancias: concomitancias.len(),
        primeira_competencia: primeira,
        ultima_competencia: ultima,
    };
    Ok(CnisExtrato {
        modo: origem.to_string(),
        vinculos,
        beneficios,
        competencias: todas,
        indicadores,
        lacunas,
        concomitancias,
        resumo,
        avisos: avisos_consolidados,
    })
}

/// Extrai o extrato estruturado do texto do CNIS.
pub fn parse_cnis_extrato(texto: &str, origem_ocr: bool) -> Result<CnisExtrato, CnisExtratoError> {
    if texto.trim().is_empty() {
        return Err(CnisExtratoError::new("Texto do CNIS vazio."));
    }
    if texto.chars().count() > 800_000 {
        return Err(CnisExtratoError::new(
            "Texto do CNIS excede o limite de 800 mil caracteres.",
        ));
    }
    let linhas: Vec<&str> = texto
        .split('\n')
        .map(|l| l.trim_end_matches('\r').trim())
        .filter(|l| !l.is_empty())
        .collect();
    let mut vinculos: Vec<VinculoExtrato> = Vec::new();
    let mut beneficios: Vec<BeneficioExtrato> = Vec::new();
    let mut avisos: Vec<String> = Vec::new();
    let mut secao: Option<&'static str> = None;
    let mut vinculo_atual: Option<usize> = None;
    let mut competencias_sem_vinculo = 0usize;

    for linha in linhas {
        if let Some(nova_secao) = detectar_secao(linha) {
            secao = Some(nova_secao);
            continue;
        }
        if let Some(cnpj_cap) = cnpj_re().captures(linha) {
            if secao != Some("beneficios") {
                let cnpj_raw = cnpj_cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let cnpj_numeros: String =
                    cnpj_raw.chars().filter(|c| c.is_ascii_digit()).collect();
                let datas = datas_da_linha(linha);
                if let Some(existing_index) = vinculos
                    .iter()
                    .position(|item| item.cnpj.as_deref() == Some(cnpj_numeros.as_str()))
                {
                    vinculo_atual = Some(existing_index);
                    let existente = &mut vinculos[existing_index];
                    if existente.inicio.is_none() && !datas.is_empty() {
                        existente.inicio = Some(datas[0].clone());
                    }
                    if existente.fim.is_none() && datas.len() > 1 {
                        existente.fim = Some(datas[1].clone());
                    }
                    continue;
                }
                let empregador = {
                    let nome = nome_empregador(linha, cnpj_raw);
                    if nome.is_empty() {
                        "Empregador sem nome legível".to_string()
                    } else {
                        nome
                    }
                };
                let novo = VinculoExtrato {
                    cnpj: Some(cnpj_numeros.clone()),
                    empregador,
                    tipo_filiacao: None,
                    inicio: datas.first().cloned(),
                    fim: datas.get(1).cloned(),
                    competencias: Vec::new(),
                };
                vinculos.push(novo);
                vinculo_atual = Some(vinculos.len() - 1);
                if datas.is_empty() {
                    avisos.push(format!(
                        "Vínculo {cnpj_numeros} sem datas legíveis; confira no extrato."
                    ));
                }
                continue;
            }
        }
        if let Some(comp_cap) = competencia_re().captures(linha) {
            if secao != Some("beneficios") {
                if let Some(valor_cap) = valor_re().captures(linha) {
                    let raw_value = valor_cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let salario = normalizar_valor_monetario(raw_value)
                        .map_err(|e| CnisExtratoError::new(e.to_string()))?;
                    let indicadores = extrair_indicadores(linha, raw_value);
                    let sem_vinculo_agora = vinculo_atual.is_none();
                    if vinculo_atual.is_none() {
                        vinculos.push(VinculoExtrato {
                            cnpj: None,
                            empregador: "Vínculo não identificado no texto".to_string(),
                            tipo_filiacao: None,
                            inicio: None,
                            fim: None,
                            competencias: Vec::new(),
                        });
                        vinculo_atual = Some(vinculos.len() - 1);
                    }
                    if sem_vinculo_agora {
                        competencias_sem_vinculo += 1;
                    }
                    let mes = comp_cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let ano = comp_cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    let alvo = &mut vinculos[vinculo_atual.unwrap_or(0)];
                    alvo.competencias.push(CompetenciaExtrato {
                        competencia: format!("{ano}-{mes}"),
                        salario,
                        indicadores,
                    });
                    continue;
                }
            }
        }
        if secao == Some("beneficios") {
            let numero = numero_beneficio_re()
                .captures(linha)
                .and_then(|cap| cap.get(1).map(|m| m.as_str().to_string()));
            let datas = datas_da_linha(linha);
            let valor_raw = valor_re()
                .captures(linha)
                .and_then(|cap| cap.get(1).map(|m| m.as_str().to_string()));
            if numero.is_some() || !datas.is_empty() {
                let valor = match valor_raw {
                    Some(raw) => Some(
                        normalizar_valor_monetario(&raw)
                            .map_err(|e| CnisExtratoError::new(e.to_string()))?,
                    ),
                    None => None,
                };
                beneficios.push(BeneficioExtrato {
                    numero,
                    inicio: datas.first().cloned(),
                    fim: datas.get(1).cloned(),
                    valor,
                    linha: linha.chars().take(160).collect(),
                });
            }
        }
    }
    if competencias_sem_vinculo > 0 {
        let n = competencias_sem_vinculo as i64;
        avisos.push(format!(
            "{} {} sem vínculo identificado foram agrupadas em \"Vínculo não identificado\".",
            competencias_sem_vinculo,
            plural(n, "competência", "competências")
        ));
    }
    consolidar_cnis(
        vinculos,
        beneficios,
        avisos,
        if origem_ocr { "ocr" } else { "texto" },
    )
}
