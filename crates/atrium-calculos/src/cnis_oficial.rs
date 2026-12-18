//! CNIS pela extração oficial (Fábrica de Cálculos / TRF3).
//! Porta `mapFabricaCnisResult`, `normalizeFabricaDate`,
//! `normalizeFabricaMoney` e `mergeVinculosExtraidos` de
//! `lib/calc/cnis-oficial.mjs`. Toda a entrada é sintética nos testes.

use crate::plural::plural;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Formas de contagem reconhecidas (espelha `FORMA_CONTAGEM_TIPO`).
pub fn forma_de_contagem(forma: &str) -> Option<&'static str> {
    match forma {
        "EMPREGADO" => Some("empregado"),
        "EMPREGADO_DOMESTICO" => Some("empregado_domestico"),
        "DOMESTICO" => Some("empregado_domestico"),
        "CONTRIBUINTE_INDIVIDUAL" => Some("contribuinte_individual"),
        "CONTRIBUINTE" => Some("contribuinte_individual"),
        "TRABALHADOR_AVULSO" => Some("avulso"),
        "AVULSO" => Some("avulso"),
        "SEGURADO_FACULTATIVO" => Some("facultativo"),
        "FACULTATIVO" => Some("facultativo"),
        "SEGURADO_ESPECIAL" => Some("rural"),
        "RURAL" => Some("rural"),
        "ESPECIAL_25" => Some("especial"),
        "ESPECIAL_20" => Some("especial"),
        "ESPECIAL_15" => Some("especial"),
        "ESPECIAL" => Some("especial"),
        _ => None,
    }
}

fn re_iso_completa() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("regex constante"))
}

fn re_data_br() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{2})/(\d{2})/(\d{4})$").expect("regex constante"))
}

fn re_iso_prefixo_t() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{4}-\d{2}-\d{2})T").expect("regex constante"))
}

fn re_competencia() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d{4}-\d{2}$").expect("regex constante"))
}

fn re_money_br() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d{1,3}(\.\d{3})*,\d{2}$").expect("regex constante"))
}

fn re_money_int() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d+,\d{2}$").expect("regex constante"))
}

fn re_money_plain() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d+(\.\d+)?$").expect("regex constante"))
}

/// Normaliza uma data da Fábrica para `YYYY-MM-DD`.
pub fn normalize_fabrica_date(value: Option<&str>) -> Option<String> {
    let raw = value?.trim().to_string();
    if raw.is_empty() {
        return None;
    }
    if re_iso_completa().is_match(&raw) {
        return Some(raw);
    }
    if let Some(br) = re_data_br().captures(&raw) {
        let dia = br.get(1).map(|m| m.as_str()).unwrap_or_default();
        let mes = br.get(2).map(|m| m.as_str()).unwrap_or_default();
        let ano = br.get(3).map(|m| m.as_str()).unwrap_or_default();
        return Some(format!("{ano}-{mes}-{dia}"));
    }
    if let Some(iso) = re_iso_prefixo_t().captures(&raw) {
        return Some(
            iso.get(1)
                .map(|m| m.as_str())
                .unwrap_or_default()
                .to_string(),
        );
    }
    None
}

/// Remove a primeira ocorrência case-insensitive de `R$` e os espaços
/// seguintes, como `/R\$\s*/i` do Senda.
fn remover_marcador_reais(texto: &str) -> String {
    let bytes = texto.as_bytes();
    let mut indice = 0usize;
    while indice + 1 < bytes.len() {
        if (bytes[indice] == b'r' || bytes[indice] == b'R') && bytes[indice + 1] == b'$' {
            let mut fim = indice + 2;
            while fim < bytes.len() && bytes[fim].is_ascii_whitespace() {
                fim += 1;
            }
            let mut saida = String::with_capacity(texto.len());
            saida.push_str(&texto[..indice]);
            saida.push_str(&texto[fim..]);
            return saida;
        }
        indice += 1;
    }
    texto.to_string()
}

/// Normaliza um valor monetário da Fábrica para string decimal de 2 casas.
pub fn normalize_fabrica_money(value: Option<&serde_json::Value>) -> String {
    match value {
        None => String::new(),
        Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::Number(n)) => match n.as_f64() {
            Some(f) if f.is_finite() => format!("{f:.2}"),
            _ => String::new(),
        },
        Some(serde_json::Value::String(s)) => {
            let raw = remover_marcador_reais(s.trim()).trim().to_string();
            if re_money_br().is_match(&raw) {
                return raw.replace('.', "").replace(',', ".");
            }
            if re_money_int().is_match(&raw) {
                return raw.replace(',', ".");
            }
            if re_money_plain().is_match(&raw) {
                if let Ok(n) = raw.parse::<f64>() {
                    if n.is_finite() {
                        return format!("{n:.2}");
                    }
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

/// Trunca por unidades UTF-16 como `String.prototype.slice`, sem quebrar
/// pares substitutos (caracteres astrais).
fn truncar_utf16(texto: &str, max: usize) -> String {
    let mut saida = String::new();
    let mut unidades = 0usize;
    for caractere in texto.chars() {
        let largura = caractere.len_utf16();
        if unidades + largura > max {
            break;
        }
        unidades += largura;
        saida.push(caractere);
    }
    saida
}

fn texto_de_celula(value: Option<&serde_json::Value>, max: usize) -> String {
    match value {
        None => String::new(),
        Some(serde_json::Value::String(s)) => truncar_utf16(s, max),
        Some(serde_json::Value::Number(n)) => {
            if n.as_f64().map(|valor| valor == 0.0).unwrap_or(false) {
                String::new()
            } else {
                n.to_string()
            }
        }
        Some(serde_json::Value::Bool(b)) => {
            if *b {
                "true".to_string()
            } else {
                String::new()
            }
        }
        Some(_) => String::new(),
    }
}

fn valor_de_celula_json(value: Option<&serde_json::Value>) -> Option<String> {
    match value {
        None => None,
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        Some(serde_json::Value::Bool(b)) => Some(b.to_string()),
        Some(_) => None,
    }
}

/// Resultado do mapeamento do CNIS oficial (contrato da UI).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CnisOficial {
    /// Modo (`oficial`).
    pub modo: String,
    /// Fonte (`fabrica`).
    pub fonte: String,
    /// Dados cadastrais seguros.
    pub dados_segurado: DadosSegurado,
    /// Vínculos extraídos.
    pub vinculos: Vec<VinculoOficial>,
    /// Benefícios (não extraídos).
    pub beneficios: Vec<BeneficioOficial>,
    /// Competências com remuneração.
    pub competencias: Vec<CompetenciaOficial>,
    /// Indicadores.
    pub indicadores: Vec<String>,
    /// Lacunas.
    pub lacunas: Vec<String>,
    /// Concomitâncias.
    pub concomitancias: Vec<ConcomitanciaOficial>,
    /// Resumo.
    pub resumo: ResumoOficial,
    /// Avisos.
    pub avisos: Vec<String>,
}

/// Dados cadastrais seguros (sem PII: apenas campos de identificação).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DadosSegurado {
    pub nome: String,
    pub cpf: String,
    pub nit: String,
    pub nascimento: String,
    pub mae: String,
}

/// Vínculo extraído do CNIS oficial.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VinculoOficial {
    pub cnpj: Option<String>,
    pub empregador: String,
    pub tipo_filiacao: Option<String>,
    pub tipo: String,
    pub inicio: Option<String>,
    pub fim: Option<String>,
    pub origem: String,
    pub competencias: Vec<CompetenciaExtratoOficial>,
}

/// Competência extraída (com remuneração).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompetenciaExtratoOficial {
    pub competencia: String,
    pub salario: String,
    pub indicadores: Vec<String>,
}

/// Competência consolidada no resultado.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompetenciaOficial {
    pub competencia: String,
    pub salario: String,
    pub indicadores: Vec<String>,
}

/// Benefício (não extraído no mapeamento oficial).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BeneficioOficial;

/// Concomitância entre vínculos.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConcomitanciaOficial {
    pub competencia: String,
    pub vinculos: Vec<usize>,
}

/// Resumo do resultado oficial.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumoOficial {
    pub vinculos: usize,
    pub competencias: usize,
    pub beneficios: usize,
    pub indicadores: usize,
    pub lacunas: usize,
    pub concomitancias: usize,
    pub primeira_competencia: Option<String>,
    pub ultima_competencia: Option<String>,
}

/// Converte o resultado da Fábrica (`documentos/cnis/ler`) para o formato
/// usado pela leitura local.
pub fn map_fabrica_cnis_result(result: &serde_json::Value) -> CnisOficial {
    let mut avisos: Vec<String> = Vec::new();
    let mut forma_desconhecida: Vec<String> = Vec::new();
    let mut vinculos: Vec<VinculoOficial> = Vec::new();
    let total_periodos = result
        .get("periodosContribuicao")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0) as i64;

    if let Some(periodos) = result
        .get("periodosContribuicao")
        .and_then(|v| v.as_array())
    {
        for periodo in periodos {
            let data_inicial = valor_de_celula_json(periodo.get("dataInicial"));
            let data_final = valor_de_celula_json(periodo.get("dataFinal"));
            let inicio = normalize_fabrica_date(data_inicial.as_deref());
            let fim = normalize_fabrica_date(data_final.as_deref());
            let forma = periodo
                .get("formaContagem")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_uppercase())
                .unwrap_or_default();
            if !forma.is_empty()
                && forma_de_contagem(&forma).is_none()
                && !forma_desconhecida.contains(&forma)
            {
                forma_desconhecida.push(forma.clone());
            }
            if inicio.is_none() && fim.is_none() {
                continue;
            }
            let tipo = forma_de_contagem(&forma).unwrap_or("empregado").to_string();
            let empregador = texto_de_celula(periodo.get("descricao"), 200);
            vinculos.push(VinculoOficial {
                cnpj: None,
                empregador: if empregador.is_empty() {
                    "Vínculo extraído do CNIS oficial".to_string()
                } else {
                    empregador
                },
                tipo_filiacao: if forma.is_empty() {
                    None
                } else {
                    Some(forma.clone())
                },
                tipo,
                inicio,
                fim,
                origem: "CNIS oficial".to_string(),
                competencias: Vec::new(),
            });
        }
    }

    let sem_data = total_periodos - vinculos.len() as i64;
    if sem_data > 0 {
        avisos.push(format!(
            "{} {} sem data utilizável {} na lista de vínculos.",
            sem_data,
            plural(sem_data, "período", "períodos"),
            plural(sem_data, "não entrou", "não entraram")
        ));
    }

    if !forma_desconhecida.is_empty() {
        avisos.push(format!(
            "Enquadramento não reconhecido ({}) importado como Empregado; ajuste se necessário.",
            forma_desconhecida
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let mut competencias: Vec<CompetenciaOficial> = Vec::new();
    if let Some(salarios) = result.get("salarios").and_then(|v| v.as_array()) {
        for salario in salarios {
            let competencia = salario
                .get("competencia")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let competencia: String = competencia.chars().take(7).collect();
            let salario = normalize_fabrica_money(salario.get("valor"));
            if !re_competencia().is_match(&competencia) || salario.is_empty() {
                continue;
            }
            competencias.push(CompetenciaOficial {
                competencia,
                salario,
                indicadores: Vec::new(),
            });
        }
    }
    competencias.sort_by(|a, b| a.competencia.cmp(&b.competencia));

    if competencias.is_empty() {
        avisos.push(
            "A extração oficial não reconheceu competências com remuneração neste documento."
                .to_string(),
        );
    }
    avisos.push(
        "Períodos e salários extraídos pela Fábrica de Cálculos (TRF3); confira no extrato original antes de calcular.".to_string(),
    );

    let dados_seguro = DadosSegurado {
        nome: texto_de_celula(result.get("dadosSegurado").and_then(|v| v.get("nome")), 200),
        cpf: texto_de_celula(result.get("dadosSegurado").and_then(|v| v.get("cpf")), 20),
        nit: texto_de_celula(result.get("dadosSegurado").and_then(|v| v.get("nit")), 24),
        nascimento: normalize_fabrica_date(
            result
                .get("dadosSegurado")
                .and_then(|v| v.get("nascimento"))
                .and_then(|v| v.as_str()),
        )
        .unwrap_or_default(),
        mae: texto_de_celula(result.get("dadosSegurado").and_then(|v| v.get("mae")), 200),
    };

    let total_vinulos = vinculos.len();
    let total_competencias = competencias.len();
    let competencia_list: Vec<String> =
        competencias.iter().map(|c| c.competencia.clone()).collect();
    CnisOficial {
        modo: "oficial".to_string(),
        fonte: "fabrica".to_string(),
        dados_segurado: dados_seguro,
        vinculos,
        beneficios: Vec::new(),
        competencias,
        indicadores: Vec::new(),
        lacunas: Vec::new(),
        concomitancias: Vec::new(),
        resumo: ResumoOficial {
            vinculos: total_vinulos,
            competencias: total_competencias,
            beneficios: 0,
            indicadores: 0,
            lacunas: 0,
            concomitancias: 0,
            primeira_competencia: competencia_list.first().cloned(),
            ultima_competencia: competencia_list.last().cloned(),
        },
        avisos,
    }
}

/// Vínculo de entrada da união (id, datas, tipo e fator).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VinculoVinculo {
    pub id: String,
    pub inicio: String,
    pub fim: String,
    pub tipo: String,
    pub fator: String,
    pub origem: String,
}

/// Resultado da união de vínculos.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VinculosExtraidos {
    /// Vínculos da UI (manuais + extraídos).
    pub vinculos: Vec<VinculoVinculo>,
    /// Quantidade de vínculos adicionados.
    pub added: usize,
}

/// Une vínculos extraídos à lista existente, sem duplicar
/// (inicio+fim+tipo) e sem apagar linhas manuais já preenchidas.
pub fn merge_vinculos_extraidos(
    existentes: &[VinculoVinculo],
    extraidos: &[VinculoOficial],
) -> VinculosExtraidos {
    let mut out: Vec<VinculoVinculo> = existentes
        .iter()
        .filter(|item| !item.inicio.trim().is_empty() || !item.fim.trim().is_empty())
        .cloned()
        .collect();
    let mut visto: BTreeSet<String> = out
        .iter()
        .map(|item| format!("{}|{}|{}", item.inicio, item.fim, item.tipo))
        .collect();
    let mut added = 0usize;
    for vinculo in extraidos {
        let key = format!(
            "{}|{}|{}",
            vinculo.inicio.clone().unwrap_or_default(),
            vinculo.fim.clone().unwrap_or_default(),
            vinculo.tipo
        );
        if visto.contains(&key) {
            continue;
        }
        visto.insert(key);
        out.push(VinculoVinculo {
            id: format!("vinculo-{}", out.len() + 1),
            inicio: vinculo.inicio.clone().unwrap_or_default(),
            fim: vinculo.fim.clone().unwrap_or_default(),
            tipo: if vinculo.tipo.is_empty() {
                "empregado".to_string()
            } else {
                vinculo.tipo.clone()
            },
            fator: String::new(),
            origem: if vinculo.origem.is_empty() {
                "CNIS".to_string()
            } else {
                vinculo.origem.clone()
            },
        });
        added += 1;
    }
    VinculosExtraidos {
        vinculos: out,
        added,
    }
}
