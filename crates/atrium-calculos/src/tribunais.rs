//! Catálogo de tabelas de atualização por órgão, proveniência e defasagem.
//! Espelha `lib/calc/tribunais.mjs`.

use crate::calendar::periods_in_range;
use serde::{Deserialize, Serialize};

/// Erro determinístico de catálogo de tabelas.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TabelaError(pub String);

impl TabelaError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Fonte oficial de uma tabela.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FonteTabela {
    /// URL.
    pub url: String,
    /// Tipo (`api`, `norma`, `publicacao`, `portal`).
    pub tipo: String,
    /// Documento complementar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documento: Option<String>,
}

/// Tabela de atualização.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tabela {
    /// Identificador.
    pub id: String,
    /// Órgão.
    pub orgao: String,
    /// Nome.
    pub nome: String,
    /// Categoria.
    pub categoria: String,
    /// Índices.
    pub indices: Vec<String>,
    /// Fonte.
    pub fonte: FonteTabela,
    /// Atualização.
    pub atualizacao: String,
    /// Status (`automatica` ou `pendente-curadoria`).
    pub status: String,
    /// Nota.
    pub nota: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn tab(
    id: &str,
    orgao: &str,
    nome: &str,
    categoria: &str,
    indices: &[&str],
    url: &str,
    tipo: &str,
    documento: Option<&str>,
    atualizacao: &str,
    status: &str,
    nota: Option<&str>,
) -> Tabela {
    Tabela {
        id: id.to_string(),
        orgao: orgao.to_string(),
        nome: nome.to_string(),
        categoria: categoria.to_string(),
        indices: indices.iter().map(|s| (*s).to_string()).collect(),
        fonte: FonteTabela {
            url: url.to_string(),
            tipo: tipo.to_string(),
            documento: documento.map(str::to_string),
        },
        atualizacao: atualizacao.to_string(),
        status: status.to_string(),
        nota: nota.map(str::to_string),
    }
}

/// Catálogo completo na ordem do Senda.
pub fn tabelas() -> Vec<Tabela> {
    let api_bcb = "https://api.bcb.gov.br/dados/serie";
    vec![
        tab("federal-sgs-ipca", "BCB/IBGE", "IPCA — variação mensal (SGS 433)", "federal", &["IPCA"], &format!("{api_bcb}/bcdata.sgs.433/dados?formato=json"), "api", None, "mensal", "automatica", None),
        tab("federal-sgs-inpc", "BCB/IBGE", "INPC — variação mensal (SGS 188)", "federal", &["INPC"], &format!("{api_bcb}/bcdata.sgs.188/dados?formato=json"), "api", None, "mensal", "automatica", None),
        tab("federal-sgs-igpm", "BCB/FGV", "IGP-M — variação mensal (SGS 189)", "federal", &["IGP-M"], &format!("{api_bcb}/bcdata.sgs.189/dados?formato=json"), "api", None, "mensal", "automatica", Some("A Calculadora do Cidadão usa a série 28655 para correção; conferir contra a fonte oficial.")),
        tab("federal-sgs-ipca15", "BCB/IBGE", "IPCA-15 — variação mensal (SGS 7478)", "federal", &["IPCA-15"], &format!("{api_bcb}/bcdata.sgs.7478/dados?formato=json"), "api", None, "mensal", "automatica", None),
        tab("federal-sgs-ipcae", "BCB/IBGE", "IPCA-E — variação mensal (SGS 10764)", "federal", &["IPCA-E"], &format!("{api_bcb}/bcdata.sgs.10764/dados?formato=json"), "api", None, "mensal", "automatica", None),
        tab("federal-sgs-selic-mensal", "BCB", "SELIC acumulada no mês (SGS 4390)", "federal", &["SELIC"], &format!("{api_bcb}/bcdata.sgs.4390/dados?formato=json"), "api", None, "mensal", "automatica", None),
        tab("federal-sgs-tr", "BCB", "TR — Taxa Referencial mensal (SGS 7811, taxa do dia 1º)", "federal", &["TR"], &format!("{api_bcb}/bcdata.sgs.7811/dados?formato=json"), "api", None, "mensal", "automatica", Some("A série 226 divulga a mesma taxa com frequência diária; use 7811 em cadeias mensais.")),
        tab("federal-sgs-poupanca", "BCB", "Poupança a partir de 04/05/2012 (SGS 195)", "federal", &["Poupança"], &format!("{api_bcb}/bcdata.sgs.195/dados?formato=json"), "api", None, "mensal", "automatica", None),
        tab("federal-taxa-legal", "BCB/CMN", "Taxa Legal mensal (SGS 29543, Res. CMN 5.171/2024)", "federal", &["Taxa Legal"], &format!("{api_bcb}/bcdata.sgs.29543/dados?formato=json"), "api", Some("https://www.trf4.jus.br/trf4/controlador.php?acao=pagina_visualizar&id_pagina=5220"), "mensal", "automatica", Some("Recalcular a partir dos fatores 29541/29542 e comparar com a série publicada.")),
        tab("cnj-303-je-np", "CNJ", "Resolução CNJ 303/2019 — precatórios expedidos após 25/03/2015 e débitos da Fazenda antes do precatório", "justica-estadual", &["INPC", "IPCA-E", "UFIR", "TR", "SELIC"], "https://atos.cnj.jus.br/atos/detalhar/4451", "norma", None, "eventual", "pendente-curadoria", Some("Aguardando ingestão da tabela JE_NP da fonte; não usar fatores digitados manualmente.")),
        tab("cnj-303-je-npm", "CNJ", "Resolução CNJ 303/2019 — precatórios expedidos até 25/03/2015 (modulada)", "justica-estadual", &["ORTN", "OTN", "IPC", "BTN", "INPC", "IPCA-E", "UFIR", "TR", "SELIC"], "https://atos.cnj.jus.br/atos/detalhar/4451", "norma", None, "eventual", "pendente-curadoria", Some("Tabela JE_NPM; a cessão de crédito não altera a linha do tempo.")),
        tab("encoge", "ENCOGE", "Tabela ENCOGE (XI Encontro — Carta de São Luís)", "justica-estadual", &["INPC", "IPCA-E", "TR", "SELIC"], "https://www.aasp.org.br/produtos-servicos/indices-economicos/indices-judiciais/", "publicacao", None, "eventual", "pendente-curadoria", Some("Ratificada pelo 54º ENCOGE e recomendada pelo CNJ; atualizada pela Lei 14.905/2024.")),
        tab("tjrs-igpm", "TJRS", "Tabela prática do TJRS — correção por IGP-M", "justica-estadual", &["IGP-M", "IPCA", "Taxa Legal"], "https://www.tjrs.jus.br/", "portal", None, "mensal", "pendente-curadoria", Some("Conferir o FAM vigente (débitos expurgados e não expurgados) antes do cálculo.")),
        tab("tjsp-14905", "TJSP", "Tabela do TJSP — INPC/IPCA-15 com Lei 14.905/2024", "justica-estadual", &["INPC", "IPCA-15", "Taxa Legal"], "https://www.tjsp.jus.br/", "portal", None, "mensal", "pendente-curadoria", Some("Mapear a planilha oficial e validar um caso-âncora antes de liberar o uso.")),
        tab("tjrj-tabela", "TJRJ", "Tabela do TJRJ — atualização de débitos", "justica-estadual", &["INPC", "IPCA-E", "Taxa Legal"], "https://www.tjrj.jus.br/", "portal", None, "mensal", "pendente-curadoria", Some("Mapear a planilha oficial e validar um caso-âncora antes de liberar o uso.")),
        tab("tjmg-tabela", "TJMG", "Tabela do TJMG — expurgada e não expurgada", "justica-estadual", &["INPC", "IGP-M", "IPCA-E"], "https://www.tjmg.jus.br/", "portal", None, "mensal", "pendente-curadoria", Some("Distinguir as linhas expurgada e não expurgada na ingestão.")),
        tab("tjpr-tabela", "TJPR", "Tabela do TJPR — precatórios e condenatórias", "justica-estadual", &["IPCA-E", "IGP-DI", "INPC", "SELIC"], "https://www.tjpr.jus.br/tabelas-precatorios", "portal", None, "mensal", "pendente-curadoria", Some("Ingerir as tabelas publicadas e guardar o hash do arquivo de origem.")),
        tab("tjdft-juriscalc", "TJDFT", "Juriscalc — atualização monetária do TJDFT", "justica-estadual", &["INPC", "IGP-M", "IPCA", "SELIC"], "https://www.tjdft.jus.br/servicos/atualizacao-monetaria-1", "portal", None, "mensal", "pendente-curadoria", Some("Ingerir as tabelas publicadas e guardar o hash do arquivo de origem.")),
        tab("tjsc-icgj", "TJSC", "Tabela do TJSC — ICGJ", "justica-estadual", &["ICGJ", "INPC"], "https://www.tjsc.jus.br/", "portal", None, "mensal", "pendente-curadoria", Some("Mapear a planilha oficial e validar um caso-âncora antes de liberar o uso.")),
        tab("jf-manual-267", "JF", "Justiça Federal — benefício previdenciário (Res. 267/2013)", "justica-federal", &["INPC", "SELIC"], "https://www.trf2.jus.br/trf2/artigo/dipre/tabelas-de-atualizacao-monetaria", "portal", None, "mensal", "pendente-curadoria", Some("Correção pelo INPC após a Lei 11.430/2006; juros conforme o período.")),
        tab("jf-condenatorias-fazenda", "JF", "Justiça Federal — condenatórias da Fazenda Pública", "justica-federal", &["IPCA-E", "SELIC"], "https://www.trf2.jus.br/trf2/artigo/dipre/tabelas-de-atualizacao-monetaria", "portal", None, "mensal", "pendente-curadoria", Some("EC 113/2021: SELIC única a partir de 09/12/2021, com consolidação em nov/2021.")),
        tab("jf-condenatorias-geral", "JF", "Justiça Federal — condenatórias em geral", "justica-federal", &["INPC", "IPCA-E", "SELIC"], "https://www.trf2.jus.br/trf2/artigo/dipre/tabelas-de-atualizacao-monetaria", "portal", None, "mensal", "pendente-curadoria", Some("Ingerir as tabelas publicadas e guardar o hash do arquivo de origem.")),
        tab("tst-ipcae", "JT/TST", "Justiça do Trabalho — débitos trabalhistas por IPCA-E", "justica-trabalho", &["IPCA-E", "SELIC"], "https://www.tst.jus.br/", "portal", None, "mensal", "pendente-curadoria", Some("ADC 58 e EC 113/2021; conferir a tese vigente antes do cálculo.")),
        tab("tst-tr", "JT/TST", "Justiça do Trabalho — débitos trabalhistas por TR", "justica-trabalho", &["TR", "SELIC"], "https://www.tst.jus.br/", "portal", None, "mensal", "pendente-curadoria", Some("Períodos anteriores à ADC 58.")),
        tab("ttbr", "JT/CSJT", "TTBR — Tabela Uniforme para a Justiça do Trabalho", "justica-trabalho", &["IPCA-E", "SELIC"], "https://www.csjt.jus.br/", "portal", None, "mensal", "pendente-curadoria", Some("Ingerir as tabelas publicadas e guardar o hash do arquivo de origem.")),
    ]
}

/// Busca tabela por identificador.
pub fn tabela(id: &str) -> Result<Tabela, TabelaError> {
    tabelas()
        .into_iter()
        .find(|entry| entry.id == id)
        .ok_or_else(|| TabelaError::new(format!("Tabela desconhecida: {id}.")))
}

/// Tabelas de um órgão (case-insensitive).
pub fn tabelas_por_orgao(orgao: &str) -> Result<Vec<Tabela>, TabelaError> {
    if orgao.is_empty() {
        return Err(TabelaError::new("Informe o órgão."));
    }
    let target = orgao.to_uppercase();
    Ok(tabelas()
        .into_iter()
        .filter(|entry| entry.orgao.to_uppercase() == target)
        .collect())
}

/// Tabelas por status.
pub fn tabelas_por_status(status: &str) -> Result<Vec<Tabela>, TabelaError> {
    if !["automatica", "pendente-curadoria"].contains(&status) {
        return Err(TabelaError::new(format!("Status inválido: {status}.")));
    }
    Ok(tabelas()
        .into_iter()
        .filter(|entry| entry.status == status)
        .collect())
}

/// Resumo do catálogo.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResumoCatalogo {
    /// Total.
    pub total: usize,
    /// Por status.
    pub por_status: PorStatus,
    /// Órgãos ordenados.
    pub orgaos: Vec<String>,
}

/// Contagem por status.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PorStatus {
    /// Automáticas.
    pub automatica: usize,
    /// Pendentes de curadoria.
    #[serde(rename = "pendente-curadoria")]
    pub pendente_curadoria: usize,
}

/// Resumo sem validação.
pub fn resumo_catalogo() -> ResumoCatalogo {
    let all = tabelas();
    let automatica = all.iter().filter(|e| e.status == "automatica").count();
    let pendente = all
        .iter()
        .filter(|e| e.status == "pendente-curadoria")
        .count();
    let mut orgaos: Vec<String> = all.iter().map(|e| e.orgao.clone()).collect();
    orgaos.sort();
    orgaos.dedup();
    ResumoCatalogo {
        total: all.len(),
        por_status: PorStatus {
            automatica,
            pendente_curadoria: pendente,
        },
        orgaos,
    }
}

/// Valida invariantes do catálogo e retorna o resumo.
pub fn validar_catalogo() -> Result<ResumoCatalogo, TabelaError> {
    let all = tabelas();
    let mut ids = std::collections::BTreeSet::new();
    for entry in &all {
        if entry.id.is_empty() || !entry.fonte.url.starts_with("https://") {
            return Err(TabelaError::new(format!(
                "Fonte de {} deve usar HTTPS.",
                entry.id
            )));
        }
        if !ids.insert(entry.id.clone()) {
            return Err(TabelaError::new(format!("Tabela duplicada: {}.", entry.id)));
        }
        if entry.status == "automatica" && entry.fonte.tipo != "api" {
            return Err(TabelaError::new(format!(
                "Tabela automática {} deve ter fonte do tipo api.",
                entry.id
            )));
        }
        if entry.status == "pendente-curadoria"
            && entry.nota.as_deref().is_none_or(|n| n.is_empty())
        {
            return Err(TabelaError::new(format!(
                "Tabela pendente {} deve explicar a pendência na nota.",
                entry.id
            )));
        }
        for indice in &entry.indices {
            if indice.is_empty() {
                return Err(TabelaError::new(format!(
                    "Índice inválido em {}.",
                    entry.id
                )));
            }
        }
    }
    Ok(resumo_catalogo())
}

/// Defasagem em meses entre a última competência e a referência.
pub fn meses_de_defasagem(
    ultima_competencia: &str,
    competencia_referencia: &str,
) -> Result<usize, TabelaError> {
    if ultima_competencia.is_empty() || competencia_referencia.is_empty() {
        return Err(TabelaError::new(
            "Informe as competências para medir defasagem.",
        ));
    }
    if ultima_competencia >= competencia_referencia {
        return Ok(0);
    }
    let range = periods_in_range(ultima_competencia, competencia_referencia)
        .map_err(|e| TabelaError::new(e.to_string()))?;
    Ok(range.len().saturating_sub(1))
}

/// Alerta de defasagem de uma tabela.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertaDefasagem {
    /// Tabela.
    pub tabela: String,
    /// Defasagem em meses.
    pub defasagem_meses: usize,
    /// Situação.
    pub situacao: String,
}

/// Calcula o alerta de defasagem.
pub fn alerta_defasagem(
    id: &str,
    ultima_competencia: &str,
    competencia_referencia: &str,
) -> Result<AlertaDefasagem, TabelaError> {
    let entry = tabela(id)?;
    let defasagem = meses_de_defasagem(ultima_competencia, competencia_referencia)?;
    let situacao = if defasagem == 0 {
        "atualizada"
    } else if entry.status == "pendente-curadoria" {
        "curadoria-pendente"
    } else {
        "desatualizada"
    };
    Ok(AlertaDefasagem {
        tabela: entry.id,
        defasagem_meses: defasagem,
        situacao: situacao.to_string(),
    })
}

/// URLs oficiais únicas, ordenadas.
pub fn fontes_oficiais() -> Vec<String> {
    let mut urls: Vec<String> = tabelas().into_iter().map(|e| e.fonte.url).collect();
    urls.sort();
    urls.dedup();
    urls
}
