//! Motor cível: itens, correção monetária, juros (simples, compostos, taxa
//! legal, transição da Lei 14.905/2024 e série mensal), juros compensatórios,
//! multa, honorários, art. 523 e abatimentos, com memória auditável.
//!
//! Espelha `lib/calc/civel.mjs`.

use crate::calendar::{
    assert_period_value, month_after, month_before, month_fractions, month_of,
    previous_periods_between,
};
use crate::decimal::{
    add, div, max, min, mul, neg, nth_root, parse_dec, percent_of, pow_int, round_to, sub,
    to_fixed_string, Decimal, RoundingMode,
};
use crate::indices::{factor_between, NormalizedPoint, SeriesKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Erro determinístico do motor cível.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CivelError(pub String);

impl CivelError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for CivelError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

impl From<String> for CivelError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

/// Espécies de item cível.
pub const CIVEL_SPECIES: [&str; 5] = ["debito", "amortizacao", "custas", "despesa", "desconto"];

#[derive(Debug, Clone, Copy)]
struct SpeciesRules {
    incide_juros: bool,
    #[allow(dead_code)]
    entra_base_encargos: bool,
    sinal: i8,
}

fn species_rules(especie: &str) -> Option<SpeciesRules> {
    match especie {
        "debito" => Some(SpeciesRules {
            incide_juros: true,
            entra_base_encargos: true,
            sinal: 1,
        }),
        "amortizacao" | "desconto" => Some(SpeciesRules {
            incide_juros: false,
            entra_base_encargos: false,
            sinal: -1,
        }),
        "custas" | "despesa" => Some(SpeciesRules {
            incide_juros: false,
            entra_base_encargos: false,
            sinal: 1,
        }),
        _ => None,
    }
}

fn money(value: &Decimal) -> String {
    to_fixed_string(value, 2, RoundingMode::HalfUp).unwrap_or_else(|_| "0.00".to_string())
}

fn round_money(value: &Decimal) -> Result<Decimal, CivelError> {
    round_to(value, 2, RoundingMode::HalfUp).map_err(|e| CivelError::new(e.to_string()))
}

fn fixed(value: &Decimal, decimals: u32) -> Result<String, CivelError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| CivelError::new(e.to_string()))
}

/// Dependências injetadas (séries e taxas).
pub trait CivelDeps {
    /// Retorna os pontos normalizados de uma série.
    fn series_rows(&self, key: &str) -> Result<Vec<NormalizedPoint>, String> {
        Err(format!("Dependência ausente: série {key}."))
    }
    /// Retorna as taxas legais mensais por competência.
    fn taxa_legal_rates(&self) -> Result<BTreeMap<String, Decimal>, String> {
        Err("Dependência ausente: taxas da taxa legal.".to_string())
    }
}

/// Dependências vazias (qualquer necessidade falha explicitamente).
#[derive(Debug, Clone, Copy, Default)]
pub struct SemDependencias;

impl CivelDeps for SemDependencias {}

/// Item de entrada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CivelItemInput {
    /// Identificador único.
    pub id: String,
    /// Espécie.
    pub especie: String,
    /// Descrição opcional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descricao: Option<String>,
    /// Data-base ISO.
    pub data: String,
    /// Data inicial de juros (padrão: data-base).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub juros_de: Option<String>,
    /// Sobrescreve a regra de incidência de juros.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incide_juros: Option<bool>,
    /// Valor original.
    pub valor: String,
}

/// Segmento de linha do tempo de correção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineSegment {
    /// Competência inicial.
    pub de: String,
    /// Competência final (`None` = aberta).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ate: Option<String>,
    /// Série.
    pub serie: String,
}

/// Critério de correção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CorrecaoInput {
    /// Tipo (`sem` ou omitido).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tipo: Option<String>,
    /// Série única.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serie: Option<String>,
    /// Linha do tempo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeline: Option<Vec<TimelineSegment>>,
}

/// Critério de juros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct JurosInput {
    /// Tipo (`sem`, `percentual-fixo`, `serie-mensal`, `taxa-legal`, `transicao-lei-14905`).
    #[serde(default = "default_juros_sem")]
    pub tipo: String,
    /// Percentual mensal para `percentual-fixo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percentual: Option<String>,
    /// Série para `serie-mensal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serie: Option<String>,
    /// Tipo da série (`percent-month` ou `factor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Capitalização (`simples` ou `composto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capitalizacao: Option<String>,
}

fn default_juros_sem() -> String {
    "sem".to_string()
}

/// Juros compensatórios (desapropriação).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct JurosCompensatoriosInput {
    /// Percentual mensal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percentual: Option<String>,
    /// Capitalização.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capitalizacao: Option<String>,
    /// Data inicial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub juros_de: Option<String>,
    /// Moratórios incidem sobre compensatórios?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incidir_moratorios_sobre_compensatorios: Option<bool>,
}

/// Encargo percentual (multa, honorários, multa contratual).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncargoInput {
    /// Percentual.
    pub percentual: String,
    /// Base (`debitos-atualizados`, `debitos-com-juros`, `total-atualizado`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
}

/// Entrada completa do cálculo cível.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CivelInput {
    /// Data de atualização (fim inclusivo).
    pub atualizacao_ate: String,
    /// Itens.
    pub itens: Vec<CivelItemInput>,
    /// Correção.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correcao: Option<CorrecaoInput>,
    /// Juros.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub juros: Option<JurosInput>,
    /// Juros compensatórios.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub juros_compensatorios: Option<JurosCompensatoriosInput>,
    /// Multa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multa: Option<EncargoInput>,
    /// Honorários.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub honorarios: Option<EncargoInput>,
    /// Multa contratual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multa_contratual: Option<EncargoInput>,
    /// Modalidade do art. 523.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub art523: Option<String>,
    /// Custas finais fixas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custas_finais: Option<String>,
}

/// Segmento de correção na memória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentoCorrecao {
    /// Série.
    pub serie: String,
    /// Competência inicial.
    pub de: String,
    /// Competência final.
    pub ate: String,
    /// Fator do trecho (12 casas).
    pub fator: String,
}

/// Mês de juros na memória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MesJuros {
    /// Competência.
    pub periodo: String,
    /// Dias no mês.
    pub dias: u32,
    /// Dias totais do mês.
    #[serde(rename = "diasNoMes")]
    pub dias_no_mes: u32,
    /// Taxa mensal (6 casas).
    pub taxa: String,
    /// Taxa aplicada (12 casas).
    #[serde(rename = "taxaAplicada")]
    pub taxa_aplicada: String,
    /// Regime (transição da Lei 14.905).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regime: Option<String>,
}

/// Entrada de memória cível.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MemoriaCivelEntry {
    /// Tipo da entrada.
    #[serde(rename = "tipo")]
    pub tipo: String,
    /// Item relacionado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    /// Competência/período inicial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub de: Option<String>,
    /// Competência/período final.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ate: Option<String>,
    /// Segmentos de correção.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segmentos: Option<Vec<SegmentoCorrecao>>,
    /// Fator de correção.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fator: Option<String>,
    /// Valor antes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valor_antes: Option<String>,
    /// Valor depois.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valor_depois: Option<String>,
    /// Critério.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criterio: Option<String>,
    /// Capitalização.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capitalizacao: Option<String>,
    /// Meses de juros.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meses: Option<Vec<MesJuros>>,
    /// Taxa total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taxa_total: Option<String>,
    /// Base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Valor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valor: Option<String>,
    /// Percentual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percentual: Option<String>,
    /// Itens abatidos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itens: Option<Vec<String>>,
}

/// Item calculado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CivelItemResult {
    /// Identificador.
    pub id: String,
    /// Espécie.
    pub especie: String,
    /// Descrição (pode ser null).
    pub descricao: Option<String>,
    /// Data-base.
    pub data: String,
    /// Data de juros.
    pub juros_de: String,
    /// Incidência de juros.
    pub incide_juros: bool,
    /// Valor original (2 casas).
    pub valor_original: String,
    /// Fator de correção (12 casas).
    pub fator_correcao: String,
    /// Valor corrigido.
    pub valor_corrigido: String,
    /// Juros.
    pub juros: String,
    /// Juros compensatórios (quando houver).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub juros_compensatorios: Option<String>,
    /// Total absoluto do item.
    pub total: String,
}

/// Resumo cível.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CivelResumo {
    /// Débitos atualizados.
    pub debitos_atualizados: String,
    /// Custas e despesas.
    pub custas_despesas: String,
    /// Juros.
    pub juros: String,
    /// Juros compensatórios (quando > 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub juros_compensatorios: Option<String>,
    /// Multa.
    pub multa: String,
    /// Honorários.
    pub honorarios: String,
    /// Multa contratual (quando > 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multa_contratual: Option<String>,
    /// Multa art. 523 (quando > 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multa_art523: Option<String>,
    /// Honorários art. 523 (quando > 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub honorarios_art523: Option<String>,
    /// Custas finais (quando > 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custas_finais: Option<String>,
    /// Abatimentos.
    pub abatimentos: String,
    /// Total.
    pub total: String,
}

/// Encargo calculado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncargoResult {
    /// Percentual (2 casas).
    pub percentual: String,
    /// Base.
    pub base: String,
    /// Valor.
    pub valor: String,
}

/// Encargos do art. 523.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Art523Result {
    /// Percentual fixo 10.00.
    pub percentual: String,
    /// Base `subtotal-art523`.
    pub base: String,
    /// Valor.
    pub valor: String,
}

/// Custas finais.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustasFinaisResult {
    /// Valor.
    pub valor: String,
}

/// Parâmetros registrados no resultado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParametrosCivel {
    /// Correção informada.
    pub correcao: serde_json::Value,
    /// Juros informados (com tipo padrão `sem`).
    pub juros: serde_json::Value,
    /// Multa.
    pub multa: Option<EncargoResult>,
    /// Honorários.
    pub honorarios: Option<EncargoResult>,
}

/// Fonte usada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FonteSerie {
    /// Série.
    pub serie: String,
    /// Competência inicial.
    pub de: String,
    /// Competência final.
    pub ate: String,
}

/// Resultado completo do cálculo cível.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CivelResult {
    /// Data de atualização.
    pub atualizacao_ate: String,
    /// Parâmetros.
    pub parametros: ParametrosCivel,
    /// Itens.
    pub itens: Vec<CivelItemResult>,
    /// Resumo.
    pub resumo: CivelResumo,
    /// Memória de cálculo.
    pub memoria: Vec<MemoriaCivelEntry>,
    /// Fontes.
    pub fontes: Vec<FonteSerie>,
}

/// Descrição resumida da entrada cível.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CivelDescricao {
    /// Data de atualização.
    pub atualizacao_ate: String,
    /// Quantidade de itens.
    pub itens: usize,
    /// Espécies presentes.
    pub especies: Vec<String>,
    /// Tipo de juros.
    pub juros: String,
    /// Critério de correção (`sem`, `timeline` ou `serie`).
    pub correcao: String,
}

fn parse_required(value: Option<&str>, label: &str) -> Result<Decimal, CivelError> {
    let raw = value.ok_or_else(|| CivelError::new(format!("{label} inválido: undefined.")))?;
    parse_dec(raw).map_err(|_| CivelError::new(format!("{label} inválido: {raw}.")))
}

fn ensure_non_negative(value: Option<&str>, label: &str) -> Result<Decimal, CivelError> {
    let parsed = parse_required(value, label)?;
    if parsed.is_negative() {
        return Err(CivelError::new(format!("{label} não pode ser negativo.")));
    }
    Ok(parsed)
}

fn ensure_date(iso: Option<&str>, label: &str) -> Result<String, CivelError> {
    let raw = iso.ok_or_else(|| CivelError::new(format!("{label} inválida: undefined.")))?;
    let parts = crate::calendar::parts_from_iso(raw, label)
        .map_err(|_| CivelError::new(format!("{label} inválida: {raw}.")))?;
    if parts.year < crate::limits::MIN_OPERATIONAL_YEAR
        || parts.year > crate::limits::MAX_OPERATIONAL_YEAR
    {
        return Err(CivelError::new(format!(
            "{label} fora da faixa operacional ({} a {}): {raw}.",
            crate::limits::MIN_OPERATIONAL_YEAR,
            crate::limits::MAX_OPERATIONAL_YEAR
        )));
    }
    Ok(raw.to_string())
}

fn ensure_period(period: &str, label: &str) -> Result<(), CivelError> {
    assert_period_value(period, label)
        .map_err(|_| CivelError::new(format!("{label} inválido: {period}.")))
}

fn normalize_timeline(timeline: &[TimelineSegment]) -> Result<Vec<TimelineSegment>, CivelError> {
    if timeline.is_empty() {
        return Err(CivelError::new(
            "Linha do tempo de correção exige ao menos um segmento.",
        ));
    }
    let mut segments: Vec<TimelineSegment> = Vec::new();
    for segment in timeline {
        if segment.serie.trim().is_empty() {
            return Err(CivelError::new("Segmento de correção exige serie."));
        }
        ensure_period(&segment.de, "Período inicial do segmento de correção")?;
        if let Some(ate) = &segment.ate {
            ensure_period(ate, "Período final do segmento de correção")?;
            if ate.as_str() < segment.de.as_str() {
                return Err(CivelError::new(format!(
                    "Segmento de correção {} tem final anterior ao início.",
                    segment.de
                )));
            }
        }
        segments.push(TimelineSegment {
            de: segment.de.clone(),
            ate: segment.ate.clone(),
            serie: segment.serie.clone(),
        });
    }
    segments.sort_by(|a, b| a.de.cmp(&b.de));
    for index in 1..segments.len() {
        let previous = &segments[index - 1];
        let Some(previous_ate) = &previous.ate else {
            return Err(CivelError::new(
                "Só o último segmento de correção pode ter final aberto.",
            ));
        };
        if previous_ate.as_str() >= segments[index].de.as_str() {
            return Err(CivelError::new(
                "Segmentos de correção não podem se sobrepor.",
            ));
        }
    }
    Ok(segments)
}

fn validate_correcao(correcao: Option<&CorrecaoInput>) -> Result<(), CivelError> {
    let Some(correcao) = correcao else {
        return Ok(());
    };
    if correcao.tipo.as_deref() == Some("sem") {
        return Ok(());
    }
    if let Some(timeline) = &correcao.timeline {
        normalize_timeline(timeline)?;
        return Ok(());
    }
    match &correcao.serie {
        Some(serie) if !serie.is_empty() => Ok(()),
        _ => Err(CivelError::new(
            "Critério de correção exige serie, timeline ou tipo \"sem\".",
        )),
    }
}

fn validate_input(input: &CivelInput) -> Result<(), CivelError> {
    if input.atualizacao_ate.is_empty() {
        return Err(CivelError::new("Informe a data de atualização."));
    }
    ensure_date(Some(&input.atualizacao_ate), "Data de atualização")?;
    if input.itens.is_empty() {
        return Err(CivelError::new("O cálculo exige ao menos um item."));
    }
    if input.itens.len() > crate::limits::MAX_CALC_ITEMS {
        return Err(CivelError::new(format!(
            "O cálculo excede o limite de {} itens.",
            crate::limits::MAX_CALC_ITEMS
        )));
    }
    let mut ids = std::collections::BTreeSet::new();
    for (index, item) in input.itens.iter().enumerate() {
        if item.id.is_empty() {
            return Err(CivelError::new(format!("Item {} exige id.", index + 1)));
        }
        if !ids.insert(&item.id) {
            return Err(CivelError::new(format!("Item duplicado: {}.", item.id)));
        }
        if !CIVEL_SPECIES.contains(&item.especie.as_str()) {
            return Err(CivelError::new(format!(
                "Espécie inválida no item {}: {}.",
                item.id, item.especie
            )));
        }
        if item.data.is_empty() {
            return Err(CivelError::new(format!("Item {} exige data.", item.id)));
        }
        ensure_date(Some(&item.data), &format!("Data do item {}", item.id))?;
        if let Some(juros_de) = &item.juros_de {
            if !juros_de.is_empty() {
                ensure_date(
                    Some(juros_de),
                    &format!("Data de juros do item {}", item.id),
                )?;
            }
        }
        ensure_non_negative(Some(&item.valor), &format!("Valor do item {}", item.id))?;
    }
    validate_correcao(input.correcao.as_ref())?;
    if let Some(juros) = &input.juros {
        if ![
            "sem",
            "percentual-fixo",
            "serie-mensal",
            "taxa-legal",
            "transicao-lei-14905",
        ]
        .contains(&juros.tipo.as_str())
        {
            return Err(CivelError::new(format!(
                "Critério de juros inválido: {}.",
                juros.tipo
            )));
        }
        if juros.tipo == "percentual-fixo" {
            let pct = ensure_non_negative(juros.percentual.as_deref(), "Percentual de juros")?;
            if pct.gt(&Decimal::from_i64(crate::limits::MAX_RATE_PCT)) {
                return Err(CivelError::new(format!(
                    "Percentual de juros excede o limite máximo permitido ({}%).",
                    crate::limits::MAX_RATE_PCT
                )));
            }
        }
        if juros.tipo == "serie-mensal" && juros.serie.as_deref().is_none_or(|s| s.is_empty()) {
            return Err(CivelError::new("Juros por série exigem serie."));
        }
        if let Some(kind) = &juros.kind {
            if !["percent-month", "factor"].contains(&kind.as_str()) {
                return Err(CivelError::new(format!(
                    "Tipo de série de juros inválido: {kind}."
                )));
            }
        }
        if let Some(cap) = &juros.capitalizacao {
            if !["simples", "composto"].contains(&cap.as_str()) {
                return Err(CivelError::new(format!(
                    "Capitalização de juros inválida: {cap}."
                )));
            }
        }
    }
    if let Some(jc) = &input.juros_compensatorios {
        let pct = ensure_non_negative(
            jc.percentual.as_deref().or(Some("0")),
            "Percentual de juros compensatórios",
        )?;
        if pct.gt(&Decimal::from_i64(crate::limits::MAX_RATE_PCT)) {
            return Err(CivelError::new(format!(
                "Percentual de juros compensatórios excede o limite máximo permitido ({}%).",
                crate::limits::MAX_RATE_PCT
            )));
        }
        if let Some(cap) = &jc.capitalizacao {
            if !["simples", "composto"].contains(&cap.as_str()) {
                return Err(CivelError::new(format!(
                    "Capitalização de juros compensatórios inválida: {cap}."
                )));
            }
        }
        if let Some(juros_de) = &jc.juros_de {
            if !juros_de.is_empty() {
                ensure_date(Some(juros_de), "Data inicial de juros compensatórios")?;
            }
        }
    }
    if let Some(art523) = &input.art523 {
        if !["nao_aplicar", "multa_10", "multa_e_honorarios_10"].contains(&art523.as_str()) {
            return Err(CivelError::new(format!(
                "Modalidade de art. 523 inválida: {art523}."
            )));
        }
    }
    if let Some(custas) = &input.custas_finais {
        if !custas.trim().is_empty() {
            ensure_non_negative(Some(custas), "Custas finais")?;
        }
    }
    for (encargo, label) in [
        (input.multa.as_ref(), "multa"),
        (input.honorarios.as_ref(), "honorarios"),
        (input.multa_contratual.as_ref(), "multaContratual"),
    ] {
        if let Some(value) = encargo {
            ensure_non_negative(Some(&value.percentual), &format!("Percentual de {label}"))?;
            let base = value.base.as_deref().unwrap_or("debitos-atualizados");
            if ![
                "debitos-atualizados",
                "debitos-com-juros",
                "total-atualizado",
            ]
            .contains(&base)
            {
                return Err(CivelError::new(format!(
                    "Base inválida para {label}: {base}."
                )));
            }
        }
    }
    Ok(())
}

fn rates_for(
    juros: &JurosInput,
    deps: &dyn CivelDeps,
    fired_label: &str,
) -> Result<BTreeMap<String, Decimal>, CivelError> {
    if juros.tipo == "taxa-legal" || juros.tipo == "transicao-lei-14905" {
        return deps.taxa_legal_rates().map_err(CivelError::new);
    }
    if juros.tipo == "serie-mensal" {
        let serie = juros
            .serie
            .as_deref()
            .ok_or_else(|| CivelError::new("Juros por série exigem serie."))?;
        let rows = deps.series_rows(serie)?;
        let kind = juros.kind.as_deref().unwrap_or("percent-month");
        let mut rates = BTreeMap::new();
        for row in rows {
            if let Some(period) = Some(row.period.clone()) {
                let value = if kind == "factor" {
                    let hundred = parse_dec("100").map_err(|e| CivelError::new(e.to_string()))?;
                    sub(&mul(&row.value, &hundred), &hundred)
                } else {
                    row.value.clone()
                };
                rates.insert(period, value);
            }
        }
        let _ = fired_label;
        return Ok(rates);
    }
    if juros.tipo == "percentual-fixo" {
        let percentual = parse_dec(
            juros
                .percentual
                .as_deref()
                .ok_or_else(|| CivelError::new("Percentual de juros inválido: undefined."))?,
        )
        .map_err(|_| {
            CivelError::new(format!(
                "Percentual de juros inválido: {}.",
                juros.percentual.as_deref().unwrap_or("undefined")
            ))
        })?;
        let mut rates = BTreeMap::new();
        rates.insert("*".to_string(), percentual);
        return Ok(rates);
    }
    Ok(BTreeMap::new())
}

struct InterestResult {
    criterio: String,
    capitalizacao: Option<String>,
    meses: Vec<MesJuros>,
    taxa_total: String,
    valor: Decimal,
}

fn compute_interest(
    base: &Decimal,
    from_iso: &str,
    to_iso: &str,
    juros: &JurosInput,
    deps: &dyn CivelDeps,
    item_id: &str,
) -> Result<Option<InterestResult>, CivelError> {
    if juros.tipo == "sem" {
        return Ok(None);
    }
    if from_iso > to_iso {
        return Err(CivelError::new(format!(
            "Item {item_id}: data de juros posterior à atualização."
        )));
    }
    if juros.tipo == "transicao-lei-14905" {
        let rates = rates_for(juros, deps, item_id)?;
        let mut total_rate = Decimal::zero();
        let mut detail = Vec::new();
        let pre_end = if to_iso < "2024-08-29" {
            to_iso
        } else {
            "2024-08-29"
        };
        if from_iso < pre_end {
            let cc1916_end = if pre_end < "2003-01-11" {
                pre_end
            } else {
                "2003-01-11"
            };
            if from_iso < cc1916_end {
                let rate1916 = parse_dec("0.5").map_err(|e| CivelError::new(e.to_string()))?;
                for month in month_fractions(from_iso, cc1916_end)
                    .map_err(|e| CivelError::new(e.to_string()))?
                {
                    let fraction = div(
                        &Decimal::from_i64(i64::from(month.days)),
                        &Decimal::from_i64(i64::from(month.days_in_month)),
                    )
                    .map_err(|e| CivelError::new(e.to_string()))?;
                    let applied = mul(&rate1916, &fraction);
                    total_rate = add(&total_rate, &applied);
                    detail.push(MesJuros {
                        periodo: month.period,
                        dias: month.days,
                        dias_no_mes: month.days_in_month,
                        taxa: fixed(&rate1916, 6)?,
                        taxa_aplicada: fixed(&applied, 12)?,
                        regime: Some("CC/1916 (0,5% a.m.)".to_string()),
                    });
                }
            }
            let cc2002_start = if from_iso > "2003-01-11" {
                from_iso
            } else {
                "2003-01-11"
            };
            if cc2002_start < pre_end {
                let rate2002 = parse_dec("1").map_err(|e| CivelError::new(e.to_string()))?;
                for month in month_fractions(cc2002_start, pre_end)
                    .map_err(|e| CivelError::new(e.to_string()))?
                {
                    let fraction = div(
                        &Decimal::from_i64(i64::from(month.days)),
                        &Decimal::from_i64(i64::from(month.days_in_month)),
                    )
                    .map_err(|e| CivelError::new(e.to_string()))?;
                    let applied = mul(&rate2002, &fraction);
                    total_rate = add(&total_rate, &applied);
                    detail.push(MesJuros {
                        periodo: month.period,
                        dias: month.days,
                        dias_no_mes: month.days_in_month,
                        taxa: fixed(&rate2002, 6)?,
                        taxa_aplicada: fixed(&applied, 12)?,
                        regime: Some("CC/2002 (1,0% a.m. até 29/08/2024)".to_string()),
                    });
                }
            }
        }
        if to_iso >= "2024-08-30" {
            let post_start = if from_iso > "2024-08-29" {
                from_iso
            } else {
                "2024-08-29"
            };
            for month in
                month_fractions(post_start, to_iso).map_err(|e| CivelError::new(e.to_string()))?
            {
                let rate = rates.get(&month.period).ok_or_else(|| {
                    CivelError::new(format!(
                        "Item {item_id}: sem taxa de juros para {}.",
                        month.period
                    ))
                })?;
                let fraction = div(
                    &Decimal::from_i64(i64::from(month.days)),
                    &Decimal::from_i64(i64::from(month.days_in_month)),
                )
                .map_err(|e| CivelError::new(e.to_string()))?;
                let applied = mul(rate, &fraction);
                total_rate = add(&total_rate, &applied);
                detail.push(MesJuros {
                    periodo: month.period,
                    dias: month.days,
                    dias_no_mes: month.days_in_month,
                    taxa: fixed(rate, 6)?,
                    taxa_aplicada: fixed(&applied, 12)?,
                    regime: Some("Lei 14.905/2024 (Taxa Legal CMN 5.171)".to_string()),
                });
            }
        }
        return Ok(Some(InterestResult {
            criterio: juros.tipo.clone(),
            capitalizacao: None,
            meses: detail,
            taxa_total: fixed(&total_rate, 12)?,
            valor: percent_of(base, &total_rate),
        }));
    }
    let months = month_fractions(from_iso, to_iso).map_err(|e| CivelError::new(e.to_string()))?;
    let rates = rates_for(juros, deps, item_id)?;
    if juros.capitalizacao.as_deref() == Some("composto") {
        let mut factor = Decimal::one();
        let mut detail = Vec::new();
        for month in months {
            let rate = rates
                .get("*")
                .or_else(|| rates.get(&month.period))
                .ok_or_else(|| {
                    CivelError::new(format!(
                        "Item {item_id}: sem taxa de juros para {}.",
                        month.period
                    ))
                })?;
            let hundred = Decimal::from_i64(100);
            let one = Decimal::one();
            let base_factor = add(
                &one,
                &div(rate, &hundred).map_err(|e| CivelError::new(e.to_string()))?,
            );
            let step_factor = if month.days == month.days_in_month {
                base_factor
            } else {
                let powered = pow_int(&base_factor, i64::from(month.days))
                    .map_err(|e| CivelError::new(e.to_string()))?;
                nth_root(&powered, i64::from(month.days_in_month))
                    .map_err(|e| CivelError::new(e.to_string()))?
            };
            factor = mul(&factor, &step_factor);
            if factor.raw().bits() > crate::limits::MAX_DECIMAL_BITS {
                return Err(CivelError::new(format!(
                    "Item {item_id}: fator de juros compostos excede o limite seguro de precisão."
                )));
            }
            let applied_pct = mul(&sub(&step_factor, &one), &hundred);
            detail.push(MesJuros {
                periodo: month.period,
                dias: month.days,
                dias_no_mes: month.days_in_month,
                taxa: fixed(rate, 6)?,
                taxa_aplicada: fixed(&applied_pct, 12)?,
                regime: None,
            });
        }
        let one = Decimal::one();
        let hundred = Decimal::from_i64(100);
        let net_factor = sub(&factor, &one);
        let total_rate = mul(&net_factor, &hundred);
        return Ok(Some(InterestResult {
            criterio: juros.tipo.clone(),
            capitalizacao: Some("composto".to_string()),
            meses: detail,
            taxa_total: fixed(&total_rate, 12)?,
            valor: mul(base, &net_factor),
        }));
    }
    let mut total_rate = Decimal::zero();
    let mut detail = Vec::new();
    for month in months {
        let rate = rates
            .get("*")
            .or_else(|| rates.get(&month.period))
            .ok_or_else(|| {
                CivelError::new(format!(
                    "Item {item_id}: sem taxa de juros para {}.",
                    month.period
                ))
            })?;
        let fraction = div(
            &Decimal::from_i64(i64::from(month.days)),
            &Decimal::from_i64(i64::from(month.days_in_month)),
        )
        .map_err(|e| CivelError::new(e.to_string()))?;
        let applied = mul(rate, &fraction);
        total_rate = add(&total_rate, &applied);
        detail.push(MesJuros {
            periodo: month.period,
            dias: month.days,
            dias_no_mes: month.days_in_month,
            taxa: fixed(rate, 6)?,
            taxa_aplicada: fixed(&applied, 12)?,
            regime: None,
        });
    }
    Ok(Some(InterestResult {
        criterio: juros.tipo.clone(),
        capitalizacao: None,
        meses: detail,
        taxa_total: fixed(&total_rate, 12)?,
        valor: percent_of(base, &total_rate),
    }))
}

struct CorrectionResult {
    fator: Decimal,
    segmentos: Vec<SegmentoCorrecao>,
}

fn resolve_correction(
    from_iso: &str,
    to_iso: &str,
    correcao: Option<&CorrecaoInput>,
    deps: &dyn CivelDeps,
) -> Result<Option<CorrectionResult>, CivelError> {
    let Some(correcao) = correcao else {
        return Ok(None);
    };
    if correcao.tipo.as_deref() == Some("sem") {
        return Ok(None);
    }
    if from_iso > to_iso {
        return Err(CivelError::new(format!(
            "Atualização {to_iso} é anterior à data-base {from_iso}."
        )));
    }
    let from_period = month_of(from_iso).map_err(|e| CivelError::new(e.to_string()))?;
    let to_period = month_of(to_iso).map_err(|e| CivelError::new(e.to_string()))?;
    if from_period > to_period {
        return Err(CivelError::new(format!(
            "Atualização {to_iso} é anterior à data-base {from_iso}."
        )));
    }
    if from_period == to_period {
        return Ok(Some(CorrectionResult {
            fator: Decimal::one(),
            segmentos: Vec::new(),
        }));
    }
    if let Some(timeline) = &correcao.timeline {
        let segments = normalize_timeline(timeline)?;
        let months = previous_periods_between(&from_period, &to_period)
            .map_err(|e| CivelError::new(e.to_string()))?;
        struct Run {
            serie: String,
            de: String,
            ate: String,
        }
        let mut runs: Vec<Run> = Vec::new();
        for period in months {
            let segment = segments
                .iter()
                .find(|entry| {
                    entry.de.as_str() <= period.as_str()
                        && entry
                            .ate
                            .as_deref()
                            .is_none_or(|ate| period.as_str() <= ate)
                })
                .ok_or_else(|| {
                    CivelError::new(format!("Sem série de correção definida para {period}."))
                })?;
            if let Some(last) = runs.last_mut() {
                let after = month_after(&last.ate).map_err(|e| CivelError::new(e.to_string()))?;
                if last.serie == segment.serie && after == period {
                    last.ate = period;
                    continue;
                }
            }
            runs.push(Run {
                serie: segment.serie.clone(),
                de: period.clone(),
                ate: period,
            });
        }
        let mut fator = Decimal::one();
        let mut segmentos = Vec::new();
        for run in runs {
            let rows = deps.series_rows(&run.serie)?;
            let de_before = month_before(&run.de).map_err(|e| CivelError::new(e.to_string()))?;
            let run_factor = factor_between(
                &rows,
                &de_before,
                &run.ate,
                SeriesKind::PercentMonth,
                "série",
                false,
            )
            .map_err(|e| CivelError::new(e.to_string()))?;
            fator = mul(&fator, &run_factor);
            segmentos.push(SegmentoCorrecao {
                serie: run.serie.clone(),
                de: run.de.clone(),
                ate: run.ate.clone(),
                fator: fixed(&run_factor, 12)?,
            });
        }
        return Ok(Some(CorrectionResult { fator, segmentos }));
    }
    let serie = correcao.serie.as_deref().ok_or_else(|| {
        CivelError::new("Critério de correção exige serie, timeline ou tipo \"sem\".")
    })?;
    let rows = deps.series_rows(serie)?;
    let fator = factor_between(
        &rows,
        &from_period,
        &to_period,
        SeriesKind::PercentMonth,
        "série",
        false,
    )
    .map_err(|e| CivelError::new(e.to_string()))?;
    let after = previous_periods_between(&from_period, &to_period)
        .map_err(|e| CivelError::new(e.to_string()))?;
    let de = after
        .first()
        .cloned()
        .ok_or_else(|| CivelError::new("Período de correção vazio."))?;
    Ok(Some(CorrectionResult {
        fator: fator.clone(),
        segmentos: vec![SegmentoCorrecao {
            serie: serie.to_string(),
            de,
            ate: to_period,
            fator: fixed(&fator, 12)?,
        }],
    }))
}

struct ComputedItem {
    item: CivelItemResult,
    especie: String,
    corrigido_cents: Decimal,
    juros_cents: Decimal,
    compensatorios_cents: Decimal,
    memoria: Vec<MemoriaCivelEntry>,
}

fn compute_item(
    item: &CivelItemInput,
    input: &CivelInput,
    juros_global: &JurosInput,
    deps: &dyn CivelDeps,
) -> Result<ComputedItem, CivelError> {
    let rules = species_rules(&item.especie)
        .ok_or_else(|| CivelError::new(format!("Espécie inválida: {}.", item.especie)))?;
    let valor = parse_dec(&item.valor)
        .map_err(|_| CivelError::new(format!("Valor do item {} inválido.", item.id)))?;
    let correction = resolve_correction(
        &item.data,
        &input.atualizacao_ate,
        input.correcao.as_ref(),
        deps,
    )?;
    let fator = correction
        .as_ref()
        .map(|c| c.fator.clone())
        .unwrap_or_else(Decimal::one);
    let corrigido = mul(&valor, &fator);
    let incide_juros = item.incide_juros.unwrap_or(rules.incide_juros);
    let juros_de = item
        .juros_de
        .clone()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| item.data.clone());
    let jc_spec = input.juros_compensatorios.as_ref();
    let has_comp = item.especie == "debito"
        && incide_juros
        && jc_spec.is_some_and(|jc| {
            parse_dec(jc.percentual.as_deref().unwrap_or("0"))
                .map(|value| value.is_positive())
                .unwrap_or(false)
        });
    let comp_de = if has_comp {
        jc_spec
            .and_then(|jc| jc.juros_de.clone())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| item.data.clone())
    } else {
        juros_de.clone()
    };
    let comp_interest = if has_comp {
        let jc = jc_spec.ok_or_else(|| CivelError::new("Juros compensatórios ausentes."))?;
        let fixed_juros = JurosInput {
            tipo: "percentual-fixo".to_string(),
            percentual: jc.percentual.clone(),
            serie: None,
            kind: None,
            capitalizacao: Some(
                jc.capitalizacao
                    .clone()
                    .unwrap_or_else(|| "simples".to_string()),
            ),
        };
        compute_interest(
            &corrigido,
            &comp_de,
            &input.atualizacao_ate,
            &fixed_juros,
            deps,
            &item.id,
        )?
    } else {
        None
    };
    let comp_cents = match &comp_interest {
        Some(result) => round_money(&result.valor)?,
        None => Decimal::zero(),
    };
    let moratorio_base = if comp_interest.is_some()
        && jc_spec.and_then(|jc| jc.incidir_moratorios_sobre_compensatorios) == Some(true)
    {
        add(&corrigido, &comp_cents)
    } else {
        corrigido.clone()
    };
    let interest = if incide_juros {
        compute_interest(
            &moratorio_base,
            &juros_de,
            &input.atualizacao_ate,
            juros_global,
            deps,
            &item.id,
        )?
    } else {
        None
    };
    let corrigido_cents = round_money(&corrigido)?;
    let juros_cents = match &interest {
        Some(result) => round_money(&result.valor)?,
        None => Decimal::zero(),
    };
    let total_cents = if rules.sinal == 1 {
        add(&add(&corrigido_cents, &juros_cents), &comp_cents)
    } else {
        neg(&add(&corrigido_cents, &juros_cents))
    };
    let mut memoria = Vec::new();
    if let Some(correction) = &correction {
        memoria.push(MemoriaCivelEntry {
            tipo: "correcao".to_string(),
            item_id: Some(item.id.clone()),
            de: Some(month_of(&item.data).map_err(|e| CivelError::new(e.to_string()))?),
            ate: Some(
                month_of(&input.atualizacao_ate).map_err(|e| CivelError::new(e.to_string()))?,
            ),
            segmentos: Some(correction.segmentos.clone()),
            fator: Some(fixed(&fator, 12)?),
            valor_antes: Some(fixed(&valor, 2)?),
            valor_depois: Some(money(&corrigido_cents)),
            ..Default::default()
        });
    }
    if let Some(comp) = &comp_interest {
        memoria.push(MemoriaCivelEntry {
            tipo: "juros-compensatorios".to_string(),
            item_id: Some(item.id.clone()),
            criterio: Some("compensatorio".to_string()),
            capitalizacao: Some(
                jc_spec
                    .and_then(|jc| jc.capitalizacao.clone())
                    .unwrap_or_else(|| "simples".to_string()),
            ),
            de: Some(comp_de.clone()),
            ate: Some(input.atualizacao_ate.clone()),
            meses: Some(comp.meses.clone()),
            taxa_total: Some(comp.taxa_total.clone()),
            base: Some(money(&corrigido_cents)),
            valor: Some(money(&comp_cents)),
            ..Default::default()
        });
    }
    if let Some(interest) = &interest {
        memoria.push(MemoriaCivelEntry {
            tipo: "juros".to_string(),
            item_id: Some(item.id.clone()),
            criterio: Some(interest.criterio.clone()),
            capitalizacao: interest.capitalizacao.clone(),
            de: Some(juros_de.clone()),
            ate: Some(input.atualizacao_ate.clone()),
            meses: Some(interest.meses.clone()),
            taxa_total: Some(interest.taxa_total.clone()),
            base: Some(money(&round_money(&moratorio_base)?)),
            valor: Some(money(&juros_cents)),
            ..Default::default()
        });
    }
    let item_result = CivelItemResult {
        id: item.id.clone(),
        especie: item.especie.clone(),
        descricao: item.descricao.clone().filter(|value| !value.is_empty()),
        data: item.data.clone(),
        juros_de,
        incide_juros,
        valor_original: fixed(&valor, 2)?,
        fator_correcao: fixed(&fator, 12)?,
        valor_corrigido: money(&corrigido_cents),
        juros: money(&juros_cents),
        juros_compensatorios: comp_interest.as_ref().map(|_| money(&comp_cents)),
        total: money(&total_cents.abs()),
    };
    Ok(ComputedItem {
        item: item_result,
        especie: item.especie.clone(),
        corrigido_cents,
        juros_cents,
        compensatorios_cents: comp_cents,
        memoria,
    })
}

struct SummaryResult {
    resumo: CivelResumo,
    multa: Option<EncargoResult>,
    honorarios: Option<EncargoResult>,
    multa_contratual: Option<EncargoResult>,
    multa_art523: Option<Art523Result>,
    honorarios_art523: Option<Art523Result>,
    custas_finais: Option<CustasFinaisResult>,
}

fn summarize(
    computed: &[ComputedItem],
    input: &CivelInput,
    juros: &JurosInput,
) -> Result<SummaryResult, CivelError> {
    let _ = juros;
    let mut debitos = Decimal::zero();
    let mut custos = Decimal::zero();
    let mut abatimentos = Decimal::zero();
    let mut juros_debitos = Decimal::zero();
    let mut juros_comp_total = Decimal::zero();
    let mut juros_total = Decimal::zero();
    for entry in computed {
        let rules = species_rules(&entry.especie)
            .ok_or_else(|| CivelError::new(format!("Espécie inválida: {}.", entry.especie)))?;
        if rules.sinal == -1 {
            abatimentos = add(
                &abatimentos,
                &add(&entry.corrigido_cents, &entry.juros_cents),
            );
        } else {
            if entry.especie == "debito" {
                debitos = add(&debitos, &entry.corrigido_cents);
                juros_debitos = add(&juros_debitos, &entry.juros_cents);
                juros_comp_total = add(&juros_comp_total, &entry.compensatorios_cents);
            } else {
                custos = add(&custos, &entry.corrigido_cents);
            }
            juros_total = add(&juros_total, &entry.juros_cents);
        }
    }
    let base_for = |base: &str| -> Decimal {
        match base {
            "debitos-com-juros" => add(&add(&debitos, &juros_debitos), &juros_comp_total),
            "total-atualizado" => add(&debitos, &custos),
            _ => debitos.clone(),
        }
    };
    let calc_encargo =
        |encargo: Option<&EncargoInput>| -> Result<Option<(EncargoResult, Decimal)>, CivelError> {
            let Some(encargo) = encargo else {
                return Ok(None);
            };
            let base_name = encargo.base.as_deref().unwrap_or("debitos-atualizados");
            let base = base_for(base_name);
            let percentual = parse_dec(&encargo.percentual).map_err(|_| {
                CivelError::new(format!(
                    "Percentual de encargo inválido: {}.",
                    encargo.percentual
                ))
            })?;
            let value = round_money(&percent_of(&base, &percentual))?;
            Ok(Some((
                EncargoResult {
                    percentual: fixed(&percentual, 2)?,
                    base: base_name.to_string(),
                    valor: money(&value),
                },
                value,
            )))
        };
    let multa_pair = calc_encargo(input.multa.as_ref())?;
    let honorarios_pair = calc_encargo(input.honorarios.as_ref())?;
    let multa_contratual_pair = calc_encargo(input.multa_contratual.as_ref())?;
    let multa_cents = multa_pair
        .as_ref()
        .map(|(_, v)| v.clone())
        .unwrap_or_else(Decimal::zero);
    let honorarios_cents = honorarios_pair
        .as_ref()
        .map(|(_, v)| v.clone())
        .unwrap_or_else(Decimal::zero);
    let multa_contratual_cents = multa_contratual_pair
        .as_ref()
        .map(|(_, v)| v.clone())
        .unwrap_or_else(Decimal::zero);
    let multa_contratual_result = multa_contratual_pair
        .as_ref()
        .filter(|(_, value)| value.is_positive())
        .map(|(result, _)| result.clone());
    let art523_mode = input.art523.as_deref().unwrap_or("nao_aplicar");
    let raw_art523_base = sub(
        &add(
            &add(&debitos, &juros_debitos),
            &add(&juros_comp_total, &multa_contratual_cents),
        ),
        &abatimentos,
    );
    let art523_base = if raw_art523_base.is_positive() {
        raw_art523_base
    } else {
        Decimal::zero()
    };
    let ten = parse_dec("10").map_err(|e| CivelError::new(e.to_string()))?;
    let multa_art523_cents = if art523_mode != "nao_aplicar" {
        round_money(&percent_of(&art523_base, &ten))?
    } else {
        Decimal::zero()
    };
    let honorarios_art523_cents = if art523_mode == "multa_e_honorarios_10" {
        round_money(&percent_of(&art523_base, &ten))?
    } else {
        Decimal::zero()
    };
    let custas_finais_cents = match input.custas_finais.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let parsed = parse_dec(raw)
                .map_err(|_| CivelError::new(format!("Custas finais inválido: {raw}.")))?;
            round_money(&parsed)?
        }
        _ => Decimal::zero(),
    };

    let multa = multa_pair.as_ref().map(|(result, _)| result.clone());
    let honorarios = honorarios_pair.as_ref().map(|(result, _)| result.clone());
    let multa_art523 = if multa_art523_cents.is_positive() {
        Some(Art523Result {
            percentual: "10.00".to_string(),
            base: "subtotal-art523".to_string(),
            valor: money(&multa_art523_cents),
        })
    } else {
        None
    };
    let honorarios_art523 = if honorarios_art523_cents.is_positive() {
        Some(Art523Result {
            percentual: "10.00".to_string(),
            base: "subtotal-art523".to_string(),
            valor: money(&honorarios_art523_cents),
        })
    } else {
        None
    };
    let custas_finais = if custas_finais_cents.is_positive() {
        Some(CustasFinaisResult {
            valor: money(&custas_finais_cents),
        })
    } else {
        None
    };
    let total = add(
        &add(
            &add(
                &add(
                    &add(
                        &add(&add(&debitos, &custos), &juros_total),
                        &add(&juros_comp_total, &neg(&abatimentos)),
                    ),
                    &multa_cents,
                ),
                &honorarios_cents,
            ),
            &multa_contratual_cents,
        ),
        &add(
            &add(&multa_art523_cents, &honorarios_art523_cents),
            &custas_finais_cents,
        ),
    );
    let resumo = CivelResumo {
        debitos_atualizados: money(&debitos),
        custas_despesas: money(&custos),
        juros: money(&juros_total),
        juros_compensatorios: if juros_comp_total.is_positive() {
            Some(money(&juros_comp_total))
        } else {
            None
        },
        multa: money(&multa_cents),
        honorarios: money(&honorarios_cents),
        multa_contratual: if multa_contratual_cents.is_positive() {
            Some(money(&multa_contratual_cents))
        } else {
            None
        },
        multa_art523: multa_art523.as_ref().map(|r| r.valor.clone()),
        honorarios_art523: honorarios_art523.as_ref().map(|r| r.valor.clone()),
        custas_finais: custas_finais.as_ref().map(|r| r.valor.clone()),
        abatimentos: money(&abatimentos),
        total: money(&total),
    };
    Ok(SummaryResult {
        resumo,
        multa,
        honorarios,
        multa_contratual: multa_contratual_result,
        multa_art523,
        honorarios_art523,
        custas_finais,
    })
}

fn collect_sources(memoria: &[MemoriaCivelEntry], juros: &JurosInput) -> Vec<FonteSerie> {
    let mut sources: BTreeMap<(String, String, String), FonteSerie> = BTreeMap::new();
    let mut add_source = |serie: &str, de: &str, ate: &str| {
        let key = (serie.to_string(), de.to_string(), ate.to_string());
        sources.entry(key).or_insert_with(|| FonteSerie {
            serie: serie.to_string(),
            de: de.to_string(),
            ate: ate.to_string(),
        });
    };
    for entry in memoria {
        if entry.tipo == "correcao" {
            if let Some(segmentos) = &entry.segmentos {
                for segment in segmentos {
                    add_source(&segment.serie, &segment.de, &segment.ate);
                }
            }
        }
        if entry.tipo == "juros" && juros.tipo == "serie-mensal" {
            if let Some(serie) = &juros.serie {
                if let (Some(de), Some(ate)) = (&entry.de, &entry.ate) {
                    if let (Ok(de_month), Ok(ate_month)) = (month_of(de), month_of(ate)) {
                        add_source(serie, &de_month, &ate_month);
                    }
                }
            }
        }
        if entry.tipo == "juros"
            && (juros.tipo == "taxa-legal" || juros.tipo == "transicao-lei-14905")
        {
            if let (Some(de), Some(ate)) = (&entry.de, &entry.ate) {
                if let (Ok(de_month), Ok(ate_month)) = (month_of(de), month_of(ate)) {
                    add_source("taxa-legal (SGS 29543)", &de_month, &ate_month);
                }
            }
        }
    }
    sources.into_values().collect()
}

/// Calcula a planilha judicial cível.
pub fn build_civel_calculation(
    input: &CivelInput,
    deps: &dyn CivelDeps,
) -> Result<CivelResult, CivelError> {
    validate_input(input)?;
    let juros_default = JurosInput {
        tipo: "sem".to_string(),
        ..JurosInput::default()
    };
    let juros = input.juros.as_ref().unwrap_or(&juros_default);
    let mut computed = Vec::new();
    for item in &input.itens {
        computed.push(compute_item(item, input, juros, deps)?);
    }
    let summary = summarize(&computed, input, juros)?;
    let mut memoria: Vec<MemoriaCivelEntry> = computed
        .iter()
        .flat_map(|entry| entry.memoria.clone())
        .collect();
    if let Some(multa) = &summary.multa {
        memoria.push(MemoriaCivelEntry {
            tipo: "multa".to_string(),
            percentual: Some(multa.percentual.clone()),
            base: Some(multa.base.clone()),
            valor: Some(multa.valor.clone()),
            ..Default::default()
        });
    }
    if let Some(honorarios) = &summary.honorarios {
        memoria.push(MemoriaCivelEntry {
            tipo: "honorarios".to_string(),
            percentual: Some(honorarios.percentual.clone()),
            base: Some(honorarios.base.clone()),
            valor: Some(honorarios.valor.clone()),
            ..Default::default()
        });
    }
    if let Some(multa_contratual) = &summary.multa_contratual {
        memoria.push(MemoriaCivelEntry {
            tipo: "multa-contratual".to_string(),
            percentual: Some(multa_contratual.percentual.clone()),
            base: Some(multa_contratual.base.clone()),
            valor: Some(multa_contratual.valor.clone()),
            ..Default::default()
        });
    }
    if let Some(multa_art523) = &summary.multa_art523 {
        memoria.push(MemoriaCivelEntry {
            tipo: "multa-art523".to_string(),
            percentual: Some(multa_art523.percentual.clone()),
            base: Some(multa_art523.base.clone()),
            valor: Some(multa_art523.valor.clone()),
            ..Default::default()
        });
    }
    if let Some(honorarios_art523) = &summary.honorarios_art523 {
        memoria.push(MemoriaCivelEntry {
            tipo: "honorarios-art523".to_string(),
            percentual: Some(honorarios_art523.percentual.clone()),
            base: Some(honorarios_art523.base.clone()),
            valor: Some(honorarios_art523.valor.clone()),
            ..Default::default()
        });
    }
    if let Some(custas_finais) = &summary.custas_finais {
        memoria.push(MemoriaCivelEntry {
            tipo: "custas-finais".to_string(),
            valor: Some(custas_finais.valor.clone()),
            ..Default::default()
        });
    }
    let has_negative = computed
        .iter()
        .any(|entry| species_rules(&entry.especie).is_some_and(|rules| rules.sinal == -1));
    if has_negative {
        let itens: Vec<String> = computed
            .iter()
            .filter(|entry| species_rules(&entry.especie).is_some_and(|rules| rules.sinal == -1))
            .map(|entry| entry.item.id.clone())
            .collect();
        memoria.push(MemoriaCivelEntry {
            tipo: "abatimento".to_string(),
            valor: Some(summary.resumo.abatimentos.clone()),
            itens: Some(itens),
            ..Default::default()
        });
    }
    let correcao_param = match &input.correcao {
        Some(correcao) => {
            serde_json::to_value(correcao).unwrap_or_else(|_| serde_json::json!({ "tipo": "sem" }))
        }
        None => serde_json::json!({ "tipo": "sem" }),
    };
    let juros_param =
        serde_json::to_value(juros).unwrap_or_else(|_| serde_json::json!({ "tipo": "sem" }));
    let parametros = ParametrosCivel {
        correcao: correcao_param,
        juros: juros_param,
        multa: summary.multa.clone(),
        honorarios: summary.honorarios.clone(),
    };
    let fontes = collect_sources(&memoria, juros);
    Ok(CivelResult {
        atualizacao_ate: input.atualizacao_ate.clone(),
        parametros,
        itens: computed.into_iter().map(|entry| entry.item).collect(),
        resumo: summary.resumo,
        memoria,
        fontes,
    })
}

/// Valida e descreve a entrada cível.
pub fn describe_civel_input(input: &CivelInput) -> Result<CivelDescricao, CivelError> {
    validate_input(input)?;
    let mut especies: Vec<String> = input
        .itens
        .iter()
        .map(|item| item.especie.clone())
        .collect();
    especies.sort();
    especies.dedup();
    let juros_tipo = input
        .juros
        .as_ref()
        .map(|juros| juros.tipo.clone())
        .unwrap_or_else(|| "sem".to_string());
    let correcao = match &input.correcao {
        None => "sem".to_string(),
        Some(correcao) if correcao.tipo.as_deref() == Some("sem") => "sem".to_string(),
        Some(correcao) if correcao.timeline.is_some() => "timeline".to_string(),
        Some(_) => "serie".to_string(),
    };
    Ok(CivelDescricao {
        atualizacao_ate: input.atualizacao_ate.clone(),
        itens: input.itens.len(),
        especies,
        juros: juros_tipo,
        correcao,
    })
}

#[allow(dead_code)]
fn _keep_helpers(a: &Decimal, b: &Decimal) -> Decimal {
    max(&min(a, b), a)
}

#[allow(dead_code)]
fn _keep_helpers2(a: &Decimal, b: &Decimal) -> Result<Decimal, CivelError> {
    fired_label_unused();
    a.div(b).map_err(|e| CivelError::new(e.to_string()))
}

#[allow(dead_code)]
fn fired_label_unused() {}
