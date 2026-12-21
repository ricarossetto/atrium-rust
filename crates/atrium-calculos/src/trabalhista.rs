//! Motor trabalhista: verbas rescisórias, aviso prévio com projeção, 13º e
//! férias por avos, multa do FGTS, descontos e tributação automática 2026.
//! Espelha `lib/calc/trabalhista.mjs`.

use crate::calendar::{
    add_days, days_between, days_in_month, iso_from_parts, month_after, month_of, parts_from_iso,
};
use crate::decimal::{
    add, div, max, min, mul, parse_dec, percent_of, round_to, sub, to_fixed_string, Decimal,
    RoundingMode,
};
use crate::tabelas::{
    calcular_inss, calcular_irrf, calcular_irrf_exclusivo, vigencia_fiscal, EntradaIrrf,
    EntradaIrrfExclusivo,
};
use serde::{Deserialize, Serialize};

/// Erro determinístico trabalhista.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TrabalhistaError(pub String);

impl TrabalhistaError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<String> for TrabalhistaError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

impl From<crate::decimal::DecimalError> for TrabalhistaError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

impl From<crate::tabelas::TabelaFiscalError> for TrabalhistaError {
    fn from(error: crate::tabelas::TabelaFiscalError) -> Self {
        Self(error.to_string())
    }
}

/// Tipos de desligamento aceitos.
pub const TIPOS_DESLIGAMENTO: [&str; 5] = [
    "sem_justa_causa",
    "pedido_demissao",
    "acordo_484a",
    "justa_causa",
    "termino_contrato",
];

/// Tipos de aviso prévio aceitos.
pub const TIPOS_AVISO: [&str; 4] = ["indenizado", "trabalhado", "descontado", "nao_aplicavel"];

fn multa_por_tipo(tipo: &str) -> &'static str {
    match tipo {
        "sem_justa_causa" => "40",
        "acordo_484a" => "20",
        _ => "0",
    }
}

fn aviso_padrao(tipo: &str) -> &'static str {
    match tipo {
        "sem_justa_causa" | "acordo_484a" => "indenizado",
        "pedido_demissao" => "descontado",
        _ => "nao_aplicavel",
    }
}

fn fixed(value: &Decimal, decimals: u32) -> Result<String, TrabalhistaError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| TrabalhistaError::new(e.to_string()))
}

fn round_cents(value: &Decimal) -> Result<Decimal, TrabalhistaError> {
    round_to(value, 2, RoundingMode::HalfUp).map_err(|e| TrabalhistaError::new(e.to_string()))
}

fn ensure_date(iso: &str, label: &str) -> Result<(), TrabalhistaError> {
    let parts = parts_from_iso(iso, label)
        .map_err(|_| TrabalhistaError::new(format!("{label} inválida: {iso}.")))?;
    if !(crate::limits::MIN_OPERATIONAL_YEAR..=crate::limits::MAX_OPERATIONAL_YEAR)
        .contains(&parts.year)
    {
        return Err(TrabalhistaError::new(format!(
            "{label} fora da faixa operacional ({}-{}): {iso}.",
            crate::limits::MIN_OPERATIONAL_YEAR,
            crate::limits::MAX_OPERATIONAL_YEAR
        )));
    }
    Ok(())
}

fn parse_non_negative(value: &str, label: &str) -> Result<Decimal, TrabalhistaError> {
    let parsed = parse_dec(value)
        .map_err(|_| TrabalhistaError::new(format!("{label} inválido: {value}.")))?;
    if parsed.is_negative() {
        return Err(TrabalhistaError::new(format!(
            "{label} não pode ser negativo."
        )));
    }
    Ok(parsed)
}

fn full_years_between(start_iso: &str, end_iso: &str) -> i64 {
    let start = parts_from_iso(start_iso, "data").unwrap_or(crate::calendar::DateParts {
        year: 0,
        month: 1,
        day: 1,
    });
    let end = parts_from_iso(end_iso, "data").unwrap_or(start);
    let mut years = i64::from(end.year - start.year);
    if end.month < start.month || (end.month == start.month && end.day < start.day) {
        years -= 1;
    }
    years.max(0)
}

fn avos_between(start_iso: &str, end_iso: &str) -> Result<i64, TrabalhistaError> {
    if end_iso < start_iso {
        return Ok(0);
    }
    let start_parts = parts_from_iso(start_iso, "data inicial")
        .map_err(|e| TrabalhistaError::new(e.to_string()))?;
    let end_parts =
        parts_from_iso(end_iso, "data final").map_err(|e| TrabalhistaError::new(e.to_string()))?;
    let span_months = i64::from(end_parts.year - start_parts.year) * 12
        + (i64::from(end_parts.month) - i64::from(start_parts.month));
    if span_months < 0 || span_months as usize > crate::limits::MAX_MONTH_SPAN {
        return Err(TrabalhistaError::new(format!(
            "Intervalo entre {start_iso} e {end_iso} excede o limite de {} meses.",
            crate::limits::MAX_MONTH_SPAN
        )));
    }
    let mut count = 0i64;
    let mut period = month_of(start_iso).map_err(|e| TrabalhistaError::new(e.to_string()))?;
    let last = month_of(end_iso).map_err(|e| TrabalhistaError::new(e.to_string()))?;
    while period.as_str() <= last.as_str() {
        let total = days_in_month(&period).map_err(|e| TrabalhistaError::new(e.to_string()))?;
        let year = period[0..4].parse::<i32>().unwrap_or(0);
        let month = period[5..7].parse::<u32>().unwrap_or(1);
        let month_start = iso_from_parts(year, month, 1);
        let month_end = iso_from_parts(year, month, total);
        let overlap_start = if start_iso > month_start.as_str() {
            start_iso.to_string()
        } else {
            month_start
        };
        let overlap_end = if end_iso < month_end.as_str() {
            end_iso.to_string()
        } else {
            month_end
        };
        let days = days_between(&overlap_start, &overlap_end)
            .map_err(|e| TrabalhistaError::new(e.to_string()))?
            + 1;
        if days >= 15 {
            count += 1;
        }
        period = month_after(&period).map_err(|e| TrabalhistaError::new(e.to_string()))?;
    }
    Ok(count)
}

fn add_months_clamped(iso: &str, months: i64) -> Result<String, TrabalhistaError> {
    let parts = parts_from_iso(iso, "data").map_err(|e| TrabalhistaError::new(e.to_string()))?;
    let total = i64::from(parts.year) * 12 + i64::from(parts.month - 1) + months;
    let target_year = total.div_euclid(12);
    let target_month = (total.rem_euclid(12) + 1) as u32;
    let period = format!("{target_year:04}-{target_month:02}");
    let dim = days_in_month(&period).map_err(|e| TrabalhistaError::new(e.to_string()))?;
    Ok(iso_from_parts(
        target_year as i32,
        target_month,
        parts.day.min(dim),
    ))
}

fn avos_ferias_between(start_iso: &str, end_iso: &str) -> Result<i64, TrabalhistaError> {
    if end_iso < start_iso {
        return Ok(0);
    }
    let mut avos = 0i64;
    let mut month_start = start_iso.to_string();
    for month in 1..=12 {
        let next_anniv = add_months_clamped(start_iso, month)?;
        let month_end =
            add_days(&next_anniv, -1).map_err(|e| TrabalhistaError::new(e.to_string()))?;
        if end_iso >= month_end.as_str() {
            avos += 1;
            month_start = next_anniv;
        } else {
            let remaining_days = days_between(&month_start, end_iso)
                .map_err(|e| TrabalhistaError::new(e.to_string()))?
                + 1;
            if remaining_days > 14 {
                avos += 1;
            }
            break;
        }
    }
    Ok(avos.min(12))
}

fn last_anniversary(admissao_iso: &str, reference_iso: &str) -> Result<String, TrabalhistaError> {
    let admissao =
        parts_from_iso(admissao_iso, "data").map_err(|e| TrabalhistaError::new(e.to_string()))?;
    let years = full_years_between(admissao_iso, reference_iso);
    let target_year = admissao.year + years as i32;
    let period = format!("{target_year:04}-{:02}", admissao.month);
    let dim = days_in_month(&period).map_err(|e| TrabalhistaError::new(e.to_string()))?;
    Ok(iso_from_parts(
        target_year,
        admissao.month,
        admissao.day.min(dim),
    ))
}

/// Desconto informado pelo operador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescontoInput {
    /// Descrição.
    #[serde(default)]
    pub descricao: String,
    /// Valor.
    pub valor: String,
}

/// Tributação da rescisão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TributacaoInput {
    /// Ano da vigência.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ano: Option<i64>,
    /// Dependentes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependentes: Option<i64>,
    /// Pensão alimentícia.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pensao: Option<String>,
    /// Outras deduções.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outras_deducoes: Option<String>,
}

/// Entrada da rescisão trabalhista.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrabalhistaInput {
    /// Salário.
    pub salario: String,
    /// Data de admissão.
    pub admissao: String,
    /// Data de desligamento.
    pub desligamento: String,
    /// Tipo de desligamento.
    pub tipo_desligamento: String,
    /// Dias trabalhados no mês (máx. 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dias_trabalhados: Option<i64>,
    /// Tipo de aviso.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aviso: Option<String>,
    /// Períodos de férias vencidas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ferias_vencidas: Option<i64>,
    /// Saldo do FGTS informado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saldo_fgts: Option<String>,
    /// Descontos informados.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descontos: Option<Vec<DescontoInput>>,
    /// Tributação automática.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tributacao: Option<TributacaoInput>,
}

#[derive(Debug, Clone)]
struct Validated {
    salario: Decimal,
    dias: i64,
    ferias_vencidas: i64,
    aviso: String,
    saldo_fgts: Option<Decimal>,
    descontos: Vec<DescontoInput>,
    multa: Decimal,
    tributacao: Option<(i64, i64, String, String)>,
}

fn validate(input: &TrabalhistaInput) -> Result<Validated, TrabalhistaError> {
    let salario = parse_non_negative(&input.salario, "Salário")?;
    if !salario.is_positive() {
        return Err(TrabalhistaError::new("Salário deve ser maior que zero."));
    }
    ensure_date(&input.admissao, "Data de admissão")?;
    ensure_date(&input.desligamento, "Data de desligamento")?;
    if input.desligamento < input.admissao {
        return Err(TrabalhistaError::new(
            "Desligamento não pode ser anterior à admissão.",
        ));
    }
    if !TIPOS_DESLIGAMENTO.contains(&input.tipo_desligamento.as_str()) {
        return Err(TrabalhistaError::new(format!(
            "Tipo de desligamento inválido: {}.",
            input.tipo_desligamento
        )));
    }
    let dias = input.dias_trabalhados.unwrap_or(30);
    if !(0..=30).contains(&dias) {
        return Err(TrabalhistaError::new(format!(
            "Dias trabalhados inválidos: {dias}."
        )));
    }
    let ferias_vencidas = input.ferias_vencidas.unwrap_or(0);
    if !(0..=5).contains(&ferias_vencidas) {
        return Err(TrabalhistaError::new(format!(
            "Períodos de férias vencidas inválidos: {ferias_vencidas}."
        )));
    }
    let aviso = input
        .aviso
        .clone()
        .unwrap_or_else(|| aviso_padrao(&input.tipo_desligamento).to_string());
    if !TIPOS_AVISO.contains(&aviso.as_str()) {
        return Err(TrabalhistaError::new(format!(
            "Tipo de aviso inválido: {aviso}."
        )));
    }
    let saldo_fgts = match input.saldo_fgts.as_deref() {
        None | Some("") => None,
        Some(value) => Some(parse_non_negative(value, "Saldo do FGTS")?),
    };
    let multa = parse_dec(multa_por_tipo(&input.tipo_desligamento))
        .map_err(|e| TrabalhistaError::new(e.to_string()))?;
    if multa.is_positive() && saldo_fgts.is_none() {
        return Err(TrabalhistaError::new(
            "Informe o saldo do FGTS para calcular a multa.",
        ));
    }
    let descontos = input.descontos.clone().unwrap_or_default();
    for (index, desconto) in descontos.iter().enumerate() {
        if desconto.descricao.is_empty() {
            return Err(TrabalhistaError::new(format!(
                "Desconto {} exige descrição.",
                index + 1
            )));
        }
        parse_non_negative(&desconto.valor, &format!("Valor do desconto {}", index + 1))?;
    }
    let tributacao = match &input.tributacao {
        None => None,
        Some(trib) => {
            let ano = trib.ano.unwrap_or(2026);
            vigencia_fiscal(ano).map_err(|error| TrabalhistaError::new(error.to_string()))?;
            let dependentes = trib.dependentes.unwrap_or(0);
            if !(0..=20).contains(&dependentes) {
                return Err(TrabalhistaError::new(format!(
                    "Dependentes inválidos para a tributação: {dependentes}."
                )));
            }
            let pensao = match trib.pensao.as_deref() {
                None | Some("") => "0".to_string(),
                Some(value) => value.to_string(),
            };
            let outras = match trib.outras_deducoes.as_deref() {
                None | Some("") => "0".to_string(),
                Some(value) => value.to_string(),
            };
            parse_non_negative(&pensao, "Pensão alimentícia")?;
            parse_non_negative(&outras, "Outras deduções")?;
            Some((ano, dependentes, pensao, outras))
        }
    };
    Ok(Validated {
        salario,
        dias,
        ferias_vencidas,
        aviso,
        saldo_fgts,
        descontos,
        multa,
        tributacao,
    })
}

/// Verba rescisória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerbaTrabalhista {
    /// Identificador da verba (null em descontos).
    pub id: Option<String>,
    /// Descrição.
    pub descricao: String,
    /// Fundamento.
    pub fundamento: String,
    /// Natureza (`provento` ou `desconto`).
    pub natureza: String,
    /// Valor (2 casas).
    pub valor: String,
}

/// Entrada de memória trabalhista.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MemoriaTrabalhista {
    /// Tipo da entrada.
    #[serde(rename = "tipo")]
    pub tipo: String,
    /// Identificador.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Descrição.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descricao: Option<String>,
    /// Fundamento.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fundamento: Option<String>,
    /// Valor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valor: Option<String>,
    /// Natureza.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub natureza: Option<String>,
}

/// Avos considerados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvosTrabalhista {
    /// Avos do 13º.
    pub decimo: i64,
    /// Avos de férias.
    pub ferias: i64,
}

/// Parâmetros registrados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParametrosTrabalhista {
    /// Anos completos.
    pub anos_completos: i64,
    /// Dias-base do aviso.
    pub aviso_dias_base: i64,
    /// Tipo de aviso.
    pub aviso: String,
    /// Dias de aviso considerados.
    pub aviso_dias: i64,
    /// Projeção do aviso.
    pub projecao_ate: Option<String>,
    /// Percentual de multa do FGTS.
    pub multa_percentual: String,
    /// Avos.
    pub avos: AvosTrabalhista,
    /// Restrição de justa causa.
    pub restricao_justa_causa: Option<String>,
}

/// Resumo trabalhista.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumoTrabalhista {
    /// Proventos.
    pub proventos: String,
    /// Descontos.
    pub descontos: String,
    /// Líquido.
    pub liquido: String,
    /// Saldo.
    pub saldo: String,
    /// 13º.
    pub decimo: String,
    /// Férias proporcionais.
    pub ferias_proporcionais: String,
    /// Férias vencidas.
    pub ferias_vencidas: String,
    /// Aviso.
    pub aviso: String,
    /// Multa FGTS.
    pub multa_fgts: String,
}

/// Valores de INSS/IRRF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParTributacao {
    /// Saldo.
    pub saldo: String,
    /// 13º.
    pub decimo: String,
}

/// Resumo da tributação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TributacaoResumo {
    /// Ano.
    pub ano: i64,
    /// Dependentes.
    pub dependentes: i64,
    /// Método do saldo.
    pub metodo_saldo: String,
    /// INSS.
    pub inss: ParTributacao,
    /// IRRF.
    pub irrf: ParTributacao,
    /// Redutor.
    pub redutor: ParTributacao,
    /// Fontes.
    pub fontes: Vec<String>,
}

/// Resultado trabalhista.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrabalhistaResult {
    /// Admissão.
    pub admissao: String,
    /// Desligamento.
    pub desligamento: String,
    /// Tipo de desligamento.
    pub tipo_desligamento: String,
    /// Parâmetros.
    pub parametros: ParametrosTrabalhista,
    /// Verbas.
    pub verbas: Vec<VerbaTrabalhista>,
    /// Resumo.
    pub resumo: ResumoTrabalhista,
    /// Tributação (null quando não calculada).
    pub tributacao: Option<TributacaoResumo>,
    /// Memória.
    pub memoria: Vec<MemoriaTrabalhista>,
    /// Avisos.
    pub avisos: Vec<String>,
}

/// Descrição resumida da entrada trabalhista.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrabalhistaDescricao {
    /// Tipo de desligamento.
    pub tipo_desligamento: String,
    /// Aviso.
    pub aviso: String,
    /// Percentual de multa.
    pub multa_percentual: String,
    /// Tributação resumida.
    pub tributacao: Option<TributacaoDescricao>,
}

/// Resumo da tributação na descrição.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TributacaoDescricao {
    /// Ano.
    pub ano: i64,
    /// Dependentes.
    pub dependentes: i64,
}

struct DescontoResumo {
    descricao: String,
    fundamento: String,
    valor: Decimal,
}

/// Calcula a rescisão trabalhista.
pub fn build_trabalhista_calculation(
    input: &TrabalhistaInput,
) -> Result<TrabalhistaResult, TrabalhistaError> {
    let validated = validate(input)?;
    let tipo = input.tipo_desligamento.as_str();
    let justa_causa = tipo == "justa_causa";
    let anos_completos = full_years_between(&input.admissao, &input.desligamento);
    let aviso_dias_base = min(
        &Decimal::from_i64(30 + 3 * anos_completos),
        &Decimal::from_i64(90),
    )
    .to_f64() as i64;
    let aviso_dias = if validated.aviso == "nao_aplicavel" || validated.aviso == "descontado" {
        0
    } else {
        aviso_dias_base
    };
    let projecao_dias = if validated.aviso == "indenizado" {
        if tipo == "acordo_484a" {
            aviso_dias / 2
        } else {
            aviso_dias
        }
    } else {
        0
    };
    let projecao_ate = if projecao_dias > 0 {
        Some(
            add_days(&input.desligamento, projecao_dias)
                .map_err(|e| TrabalhistaError::new(e.to_string()))?,
        )
    } else {
        None
    };
    let referencia_projecao = projecao_ate
        .clone()
        .unwrap_or_else(|| input.desligamento.clone());

    let mut verbas: Vec<VerbaTrabalhista> = Vec::new();
    let mut memoria: Vec<MemoriaTrabalhista> = Vec::new();
    let one = Decimal::one();
    let thirty = Decimal::from_i64(30);
    let twelve = Decimal::from_i64(12);
    let three = Decimal::from_i64(3);
    let four = Decimal::from_i64(4);
    let two = Decimal::from_i64(2);

    fn add_verba(
        verbas: &mut Vec<VerbaTrabalhista>,
        memoria: &mut Vec<MemoriaTrabalhista>,
        id: &str,
        descricao: String,
        fundamento: &str,
        valor_dec: &Decimal,
        natureza: &str,
    ) -> Result<Decimal, TrabalhistaError> {
        let cents = round_cents(valor_dec)?;
        let money = fixed(&cents, 2)?;
        verbas.push(VerbaTrabalhista {
            id: Some(id.to_string()),
            descricao: descricao.clone(),
            fundamento: fundamento.to_string(),
            natureza: natureza.to_string(),
            valor: money.clone(),
        });
        memoria.push(MemoriaTrabalhista {
            tipo: "verba".to_string(),
            id: Some(id.to_string()),
            descricao: Some(descricao),
            fundamento: Some(fundamento.to_string()),
            valor: Some(money),
            natureza: Some(natureza.to_string()),
        });
        Ok(cents)
    }

    let saldo_valor = div(
        &mul(&validated.salario, &Decimal::from_i64(validated.dias)),
        &thirty,
    )?;
    let saldo_cents = add_verba(
        &mut verbas,
        &mut memoria,
        "saldo",
        format!("Saldo de salário ({} dias)", validated.dias),
        "CLT, art. 462",
        &saldo_valor,
        "provento",
    )?;

    let mut decimo_cents = Decimal::zero();
    let mut ferias_prop_cents = Decimal::zero();
    let mut ferias_vencidas_cents = Decimal::zero();

    if validated.ferias_vencidas > 0 {
        let valor = div(
            &mul(
                &mul(
                    &validated.salario,
                    &Decimal::from_i64(validated.ferias_vencidas),
                ),
                &four,
            ),
            &three,
        )?;
        ferias_vencidas_cents = add_verba(
            &mut verbas,
            &mut memoria,
            "ferias-vencidas",
            format!(
                "Férias vencidas ({} período{}) + 1/3",
                validated.ferias_vencidas,
                if validated.ferias_vencidas == 1 {
                    ""
                } else {
                    "s"
                }
            ),
            "CLT, arts. 130 e 142",
            &valor,
            "provento",
        )?;
    }

    let ano_ref = parts_from_iso(&referencia_projecao, "data")
        .map_err(|e| TrabalhistaError::new(e.to_string()))?
        .year;
    let inicio_ano13 = format!("{ano_ref:04}-01-01");
    let inicio13 = if input.admissao > inicio_ano13 {
        input.admissao.clone()
    } else {
        inicio_ano13
    };
    let avos13 = if justa_causa {
        0
    } else {
        avos_between(&inicio13, &referencia_projecao)?.min(12)
    };
    let aquisitivo_inicio = last_anniversary(&input.admissao, &referencia_projecao)?;
    let avos_ferias = if justa_causa {
        0
    } else {
        avos_ferias_between(&aquisitivo_inicio, &referencia_projecao)?.min(12)
    };

    if !justa_causa {
        let decimo_valor = div(
            &mul(&validated.salario, &Decimal::from_i64(avos13)),
            &twelve,
        )?;
        decimo_cents = add_verba(
            &mut verbas,
            &mut memoria,
            "decimo",
            format!("13º proporcional ({avos13}/12 avos)"),
            "Lei 4.090/1962, art. 1º, § 2º",
            &decimo_valor,
            "provento",
        )?;
        let ferias_bruto = div(
            &mul(&validated.salario, &Decimal::from_i64(avos_ferias)),
            &twelve,
        )?;
        let ferias_terco = div(&mul(&ferias_bruto, &four), &three)?;
        ferias_prop_cents = add_verba(
            &mut verbas,
            &mut memoria,
            "ferias-proporcionais",
            format!("Férias proporcionais ({avos_ferias}/12 avos) + 1/3"),
            "CLT, art. 146, parágrafo único; Súmula 261 do TST; CF/88, art. 7º, XVII",
            &ferias_terco,
            "provento",
        )?;
    }

    let mut aviso_cents = Decimal::zero();
    if validated.aviso == "indenizado" {
        let bruto = div(
            &mul(&validated.salario, &Decimal::from_i64(aviso_dias)),
            &thirty,
        )?;
        let valor = if tipo == "acordo_484a" {
            div(&bruto, &two)?
        } else {
            bruto
        };
        let descricao = format!(
            "Aviso prévio indenizado ({aviso_dias} dias{})",
            if tipo == "acordo_484a" {
                ", metade no acordo"
            } else {
                ""
            }
        );
        aviso_cents = add_verba(
            &mut verbas,
            &mut memoria,
            "aviso",
            descricao,
            "CLT, art. 487; Lei 12.506/2011; CLT, art. 484-A",
            &valor,
            "provento",
        )?;
    } else if validated.aviso == "trabalhado" {
        memoria.push(MemoriaTrabalhista {
            tipo: "observacao".to_string(),
            id: Some("aviso".to_string()),
            descricao: Some(format!(
                "Aviso prévio trabalhado ({aviso_dias} dias): verba paga no curso do contrato."
            )),
            fundamento: Some("CLT, art. 488".to_string()),
            valor: None,
            natureza: None,
        });
    }

    let mut multa_cents = Decimal::zero();
    if validated.multa.is_positive() {
        if let Some(saldo_fgts) = &validated.saldo_fgts {
            let valor = percent_of(saldo_fgts, &validated.multa);
            multa_cents = add_verba(
                &mut verbas,
                &mut memoria,
                "multa-fgts",
                format!(
                    "Multa do FGTS ({}% sobre saldo informado)",
                    fixed(&validated.multa, 0)?
                ),
                if tipo == "acordo_484a" {
                    "CLT, art. 484-A"
                } else {
                    "Lei 8.036/1990, art. 18"
                },
                &valor,
                "provento",
            )?;
        }
    }

    let mut descontos: Vec<DescontoResumo> = Vec::new();
    if validated.aviso == "descontado" {
        let valor = div(&mul(&validated.salario, &thirty), &thirty)?;
        descontos.push(DescontoResumo {
            descricao: "Desconto do aviso prévio não concedido (30 dias)".to_string(),
            fundamento: "CLT, art. 487, § 2º".to_string(),
            valor: round_cents(&valor)?,
        });
    }

    let mut tributacao_resumo: Option<TributacaoResumo> = None;
    if let Some((ano, dependentes, pensao, outras)) = &validated.tributacao {
        let saldo_valor = saldo_cents.clone();
        let saldo_str = fixed(&saldo_valor, 2)?;
        let inss_saldo = calcular_inss(&saldo_str, *ano)?;
        let mut entrada_irrf = EntradaIrrf::new(&saldo_str, &inss_saldo.total);
        entrada_irrf.dependentes = *dependentes;
        entrada_irrf.pensao = pensao;
        entrada_irrf.outras_deducoes = outras;
        entrada_irrf.ano = *ano;
        let irrf_saldo = calcular_irrf(&entrada_irrf)?;
        descontos.push(DescontoResumo {
            descricao: format!("INSS sobre o saldo de salário ({ano})"),
            fundamento: format!(
                "Lei 8.212/1991, art. 28; vigência {ano} conferida na Portaria Interministerial MPS/MF"
            ),
            valor: round_cents(&parse_dec(&inss_saldo.total)?)?,
        });
        descontos.push(DescontoResumo {
            descricao: format!(
                "IRRF sobre o saldo de salário ({ano}, método {})",
                irrf_saldo.metodo
            ),
            fundamento: "Lei 9.250/1995; Lei 15.191/2025 (tabela); Lei 15.270/2025 (redutor)"
                .to_string(),
            valor: round_cents(&parse_dec(&irrf_saldo.irrf)?)?,
        });
        let mut inss_decimo_str = "0.00".to_string();
        let mut irrf_decimo_str = "0.00".to_string();
        let mut redutor_decimo_str = "0.00".to_string();
        if decimo_cents.is_positive() {
            let decimo_str = fixed(&decimo_cents, 2)?;
            let inss_decimo = calcular_inss(&decimo_str, *ano)?;
            let irrf_decimo = calcular_irrf_exclusivo(&EntradaIrrfExclusivo {
                rendimento: &decimo_str,
                inss: &inss_decimo.total,
                dependentes: *dependentes,
                ano: *ano,
            })?;
            descontos.push(DescontoResumo {
                descricao: format!("INSS sobre o 13º proporcional ({ano}, em separado)"),
                fundamento: "Lei 8.620/1993, art. 7º; Lei 8.212/1991, art. 28 (13º não soma à competência mensal)".to_string(),
                valor: round_cents(&parse_dec(&inss_decimo.total)?)?,
            });
            descontos.push(DescontoResumo {
                descricao: format!("IRRF exclusivo sobre o 13º ({ano})"),
                fundamento:
                    "Decreto 9.580/2018, art. 700; Lei 15.270/2025, art. 2º, § 3º (redutor no 13º)"
                        .to_string(),
                valor: round_cents(&parse_dec(&irrf_decimo.irrf)?)?,
            });
            inss_decimo_str = inss_decimo.total;
            irrf_decimo_str = irrf_decimo.irrf;
            redutor_decimo_str = irrf_decimo.redutor;
        }
        let vigencia = vigencia_fiscal(*ano)?;
        tributacao_resumo = Some(TributacaoResumo {
            ano: *ano,
            dependentes: *dependentes,
            metodo_saldo: irrf_saldo.metodo,
            inss: ParTributacao {
                saldo: inss_saldo.total,
                decimo: inss_decimo_str,
            },
            irrf: ParTributacao {
                saldo: irrf_saldo.irrf,
                decimo: irrf_decimo_str,
            },
            redutor: ParTributacao {
                saldo: irrf_saldo.redutor,
                decimo: redutor_decimo_str,
            },
            fontes: vigencia.fontes,
        });
    }

    for desconto in &validated.descontos {
        let valor = parse_non_negative(&desconto.valor, "Valor do desconto")?;
        descontos.push(DescontoResumo {
            descricao: desconto.descricao.clone(),
            fundamento: "Desconto informado pelo operador".to_string(),
            valor: round_cents(&valor)?,
        });
    }
    for desconto in &descontos {
        let money = fixed(&desconto.valor, 2)?;
        verbas.push(VerbaTrabalhista {
            id: None,
            descricao: desconto.descricao.clone(),
            fundamento: desconto.fundamento.clone(),
            natureza: "desconto".to_string(),
            valor: money.clone(),
        });
        memoria.push(MemoriaTrabalhista {
            tipo: "verba".to_string(),
            id: None,
            descricao: Some(desconto.descricao.clone()),
            fundamento: Some(desconto.fundamento.clone()),
            valor: Some(money),
            natureza: Some("desconto".to_string()),
        });
    }

    let mut total_proventos = Decimal::zero();
    let mut total_descontos = Decimal::zero();
    for verba in &verbas {
        let value = parse_dec(&verba.valor)?;
        if verba.natureza == "provento" {
            total_proventos = add(&total_proventos, &value);
        } else {
            total_descontos = add(&total_descontos, &value);
        }
    }
    let liquido = sub(&total_proventos, &total_descontos);
    let _ = one;

    let parametros = ParametrosTrabalhista {
        anos_completos,
        aviso_dias_base,
        aviso: validated.aviso.clone(),
        aviso_dias: if validated.aviso == "descontado" {
            30
        } else {
            aviso_dias
        },
        projecao_ate,
        multa_percentual: fixed(&validated.multa, 0)?,
        avos: AvosTrabalhista {
            decimo: avos13,
            ferias: avos_ferias,
        },
        restricao_justa_causa: if justa_causa {
            Some(
                "Justa causa: sem aviso, sem 13º e férias proporcionais e sem multa (Súmula 171 do TST)."
                    .to_string(),
            )
        } else {
            None
        },
    };
    let resumo = ResumoTrabalhista {
        proventos: fixed(&total_proventos, 2)?,
        descontos: fixed(&total_descontos, 2)?,
        liquido: fixed(&liquido, 2)?,
        saldo: fixed(&saldo_cents, 2)?,
        decimo: fixed(&decimo_cents, 2)?,
        ferias_proporcionais: fixed(&ferias_prop_cents, 2)?,
        ferias_vencidas: fixed(&ferias_vencidas_cents, 2)?,
        aviso: fixed(&aviso_cents, 2)?,
        multa_fgts: fixed(&multa_cents, 2)?,
    };
    let mut avisos = if let Some(trib) = &tributacao_resumo {
        vec![
            format!(
                "Tributação automática aplicada com a vigência fiscal {}; confira as fontes antes de usar.",
                trib.ano
            ),
            "Férias indenizadas e aviso prévio indenizado ficam isentos por padrão; confira o tratamento do caso concreto.".to_string(),
        ]
    } else {
        vec![
            "INSS e IRRF não são calculados nesta execução: informe os descontos manualmente com base nas tabelas vigentes.".to_string(),
        ]
    };
    avisos.push(
        "O saldo do FGTS é informado pelo operador; o motor não estima depósitos mensais."
            .to_string(),
    );
    avisos.push(
        "Correção e juros trabalhistas seguem o título; use o módulo cível com a linha do tempo escolhida."
            .to_string(),
    );

    Ok(TrabalhistaResult {
        admissao: input.admissao.clone(),
        desligamento: input.desligamento.clone(),
        tipo_desligamento: input.tipo_desligamento.clone(),
        parametros,
        verbas,
        resumo,
        tributacao: tributacao_resumo,
        memoria,
        avisos,
    })
}

/// Valida e descreve a entrada trabalhista.
pub fn describe_trabalhista_input(
    input: &TrabalhistaInput,
) -> Result<TrabalhistaDescricao, TrabalhistaError> {
    let validated = validate(input)?;
    Ok(TrabalhistaDescricao {
        tipo_desligamento: input.tipo_desligamento.clone(),
        aviso: validated.aviso,
        multa_percentual: multa_por_tipo(&input.tipo_desligamento).to_string(),
        tributacao: input.tributacao.as_ref().map(|trib| TributacaoDescricao {
            ano: trib.ano.unwrap_or(2026),
            dependentes: trib.dependentes.unwrap_or(0),
        }),
    })
}

// Usa max para manter proximidade com o contrato de arredondamento.
#[allow(dead_code)]
fn _keep_max(a: &Decimal, b: &Decimal) -> Decimal {
    max(a, b)
}
