//! Snapshot de índices e limites do perfil LC 142: validação, procedência,
//! taxa de correção por corte histórico e fator composto.
//! Espelha `lib/calc/lc142-snapshot.mjs`.

use crate::calendar::{is_valid_competence_lc142, next_competence_lc142, parse_iso_date_lc142};
use crate::decimal::{
    add, cmp, div, mul, parse_dec, round_to, to_fixed_string, Decimal, RoundingMode,
};
use crate::lc142::Lc142Error;
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Prefixo HTTPS obrigatório da origem do snapshot.
pub const LC142_SNAPSHOT_URL_PREFIX: &str =
    "https://fabrica-de-calculos.app.trf3.jus.br/indices/api/v1/";
/// Limites do cenário.
pub const MAX_VINCULOS: usize = 2000;
/// Máximo de salários.
pub const MAX_SALARIOS: usize = 2400;
/// Máximo de competências do PBC.
pub const MAX_COMPETENCIAS_PBC: usize = 1200;
/// Máximo de competências do snapshot.
pub const MAX_SNAPSHOT_COMPETENCIAS: usize = 3000;
/// Tamanho máximo da URL.
pub const MAX_URL_SNAPSHOT: usize = 500;
/// Tamanho máximo de fundamento.
pub const MAX_FUNDAMENTO: usize = 2000;
/// Tamanho máximo de decimal público.
pub const MAX_DECIMAL_PUBLICO: usize = 80;
/// Tamanho máximo de decimal de hipótese.
pub const MAX_DECIMAL_HIPOTESE: usize = 40;

fn sha_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{64}$").expect("regex SHA-256"))
}

fn rfc3339_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$",
        )
        .expect("regex RFC3339")
    })
}

fn is_valid_rfc3339(value: &str) -> bool {
    let Some(cap) = rfc3339_re().captures(value) else {
        return false;
    };
    let month = cap
        .get(2)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(0);
    let day = cap
        .get(3)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(0);
    let hour = cap
        .get(4)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(99);
    let minute = cap
        .get(5)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(99);
    let second = cap
        .get(6)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(99);
    (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60
}

fn text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

fn forma_oficial_decimal(scaled: &Decimal) -> String {
    let fixed =
        to_fixed_string(scaled, 18, RoundingMode::HalfUp).unwrap_or_else(|_| "0".to_string());
    let trimmed = fixed.trim_end_matches('0');
    let sem_ponto = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if sem_ponto == "-0" {
        "0".to_string()
    } else {
        sem_ponto.to_string()
    }
}

/// Normaliza decimal público (aceita notação científica do provedor) para forma oficial.
pub fn decimal_snapshot_oficial(raw: &Value) -> Result<String, Lc142Error> {
    let Value::String(raw) = raw else {
        return Err(Lc142Error::new("Decimal público inválido."));
    };
    if raw.chars().count() > MAX_DECIMAL_PUBLICO {
        return Err(Lc142Error::new("Decimal público fora do limite."));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Lc142Error::new("Decimal público inválido."));
    }
    if !trimmed.contains('e') && !trimmed.contains('E') {
        let parsed =
            parse_dec(trimmed).map_err(|_| Lc142Error::new("Decimal público inválido."))?;
        return Ok(forma_oficial_decimal(&parsed));
    }
    let exponent_pos = trimmed.find(['e', 'E']).unwrap_or(0);
    let mantissa = &trimmed[..exponent_pos];
    let exponent_text = &trimmed[exponent_pos + 1..];
    let exponent = exponent_text
        .parse::<i64>()
        .map_err(|_| Lc142Error::new("Decimal público inválido."))?;
    if exponent.abs() > 400 {
        return Err(Lc142Error::new("Decimal público inválido."));
    }
    let (sign, unsigned) = match mantissa.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", mantissa.strip_prefix('+').unwrap_or(mantissa)),
    };
    let (whole, fraction) = match unsigned.split_once('.') {
        Some((w, f)) => (w, f),
        None => (unsigned, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Lc142Error::new("Decimal público inválido."));
    }
    if !fraction.is_empty() && !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Lc142Error::new("Decimal público inválido."));
    }
    let digits = format!("{whole}{fraction}");
    let point_position = whole.len() as i64 + exponent;
    let (integer_part, fraction_part) = if point_position <= 0 {
        (
            "0".to_string(),
            format!("{}{}", "0".repeat((-point_position) as usize), digits),
        )
    } else if point_position >= digits.len() as i64 {
        (
            format!(
                "{}{}",
                digits,
                "0".repeat((point_position - digits.len() as i64) as usize)
            ),
            String::new(),
        )
    } else {
        let pos = point_position as usize;
        (digits[..pos].to_string(), digits[pos..].to_string())
    };
    let combined = if fraction_part.is_empty() {
        format!("{sign}{integer_part}")
    } else {
        format!("{sign}{integer_part}.{fraction_part}")
    };
    let parsed = parse_dec(&combined).map_err(|_| Lc142Error::new("Decimal público inválido."))?;
    Ok(forma_oficial_decimal(&parsed))
}

/// Formata decimal público normalizado.
pub fn normalizar_decimal_snapshot(raw: &Value) -> Result<String, Lc142Error> {
    decimal_snapshot_oficial(raw)
}

/// Lê decimal do snapshot ou hipótese (sem vírgula e sem notação científica).
pub fn parse_hipotese_decimal(raw: Option<&Value>) -> Result<Decimal, Lc142Error> {
    let Some(Value::String(text)) = raw else {
        return Err(Lc142Error::new(
            "Valor decimal inválido no snapshot ou na hipótese.",
        ));
    };
    if text.chars().count() > MAX_DECIMAL_HIPOTESE
        || text.contains('e')
        || text.contains('E')
        || text.contains(',')
    {
        return Err(Lc142Error::new(
            "Valor decimal inválido no snapshot ou na hipótese.",
        ));
    }
    parse_dec(text).map_err(|_| Lc142Error::new("Valor decimal inválido no snapshot."))
}

/// Valida a estrutura e a proveniência do snapshot.
pub fn validate_snapshot(snapshot: &Value) -> Result<(), Lc142Error> {
    if !snapshot.is_object() {
        return Err(Lc142Error::new(
            "Proveniência do snapshot ausente ou inválida.",
        ));
    }
    let through = text(snapshot.get("through"));
    if !is_valid_competence_lc142(&through) {
        return Err(Lc142Error::new("Competência AAAA-MM inválida."));
    }
    let rates = snapshot
        .get("rates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let limits = snapshot
        .get("limits")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if rates.is_empty()
        || rates.len() > MAX_SNAPSHOT_COMPETENCIAS
        || limits.is_empty()
        || limits.len() > MAX_SNAPSHOT_COMPETENCIAS
    {
        return Err(Lc142Error::new(
            "Snapshot vazio ou fora do limite de competências.",
        ));
    }
    let url = text(snapshot.get("source_url"));
    let sha = text(snapshot.get("response_sha256"));
    let retrieved_at = text(snapshot.get("retrieved_at"));
    if !url.starts_with(LC142_SNAPSHOT_URL_PREFIX)
        || url.chars().count() > MAX_URL_SNAPSHOT
        || sha.len() != 64
        || !sha_re().is_match(&sha)
        || !is_valid_rfc3339(&retrieved_at)
    {
        return Err(Lc142Error::new(
            "Proveniência do snapshot ausente ou inválida.",
        ));
    }
    let mut vistos_codigos = std::collections::BTreeSet::new();
    for rate in rates {
        let month = text(rate.get("month"));
        if !is_valid_competence_lc142(&month) {
            return Err(Lc142Error::new("Competência AAAA-MM inválida."));
        }
        if month > through || !vistos_codigos.insert(month) {
            return Err(Lc142Error::new(
                "Taxa duplicada ou posterior ao corte do snapshot.",
            ));
        }
        for campo in ["inpc", "igpdi", "ipcr", "inpc_inss"] {
            let Some(raw) = rate.get(campo) else {
                continue;
            };
            if raw.is_null() {
                continue;
            }
            let valor = parse_hipotese_decimal(Some(raw))?;
            let menos_um = parse_dec("-1").map_err(|e| Lc142Error::new(e.to_string()))?;
            let onze = Decimal::from_i64(11);
            if valor.lte(&menos_um) || valor.gt(&onze) {
                return Err(Lc142Error::new("Taxa fora dos limites do snapshot."));
            }
        }
    }
    let mut vistos_limites = std::collections::BTreeSet::new();
    for limit in limits {
        let month = text(limit.get("month"));
        if !is_valid_competence_lc142(&month) {
            return Err(Lc142Error::new("Competência AAAA-MM inválida."));
        }
        let minimo = parse_hipotese_decimal(limit.get("minimum"))?;
        let teto = parse_hipotese_decimal(limit.get("ceiling"))?;
        let fonte_minimo = text(limit.get("minimum_source"));
        let fonte_teto = text(limit.get("ceiling_source"));
        let zero = Decimal::zero();
        let month_ok = month <= through
            && vistos_limites.insert(month)
            && minimo.gt(&zero)
            && teto.gte(&minimo)
            && fonte_minimo.chars().count() <= MAX_FUNDAMENTO
            && fonte_teto.chars().count() <= MAX_FUNDAMENTO;
        if !month_ok {
            return Err(Lc142Error::new(
                "Limites mensais inconsistentes ou fundamento fora do limite.",
            ));
        }
    }
    Ok(())
}

/// Índices do snapshot por competência.
pub struct SnapshotIndex {
    /// Taxas por competência.
    pub rates: BTreeMap<String, Value>,
    /// Limites por competência.
    pub limits: BTreeMap<String, Value>,
}

/// Indexa taxas e limites por competência.
pub fn index_snapshot(snapshot: &Value) -> SnapshotIndex {
    let mut rates = BTreeMap::new();
    for rate in snapshot
        .get("rates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        rates.insert(text(rate.get("month")), rate.clone());
    }
    let mut limits = BTreeMap::new();
    for limit in snapshot
        .get("limits")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        limits.insert(text(limit.get("month")), limit.clone());
    }
    SnapshotIndex { rates, limits }
}

fn policy_flag(policy: &Value, snake: &str, camel: &str) -> bool {
    policy
        .get(snake)
        .and_then(Value::as_bool)
        .unwrap_or_else(|| policy.get(camel).and_then(Value::as_bool).unwrap_or(false))
}

/// Resolve a taxa de correção de uma competência segundo os cortes do perfil.
pub fn taxa_de_correcao(
    rate: Option<&Value>,
    competence: &str,
    policy: &Value,
) -> Result<Decimal, Lc142Error> {
    let Some(rate) = rate else {
        return Err(Lc142Error::new(
            "Snapshot não cobre todas as taxas da correção.",
        ));
    };
    let apply_inss_overrides = policy_flag(policy, "apply_inss_overrides", "applyInssOverrides");
    let historical = policy
        .get("historical_negative_policy")
        .or_else(|| policy.get("historicalNegativePolicy"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let raw: Option<&Value>;
    if competence <= "1995-06" {
        let candidate = rate.get("ipcr");
        if candidate.is_none_or(Value::is_null) {
            return Err(Lc142Error::new("IPC-r histórico ausente."));
        }
        raw = candidate;
    } else if competence < "1996-04" {
        raw = rate.get("inpc");
    } else if competence <= "2004-01" {
        let candidate = rate.get("igpdi");
        if candidate.is_none_or(Value::is_null) {
            return Err(Lc142Error::new("IGP-DI histórico ausente."));
        }
        raw = candidate;
    } else if apply_inss_overrides {
        let candidate = rate.get("inpc_inss");
        if candidate.is_none_or(Value::is_null) {
            raw = rate.get("inpc");
        } else {
            raw = candidate;
        }
    } else {
        raw = rate.get("inpc");
    }
    let parsed = parse_hipotese_decimal(raw)?;
    let zero = Decimal::zero();
    if historical == "floor_before_1999_12" && competence < "1999-12" && parsed.lt(&zero) {
        return Ok(zero);
    }
    Ok(parsed)
}

/// Fator composto da competência até o mês de referência (exclusivo).
pub fn fator_de_correcao(
    competence: &str,
    reference_month: &str,
    rates: &BTreeMap<String, Value>,
    policy: &Value,
) -> Result<Decimal, Lc142Error> {
    let mut fator = Decimal::one();
    let mut cursor = competence.to_string();
    let one = Decimal::one();
    while cursor.as_str() < reference_month {
        let rate = rates.get(&cursor);
        let taxa = taxa_de_correcao(rate, &cursor, policy)?;
        fator = mul(&fator, &add(&one, &taxa));
        cursor = next_competence_lc142(&cursor).map_err(|e| Lc142Error::new(e.0))?;
    }
    Ok(fator)
}

/// Trunca fator em 6 casas para exibição (sem arredondar).
pub fn fator_truncado_6(fator: &Decimal) -> String {
    let step = crate::decimal::pow10(12);
    let truncado = (fator.raw() / &step) * &step;
    to_fixed_string(&Decimal::from_raw(truncado), 6, RoundingMode::HalfUp)
        .unwrap_or_else(|_| "0.000000".to_string())
}

/// Formata valor monetário com 2 casas (half-up).
pub fn money_2(scaled: &Decimal) -> String {
    to_fixed_string(scaled, 2, RoundingMode::HalfUp).unwrap_or_else(|_| "0.00".to_string())
}

/// Alias de normalização compatível com o nome da fonte.
pub fn is_zero(value: &Decimal) -> bool {
    value.is_zero()
}

#[allow(dead_code)]
fn _keep_helpers(a: &Decimal, b: &Decimal) -> Result<Decimal, Lc142Error> {
    let _ = (
        cmp(a, b),
        div(a, b),
        mul(a, b),
        round_to(a, 2, RoundingMode::HalfUp),
    );
    let _ = parse_iso_date_lc142("2020-01-01");
    Ok(a.clone())
}
