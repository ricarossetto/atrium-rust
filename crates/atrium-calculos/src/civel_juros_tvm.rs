//! Equivalência de taxas em sete bases temporais e solver TVM (5 variáveis),
//! com capitalização simples ou composta. Espelha `lib/calc/civel-juros-tvm.mjs`.

use crate::decimal::{
    add, div, mul, nth_root, parse_dec, pow_int, round_to, sub, to_fixed_string, Decimal,
    RoundingMode,
};
use serde::{Deserialize, Serialize};

/// Erro determinístico de juros/TVM.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct JurosTvmCivelError(pub String);

impl JurosTvmCivelError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for JurosTvmCivelError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

fn parse(value: &str, label: &str) -> Result<Decimal, JurosTvmCivelError> {
    parse_dec(value).map_err(|_| JurosTvmCivelError::new(format!("{label} inválido: {value}.")))
}

fn fixed(value: &Decimal, decimals: u32) -> Result<String, JurosTvmCivelError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| JurosTvmCivelError::new(e.to_string()))
}

fn one() -> Decimal {
    Decimal::one()
}

fn hundred() -> Decimal {
    Decimal::from_i64(100)
}

struct BasisSpec {
    basis: &'static str,
    label: &'static str,
    per_year: i64,
}

const BASIS_SPECS: [BasisSpec; 7] = [
    BasisSpec {
        basis: "dia_360",
        label: "Taxa Diária (ano comercial 360d)",
        per_year: 360,
    },
    BasisSpec {
        basis: "dia_365",
        label: "Taxa Diária (ano civil 365d)",
        per_year: 365,
    },
    BasisSpec {
        basis: "dia_252",
        label: "Taxa por Dia Útil (252 d.u./ano)",
        per_year: 252,
    },
    BasisSpec {
        basis: "mes",
        label: "Taxa Mensal (30 dias)",
        per_year: 12,
    },
    BasisSpec {
        basis: "trimestre",
        label: "Taxa Trimestral (90 dias)",
        per_year: 4,
    },
    BasisSpec {
        basis: "semestre",
        label: "Taxa Semestral (180 dias)",
        per_year: 2,
    },
    BasisSpec {
        basis: "ano",
        label: "Taxa Anual (12 meses / 360d)",
        per_year: 1,
    },
];

/// Taxa equivalente em uma base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxaEquivalente {
    /// Base.
    pub basis: String,
    /// Rótulo.
    pub label: String,
    /// Taxa percentual (6 casas).
    pub rate_pct: String,
}

/// Resultado da equivalência.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EquivalentRates {
    /// Capitalização.
    pub capitalizacao: String,
    /// Taxa de entrada (6 casas).
    pub input_rate_pct: String,
    /// Base de entrada.
    pub input_basis: String,
    /// Equivalências.
    pub equivalents: Vec<TaxaEquivalente>,
}

/// Converte taxa entre bases temporais.
pub fn convert_equivalent_rates(
    rate_pct: &str,
    basis: &str,
    capitalizacao: &str,
) -> Result<EquivalentRates, JurosTvmCivelError> {
    let rate = parse(rate_pct, "Taxa de juros")?;
    if rate.lte(&Decimal::from_i64(-100)) {
        return Err(JurosTvmCivelError::new(
            "A taxa de juros deve ser superior a -100%.",
        ));
    }
    if rate.gt(&Decimal::from_i64(crate::limits::MAX_RATE_PCT)) {
        return Err(JurosTvmCivelError::new(format!(
            "A taxa de juros excede o limite máximo permitido ({}%).",
            crate::limits::MAX_RATE_PCT
        )));
    }
    let spec = BASIS_SPECS
        .iter()
        .find(|item| item.basis == basis)
        .ok_or_else(|| JurosTvmCivelError::new(format!("Base temporal inválida: {basis}.")))?;
    if capitalizacao == "composto"
        && matches!(basis, "dia_365" | "dia_360")
        && rate.gt(&Decimal::from_i64(crate::limits::MAX_DAILY_RATE_PCT))
    {
        return Err(JurosTvmCivelError::new(format!(
            "Para base diária composta, a taxa de juros deve ser de até {}%.",
            crate::limits::MAX_DAILY_RATE_PCT
        )));
    }
    let r = div(&rate, &hundred())?;
    let annual_fraction = if capitalizacao == "composto" {
        let base = add(&one(), &r);
        let powered = pow_int(&base, spec.per_year)?;
        sub(&powered, &one())
    } else {
        mul(&r, &Decimal::from_i64(spec.per_year))
    };
    let mut equivalents = Vec::new();
    for target in &BASIS_SPECS {
        let frac = if capitalizacao == "composto" {
            if target.per_year == 1 {
                annual_fraction.clone()
            } else {
                let base = add(&one(), &annual_fraction);
                let root = nth_root(&base, target.per_year)?;
                sub(&root, &one())
            }
        } else {
            div(&annual_fraction, &Decimal::from_i64(target.per_year))?
        };
        equivalents.push(TaxaEquivalente {
            basis: target.basis.to_string(),
            label: target.label.to_string(),
            rate_pct: fixed(&mul(&frac, &hundred()), 6)?,
        });
    }
    Ok(EquivalentRates {
        capitalizacao: capitalizacao.to_string(),
        input_rate_pct: fixed(&rate, 6)?,
        input_basis: basis.to_string(),
        equivalents,
    })
}

fn eval_compound_factor(
    one_plus_r: &Decimal,
    nper_dec: &Decimal,
) -> Result<Decimal, JurosTvmCivelError> {
    let n_str = fixed(nper_dec, 8)?;
    let n_float = n_str
        .parse::<f64>()
        .map_err(|_| JurosTvmCivelError::new("Prazo inválido para fator composto."))?;
    if !n_float.is_finite() {
        return Err(JurosTvmCivelError::new(
            "Prazo excede o limite numérico para fator composto.",
        ));
    }
    let is_integer = (n_float.fract()).abs() < 1e-12;
    if is_integer && n_float.abs() <= crate::limits::MAX_POW_EXPONENT as f64 {
        return pow_int(one_plus_r, n_float.round() as i64)
            .map_err(|e| JurosTvmCivelError::new(e.to_string()));
    }
    let one_plus_str = fixed(one_plus_r, 12)?;
    let r_float = one_plus_str
        .parse::<f64>()
        .map_err(|_| JurosTvmCivelError::new("Taxa inválida para fator composto."))?;
    if !r_float.is_finite() {
        return Err(JurosTvmCivelError::new(
            "Taxa excede o limite numérico para fator composto.",
        ));
    }
    let val = r_float.powf(n_float);
    if !val.is_finite() {
        return Err(JurosTvmCivelError::new(
            "Overflow numérico ao calcular fator composto.",
        ));
    }
    let text = format!("{val:.12}");
    parse_dec(&text).map_err(|e| JurosTvmCivelError::new(e.to_string()))
}

/// Entrada do solver TVM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TvmInput {
    /// Incógnita (`pv`, `fv`, `pmt`, `rate`, `nper`).
    #[serde(default)]
    pub solve_for: Option<String>,
    /// Capitalização (`simples` ou `composto`).
    #[serde(default)]
    pub capitalizacao: Option<String>,
    /// Timing (`vencido` ou `antecipado`).
    #[serde(default)]
    pub timing: Option<String>,
    /// Valor presente.
    #[serde(default)]
    pub pv: Option<String>,
    /// Valor futuro.
    #[serde(default)]
    pub fv: Option<String>,
    /// Prestação.
    #[serde(default)]
    pub pmt: Option<String>,
    /// Taxa percentual por período.
    #[serde(default)]
    pub rate_pct: Option<String>,
    /// Número de períodos.
    #[serde(default)]
    pub nper: Option<String>,
}

/// Resultado do solver TVM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TvmResult {
    /// Campo resolvido.
    pub solved_field: String,
    /// Capitalização.
    pub capitalizacao: String,
    /// Timing.
    pub timing: String,
    /// PV (2 casas).
    pub pv: String,
    /// FV (2 casas).
    pub fv: String,
    /// PMT (2 casas).
    pub pmt: String,
    /// Taxa (6 casas).
    pub rate_pct: String,
    /// NPER (4 casas).
    pub nper: String,
    /// Juros totais estimados.
    pub total_juros_estimado: String,
}

/// Resolve uma das cinco variáveis TVM.
pub fn solve_tvm(input: &TvmInput) -> Result<TvmResult, JurosTvmCivelError> {
    let solve_for = input.solve_for.as_deref().unwrap_or("fv").to_lowercase();
    if !["pv", "fv", "pmt", "rate", "nper"].contains(&solve_for.as_str()) {
        return Err(JurosTvmCivelError::new(format!(
            "Incógnita TVM inválida: {solve_for}."
        )));
    }
    let capitalizacao = if input.capitalizacao.as_deref() == Some("simples") {
        "simples"
    } else {
        "composto"
    };
    let timing = if input.timing.as_deref() == Some("antecipado") {
        "antecipado"
    } else {
        "vencido"
    };
    let is_due = timing == "antecipado";
    let mut pv = parse(input.pv.as_deref().unwrap_or("0"), "PV")?;
    let mut fv = parse(input.fv.as_deref().unwrap_or("0"), "FV")?;
    let mut pmt = parse(input.pmt.as_deref().unwrap_or("0"), "PMT")?;
    let mut rate_pct = parse(input.rate_pct.as_deref().unwrap_or("0"), "Taxa")?;
    let mut nper = parse(input.nper.as_deref().unwrap_or("0"), "Prazo")?;
    if solve_for != "nper" && nper.abs().gt(&Decimal::from_i64(crate::limits::MAX_NPER)) {
        return Err(JurosTvmCivelError::new(format!(
            "O prazo excede o limite máximo permitido de {} períodos.",
            crate::limits::MAX_NPER
        )));
    }
    if solve_for != "rate"
        && rate_pct
            .abs()
            .gt(&Decimal::from_i64(crate::limits::MAX_RATE_PCT))
    {
        return Err(JurosTvmCivelError::new(format!(
            "A taxa de juros excede o limite máximo permitido ({}%).",
            crate::limits::MAX_RATE_PCT
        )));
    }
    let r = div(&rate_pct, &hundred())?;

    if capitalizacao == "simples" && pmt.is_zero() && solve_for != "pmt" {
        let factor = add(&one(), &mul(&r, &nper));
        match solve_for.as_str() {
            "fv" => {
                fv = mul(&pv, &factor);
            }
            "pv" => {
                pv = div(&fv, &factor)?;
            }
            "rate" => {
                if pv.is_zero() || nper.is_zero() {
                    return Err(JurosTvmCivelError::new(
                        "PV e Prazo devem ser diferentes de zero.",
                    ));
                }
                let ratio = sub(&div(&fv, &pv)?, &one());
                rate_pct = mul(&div(&ratio, &nper)?, &hundred());
            }
            "nper" => {
                if pv.is_zero() || r.is_zero() {
                    return Err(JurosTvmCivelError::new(
                        "PV e Taxa devem ser diferentes de zero.",
                    ));
                }
                nper = div(&sub(&div(&fv, &pv)?, &one()), &r)?;
            }
            _ => {}
        }
        let pv_round = round_to(&pv, 2, RoundingMode::HalfUp)
            .map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
        let fv_round = round_to(&fv, 2, RoundingMode::HalfUp)
            .map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
        return Ok(TvmResult {
            solved_field: solve_for,
            capitalizacao: "simples".to_string(),
            timing: timing.to_string(),
            pv: fixed(&pv_round, 2)?,
            fv: fixed(&fv_round, 2)?,
            pmt: "0.00".to_string(),
            rate_pct: fixed(&rate_pct, 6)?,
            nper: fixed(&nper, 4)?,
            total_juros_estimado: fixed(&sub(&fv_round, &pv_round), 2)?,
        });
    }

    let due_factor = |rate: &Decimal| -> Decimal {
        if is_due {
            add(&one(), rate)
        } else {
            one()
        }
    };

    match solve_for.as_str() {
        "fv" => {
            let base = add(&one(), &r);
            let pow = eval_compound_factor(&base, &nper)?;
            if pmt.is_zero() {
                fv = mul(&pv, &pow);
            } else if r.is_zero() {
                fv = add(&pv, &mul(&pmt, &nper));
            } else {
                let numerator = mul(&mul(&pmt, &due_factor(&r)), &sub(&pow, &one()));
                let pmt_acc = div(&numerator, &r)?;
                fv = add(&mul(&pv, &pow), &pmt_acc);
            }
        }
        "pv" => {
            let base = add(&one(), &r);
            let pow = eval_compound_factor(&base, &nper)?;
            if pmt.is_zero() {
                pv = div(&fv, &pow)?;
            } else if r.is_zero() {
                pv = add(&mul(&pmt, &nper), &fv);
            } else {
                let inv_pow = div(&one(), &pow)?;
                let numerator = mul(&mul(&pmt, &due_factor(&r)), &sub(&one(), &inv_pow));
                let pmt_pv = div(&numerator, &r)?;
                pv = add(&pmt_pv, &div(&fv, &pow)?);
            }
        }
        "pmt" => {
            if !nper.is_positive() {
                return Err(JurosTvmCivelError::new("O prazo deve ser maior que zero."));
            }
            if r.is_zero() {
                pmt = div(&sub(&pv, &fv), &nper)?;
            } else {
                let base = add(&one(), &r);
                let pow = eval_compound_factor(&base, &nper)?;
                let inv_pow = div(&one(), &pow)?;
                let pv_net = sub(&pv, &div(&fv, &pow)?);
                let numerator = mul(&pv_net, &r);
                let denominator = mul(&due_factor(&r), &sub(&one(), &inv_pow));
                pmt = div(&numerator, &denominator)?;
            }
        }
        "nper" => {
            if pmt.is_zero() {
                if !pv.is_positive() || !fv.is_positive() || !r.is_positive() {
                    return Err(JurosTvmCivelError::new(
                        "PV, FV e Taxa devem ser positivos para calcular o prazo.",
                    ));
                }
                let ratio = fixed(&div(&fv, &pv)?, 12)?.parse::<f64>().map_err(|_| {
                    JurosTvmCivelError::new("Overflow numérico ao calcular o prazo.")
                })?;
                let one_plus = fixed(&add(&one(), &r), 12)?.parse::<f64>().map_err(|_| {
                    JurosTvmCivelError::new("Overflow numérico ao calcular o prazo.")
                })?;
                if !ratio.is_finite() || !one_plus.is_finite() || ratio <= 0.0 || one_plus <= 0.0 {
                    return Err(JurosTvmCivelError::new(
                        "Overflow numérico ao calcular o prazo.",
                    ));
                }
                let solved = ratio.ln() / one_plus.ln();
                if !solved.is_finite() {
                    return Err(JurosTvmCivelError::new(
                        "Overflow numérico ao calcular o prazo.",
                    ));
                }
                let text = format!("{solved:.8}");
                nper = parse_dec(&text).map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
            } else if r.is_zero() {
                nper = div(&sub(&pv, &fv), &pmt)?;
            } else {
                let pmt_adj = mul(&pmt, &due_factor(&r));
                let num = sub(&pmt_adj, &mul(&fv, &r));
                let den = sub(&pmt_adj, &mul(&pv, &r));
                if !num.is_positive() || !den.is_positive() {
                    return Err(JurosTvmCivelError::new(
                        "Prestação insuficiente para amortizar os juros da taxa informada.",
                    ));
                }
                let ratio = fixed(&div(&num, &den)?, 12)?.parse::<f64>().map_err(|_| {
                    JurosTvmCivelError::new("Overflow numérico ao calcular o prazo.")
                })?;
                let one_plus = fixed(&add(&one(), &r), 12)?.parse::<f64>().map_err(|_| {
                    JurosTvmCivelError::new("Overflow numérico ao calcular o prazo.")
                })?;
                if !ratio.is_finite() || !one_plus.is_finite() || ratio <= 0.0 || one_plus <= 0.0 {
                    return Err(JurosTvmCivelError::new(
                        "Overflow numérico ao calcular o prazo.",
                    ));
                }
                let solved = ratio.ln() / one_plus.ln();
                if !solved.is_finite() {
                    return Err(JurosTvmCivelError::new(
                        "Overflow numérico ao calcular o prazo.",
                    ));
                }
                let text = format!("{solved:.8}");
                nper = parse_dec(&text).map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
            }
        }
        "rate" => {
            if pmt.is_zero() {
                if !pv.is_positive() || !fv.is_positive() || !nper.is_positive() {
                    return Err(JurosTvmCivelError::new(
                        "PV, FV e Prazo devem ser positivos para calcular a taxa.",
                    ));
                }
                let n_f = fixed(&nper, 8)?
                    .parse::<f64>()
                    .map_err(|_| JurosTvmCivelError::new("Prazo inválido para cálculo da taxa."))?;
                if !n_f.is_finite() || n_f <= 0.0 {
                    return Err(JurosTvmCivelError::new(
                        "Prazo inválido para cálculo da taxa.",
                    ));
                }
                let ratio = div(&fv, &pv)?;
                let is_exact_int =
                    (n_f.fract()).abs() < 1e-12 && n_f <= crate::limits::MAX_POW_EXPONENT as f64;
                let root = if is_exact_int {
                    nth_root(&ratio, n_f.round() as i64)?
                } else {
                    let ratio_f = fixed(&ratio, 12)?.parse::<f64>().map_err(|_| {
                        JurosTvmCivelError::new("Overflow numérico ao calcular a taxa.")
                    })?;
                    if !ratio_f.is_finite() || ratio_f <= 0.0 {
                        return Err(JurosTvmCivelError::new(
                            "Overflow numérico ao calcular a taxa.",
                        ));
                    }
                    let value = ratio_f.powf(1.0 / n_f);
                    if !value.is_finite() {
                        return Err(JurosTvmCivelError::new(
                            "Overflow numérico ao calcular a taxa.",
                        ));
                    }
                    let text = format!("{value:.12}");
                    parse_dec(&text).map_err(|e| JurosTvmCivelError::new(e.to_string()))?
                };
                rate_pct = mul(&sub(&root, &one()), &hundred());
            } else {
                let mut guess =
                    parse_dec("0.01").map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
                let eps =
                    parse_dec("0.00000001").map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
                let eval_f = |g: &Decimal| -> Result<Decimal, JurosTvmCivelError> {
                    let op = add(&one(), g);
                    let pow = eval_compound_factor(&op, &nper)?;
                    let inv_pow = div(&one(), &pow)?;
                    let df = if is_due { op } else { one() };
                    let annuity = div(&mul(&mul(&pmt, &df), &sub(&one(), &inv_pow)), g)?;
                    Ok(sub(&add(&annuity, &mul(&fv, &inv_pow)), &pv))
                };
                let tolerance =
                    parse_dec("0.0000001").map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
                for _ in 0..70 {
                    if guess.is_zero() {
                        guess = parse_dec("0.0000001")
                            .map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
                    }
                    let f1 = eval_f(&guess)?;
                    let abs_f = if f1.is_negative() {
                        f1.neg()
                    } else {
                        f1.clone()
                    };
                    if abs_f.lte(&tolerance) {
                        break;
                    }
                    let f2 = eval_f(&add(&guess, &eps))?;
                    let deriv = div(&sub(&f2, &f1), &eps)?;
                    if deriv.is_zero() {
                        break;
                    }
                    let next = sub(&guess, &div(&f1, &deriv)?);
                    let limit =
                        parse_dec("-0.99").map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
                    guess = if next.lte(&limit) {
                        div(&guess, &Decimal::from_i64(2))?
                    } else {
                        next
                    };
                }
                rate_pct = mul(&guess, &hundred());
            }
        }
        _ => {}
    }

    let pv_r = round_to(&pv, 2, RoundingMode::HalfUp)
        .map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
    let fv_r = round_to(&fv, 2, RoundingMode::HalfUp)
        .map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
    let pmt_r = round_to(&pmt, 2, RoundingMode::HalfUp)
        .map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
    let total_juros = if pmt_r.is_zero() {
        sub(&fv_r, &pv_r)
    } else {
        sub(&add(&mul(&pmt_r, &nper), &fv_r), &pv_r)
    };
    let total_round = round_to(&total_juros, 2, RoundingMode::HalfUp)
        .map_err(|e| JurosTvmCivelError::new(e.to_string()))?;
    Ok(TvmResult {
        solved_field: solve_for,
        capitalizacao: "composto".to_string(),
        timing: timing.to_string(),
        pv: fixed(&pv_r, 2)?,
        fv: fixed(&fv_r, 2)?,
        pmt: fixed(&pmt_r, 2)?,
        rate_pct: fixed(&rate_pct, 6)?,
        nper: fixed(&nper, 4)?,
        total_juros_estimado: fixed(&total_round, 2)?,
    })
}

/// Entrada com equivalência de taxas e TVM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct JurosTvmInput {
    /// Taxa base percentual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_pct: Option<String>,
    /// Base temporal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    /// Bloco de equivalência alternativo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equivalencia: Option<EquivalenciaInput>,
    /// Bloco TVM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tvm: Option<TvmInput>,
    /// Atalho para solver direto no topo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solve_for: Option<String>,
    /// Capitalização no topo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capitalizacao: Option<String>,
    /// Timing no topo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<String>,
    /// PV no topo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pv: Option<String>,
    /// FV no topo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fv: Option<String>,
    /// PMT no topo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmt: Option<String>,
    /// NPER no topo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nper: Option<String>,
}

/// Bloco de equivalência de taxas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EquivalenciaInput {
    /// Taxa percentual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_pct: Option<String>,
    /// Base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
}

/// Resultado da ferramenta de equivalência/TVM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JurosTvmResult {
    /// Modalidade.
    pub modalidade: String,
    /// Equivalências simples e composta.
    pub equivalencia: EquivalenciaResult,
    /// Resultado TVM, quando pedido.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tvm: Option<TvmResult>,
    /// Resumo.
    pub resumo: ResumoTvm,
}

/// Equivalências nas duas capitalizações.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivalenciaResult {
    /// Composta.
    pub composto: EquivalentRates,
    /// Simples.
    pub simples: EquivalentRates,
}

/// Resumo TVM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumoTvm {
    /// Taxa base.
    pub taxa_base_pct: String,
    /// Base temporal.
    pub base_temporal: String,
    /// Incógnita resolvida.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incognita_resolvida: Option<String>,
    /// PV.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pv: Option<String>,
    /// FV.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fv: Option<String>,
    /// PMT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmt: Option<String>,
    /// Taxa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_pct: Option<String>,
    /// Prazo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nper: Option<String>,
    /// Juros totais estimados.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_juros_estimado: Option<String>,
    /// Total.
    pub total: String,
}

/// Calcula equivalência e TVM.
pub fn build_juros_tvm_calculation(
    input: &JurosTvmInput,
) -> Result<JurosTvmResult, JurosTvmCivelError> {
    let rate_pct = input
        .rate_pct
        .as_deref()
        .or(input
            .equivalencia
            .as_ref()
            .and_then(|e| e.rate_pct.as_deref()))
        .unwrap_or("1.00");
    let basis = input
        .basis
        .as_deref()
        .or(input.equivalencia.as_ref().and_then(|e| e.basis.as_deref()))
        .unwrap_or("mes");
    let eq_composto = convert_equivalent_rates(rate_pct, basis, "composto")?;
    let eq_simples = convert_equivalent_rates(rate_pct, basis, "simples")?;
    let tvm_input: Option<TvmInput> = if let Some(tvm) = &input.tvm {
        Some(tvm.clone())
    } else if input.solve_for.is_some() {
        Some(TvmInput {
            solve_for: input.solve_for.clone(),
            capitalizacao: input.capitalizacao.clone(),
            timing: input.timing.clone(),
            pv: input.pv.clone(),
            fv: input.fv.clone(),
            pmt: input.pmt.clone(),
            rate_pct: input.rate_pct.clone(),
            nper: input.nper.clone(),
        })
    } else {
        None
    };
    let tvm = match &tvm_input {
        Some(entry) => Some(solve_tvm(entry)?),
        None => None,
    };
    let taxa_base_pct = eq_composto.input_rate_pct.clone();
    let resumo = match &tvm {
        Some(tvm) => {
            let total = if tvm.solved_field == "pmt" {
                tvm.pmt.clone()
            } else {
                let fv_dec = parse_dec(&tvm.fv).unwrap_or_else(|_| Decimal::zero());
                if fv_dec.is_positive() {
                    tvm.fv.clone()
                } else {
                    tvm.pv.clone()
                }
            };
            ResumoTvm {
                taxa_base_pct: taxa_base_pct.clone(),
                base_temporal: basis.to_string(),
                incognita_resolvida: Some(tvm.solved_field.clone()),
                pv: Some(tvm.pv.clone()),
                fv: Some(tvm.fv.clone()),
                pmt: Some(tvm.pmt.clone()),
                rate_pct: Some(tvm.rate_pct.clone()),
                nper: Some(tvm.nper.clone()),
                total_juros_estimado: Some(tvm.total_juros_estimado.clone()),
                total,
            }
        }
        None => ResumoTvm {
            taxa_base_pct,
            base_temporal: basis.to_string(),
            incognita_resolvida: None,
            pv: None,
            fv: None,
            pmt: None,
            rate_pct: None,
            nper: None,
            total_juros_estimado: None,
            total: "0.00".to_string(),
        },
    };
    Ok(JurosTvmResult {
        modalidade: "juros_tvm".to_string(),
        equivalencia: EquivalenciaResult {
            composto: eq_composto,
            simples: eq_simples,
        },
        tvm,
        resumo,
    })
}
