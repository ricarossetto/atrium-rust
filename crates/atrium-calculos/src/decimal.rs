//! Aritmética decimal exata com escala fixa de 18 casas.
//!
//! Espelha `lib/calc/decimal.mjs` do ATRIUM Senda: inteiro arbitrário
//! (`BigInt`) escalado por 10^18, arredondamento explícito `half-up`,
//! `half-even` (ABNT NBR 5891) e `half-down`. Nenhum binário de ponto
//! flutuante participa de soma, produto, divisão ou formatação de dinheiro.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};
use std::fmt;

/// Escala oficial: 18 casas decimais.
pub const DECIMAL_SCALE: u32 = 18;

const MAX_INPUT_CHARACTERS: usize = 48;

/// Erro determinístico de aritmética decimal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct DecimalError(pub String);

impl DecimalError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Modo de arredondamento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundingMode {
    /// Meio afastado de zero.
    HalfUp,
    /// Meio para o par mais próximo (NBR 5891).
    HalfEven,
    /// Meio em direção a zero.
    HalfDown,
}

impl RoundingMode {
    /// Converte a grafia usada no Senda (`half-up`, `half-even`, `half-down`).
    pub fn parse(mode: &str) -> Result<Self, DecimalError> {
        match mode {
            "half-up" => Ok(Self::HalfUp),
            "half-even" => Ok(Self::HalfEven),
            "half-down" => Ok(Self::HalfDown),
            other => Err(DecimalError::new(format!(
                "Modo de arredondamento inválido: {other}. Use half-up ou half-even."
            ))),
        }
    }
}

/// Decimal escalado em 10^18. Clone barato o suficiente para o domínio.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Decimal {
    raw: BigInt,
}

impl Decimal {
    /// Zero na escala oficial.
    pub fn zero() -> Self {
        Self {
            raw: BigInt::zero(),
        }
    }

    /// Um na escala oficial.
    pub fn one() -> Self {
        Self::from_raw(scale_factor())
    }

    /// Cria a partir do inteiro escalado (mesma semântica do BigInt do Senda).
    pub fn from_raw(raw: BigInt) -> Self {
        Self { raw }
    }

    /// Inteiro escalado em 10^18.
    pub fn raw(&self) -> &BigInt {
        &self.raw
    }

    /// Converte um inteiro simples para decimal.
    pub fn from_i64(value: i64) -> Self {
        Self {
            raw: BigInt::from(value) * scale_factor(),
        }
    }

    /// Converte um inteiro em string para decimal.
    pub fn from_usize(value: usize) -> Self {
        Self {
            raw: BigInt::from(value) * scale_factor(),
        }
    }

    /// Interpreta string decimal no formato do Senda (aceita vírgula decimal).
    pub fn parse(input: &str) -> Result<Self, DecimalError> {
        let text = input.trim();
        if text.is_empty() {
            return Err(DecimalError::new("Valor decimal vazio."));
        }
        if text.len() > MAX_INPUT_CHARACTERS {
            return Err(DecimalError::new(format!(
                "Valor decimal excede {MAX_INPUT_CHARACTERS} caracteres."
            )));
        }
        let normalized = text.replacen(',', ".", 1);
        if !valid_decimal_syntax(&normalized) {
            return Err(DecimalError::new(format!(
                "Valor decimal inválido: {text}."
            )));
        }
        let negative = normalized.starts_with('-');
        let unsigned = normalized
            .strip_prefix('-')
            .or_else(|| normalized.strip_prefix('+'))
            .unwrap_or(&normalized);
        let (integer_part, fraction_part) = match unsigned.split_once('.') {
            Some((integer, fraction)) => (integer, fraction),
            None => (unsigned, ""),
        };
        let digits = format!("{integer_part}{fraction_part}");
        let raw = BigInt::parse_bytes(digits.as_bytes(), 10)
            .ok_or_else(|| DecimalError::new(format!("Valor decimal inválido: {text}.")))?;
        let fraction_len = fraction_part.len();
        let scale = DECIMAL_SCALE as usize;
        let mut scaled = if fraction_len == scale {
            raw
        } else if fraction_len < scale {
            raw * pow10(scale - fraction_len)
        } else {
            round_div(&raw, &pow10(fraction_len - scale), RoundingMode::HalfUp)?
        };
        if negative {
            scaled = -scaled;
        }
        Ok(Self { raw: scaled })
    }

    /// Soma exata.
    pub fn add(&self, other: &Self) -> Self {
        Self {
            raw: &self.raw + &other.raw,
        }
    }

    /// Subtração exata.
    pub fn sub(&self, other: &Self) -> Self {
        Self {
            raw: &self.raw - &other.raw,
        }
    }

    /// Produto com arredondamento `half-up` em 18 casas.
    pub fn mul(&self, other: &Self) -> Self {
        let raw = round_div(
            &(&self.raw * &other.raw),
            &scale_factor(),
            RoundingMode::HalfUp,
        )
        .unwrap_or_else(|_| BigInt::zero());
        Self { raw }
    }

    /// Divisão com arredondamento `half-up` em 18 casas.
    pub fn div(&self, other: &Self) -> Result<Self, DecimalError> {
        if other.raw.is_zero() {
            return Err(DecimalError::new("Divisão por zero."));
        }
        let raw = round_div(
            &(&self.raw * scale_factor()),
            &other.raw,
            RoundingMode::HalfUp,
        )?;
        Ok(Self { raw })
    }

    /// Negativo.
    pub fn neg(&self) -> Self {
        Self { raw: -&self.raw }
    }

    /// Valor absoluto.
    pub fn abs(&self) -> Self {
        Self {
            raw: self.raw.abs(),
        }
    }

    /// Comparação total.
    pub fn cmp_dec(&self, other: &Self) -> std::cmp::Ordering {
        self.raw.cmp(&other.raw)
    }

    /// Igualdade numérica.
    pub fn eq_dec(&self, other: &Self) -> bool {
        self.raw == other.raw
    }

    /// Menor que.
    pub fn lt(&self, other: &Self) -> bool {
        self.raw < other.raw
    }

    /// Menor ou igual.
    pub fn lte(&self, other: &Self) -> bool {
        self.raw <= other.raw
    }

    /// Maior que.
    pub fn gt(&self, other: &Self) -> bool {
        self.raw > other.raw
    }

    /// Maior ou igual.
    pub fn gte(&self, other: &Self) -> bool {
        self.raw >= other.raw
    }

    /// Zero?
    pub fn is_zero(&self) -> bool {
        self.raw.is_zero()
    }

    /// Negativo?
    pub fn is_negative(&self) -> bool {
        self.raw.is_negative()
    }

    /// Positivo?
    pub fn is_positive(&self) -> bool {
        self.raw.is_positive()
    }

    /// Menor dos dois.
    pub fn min(&self, other: &Self) -> Self {
        if self.lte(other) {
            self.clone()
        } else {
            other.clone()
        }
    }

    /// Maior dos dois.
    pub fn max(&self, other: &Self) -> Self {
        if self.gte(other) {
            self.clone()
        } else {
            other.clone()
        }
    }

    /// Arredonda para a quantidade informada de casas, mantendo a escala 18.
    pub fn round_to(&self, decimals: u32, mode: RoundingMode) -> Result<Self, DecimalError> {
        if decimals > DECIMAL_SCALE {
            return Err(DecimalError::new(format!(
                "Casas decimais inválidas: {decimals}."
            )));
        }
        let drop = DECIMAL_SCALE - decimals;
        if drop == 0 {
            return Ok(self.clone());
        }
        let divisor = pow10(drop as usize);
        let rounded = round_div(&self.raw, &divisor, mode)?;
        Ok(Self {
            raw: rounded * divisor,
        })
    }

    /// Formata com casas fixas (sem separador de milhar).
    pub fn to_fixed_string(
        &self,
        decimals: u32,
        mode: RoundingMode,
    ) -> Result<String, DecimalError> {
        if decimals > DECIMAL_SCALE {
            return Err(DecimalError::new(format!(
                "Casas decimais inválidas: {decimals}."
            )));
        }
        let rounded = self.round_to(decimals, mode)?;
        let negative = rounded.raw.is_negative();
        let magnitude = rounded.raw.abs();
        let digits = (magnitude / pow10((DECIMAL_SCALE - decimals) as usize)).to_string();
        let digits = if decimals == 0 {
            digits
        } else {
            format!("{digits:0>width$}", width = (decimals as usize) + 1)
        };
        let integer_part = if decimals == 0 {
            digits.as_str()
        } else {
            &digits[..digits.len() - decimals as usize]
        };
        let fraction_part = if decimals > 0 {
            format!(".{}", &digits[digits.len() - decimals as usize..])
        } else {
            String::new()
        };
        let signal = if negative && !rounded.raw.is_zero() {
            "-"
        } else {
            ""
        };
        Ok(format!("{signal}{integer_part}{fraction_part}"))
    }

    /// Formatação brasileira com agrupamento de milhar e vírgula decimal.
    pub fn format_br(&self, decimals: u32, mode: RoundingMode) -> Result<String, DecimalError> {
        let plain = self.to_fixed_string(decimals, mode)?;
        let negative = plain.starts_with('-');
        let unsigned = plain.strip_prefix('-').unwrap_or(&plain);
        let (integer_part, fraction_part) = match unsigned.split_once('.') {
            Some((integer, fraction)) => (integer, Some(fraction)),
            None => (unsigned, None),
        };
        let mut grouped = String::with_capacity(integer_part.len() + integer_part.len() / 3);
        let len = integer_part.len();
        for (index, ch) in integer_part.chars().enumerate() {
            if index > 0 && (len - index) % 3 == 0 {
                grouped.push('.');
            }
            grouped.push(ch);
        }
        let signal = if negative { "-" } else { "" };
        match fraction_part {
            Some(fraction) => Ok(format!("{signal}{grouped},{fraction}")),
            None => Ok(format!("{signal}{grouped}")),
        }
    }

    /// Arredonda para centavos e devolve o inteiro de centavos.
    pub fn to_cents(&self, mode: RoundingMode) -> Result<BigInt, DecimalError> {
        let rounded = self.round_to(2, mode)?;
        Ok(rounded.raw / pow10((DECIMAL_SCALE - 2) as usize))
    }

    /// Reconstrói decimal a partir de centavos inteiros.
    pub fn from_cents(cents: &BigInt) -> Self {
        Self {
            raw: cents * pow10((DECIMAL_SCALE - 2) as usize),
        }
    }

    /// Conversão aproximada para `f64` (apenas apresentação/raiz).
    pub fn to_f64(&self) -> f64 {
        let fixed = self
            .to_fixed_string(18, RoundingMode::HalfUp)
            .unwrap_or_else(|_| "0".to_string());
        fixed.parse::<f64>().unwrap_or(0.0)
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_fixed_string(2, RoundingMode::HalfUp) {
            Ok(text) => f.write_str(&text),
            Err(_) => f.write_str("0.00"),
        }
    }
}

/// Fator 10^18 como BigInt.
pub fn scale_factor() -> BigInt {
    pow10(DECIMAL_SCALE as usize)
}

/// 10^exponent.
pub fn pow10(exponent: usize) -> BigInt {
    BigInt::from(10u8).pow(exponent as u32)
}

/// Divisão inteira com arredondamento explícito.
pub fn round_div(
    dividend: &BigInt,
    divisor: &BigInt,
    mode: RoundingMode,
) -> Result<BigInt, DecimalError> {
    if divisor.is_zero() {
        return Err(DecimalError::new("Divisão por zero."));
    }
    let negative = (dividend.is_negative()) != (divisor.is_negative());
    let absolute_dividend = dividend.abs();
    let absolute_divisor = divisor.abs();
    let mut quotient = &absolute_dividend / &absolute_divisor;
    let remainder = &absolute_dividend % &absolute_divisor;
    let doubled = &remainder * 2u8;
    if doubled > absolute_divisor {
        quotient += 1u8;
    } else if doubled == absolute_divisor {
        match mode {
            RoundingMode::HalfUp => quotient += 1u8,
            RoundingMode::HalfEven => {
                if (&quotient % 2u8) == BigInt::from(1u8) {
                    quotient += 1u8;
                }
            }
            RoundingMode::HalfDown => {}
        }
    }
    if negative {
        Ok(-quotient)
    } else {
        Ok(quotient)
    }
}

fn valid_decimal_syntax(text: &str) -> bool {
    let unsigned = text
        .strip_prefix('-')
        .or_else(|| text.strip_prefix('+'))
        .unwrap_or(text);
    let (integer, fraction) = match unsigned.split_once('.') {
        Some((int_part, frac_part)) => (int_part, Some(frac_part)),
        None => (unsigned, None),
    };
    if integer.is_empty() || !integer.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(fraction) = fraction {
        if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

/// Soma de uma lista de decimais (equivalente a `sum`).
pub fn sum_dec(values: &[Decimal]) -> Decimal {
    let mut total = Decimal::zero();
    for value in values {
        total = total.add(value);
    }
    total
}

/// Fator a partir de percentual: 1 + percent/100.
pub fn factor_from_percent(percent: &Decimal) -> Result<Decimal, DecimalError> {
    let delta = round_div(&percent.raw, &BigInt::from(100u8), RoundingMode::HalfUp)?;
    Ok(Decimal {
        raw: scale_factor() + delta,
    })
}

/// Percentual de um valor com arredondamento `half-up`.
pub fn percent_of(value: &Decimal, percent: &Decimal) -> Decimal {
    let divisor = BigInt::from(100u8) * scale_factor();
    match round_div(&(&value.raw * &percent.raw), &divisor, RoundingMode::HalfUp) {
        Ok(raw) => Decimal { raw },
        Err(_) => Decimal::zero(),
    }
}

/// Potência inteira com arredondamento `half-up` em cada multiplicação.
pub fn pow_int(base: &Decimal, exponent: i64) -> Result<Decimal, DecimalError> {
    if exponent.unsigned_abs() > crate::limits::MAX_POW_EXPONENT as u64 {
        return Err(DecimalError::new(format!(
            "Expoente fora do limite seguro ({} a {}).",
            -crate::limits::MAX_POW_EXPONENT,
            crate::limits::MAX_POW_EXPONENT
        )));
    }
    if base.raw.bits() > crate::limits::MAX_DECIMAL_BITS {
        return Err(DecimalError::new(
            "Base numérica excede o limite seguro de precisão.",
        ));
    }
    if exponent == 0 {
        return Ok(Decimal::one());
    }
    if exponent < 0 {
        let positive = pow_int(base, -exponent)?;
        return Decimal::one().div(&positive);
    }
    let mut result = Decimal::one();
    let mut factor = base.clone();
    let mut remaining = exponent;
    while remaining > 0 {
        if remaining % 2 == 1 {
            if result.raw.bits() > crate::limits::MAX_DECIMAL_BITS
                || factor.raw.bits() > crate::limits::MAX_DECIMAL_BITS
            {
                return Err(DecimalError::new(
                    "Resultado numérico excede o limite seguro de precisão.",
                ));
            }
            result = result.mul(&factor);
            if result.raw.bits() > crate::limits::MAX_DECIMAL_BITS {
                return Err(DecimalError::new(
                    "Resultado numérico excede o limite seguro de precisão.",
                ));
            }
        }
        remaining /= 2;
        if remaining > 0 {
            if factor.raw.bits() > crate::limits::MAX_DECIMAL_BITS {
                return Err(DecimalError::new(
                    "Resultado numérico excede o limite seguro de precisão.",
                ));
            }
            factor = factor.mul(&factor);
            if factor.raw.bits() > crate::limits::MAX_DECIMAL_BITS {
                return Err(DecimalError::new(
                    "Resultado numérico excede o limite seguro de precisão.",
                ));
            }
        }
    }
    Ok(result)
}

/// Raiz enésima por Newton, com a mesma iteração do Senda.
pub fn nth_root(value: &Decimal, degree: i64) -> Result<Decimal, DecimalError> {
    if degree <= 0 || degree > crate::limits::MAX_POW_EXPONENT {
        return Err(DecimalError::new(format!(
            "Grau da raiz inválido: {degree}."
        )));
    }
    if value.raw.bits() > crate::limits::MAX_DECIMAL_BITS {
        return Err(DecimalError::new(
            "Valor numérico excede o limite seguro para cálculo de raiz.",
        ));
    }
    if value.raw.is_negative() {
        return Err(DecimalError::new(
            "Raiz de número negativo não é suportada.",
        ));
    }
    if value.raw.is_zero() || value.raw == scale_factor() || degree == 1 {
        return Ok(value.clone());
    }
    let n = BigInt::from(degree);
    let n_minus_one = Decimal::from_i64(degree - 1);
    let n_dec = Decimal::from_i64(degree);
    let mut guess = Decimal {
        raw: scale_factor() + (&value.raw - scale_factor()) / &n,
    };
    if !guess.raw.is_positive() {
        guess = Decimal::one();
    }
    for _ in 0..60 {
        let g_pow_minus_one = pow_int(&guess, degree - 1)?;
        if g_pow_minus_one.is_zero() {
            break;
        }
        let term1 = n_minus_one.mul(&guess);
        let term2 = value.div(&g_pow_minus_one)?;
        let next = term1.add(&term2).div(&n_dec)?;
        let diff = if next.gte(&guess) {
            next.sub(&guess)
        } else {
            guess.sub(&next)
        };
        guess = next;
        if diff.raw <= BigInt::from(2u8) {
            break;
        }
    }
    Ok(guess)
}

/// Converte string/número textual em decimal com mensagem de erro do domínio.
pub fn parse_dec(input: &str) -> Result<Decimal, DecimalError> {
    Decimal::parse(input)
}

/// Conveniência para testes: formata com 2 casas half-up.
pub fn to_money_string(value: &Decimal) -> String {
    value
        .to_fixed_string(2, RoundingMode::HalfUp)
        .unwrap_or_else(|_| "0.00".to_string())
}

/// Converte centavos inteiros de um decimal em string "0.00" (com sinal).
pub fn money_from_cents(cents: &BigInt) -> String {
    to_money_string(&Decimal::from_cents(cents))
}

/// Para testes de proptest: f64 apenas para leitura, nunca para dinheiro.
pub fn to_number(value: &Decimal) -> f64 {
    value.to_f64()
}

/// Converte um inteiro (contagem) em Decimal, sem ponto flutuante.
pub fn decimals_from_i64(value: i64) -> Decimal {
    Decimal::from_i64(value)
}

impl serde::Serialize for Decimal {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let text = self
            .to_fixed_string(DECIMAL_SCALE, RoundingMode::HalfUp)
            .map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&text)
    }
}

impl<'de> serde::Deserialize<'de> for Decimal {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DecimalVisitor;
        impl serde::de::Visitor<'_> for DecimalVisitor {
            type Value = Decimal;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("string decimal")
            }
            fn visit_str<E>(self, value: &str) -> Result<Decimal, E>
            where
                E: serde::de::Error,
            {
                Decimal::parse(value).map_err(E::custom)
            }
            fn visit_i64<E>(self, value: i64) -> Result<Decimal, E>
            where
                E: serde::de::Error,
            {
                Ok(Decimal::from_i64(value))
            }
            fn visit_u64<E>(self, value: u64) -> Result<Decimal, E>
            where
                E: serde::de::Error,
            {
                Ok(Decimal::from_raw(BigInt::from(value) * scale_factor()))
            }
        }
        deserializer.deserialize_any(DecimalVisitor)
    }
}

/// Indica se um valor BigInt cabe em i64 (para índices de contagem).
pub fn to_i64(value: &BigInt) -> Option<i64> {
    value.to_i64()
}

/* --------------------------- Funções de conveniência --------------------------- */

/// Soma exata.
pub fn add(a: &Decimal, b: &Decimal) -> Decimal {
    a.add(b)
}

/// Subtração exata.
pub fn sub(a: &Decimal, b: &Decimal) -> Decimal {
    a.sub(b)
}

/// Produto com arredondamento half-up.
pub fn mul(a: &Decimal, b: &Decimal) -> Decimal {
    a.mul(b)
}

/// Divisão com arredondamento half-up.
pub fn div(a: &Decimal, b: &Decimal) -> Result<Decimal, DecimalError> {
    a.div(b)
}

/// Menor valor.
pub fn min(a: &Decimal, b: &Decimal) -> Decimal {
    a.min(b)
}

/// Maior valor.
pub fn max(a: &Decimal, b: &Decimal) -> Decimal {
    a.max(b)
}

/// Negativo.
pub fn neg(a: &Decimal) -> Decimal {
    a.neg()
}

/// Valor absoluto.
pub fn abs(a: &Decimal) -> Decimal {
    a.abs()
}

/// Comparação.
pub fn cmp(a: &Decimal, b: &Decimal) -> std::cmp::Ordering {
    a.cmp_dec(b)
}

/// Negativo?
pub fn is_negative(a: &Decimal) -> bool {
    a.is_negative()
}

/// Arredonda para centavos e devolve o inteiro de centavos.
pub fn to_cents(value: &Decimal, mode: RoundingMode) -> Result<BigInt, DecimalError> {
    value.to_cents(mode)
}

/// Reconstrói decimal a partir de centavos inteiros.
pub fn from_cents(cents: &BigInt) -> Decimal {
    Decimal::from_cents(cents)
}

/// Arredonda mantendo a escala.
pub fn round_to(
    value: &Decimal,
    decimals: u32,
    mode: RoundingMode,
) -> Result<Decimal, DecimalError> {
    value.round_to(decimals, mode)
}

/// Formata com casas fixas.
pub fn to_fixed_string(
    value: &Decimal,
    decimals: u32,
    mode: RoundingMode,
) -> Result<String, DecimalError> {
    value.to_fixed_string(decimals, mode)
}

/// Formatação brasileira.
pub fn format_br(
    value: &Decimal,
    decimals: u32,
    mode: RoundingMode,
) -> Result<String, DecimalError> {
    value.format_br(decimals, mode)
}
