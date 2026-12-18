//! Tabelas fiscais vigentes (2026): INSS progressivo, IRRF progressivo com
//! redutor da Lei 15.270/2025, IRRF exclusivo do 13º e resumo de vigência.
//! Espelha `lib/calc/tabelas.mjs`.

use crate::decimal::{
    add, div, max, min, mul, parse_dec, percent_of, sub, to_fixed_string, Decimal, RoundingMode,
};

/// Erro determinístico de tabela fiscal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TabelaFiscalError(pub String);

impl TabelaFiscalError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for TabelaFiscalError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

/// Faixa de contribuição do INSS.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FaixaInss {
    /// Limite superior da faixa.
    pub limite: String,
    /// Alíquota em percentual.
    pub aliquota: String,
}

/// Faixa do IRRF.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FaixaIrrf {
    /// Limite superior (`None` = última faixa).
    pub limite: Option<String>,
    /// Alíquota em percentual.
    pub aliquota: String,
    /// Dedução legal.
    pub deducao: String,
}

/// Parâmetros do redutor do IRRF (Lei 15.270/2025).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RedutorIrrf {
    /// Piso da isenção integral.
    pub piso_integral: String,
    /// Valor máximo do redutor.
    pub maximo: String,
    /// Teto do redutor.
    pub teto: String,
    /// Coeficiente `a`.
    pub a: String,
    /// Coeficiente `b`.
    pub b: String,
}

/// Vigência fiscal anual.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VigenciaFiscal {
    /// Ano.
    pub ano: i64,
    /// Salário mínimo.
    pub salario_minimo: String,
    /// Teto de contribuição.
    pub teto_salario_contribuicao: String,
    /// Contribuição máxima.
    pub contribuicao_maxima: String,
    /// Faixas do INSS.
    pub inss: Vec<FaixaInss>,
    /// Faixas do IRRF.
    pub irrf: Vec<FaixaIrrf>,
    /// Dedução por dependente.
    pub deducao_dependente: String,
    /// Desconto simplificado.
    pub desconto_simplificado: String,
    /// Redutor.
    pub redutor: RedutorIrrf,
    /// Fontes.
    pub fontes: Vec<String>,
}

/// Vigência fiscal de 2026 (única cadastrada, como no Senda).
pub fn vigencia_fiscal(ano: i64) -> Result<VigenciaFiscal, TabelaFiscalError> {
    if ano != 2026 {
        return Err(TabelaFiscalError::new(format!(
            "Vigência fiscal não cadastrada para {ano}. Informe os descontos manualmente ou cadastre a vigência conferida na fonte oficial."
        )));
    }
    Ok(VigenciaFiscal {
        ano: 2026,
        salario_minimo: "1621.00".to_string(),
        teto_salario_contribuicao: "8475.55".to_string(),
        contribuicao_maxima: "988.09".to_string(),
        inss: vec![
            FaixaInss { limite: "1621.00".into(), aliquota: "7.5".into() },
            FaixaInss { limite: "2902.84".into(), aliquota: "9".into() },
            FaixaInss { limite: "4354.27".into(), aliquota: "12".into() },
            FaixaInss { limite: "8475.55".into(), aliquota: "14".into() },
        ],
        irrf: vec![
            FaixaIrrf { limite: Some("2428.80".into()), aliquota: "0".into(), deducao: "0".into() },
            FaixaIrrf { limite: Some("2826.65".into()), aliquota: "7.5".into(), deducao: "182.16".into() },
            FaixaIrrf { limite: Some("3751.05".into()), aliquota: "15".into(), deducao: "394.16".into() },
            FaixaIrrf { limite: Some("4664.68".into()), aliquota: "22.5".into(), deducao: "675.49".into() },
            FaixaIrrf { limite: None, aliquota: "27.5".into(), deducao: "908.73".into() },
        ],
        deducao_dependente: "189.59".to_string(),
        desconto_simplificado: "607.20".to_string(),
        redutor: RedutorIrrf {
            piso_integral: "5000.00".into(),
            maximo: "312.89".into(),
            teto: "7350.00".into(),
            a: "978.62".into(),
            b: "0.133145".into(),
        },
        fontes: vec![
            "INSS: Portaria Interministerial MPS/MF nº 13/2026 (tabela de contribuição mensal).".into(),
            "Salário mínimo: Decreto nº 12.797/2025.".into(),
            "IRRF progressivo: Lei nº 15.191/2025.".into(),
            "Redutor do IRRF (isenção até R$ 5.000, decrescente até R$ 7.350): Lei nº 15.270/2025, art. 2º (art. 3º-A da Lei nº 9.250/1995).".into(),
            "Dedução por dependente e desconto simplificado: tabelas do IRPF 2026 (Receita Federal).".into(),
            "Referência funcional cruzada: CaniveteMEI/tabelas-mei-clt (MIT).".into(),
        ],
    })
}

fn money(value: &Decimal) -> String {
    to_fixed_string(value, 2, RoundingMode::HalfUp).unwrap_or_else(|_| "0.00".to_string())
}

fn percent_label(aliquota: &str) -> String {
    let parsed = aliquota.parse::<f64>().unwrap_or(0.0);
    format!("{:.1}", parsed).replace('.', ",") + "%"
}

fn parse(value: &str, label: &str) -> Result<Decimal, TabelaFiscalError> {
    parse_dec(value).map_err(|_| TabelaFiscalError::new(format!("{label} inválido: {value}.")))
}

/// Detalhe de uma faixa do INSS.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DetalheInss {
    /// Alíquota formatada (ex.: `7,5%`).
    pub aliquota: String,
    /// Faixa até.
    pub faixa_ate: String,
    /// Base tributada na faixa.
    pub base: String,
    /// Valor da contribuição na faixa.
    pub valor: String,
}

/// Resultado do INSS progressivo.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResultadoInss {
    /// Total.
    pub total: String,
    /// Detalhamento por faixa.
    pub detalhe: Vec<DetalheInss>,
    /// Ano da vigência.
    pub vigencia: i64,
}

/// Calcula INSS progressivo por faixas.
pub fn calcular_inss(salario: &str, ano: i64) -> Result<ResultadoInss, TabelaFiscalError> {
    let vigencia = vigencia_fiscal(ano)?;
    let bruto = parse(salario, "Salário de contribuição")?;
    if bruto.is_negative() {
        return Err(TabelaFiscalError::new(
            "Salário de contribuição não pode ser negativo.",
        ));
    }
    let mut detalhe = Vec::new();
    let mut anterior = Decimal::zero();
    let mut total = Decimal::zero();
    for faixa in &vigencia.inss {
        let limite = parse(&faixa.limite, "Limite")?;
        if bruto.lte(&anterior) {
            break;
        }
        let base = sub(&min(&bruto, &limite), &anterior);
        if !base.is_positive() {
            break;
        }
        let aliquota = parse(&faixa.aliquota, "Alíquota")?;
        let valor = percent_of(&base, &aliquota);
        total = add(&total, &valor);
        detalhe.push(DetalheInss {
            aliquota: percent_label(&faixa.aliquota),
            faixa_ate: money(&limite),
            base: money(&base),
            valor: money(&valor),
        });
        anterior = limite;
        if bruto.lte(&anterior) {
            break;
        }
    }
    Ok(ResultadoInss {
        total: money(&total),
        detalhe,
        vigencia: vigencia.ano,
    })
}

/// Redutor do IRRF (Lei 15.270/2025) em decimal.
pub fn calcular_redutor_irrf(rendimento: &str, ano: i64) -> Result<Decimal, TabelaFiscalError> {
    let vigencia = vigencia_fiscal(ano)?;
    let renda = parse(rendimento, "Rendimento")?;
    let zero = Decimal::zero();
    if !renda.is_positive() {
        return Ok(zero);
    }
    let piso = parse(&vigencia.redutor.piso_integral, "Piso")?;
    if renda.lte(&piso) {
        return parse(&vigencia.redutor.maximo, "Máximo");
    }
    let teto = parse(&vigencia.redutor.teto, "Teto")?;
    if renda.gt(&teto) {
        return Ok(zero);
    }
    let a = parse(&vigencia.redutor.a, "Coeficiente a")?;
    let b = parse(&vigencia.redutor.b, "Coeficiente b")?;
    let limite = sub(&a, &mul(&b, &renda));
    if limite.is_negative() {
        Ok(zero)
    } else {
        Ok(limite)
    }
}

/// Resultado do IRRF.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResultadoIrrf {
    /// Base de cálculo.
    pub base: String,
    /// Método aplicado (`legal`, `simplificado`).
    pub metodo: String,
    /// Alíquota formatada.
    pub aliquota: String,
    /// IRRF pela tabela.
    pub irrf_tabela: String,
    /// Redutor aplicado.
    pub redutor: String,
    /// IRRF final.
    pub irrf: String,
    /// Isento?
    pub isento: bool,
    /// Ano da vigência.
    pub vigencia: i64,
}

/// Entrada do IRRF.
#[derive(Debug, Clone, Copy)]
pub struct EntradaIrrf<'a> {
    /// Rendimento tributável.
    pub rendimento: &'a str,
    /// INSS descontado.
    pub inss: &'a str,
    /// Número de dependentes.
    pub dependentes: i64,
    /// Pensão alimentícia.
    pub pensao: &'a str,
    /// Outras deduções.
    pub outras_deducoes: &'a str,
    /// Método (`automatico`, `legal`, `simplificado`).
    pub metodo: &'a str,
    /// Ano da vigência.
    pub ano: i64,
}

impl<'a> EntradaIrrf<'a> {
    /// Construtor com padrões do Senda (`automatico`, sem deduções, ano 2026).
    pub fn new(rendimento: &'a str, inss: &'a str) -> Self {
        Self {
            rendimento,
            inss,
            dependentes: 0,
            pensao: "0",
            outras_deducoes: "0",
            metodo: "automatico",
            ano: 2026,
        }
    }
}

fn taxar_base(
    base: &Decimal,
    vigencia: &VigenciaFiscal,
) -> Result<(Decimal, String), TabelaFiscalError> {
    let mut irrf_tabela = Decimal::zero();
    let mut aliquota_aplicada = "0".to_string();
    if base.is_positive() {
        for faixa in &vigencia.irrf {
            let limite = match &faixa.limite {
                Some(texto) => Some(parse(texto, "Limite do IRRF")?),
                None => None,
            };
            let dentro = match &limite {
                Some(limite) => base.lte(limite),
                None => true,
            };
            if dentro {
                let aliquota = parse(&faixa.aliquota, "Alíquota do IRRF")?;
                let deducao = parse(&faixa.deducao, "Dedução do IRRF")?;
                let bruto = sub(&percent_of(base, &aliquota), &deducao);
                irrf_tabela = if bruto.is_negative() {
                    Decimal::zero()
                } else {
                    bruto
                };
                aliquota_aplicada = faixa.aliquota.clone();
                break;
            }
        }
    }
    Ok((irrf_tabela, aliquota_aplicada))
}

/// Calcula IRRF progressivo com deduções legais x desconto simplificado.
pub fn calcular_irrf(entrada: &EntradaIrrf<'_>) -> Result<ResultadoIrrf, TabelaFiscalError> {
    let vigencia = vigencia_fiscal(entrada.ano)?;
    let renda = parse(entrada.rendimento, "Rendimento tributável")?;
    if renda.is_negative() {
        return Err(TabelaFiscalError::new(
            "Rendimento tributável não pode ser negativo.",
        ));
    }
    if !["automatico", "legal", "simplificado"].contains(&entrada.metodo) {
        return Err(TabelaFiscalError::new(format!(
            "Método de IRRF inválido: {}.",
            entrada.metodo
        )));
    }
    if !(0..=20).contains(&entrada.dependentes) {
        return Err(TabelaFiscalError::new(format!(
            "Dependentes inválidos: {}.",
            entrada.dependentes
        )));
    }
    let inss = parse(entrada.inss, "INSS")?;
    let pensao = parse(entrada.pensao, "Pensão")?;
    let outras = parse(entrada.outras_deducoes, "Outras deduções")?;
    let deducao_dep = parse(&vigencia.deducao_dependente, "Dedução por dependente")?;
    let base_legal = max(
        &Decimal::zero(),
        &sub(
            &sub(
                &sub(&renda, &inss),
                &mul(&deducao_dep, &Decimal::from_i64(entrada.dependentes)),
            ),
            &add(&pensao, &outras),
        ),
    );
    let desconto_simplificado = parse(&vigencia.desconto_simplificado, "Desconto simplificado")?;
    let base_simplificada = max(&Decimal::zero(), &sub(&renda, &desconto_simplificado));
    let metodo_aplicado = if entrada.metodo == "automatico" {
        if base_simplificada.lte(&base_legal) {
            "simplificado"
        } else {
            "legal"
        }
    } else {
        entrada.metodo
    };
    let base = if metodo_aplicado == "simplificado" {
        base_simplificada
    } else {
        base_legal
    };
    let (irrf_tabela, aliquota_aplicada) = taxar_base(&base, &vigencia)?;
    let redutor_calc = calcular_redutor_irrf(entrada.rendimento, entrada.ano)?;
    let redutor = min(&irrf_tabela, &redutor_calc);
    let irrf_bruto = sub(&irrf_tabela, &redutor);
    let irrf = if irrf_bruto.is_negative() {
        Decimal::zero()
    } else {
        irrf_bruto
    };
    Ok(ResultadoIrrf {
        base: money(&base),
        metodo: metodo_aplicado.to_string(),
        aliquota: percent_label(&aliquota_aplicada),
        irrf_tabela: money(&irrf_tabela),
        redutor: money(&redutor),
        irrf: money(&irrf),
        isento: irrf.is_zero(),
        vigencia: vigencia.ano,
    })
}

/// Entrada do IRRF exclusivo do 13º.
#[derive(Debug, Clone, Copy)]
pub struct EntradaIrrfExclusivo<'a> {
    /// Rendimento exclusivo.
    pub rendimento: &'a str,
    /// INSS.
    pub inss: &'a str,
    /// Dependentes.
    pub dependentes: i64,
    /// Ano.
    pub ano: i64,
}

/// Calcula IRRF exclusivo do 13º (tabela legal + redutor estendido).
pub fn calcular_irrf_exclusivo(
    entrada: &EntradaIrrfExclusivo<'_>,
) -> Result<ResultadoIrrf, TabelaFiscalError> {
    let vigencia = vigencia_fiscal(entrada.ano)?;
    let renda = parse(entrada.rendimento, "Rendimento exclusivo")?;
    if renda.is_negative() {
        return Err(TabelaFiscalError::new(
            "Rendimento exclusivo não pode ser negativo.",
        ));
    }
    if !(0..=20).contains(&entrada.dependentes) {
        return Err(TabelaFiscalError::new(format!(
            "Dependentes inválidos: {}.",
            entrada.dependentes
        )));
    }
    let inss = parse(entrada.inss, "INSS")?;
    let deducao_dep = parse(&vigencia.deducao_dependente, "Dedução por dependente")?;
    let base = max(
        &Decimal::zero(),
        &sub(
            &sub(&renda, &inss),
            &mul(&deducao_dep, &Decimal::from_i64(entrada.dependentes)),
        ),
    );
    let (irrf_tabela, aliquota_aplicada) = taxar_base(&base, &vigencia)?;
    let redutor_calc = calcular_redutor_irrf(entrada.rendimento, entrada.ano)?;
    let redutor = min(&irrf_tabela, &redutor_calc);
    let irrf_bruto = sub(&irrf_tabela, &redutor);
    let irrf = if irrf_bruto.is_negative() {
        Decimal::zero()
    } else {
        irrf_bruto
    };
    Ok(ResultadoIrrf {
        base: money(&base),
        metodo: "legal".to_string(),
        aliquota: percent_label(&aliquota_aplicada),
        irrf_tabela: money(&irrf_tabela),
        redutor: money(&redutor),
        irrf: money(&irrf),
        isento: irrf.is_zero(),
        vigencia: vigencia.ano,
    })
}

/// Resumo da vigência fiscal.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VigenciaResumo {
    /// Ano.
    pub ano: i64,
    /// Salário mínimo.
    pub salario_minimo: String,
    /// Teto.
    pub teto_salario_contribuicao: String,
    /// Contribuição máxima.
    pub contribuicao_maxima: String,
    /// Dependente.
    pub dependente: String,
    /// Desconto simplificado.
    pub desconto_simplificado: String,
    /// Fontes.
    pub fontes: Vec<String>,
}

/// Resumo da vigência fiscal (padrão 2026).
pub fn vigencia_resumo(ano: i64) -> Result<VigenciaResumo, TabelaFiscalError> {
    let vigencia = vigencia_fiscal(ano)?;
    Ok(VigenciaResumo {
        ano: vigencia.ano,
        salario_minimo: vigencia.salario_minimo,
        teto_salario_contribuicao: vigencia.teto_salario_contribuicao,
        contribuicao_maxima: vigencia.contribuicao_maxima,
        dependente: vigencia.deducao_dependente,
        desconto_simplificado: vigencia.desconto_simplificado,
        fontes: vigencia.fontes,
    })
}

// Auxiliar para evitar aviso de importação não usada em builds futuras.
#[allow(dead_code)]
fn _div_helper(a: &Decimal, b: &Decimal) -> Result<Decimal, TabelaFiscalError> {
    div(a, b).map_err(|error| TabelaFiscalError::new(error.to_string()))
}
