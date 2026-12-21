//! Comparador de regras de transição da EC 103/2019. Espelha
//! `lib/calc/transicoes.mjs`.

use crate::calendar::parts_from_iso;
use crate::plural::plural;
use serde::{Deserialize, Serialize};

/// Erro determinístico de transições.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TransicoesError(pub String);

impl TransicoesError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Data de corte da reforma.
pub const REFORMA: &str = "2019-11-13";

fn tempo_minimo(sexo: &str) -> i64 {
    if sexo == "feminino" {
        360
    } else {
        420
    }
}

fn pontos_base(sexo: &str) -> i64 {
    if sexo == "feminino" {
        86
    } else {
        96
    }
}

fn pontos_teto(sexo: &str) -> i64 {
    if sexo == "feminino" {
        100
    } else {
        105
    }
}

fn idade_base(sexo: &str) -> i64 {
    if sexo == "feminino" {
        56
    } else {
        61
    }
}

fn idade_teto(sexo: &str) -> i64 {
    if sexo == "feminino" {
        62
    } else {
        65
    }
}

fn pedagio_100_idade(sexo: &str) -> i64 {
    if sexo == "feminino" {
        57
    } else {
        60
    }
}

/// Pontos exigidos na data de referência.
pub fn pontos_exigidos(sexo: &str, ano: i64) -> Result<i64, TransicoesError> {
    if !["feminino", "masculino"].contains(&sexo) {
        return Err(TransicoesError::new(format!("Sexo inválido: {sexo}.")));
    }
    let exigido = pontos_base(sexo) + (ano - 2019).max(0);
    Ok(exigido.min(pontos_teto(sexo)))
}

/// Idade progressiva exigida em meses.
pub fn idade_exigida_meses(sexo: &str, ano: i64) -> Result<i64, TransicoesError> {
    if !["feminino", "masculino"].contains(&sexo) {
        return Err(TransicoesError::new(format!("Sexo inválido: {sexo}.")));
    }
    let base = idade_base(sexo);
    let teto = idade_teto(sexo);
    let meses = base * 12 + 6 * (ano - 2019).max(0);
    let max_meses = teto * 12;
    Ok(meses.min(max_meses))
}

fn idade_em_meses(nascimento_iso: &str, referencia_iso: &str) -> Result<i64, TransicoesError> {
    let nascimento = parts_from_iso(nascimento_iso, "data de nascimento")
        .map_err(|e| TransicoesError::new(e.to_string()))?;
    let referencia = parts_from_iso(referencia_iso, "data de referência")
        .map_err(|e| TransicoesError::new(e.to_string()))?;
    if (referencia.year, referencia.month, referencia.day)
        < (nascimento.year, nascimento.month, nascimento.day)
    {
        return Err(TransicoesError::new(
            "Data de referência não pode ser anterior à data de nascimento.",
        ));
    }
    let mut meses = i64::from(referencia.year - nascimento.year) * 12
        + i64::from(referencia.month as i32 - nascimento.month as i32);
    if referencia.day < nascimento.day {
        meses -= 1;
    }
    Ok(meses.max(0))
}

fn meses_para_anos(meses: i64) -> i64 {
    meses / 12
}

fn format_anos(meses: i64) -> String {
    if meses % 12 == 0 {
        format!("{}", meses / 12)
    } else {
        format!("{:.1}", meses as f64 / 12.0).replace('.', ",")
    }
}

/// Faltas de uma regra.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FaltasTransicao {
    /// Regra não aplicável.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aplicavel: Option<bool>,
    /// Meses de tempo faltantes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tempo_meses: Option<i64>,
    /// Pontos faltantes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pontos: Option<i64>,
    /// Meses de idade faltantes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idade_meses: Option<i64>,
    /// Meses de carência faltantes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carencia_meses: Option<i64>,
}

/// Regra de transição avaliada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegraTransicao {
    /// Identificador.
    pub id: String,
    /// Nome.
    pub nome: String,
    /// Fundamento.
    pub fundamento: String,
    /// Elegível?
    pub elegivel: bool,
    /// Critério de RMI.
    pub rmi: String,
    /// Requisitos textuais.
    pub requisitos: Vec<String>,
    /// Faltas (null quando elegível).
    pub faltas: Option<FaltasTransicao>,
    /// Observação.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observacao: Option<String>,
}

/// Entrada do comparador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TransicoesInput {
    /// Sexo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sexo: Option<String>,
    /// Data de nascimento.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_nascimento: Option<String>,
    /// Data de referência.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_referencia: Option<String>,
    /// Meses de contribuição até a reforma.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meses_ate_reforma: Option<i64>,
    /// Meses de contribuição após a reforma.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meses_apos_reforma: Option<i64>,
    /// Filiado antes da reforma (explícito).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filiado_antes_reforma: Option<bool>,
}

/// Resultado do comparador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransicoesResult {
    /// Data de referência.
    pub referencia: String,
    /// Sexo.
    pub sexo: String,
    /// Idade em meses.
    pub idade_meses: i64,
    /// Idade em anos completos.
    pub idade_anos: i64,
    /// Tempo total em meses.
    pub tempo_total_meses: i64,
    /// Tempo total em anos completos.
    pub tempo_total_anos: i64,
    /// Tempo até a reforma em meses.
    pub tempo_ate_reforma_meses: i64,
    /// Regras avaliadas.
    pub regras: Vec<RegraTransicao>,
    /// Observações.
    pub observacoes: Vec<String>,
}

/// Compara as regras da EC 103.
pub fn build_transicoes(input: &TransicoesInput) -> Result<TransicoesResult, TransicoesError> {
    let sexo = input.sexo.clone().unwrap_or_default();
    if !["feminino", "masculino"].contains(&sexo.as_str()) {
        return Err(TransicoesError::new(format!("Sexo inválido: {sexo}.")));
    }
    let Some(data_nascimento) = input.data_nascimento.as_deref() else {
        return Err(TransicoesError::new(
            "Informe a data de nascimento para comparar as regras.",
        ));
    };
    let referencia = match input.data_referencia.as_deref() {
        Some(value) if !value.is_empty() => value.to_string(),
        _ => {
            let now = time::OffsetDateTime::now_utc().date();
            format!(
                "{:04}-{:02}-{:02}",
                now.year(),
                u8::from(now.month()),
                now.day()
            )
        }
    };
    parts_from_iso(&referencia, "data de referência")
        .map_err(|e| TransicoesError::new(e.to_string()))?;
    let tempo_ate_reforma = input.meses_ate_reforma.unwrap_or(0);
    let tempo_apos_reforma = input.meses_apos_reforma.unwrap_or(0);
    if tempo_ate_reforma < 0 || tempo_apos_reforma < 0 {
        return Err(TransicoesError::new(
            "Tempo de contribuição não pode ser negativo.",
        ));
    }
    let tempo_total = tempo_ate_reforma + tempo_apos_reforma;
    let idade_meses = idade_em_meses(data_nascimento, &referencia)?;
    let ano_referencia = parts_from_iso(&referencia, "data de referência")
        .map_err(|e| TransicoesError::new(e.to_string()))?
        .year as i64;
    let tempo_minimo = tempo_minimo(&sexo);
    let filiado_antes_informado = input.filiado_antes_reforma.is_some();
    let filiado_ate_reforma = input.filiado_antes_reforma.unwrap_or(tempo_ate_reforma > 0);
    let filiado_post_inferido =
        !filiado_antes_informado && !filiado_ate_reforma && tempo_ate_reforma == 0;
    let mut regras = Vec::new();

    let direito_adquirido = tempo_ate_reforma >= tempo_minimo;
    regras.push(RegraTransicao {
        id: "direito-adquirido".to_string(),
        nome: "Direito adquirido (pré-reforma)".to_string(),
        fundamento: "Regras vigentes até 13/11/2019".to_string(),
        elegivel: direito_adquirido,
        rmi: "regras-antigas".to_string(),
        requisitos: vec![format!(
            "Tempo mínimo de {} anos cumprido até {}",
            meses_para_anos(tempo_minimo),
            REFORMA
        )],
        faltas: if direito_adquirido {
            None
        } else {
            Some(FaltasTransicao {
                tempo_meses: Some(tempo_minimo - tempo_ate_reforma),
                ..Default::default()
            })
        },
        observacao: Some(
            "Regras antigas (média com descarte e fator previdenciário quando favorável) não são recalculadas neste comparador."
                .to_string(),
        ),
    });

    let pontos = pontos_exigidos(&sexo, ano_referencia)?;
    let pontos_atuais = meses_para_anos(tempo_total) + meses_para_anos(idade_meses);
    let falta_tempo_pontos = (tempo_minimo - tempo_total).max(0);
    let falta_pontos = (pontos - pontos_atuais).max(0);
    let faltas_pontos = if !filiado_ate_reforma {
        Some(FaltasTransicao {
            aplicavel: Some(false),
            ..Default::default()
        })
    } else if falta_tempo_pontos == 0 && falta_pontos == 0 {
        None
    } else {
        Some(FaltasTransicao {
            tempo_meses: Some(falta_tempo_pontos),
            pontos: Some(falta_pontos),
            ..Default::default()
        })
    };
    regras.push(RegraTransicao {
        id: "pontos".to_string(),
        nome: format!("Transição por pontos ({pontos} pontos em {ano_referencia})"),
        fundamento: "EC 103/2019, art. 15".to_string(),
        elegivel: filiado_ate_reforma && falta_tempo_pontos == 0 && falta_pontos == 0,
        rmi: "coeficiente-progressivo".to_string(),
        requisitos: vec![
            format!("Tempo mínimo de {} anos", meses_para_anos(tempo_minimo)),
            format!(
                "Pontos exigidos em {ano_referencia}: {pontos} (idade {} + tempo {})",
                meses_para_anos(idade_meses),
                meses_para_anos(tempo_total)
            ),
        ],
        faltas: faltas_pontos,
        observacao: None,
    });

    let idade_exigida = idade_exigida_meses(&sexo, ano_referencia)?;
    let falta_idade = (idade_exigida - idade_meses).max(0);
    let faltas_idade = if !filiado_ate_reforma {
        Some(FaltasTransicao {
            aplicavel: Some(false),
            ..Default::default()
        })
    } else if falta_tempo_pontos == 0 && falta_idade == 0 {
        None
    } else {
        Some(FaltasTransicao {
            tempo_meses: Some(falta_tempo_pontos),
            idade_meses: Some(falta_idade),
            ..Default::default()
        })
    };
    regras.push(RegraTransicao {
        id: "idade-progressiva".to_string(),
        nome: format!(
            "Transição por idade progressiva ({} anos em {ano_referencia})",
            format_anos(idade_exigida)
        ),
        fundamento: "EC 103/2019, art. 16".to_string(),
        elegivel: filiado_ate_reforma && falta_tempo_pontos == 0 && falta_idade == 0,
        rmi: "coeficiente-progressivo".to_string(),
        requisitos: vec![
            format!("Tempo mínimo de {} anos", meses_para_anos(tempo_minimo)),
            "Idade mínima progressiva".to_string(),
        ],
        faltas: faltas_idade,
        observacao: None,
    });

    let faltava_50 = (tempo_minimo - tempo_ate_reforma).max(0);
    let aplica_50 = faltava_50 > 0 && faltava_50 < 24;
    let pedagio_50 = (faltava_50 + 1) / 2;
    let faltas_50 = if !aplica_50 {
        Some(FaltasTransicao {
            aplicavel: Some(false),
            ..Default::default()
        })
    } else if tempo_total >= tempo_minimo + pedagio_50 {
        None
    } else {
        Some(FaltasTransicao {
            tempo_meses: Some(tempo_minimo + pedagio_50 - tempo_total),
            ..Default::default()
        })
    };
    regras.push(RegraTransicao {
        id: "pedagio-50".to_string(),
        nome: "Transição por pedágio de 50%".to_string(),
        fundamento: "EC 103/2019, art. 17".to_string(),
        elegivel: aplica_50 && tempo_total >= tempo_minimo + pedagio_50,
        rmi: "fator-previdenciario".to_string(),
        requisitos: vec![
            "Faltavam menos de 2 anos em 13/11/2019".to_string(),
            format!(
                "Pedágio de {pedagio_50} {}",
                plural(pedagio_50, "mês", "meses")
            ),
        ],
        faltas: faltas_50,
        observacao: Some(if aplica_50 {
            "O RMI desta regra usa fator previdenciário (Lei 9.876/1999); o fator exige expectativa de sobrevida do IBGE e não é calculado neste comparador."
                .to_string()
        } else {
            "Regra não aplicável: o segurado não tinha mais de 28 anos (mulher) ou 33 anos (homem) em 13/11/2019."
                .to_string()
        }),
    });

    let aplica_100 = filiado_ate_reforma && tempo_ate_reforma < tempo_minimo;
    let pedagio_100 = faltava_50;
    let idade_100_exigida = pedagio_100_idade(&sexo) * 12;
    let falta_idade_100 = (idade_100_exigida - idade_meses).max(0);
    let falta_tempo_100 = (tempo_minimo + pedagio_100 - tempo_total).max(0);
    let faltas_100 = if !aplica_100 {
        Some(FaltasTransicao {
            aplicavel: Some(false),
            ..Default::default()
        })
    } else if falta_idade_100 == 0 && falta_tempo_100 == 0 {
        None
    } else {
        Some(FaltasTransicao {
            tempo_meses: Some(falta_tempo_100),
            idade_meses: Some(falta_idade_100),
            ..Default::default()
        })
    };
    regras.push(RegraTransicao {
        id: "pedagio-100".to_string(),
        nome: "Transição por pedágio de 100%".to_string(),
        fundamento: "EC 103/2019, art. 20".to_string(),
        elegivel: aplica_100 && falta_idade_100 == 0 && falta_tempo_100 == 0,
        rmi: "100%-media".to_string(),
        requisitos: vec![
            format!("Idade mínima de {} anos", pedagio_100_idade(&sexo)),
            format!("Tempo mínimo de {} anos", meses_para_anos(tempo_minimo)),
            format!(
                "Pedágio de {pedagio_100} {}",
                plural(pedagio_100, "mês", "meses")
            ),
        ],
        faltas: faltas_100,
        observacao: Some("RMI de 100% da média, sem redutor.".to_string()),
    });

    let idade_art18_feminino = (60 * 12 + 6 * (ano_referencia - 2019).max(0)).min(62 * 12);
    let idade_regra_geral = if filiado_ate_reforma {
        if sexo == "feminino" {
            idade_art18_feminino
        } else {
            65 * 12
        }
    } else if sexo == "feminino" {
        62 * 12
    } else {
        65 * 12
    };
    let tempo_contribuicao_regra = if !filiado_ate_reforma && sexo == "masculino" {
        240
    } else {
        180
    };
    let falta_idade_geral = (idade_regra_geral - idade_meses).max(0);
    let falta_carencia = (180 - tempo_total).max(0);
    let falta_tempo_contribuicao = (tempo_contribuicao_regra - tempo_total).max(0);
    let falta_regra = falta_carencia.max(falta_tempo_contribuicao);
    let idade_regra_texto = format_anos(idade_regra_geral);
    let elegivel_permanente = falta_idade_geral == 0 && falta_regra == 0;
    let faltas_permanente = if elegivel_permanente {
        None
    } else {
        Some(FaltasTransicao {
            idade_meses: Some(falta_idade_geral),
            tempo_meses: if falta_tempo_contribuicao > 0 {
                Some(falta_tempo_contribuicao)
            } else {
                None
            },
            carencia_meses: if falta_carencia > 0 {
                Some(falta_carencia)
            } else {
                None
            },
            ..Default::default()
        })
    };
    let observacao_permanente = if filiado_ate_reforma {
        "Regra de transição do art. 18: 15 anos de contribuição e idade progressiva de 60 a 62 anos para a mulher."
            .to_string()
    } else {
        let mut text = format!(
            "Regra permanente do art. 19: {} anos de contribuição e carência de 180 contribuições.",
            tempo_contribuicao_regra / 12
        );
        if filiado_post_inferido {
            text.push_str(" Enquadramento pós-reforma inferido pela ausência de contribuições até 13/11/2019; confira vínculo anterior a 07/1994 não lançado.");
        }
        text
    };
    regras.push(RegraTransicao {
        id: "idade-permanente".to_string(),
        nome: if filiado_ate_reforma {
            format!("Transição por idade ({idade_regra_texto} anos em {ano_referencia})")
        } else {
            format!("Regra permanente por idade ({idade_regra_texto} anos)")
        },
        fundamento: if filiado_ate_reforma {
            "EC 103/2019, art. 18"
        } else {
            "EC 103/2019, art. 19"
        }
        .to_string(),
        elegivel: elegivel_permanente,
        rmi: "coeficiente-progressivo".to_string(),
        requisitos: if filiado_ate_reforma {
            vec![
                format!("Idade mínima de {idade_regra_texto} anos (art. 18)"),
                "15 anos de contribuição".to_string(),
                "Carência de 180 contribuições".to_string(),
            ]
        } else {
            vec![
                format!("Idade mínima de {idade_regra_texto} anos (art. 19)"),
                format!("{} anos de contribuição", tempo_contribuicao_regra / 12),
                "Carência de 180 contribuições".to_string(),
            ]
        },
        faltas: faltas_permanente,
        observacao: Some(observacao_permanente),
    });

    Ok(TransicoesResult {
        referencia,
        sexo,
        idade_meses,
        idade_anos: meses_para_anos(idade_meses),
        tempo_total_meses: tempo_total,
        tempo_total_anos: meses_para_anos(tempo_total),
        tempo_ate_reforma_meses: tempo_ate_reforma,
        regras,
        observacoes: vec![
            "Tempo apurado por competências: não considera concomitância, tempo especial, rural ou militar; confira o CNIS.".to_string(),
            "Projeções usam a idade e o tempo atuais; a data de aposentadoria futura exige simulação com contribuições contínuas.".to_string(),
            "Pedágio de 50% depende de fator previdenciário (expectativa de sobrevida do IBGE), não calculado aqui.".to_string(),
        ],
    })
}
