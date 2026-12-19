//! Conferência e auditoria de séries de índices econômicos contra tabela
//! oficial (ex.: Fábrica de Cálculos · TRF3), sem chamadas de rede.
//!
//! Espelha `lib/calc/conferencia-indices.mjs` do ATRIUM Senda, acrescentando
//! detecção explícita de todas as lacunas de competência na janela auditada e
//! alertas determinísticos.

use crate::calendar::{assert_period_value, month_after};
use crate::civel::CivelResult;
use crate::decimal::{abs, add, div, mul, parse_dec, sub, to_fixed_string, Decimal, RoundingMode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Tolerância padrão da conferência (0,001 = 0,10%).
pub const TOLERANCIA_CONFERENCIA_STR: &str = "0.001";

/// Limite de segurança de meses percorridos em uma única janela de auditoria.
pub const MAX_MESES_CONFERENCIA: usize = 2_400;

/// Erro determinístico de conferência de índices.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConferenciaError(pub String);

impl ConferenciaError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Mapeamento de uma série de correção do motor cível para a coluna da tabela oficial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerieOficialConfig {
    /// Nome da série emitida pelo motor cível.
    pub serie: &'static str,
    /// Nome da coluna na tabela oficial.
    pub coluna: &'static str,
    /// Rótulo amigável em pt-BR.
    pub rotulo: &'static str,
    /// Quando verdadeiro, a coluna já traz o fator multiplicativo do mês (ex.: SELIC).
    pub fator: bool,
}

/// Séries oficiais suportadas pela conferência contra a tabela da Fábrica de Cálculos (TRF3).
pub const SERIES_OFICIAIS: &[SerieOficialConfig] = &[
    SerieOficialConfig {
        serie: "IPCA",
        coluna: "ipca",
        rotulo: "IPCA",
        fator: false,
    },
    SerieOficialConfig {
        serie: "INPC",
        coluna: "inpc",
        rotulo: "INPC",
        fator: false,
    },
    SerieOficialConfig {
        serie: "IGP-M",
        coluna: "igpm",
        rotulo: "IGP-M",
        fator: false,
    },
    SerieOficialConfig {
        serie: "IGP-DI",
        coluna: "igpdi",
        rotulo: "IGP-DI",
        fator: false,
    },
    SerieOficialConfig {
        serie: "IPCA-E",
        coluna: "ipcae",
        rotulo: "IPCA-E",
        fator: false,
    },
    SerieOficialConfig {
        serie: "SELIC",
        coluna: "fatorSelic",
        rotulo: "SELIC",
        fator: true,
    },
    SerieOficialConfig {
        serie: "TAXA-LEGAL",
        coluna: "taxaLegal",
        rotulo: "Taxa legal",
        fator: false,
    },
    SerieOficialConfig {
        serie: "taxa-legal (SGS 29543)",
        coluna: "taxaLegal",
        rotulo: "Taxa legal",
        fator: false,
    },
];

/// Localiza a configuração oficial de uma série, se existir.
pub fn serie_oficial_config(serie: &str) -> Option<&'static SerieOficialConfig> {
    SERIES_OFICIAIS.iter().find(|cfg| cfg.serie == serie)
}

/// Opções determinísticas da conferência de índices.
#[derive(Debug, Clone, Default)]
pub struct ConferenciaOpcoes {
    /// Tolerância relativa (fração decimal; padrão `0.001` = `0,10%`).
    pub tolerancia: Option<String>,
    /// Carimbo ISO RFC3339 opcional para tornar `geradoEm` determinístico.
    pub agora: Option<String>,
}

/// Identificação da fonte oficial usada na conferência.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FonteConferenciaMeta {
    /// Nome da fonte oficial.
    pub nome: String,
    /// Nome da tabela consultada.
    pub tabela: String,
}

/// Janela consolidada de competências conferidas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntervaloCompetencias {
    /// Competência inicial (`AAAA-MM`).
    pub de: String,
    /// Competência final (`AAAA-MM`).
    pub ate: String,
}

/// Resultado da conferência para uma única fonte/segmento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoFonteConferencia {
    /// Série conferida.
    pub serie: Option<String>,
    /// Competência inicial (`AAAA-MM`).
    pub de: Option<String>,
    /// Competência final (`AAAA-MM`).
    pub ate: Option<String>,
    /// Situação (`confere`, `divergente`, `sem-dado`, `sem-fonte`, `ignorado`).
    pub status: String,
    /// Fator apurado na tabela oficial (12 casas).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fator_oficial: Option<String>,
    /// Fator apurado pelo motor do ATRIUM (12 casas).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fator_atrium: Option<String>,
    /// Diferença percentual relativa (`(oficial / atrium - 1) * 100`, 6 casas).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diferenca_percentual: Option<String>,
    /// Primeira competência ausente na tabela oficial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub faltante: Option<String>,
    /// Todas as competências sem dado dentro da janela `de..=ate`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lacunas: Vec<String>,
    /// Motivo explicativo em pt-BR quando houver ressalva/divergência.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
}

/// Contagem consolidada dos resultados da conferência.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumoConferencia {
    /// Quantidade de fontes que conferem dentro da tolerância.
    pub conferem: usize,
    /// Quantidade de fontes divergentes acima da tolerância.
    pub divergentes: usize,
    /// Quantidade de fontes com dados ausentes na tabela oficial.
    pub sem_dado: usize,
    /// Quantidade de fontes sem coluna equivalente na tabela oficial.
    pub sem_fonte: usize,
    /// Quantidade de fontes ignoradas (ex.: fontes de juros).
    pub ignoradas: usize,
}

/// Resultado completo da conferência oficial de índices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConferenciaResultado {
    /// Indica que a tabela oficial estava disponível para conferência.
    pub disponivel: bool,
    /// Metadados da fonte oficial.
    pub fonte: FonteConferenciaMeta,
    /// Tolerância percentual formatada com 2 casas (ex.: `"0.10"`).
    pub tolerancia_percentual: String,
    /// Menor e maior competências presentes nas fontes.
    pub competencias: Option<IntervaloCompetencias>,
    /// Última competência `AAAA-MM` presente na tabela oficial.
    pub ultima_competencia_oficial: Option<String>,
    /// Resultados individuais por fonte.
    pub fontes: Vec<ResultadoFonteConferencia>,
    /// Resumo numérico por situação.
    pub resumo: ResumoConferencia,
    /// Alertas determinísticos produzidos durante a auditoria.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alertas: Vec<String>,
    /// Carimbo de geração (RFC3339 quando informado).
    pub gerado_em: String,
}

fn is_period_key(key: &str) -> bool {
    assert_period_value(key, "competência").is_ok()
}

fn valor_raw_para_texto(raw: &Value) -> Option<String> {
    match raw {
        Value::Null => None,
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn fator_do_atrium(calculo: &Value, serie: &str, de: &str, ate: &str) -> Option<String> {
    let memoria = calculo.get("memoria")?.as_array()?;
    for entry in memoria {
        if entry.get("tipo").and_then(Value::as_str) != Some("correcao") {
            continue;
        }
        let Some(segmentos) = entry.get("segmentos").and_then(Value::as_array) else {
            continue;
        };
        for seg in segmentos {
            if seg.get("serie").and_then(Value::as_str) == Some(serie)
                && seg.get("de").and_then(Value::as_str) == Some(de)
                && seg.get("ate").and_then(Value::as_str) == Some(ate)
            {
                if let Some(fator) = seg.get("fator").and_then(Value::as_str) {
                    return Some(fator.to_string());
                }
            }
        }
    }
    None
}

fn intervalo_de_competencias(fontes: &[Value]) -> Option<IntervaloCompetencias> {
    let mut de: Option<String> = None;
    let mut ate: Option<String> = None;
    for fonte in fontes {
        let Some(f_de) = fonte
            .get("de")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && is_period_key(s))
        else {
            continue;
        };
        let Some(f_ate) = fonte
            .get("ate")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && is_period_key(s))
        else {
            continue;
        };
        if de.as_deref().is_none_or(|cur| f_de < cur) {
            de = Some(f_de.to_string());
        }
        if ate.as_deref().is_none_or(|cur| f_ate > cur) {
            ate = Some(f_ate.to_string());
        }
    }
    match (de, ate) {
        (Some(d), Some(a)) => Some(IntervaloCompetencias { de: d, ate: a }),
        _ => None,
    }
}

fn ultima_competencia_da_tabela(tabela: &Map<String, Value>) -> Option<String> {
    tabela
        .keys()
        .filter(|key| is_period_key(key))
        .max()
        .cloned()
}

fn parse_tolerancia(opcoes: &ConferenciaOpcoes) -> Result<Decimal, ConferenciaError> {
    let raw = opcoes
        .tolerancia
        .as_deref()
        .unwrap_or(TOLERANCIA_CONFERENCIA_STR)
        .trim();
    let tolerancia = parse_dec(raw).map_err(|_| {
        ConferenciaError::new(format!("Tolerância de conferência inválida: {raw}."))
    })?;
    if tolerancia.is_negative() {
        return Err(ConferenciaError::new(
            "Tolerância de conferência não pode ser negativa.",
        ));
    }
    Ok(tolerancia)
}

fn gerar_carimbo_padrao(opcoes: &ConferenciaOpcoes) -> String {
    if let Some(agora) = &opcoes.agora {
        let trimmed = agora.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond()
    )
}

/// Lista todas as competências sem valor válido para `coluna` entre `de` e `ate` (inclusive).
pub fn detectar_lacunas_competencia(
    tabela: &Value,
    de: &str,
    ate: &str,
    coluna: &str,
) -> Result<Vec<String>, ConferenciaError> {
    let Some(map) = tabela.as_object() else {
        return Err(ConferenciaError::new(
            "Tabela oficial de índices ausente ou inválida.",
        ));
    };
    assert_period_value(de, "competência inicial")
        .map_err(|e| ConferenciaError::new(e.to_string()))?;
    assert_period_value(ate, "competência final")
        .map_err(|e| ConferenciaError::new(e.to_string()))?;
    if de > ate {
        return Err(ConferenciaError::new(format!(
            "Competência inicial {de} é posterior à final {ate}."
        )));
    }
    let mut lacunas = Vec::new();
    let mut cursor = de.to_string();
    let mut passos = 0usize;
    while cursor.as_str() <= ate {
        passos += 1;
        if passos > MAX_MESES_CONFERENCIA {
            return Err(ConferenciaError::new(format!(
                "Intervalo excede o limite de {MAX_MESES_CONFERENCIA} competências para auditoria."
            )));
        }
        let presente = map
            .get(&cursor)
            .and_then(Value::as_object)
            .and_then(|row| row.get(coluna))
            .and_then(valor_raw_para_texto)
            .is_some();
        if !presente {
            lacunas.push(cursor.clone());
        }
        if cursor == ate {
            break;
        }
        cursor = month_after(&cursor).map_err(|e| ConferenciaError::new(e.to_string()))?;
    }
    Ok(lacunas)
}

/// Confere os fatores de correção de um resultado cível (em JSON) contra uma tabela oficial injetada.
pub fn conferir_indices_oficiais(
    calculo: &Value,
    tabela: &Value,
    opcoes: &ConferenciaOpcoes,
) -> Result<ConferenciaResultado, ConferenciaError> {
    let Some(tabela_map) = tabela.as_object() else {
        return Err(ConferenciaError::new(
            "Tabela oficial de índices ausente ou inválida.",
        ));
    };
    let tolerancia = parse_tolerancia(opcoes)?;
    let fontes = calculo
        .get("fontes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let um = Decimal::one();
    let cem = Decimal::from_i64(100);
    let mut resultados = Vec::with_capacity(fontes.len());
    let mut resumo = ResumoConferencia::default();
    let mut alertas = Vec::new();

    for fonte in &fontes {
        let serie_opt = fonte
            .get("serie")
            .and_then(Value::as_str)
            .map(str::to_string);
        let de_opt = fonte.get("de").and_then(Value::as_str).map(str::to_string);
        let ate_opt = fonte.get("ate").and_then(Value::as_str).map(str::to_string);

        let Some(serie) = serie_opt.as_deref() else {
            resumo.sem_fonte += 1;
            alertas.push("Fonte sem identificação de série.".to_string());
            resultados.push(ResultadoFonteConferencia {
                serie: None,
                de: de_opt,
                ate: ate_opt,
                status: "sem-fonte".to_string(),
                fator_oficial: None,
                fator_atrium: None,
                diferenca_percentual: None,
                faltante: None,
                lacunas: Vec::new(),
                motivo: Some("Série sem coluna equivalente na tabela oficial.".to_string()),
            });
            continue;
        };

        let Some(config) = serie_oficial_config(serie) else {
            resumo.sem_fonte += 1;
            alertas.push(format!(
                "Série {serie} sem coluna equivalente na tabela oficial."
            ));
            resultados.push(ResultadoFonteConferencia {
                serie: serie_opt,
                de: de_opt,
                ate: ate_opt,
                status: "sem-fonte".to_string(),
                fator_oficial: None,
                fator_atrium: None,
                diferenca_percentual: None,
                faltante: None,
                lacunas: Vec::new(),
                motivo: Some("Série sem coluna equivalente na tabela oficial.".to_string()),
            });
            continue;
        };

        let (Some(de), Some(ate)) = (de_opt.as_deref(), ate_opt.as_deref()) else {
            resumo.ignoradas += 1;
            resultados.push(ResultadoFonteConferencia {
                serie: serie_opt,
                de: de_opt,
                ate: ate_opt,
                status: "ignorado".to_string(),
                fator_oficial: None,
                fator_atrium: None,
                diferenca_percentual: None,
                faltante: None,
                lacunas: Vec::new(),
                motivo: Some(
                    "Fonte de juros; a conferência cobre a correção monetária.".to_string(),
                ),
            });
            continue;
        };

        let Some(fator_atrium_raw) = fator_do_atrium(calculo, serie, de, ate) else {
            resumo.ignoradas += 1;
            resultados.push(ResultadoFonteConferencia {
                serie: serie_opt,
                de: de_opt,
                ate: ate_opt,
                status: "ignorado".to_string(),
                fator_oficial: None,
                fator_atrium: None,
                diferenca_percentual: None,
                faltante: None,
                lacunas: Vec::new(),
                motivo: Some(
                    "Fonte de juros; a conferência cobre a correção monetária.".to_string(),
                ),
            });
            continue;
        };

        if !is_period_key(de) || !is_period_key(ate) || de > ate {
            resumo.sem_dado += 1;
            let motivo = format!("Intervalo de competências inválido para {serie}: {de} a {ate}.");
            alertas.push(motivo.clone());
            resultados.push(ResultadoFonteConferencia {
                serie: serie_opt,
                de: de_opt,
                ate: ate_opt,
                status: "sem-dado".to_string(),
                fator_oficial: None,
                fator_atrium: None,
                diferenca_percentual: None,
                faltante: None,
                lacunas: Vec::new(),
                motivo: Some(motivo),
            });
            continue;
        }

        let mut fator_oficial = Decimal::one();
        let mut lacunas = Vec::new();
        let mut erro_valor: Option<String> = None;
        let mut cursor = de.to_string();
        let mut passos = 0usize;

        while cursor.as_str() <= ate {
            passos += 1;
            if passos > MAX_MESES_CONFERENCIA {
                return Err(ConferenciaError::new(format!(
                    "Intervalo da série {serie} excede o limite de {MAX_MESES_CONFERENCIA} competências."
                )));
            }
            let raw_text = tabela_map
                .get(&cursor)
                .and_then(Value::as_object)
                .and_then(|row| row.get(config.coluna))
                .and_then(valor_raw_para_texto);
            let Some(texto) = raw_text else {
                lacunas.push(cursor.clone());
                if cursor == ate {
                    break;
                }
                cursor = month_after(&cursor).map_err(|e| ConferenciaError::new(e.to_string()))?;
                continue;
            };
            if lacunas.is_empty() {
                match parse_dec(&texto) {
                    Ok(valor) => {
                        let fator_mes = if config.fator {
                            valor
                        } else {
                            add(&um, &valor)
                        };
                        fator_oficial = mul(&fator_oficial, &fator_mes);
                    }
                    Err(_) => {
                        erro_valor = Some(format!(
                            "Valor inválido de {} na tabela oficial em {}: {}.",
                            config.rotulo, cursor, texto
                        ));
                        break;
                    }
                }
            }
            if cursor == ate {
                break;
            }
            cursor = month_after(&cursor).map_err(|e| ConferenciaError::new(e.to_string()))?;
        }

        if let Some(motivo) = erro_valor {
            resumo.sem_dado += 1;
            alertas.push(motivo.clone());
            resultados.push(ResultadoFonteConferencia {
                serie: serie_opt,
                de: de_opt,
                ate: ate_opt,
                status: "sem-dado".to_string(),
                fator_oficial: None,
                fator_atrium: None,
                diferenca_percentual: None,
                faltante: None,
                lacunas,
                motivo: Some(motivo),
            });
            continue;
        }

        if let Some(faltante) = lacunas.first().cloned() {
            resumo.sem_dado += 1;
            let motivo = format!("Tabela oficial sem {} para {}.", config.rotulo, faltante);
            if lacunas.len() > 1 {
                alertas.push(format!(
                    "{} ({} lacunas detectadas em {}..{}).",
                    motivo,
                    lacunas.len(),
                    de,
                    ate
                ));
            } else {
                alertas.push(motivo.clone());
            }
            resultados.push(ResultadoFonteConferencia {
                serie: serie_opt,
                de: de_opt,
                ate: ate_opt,
                status: "sem-dado".to_string(),
                fator_oficial: None,
                fator_atrium: None,
                diferenca_percentual: None,
                faltante: Some(faltante),
                lacunas,
                motivo: Some(motivo),
            });
            continue;
        }

        let engine = parse_dec(&fator_atrium_raw).map_err(|_| {
            ConferenciaError::new(format!(
                "Fator do ATRIUM inválido para a série {serie}: {fator_atrium_raw}."
            ))
        })?;
        if engine.is_zero() {
            resumo.divergentes += 1;
            let motivo = format!(
                "Fator do ATRIUM igual a zero para a série {serie} ({de} a {ate}); comparação relativa indisponível."
            );
            alertas.push(motivo.clone());
            resultados.push(ResultadoFonteConferencia {
                serie: serie_opt,
                de: de_opt,
                ate: ate_opt,
                status: "divergente".to_string(),
                fator_oficial: Some(
                    to_fixed_string(&fator_oficial, 12, RoundingMode::HalfUp)
                        .map_err(|e| ConferenciaError::new(e.to_string()))?,
                ),
                fator_atrium: Some(
                    to_fixed_string(&engine, 12, RoundingMode::HalfUp)
                        .map_err(|e| ConferenciaError::new(e.to_string()))?,
                ),
                diferenca_percentual: None,
                faltante: None,
                lacunas: Vec::new(),
                motivo: Some(motivo),
            });
            continue;
        }

        let razao =
            div(&fator_oficial, &engine).map_err(|e| ConferenciaError::new(e.to_string()))?;
        let diferenca = sub(&razao, &um);
        let confere = abs(&diferenca).lte(&tolerancia);
        let diferenca_pct = to_fixed_string(&mul(&diferenca, &cem), 6, RoundingMode::HalfUp)
            .map_err(|e| ConferenciaError::new(e.to_string()))?;
        let fator_oficial_str = to_fixed_string(&fator_oficial, 12, RoundingMode::HalfUp)
            .map_err(|e| ConferenciaError::new(e.to_string()))?;
        let fator_atrium_str = to_fixed_string(&engine, 12, RoundingMode::HalfUp)
            .map_err(|e| ConferenciaError::new(e.to_string()))?;

        let motivo = if confere {
            resumo.conferem += 1;
            None
        } else {
            resumo.divergentes += 1;
            let msg = "Fator do ATRIUM difere da tabela oficial acima da tolerância; confira a série antes de usar.".to_string();
            alertas.push(format!(
                "Divergência em {serie} ({de} a {ate}): {diferenca_pct}%."
            ));
            Some(msg)
        };

        resultados.push(ResultadoFonteConferencia {
            serie: serie_opt,
            de: de_opt,
            ate: ate_opt,
            status: if confere { "confere" } else { "divergente" }.to_string(),
            fator_oficial: Some(fator_oficial_str),
            fator_atrium: Some(fator_atrium_str),
            diferenca_percentual: Some(diferenca_pct),
            faltante: None,
            lacunas: Vec::new(),
            motivo,
        });
    }

    let competencias = intervalo_de_competencias(&fontes);
    let ultima_oficial = ultima_competencia_da_tabela(tabela_map);
    if let (Some(intervalo), Some(ultima)) = (&competencias, &ultima_oficial) {
        if ultima.as_str() < intervalo.ate.as_str() {
            alertas.push(format!(
                "Tabela oficial encerra em {ultima}, antes do fim da janela do cálculo ({}).",
                intervalo.ate
            ));
        }
    }

    let tolerancia_percentual = to_fixed_string(&mul(&tolerancia, &cem), 2, RoundingMode::HalfUp)
        .map_err(|e| ConferenciaError::new(e.to_string()))?;

    Ok(ConferenciaResultado {
        disponivel: true,
        fonte: FonteConferenciaMeta {
            nome: "Fábrica de Cálculos (TRF3)".to_string(),
            tabela: "tabela".to_string(),
        },
        tolerancia_percentual,
        competencias,
        ultima_competencia_oficial: ultima_oficial,
        fontes: resultados,
        resumo,
        alertas,
        gerado_em: gerar_carimbo_padrao(opcoes),
    })
}

/// Atalho tipado para conferir diretamente um `CivelResult` contra a tabela oficial JSON.
pub fn conferir_indices_civel(
    calculo: &CivelResult,
    tabela: &Value,
    opcoes: &ConferenciaOpcoes,
) -> Result<ConferenciaResultado, ConferenciaError> {
    let valor = serde_json::to_value(calculo).map_err(|e| ConferenciaError::new(e.to_string()))?;
    conferir_indices_oficiais(&valor, tabela, opcoes)
}
