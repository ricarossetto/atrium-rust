//! Motor LC 142/2013 de grau constante (perfil versionado
//! `lc142-constant-grade-v1`, política `rgps-core-observational-v1`).
//!
//! Porta `lib/calc/lc142.mjs` com o contrato observado no oráculo sintético
//! (34 cenários; origem previdenciar.io, MIT — ver relatório). Não certifica
//! concessão, deficiência, carência jurídica ou direito adquirido.

use crate::calendar::{
    covered_competences, duration_until, merge_periods, next_competence_lc142,
    parse_iso_date_lc142, period_days_30_360, salary_days_30_360, DateParts,
};
use crate::decimal::{add, div, mul, parse_dec, round_to, Decimal, RoundingMode};
use crate::lc142_overlays::{validate_contribution_review, validate_source_links};
use crate::lc142_snapshot::{
    fator_de_correcao, fator_truncado_6, index_snapshot, money_2, parse_hipotese_decimal,
    validate_snapshot, MAX_COMPETENCIAS_PBC, MAX_SALARIOS, MAX_VINCULOS,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Erro determinístico LC 142.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Lc142Error(pub String);

impl Lc142Error {
    /// Cria erro com mensagem determinística.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Identificador versionado do perfil.
pub const LC142_ENGINE_ID: &str = "lc142-constant-grade-v1";
/// Versão da política.
pub const LC142_POLICY_VERSION: &str = "rgps-core-observational-v1";
/// Coeficiente declarado do perfil.
pub const LC142_COEFICIENTE: &str = "100.00";

fn policy_instance_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d{4}-\d{2}$").expect("regex competência"))
}

fn tempo_exigido_anos(grau: &str, sexo: &str) -> Option<i64> {
    let (masculino, feminino) = match grau {
        "grave" => (25, 20),
        "moderada" => (29, 24),
        "leve" => (33, 28),
        _ => return None,
    };
    match sexo {
        "masculino" => Some(masculino),
        "feminino" => Some(feminino),
        _ => None,
    }
}

fn normalizar_texto(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.trim().to_lowercase(),
        _ => String::new(),
    }
}

fn texto_nao_vazio(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(s)) => !s.trim().is_empty(),
        _ => false,
    }
}

fn string_field(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

fn bool_field(value: Option<&Value>) -> bool {
    value.and_then(Value::as_bool).unwrap_or(false)
}

/// Política normalizada com padrões do contrato.
struct Policy {
    version: String,
    calculation_date: String,
    correction_month: String,
    assumptions_confirmed: bool,
    review_evidence: String,
    disability_all_periods: bool,
    disability_evidence: String,
    rgps_confirmed: bool,
    project_open_links: bool,
    ongoing_evidence: String,
    fill_missing_minimum: bool,
    missing_salary_evidence: String,
    project_at_known_ceiling: bool,
    projection_evidence: String,
    historical_negative_policy: String,
    #[allow(dead_code)]
    apply_inss_overrides: bool,
    snapshot: Value,
    raw: Value,
}

fn normalizar_politica(raw: Option<&Value>) -> Policy {
    let empty = Value::Null;
    let policy = match raw {
        Some(Value::Object(object)) => Value::Object(object.clone()),
        _ => empty,
    };
    let snapshot = policy.get("snapshot").cloned().unwrap_or(Value::Null);
    let raw_obj = policy.clone();
    Policy {
        version: string_field(policy.get("version")),
        calculation_date: string_field(policy.get("calculation_date")),
        correction_month: string_field(policy.get("correction_month")),
        assumptions_confirmed: bool_field(policy.get("assumptions_confirmed")),
        review_evidence: string_field(policy.get("review_evidence")),
        disability_all_periods: bool_field(policy.get("disability_all_periods")),
        disability_evidence: string_field(policy.get("disability_evidence")),
        rgps_confirmed: bool_field(policy.get("rgps_confirmed")),
        project_open_links: bool_field(policy.get("project_open_links")),
        ongoing_evidence: string_field(policy.get("ongoing_evidence")),
        fill_missing_minimum: bool_field(policy.get("fill_missing_minimum")),
        missing_salary_evidence: string_field(policy.get("missing_salary_evidence")),
        project_at_known_ceiling: bool_field(policy.get("project_at_known_ceiling")),
        projection_evidence: string_field(policy.get("projection_evidence")),
        historical_negative_policy: string_field(policy.get("historical_negative_policy")),
        apply_inss_overrides: bool_field(policy.get("apply_inss_overrides")),
        snapshot,
        raw: raw_obj,
    }
}

#[derive(Debug, Clone)]
struct Blocker {
    code: String,
    field: String,
    message: String,
}

fn blocked_envelope(blockers: &[Blocker], warnings: Vec<Value>) -> Value {
    let mut missing = Vec::new();
    for blocker in blockers {
        if !missing.contains(&blocker.code) {
            missing.push(blocker.code.clone());
        }
    }
    let blockers_json: Vec<Value> = blockers
        .iter()
        .map(|blocker| {
            json!({
                "code": blocker.code,
                "field": blocker.field,
                "message": blocker.message
            })
        })
        .collect();
    json!({
        "status": "blocked",
        "rule_review_status": "unvalidated",
        "policy_version": LC142_POLICY_VERSION,
        "legal_validation_performed": false,
        "data": null,
        "missing": missing,
        "blockers": blockers_json,
        "warnings": warnings
    })
}

/// Interpreta `options.rule_policy` (string JSON) sem inventar política.
pub fn parse_rule_policy(raw_policy: Option<&Value>) -> Result<Option<Value>, Lc142Error> {
    let text = match raw_policy {
        Some(Value::String(s)) => s.trim().to_string(),
        _ => String::new(),
    };
    if !text.starts_with('{') {
        return Ok(None);
    }
    let parsed: Value = serde_json::from_str(&text)
        .map_err(|_| Lc142Error::new("Política de cálculo inválida."))?;
    if !parsed.is_object() {
        return Err(Lc142Error::new("Política de cálculo inválida."));
    }
    Ok(Some(parsed))
}

fn from_centavos_para_decimal(value: &Value) -> Result<Decimal, Lc142Error> {
    let text = match value {
        Value::Number(number) => number.to_string(),
        Value::String(s) => s.clone(),
        _ => return Err(Lc142Error::new("Valor de contribuição inválido.")),
    };
    let parsed =
        parse_dec(&text).map_err(|_| Lc142Error::new("Valor de contribuição inválido."))?;
    let scale = crate::decimal::pow10(18);
    let truncated = parsed.raw() / &scale;
    let integer_part = Decimal::from_raw(truncated * scale);
    integer_part
        .div(&Decimal::from_i64(100))
        .map_err(|e| Lc142Error::new(e.to_string()))
}

fn from_reais_para_decimal(value: &Value) -> Result<Decimal, Lc142Error> {
    let text = match value {
        Value::Number(number) => number.to_string(),
        Value::String(s) => s.clone(),
        _ => return Err(Lc142Error::new("Valor de contribuição inválido.")),
    };
    parse_dec(&text).map_err(|_| Lc142Error::new("Valor de contribuição inválido."))
}

fn parse_dib_value(value: Option<&Value>) -> Result<(DateParts, String), Lc142Error> {
    let Some(Value::String(text)) = value else {
        return Err(Lc142Error::new("Data ISO inválida."));
    };
    let parts = parse_iso_date_lc142(text).map_err(|e| Lc142Error::new(e.0))?;
    Ok((parts, text.clone()))
}

struct LinhaPbc {
    competencia: String,
    salario: String,
    teto: String,
    considerado: String,
    indice: String,
    corrigido: String,
    origem: String,
    dias: i64,
    fonte: String,
    descartada: bool,
}

/// Calcula o cenário LC 142 (envelope experimental ou bloqueado).
pub fn calculate_lc142(
    calculation: &Value,
    lc142_policy: Option<&Value>,
) -> Result<Value, Lc142Error> {
    if !calculation.is_object() {
        return Err(Lc142Error::new("Cenário de cálculo inválido."));
    }
    // Aceita tanto o objeto do perfil direto quanto o envelope `{lc142: {...}}`.
    let policy_ref: Option<&Value> = match lc142_policy {
        Some(value @ Value::Object(obj)) => match obj.get("lc142") {
            Some(inner @ Value::Object(_)) => Some(inner),
            _ => Some(value),
        },
        other => other,
    };
    let policy = normalizar_politica(policy_ref);
    let policy_value = policy.raw.clone();
    let mut blockers: Vec<Blocker> = Vec::new();
    macro_rules! issue {
        ($code:expr, $field:expr, $message:expr $(,)?) => {
            blockers.push(Blocker {
                code: $code.to_string(),
                field: $field.to_string(),
                message: $message.to_string(),
            })
        };
    }

    // 1. Guardas de hipótese e documentação.
    if normalizar_texto(calculation.get("kind")) != "rgps" {
        issue!("lc142_kind", "kind", "Cenário LC 142 exige RGPS.");
    }
    if policy.version != LC142_ENGINE_ID
        || !policy.assumptions_confirmed
        || policy.review_evidence.trim().is_empty()
    {
        issue!(
            "lc142_review",
            "options.rule_policy.lc142",
            "Confirme as premissas e a referência documental deste cenário.",
        );
    }
    if !policy.disability_all_periods || policy.disability_evidence.trim().is_empty() {
        issue!(
            "lc142_disability_periods",
            "disability",
            "Esta versão exige um grau constante em todos os períodos, declarado e documentado. Graus mistos/conversões não são presumidos.",
        );
    }
    if !policy.rgps_confirmed {
        issue!(
            "lc142_regime",
            "cnis.links",
            "Confirme documentalmente o regime dos períodos; ausência de PRPPS não comprova RGPS.",
        );
    }

    // 2. Parâmetros do segurado.
    let sexo = normalizar_texto(calculation.get("sex"));
    let grau = normalizar_texto(calculation.get("disability"));
    let anos_exigidos = tempo_exigido_anos(&grau, &sexo).unwrap_or(0);
    if anos_exigidos == 0 {
        issue!(
            "lc142_parameters",
            "identity",
            "Sexo e grau de deficiência precisam ser declarados.",
        );
    }
    let nascimento_raw = calculation
        .get("identity")
        .and_then(|i| i.get("birth_date"))
        .cloned()
        .unwrap_or(Value::Null);
    let nascimento: Option<DateParts> = match &nascimento_raw {
        Value::String(text) => Some(parse_iso_date_lc142(text).map_err(|e| Lc142Error::new(e.0))?),
        _ => None,
    };
    if nascimento.is_none() {
        issue!(
            "lc142_birth",
            "identity.birth_date",
            "Confirme a data de nascimento.",
        );
    }
    let (dib, dib_iso) = parse_dib_value(calculation.get("dib"))?;
    let policy_calculation_date = policy.calculation_date.clone();
    let _ = parse_iso_date_lc142(&policy_calculation_date).map_err(|e| Lc142Error::new(e.0))?;
    if !policy_instance_re().is_match(&policy.correction_month) {
        return Err(Lc142Error::new("Competência AAAA-MM inválida."));
    }
    let mes_correcao_esperado = if policy_calculation_date.len() >= 7 {
        policy_calculation_date[0..7].to_string()
    } else {
        String::new()
    };
    let dib_calc = match calculation.get("dib") {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    if policy_calculation_date > dib_calc || policy.correction_month != mes_correcao_esperado {
        issue!(
            "lc142_reference",
            "calculation_date",
            "A data-base deve ser anterior ou igual à DIB e corresponder ao mês da correção.",
        );
    }
    if !["preserve", "floor_before_1999_12"].contains(&policy.historical_negative_policy.as_str()) {
        issue!(
            "lc142_method",
            "historical_negative_policy",
            "Selecione o tratamento histórico das variações negativas.",
        );
    }

    // 3. Opções de workspace que este motor não usa.
    let options = calculation.get("options").and_then(Value::as_object);
    let options_unsupported = [
        "interest_rate",
        "interest_kind",
        "fees_percent",
        "fees_fixed",
        "prescription_date",
        "reference_base",
    ]
    .iter()
    .any(|key| texto_nao_vazio(options.and_then(|o| o.get(*key))))
        || options
            .and_then(|o| o.get("include_thirteenth"))
            .and_then(Value::as_bool)
            == Some(true);
    if options_unsupported {
        issue!(
            "workspace_options_unsupported",
            "options",
            "Juros, honorários e atrasados são separados da RMI; parâmetros antigos não serão ignorados.",
        );
    }

    // 4. Overlays documentais.
    validate_source_links(calculation)?;
    let review = calculation
        .get("contribution_review")
        .filter(|v| !v.is_null());
    if let Some(review_value) = review {
        validate_contribution_review(review_value, calculation)?;
        if review_value.get("applied").and_then(Value::as_bool) != Some(true) {
            issue!(
                "contribution_review_unapplied",
                "contribution_review",
                "Aplique o livro revisado antes de calcular.",
            );
        }
    }

    // 5. Snapshot.
    if policy.snapshot.is_null() {
        issue!(
            "lc142_snapshot",
            "snapshot",
            "Consulte os índices e limites públicos antes de executar.",
        );
        return Ok(blocked_envelope(&blockers, Vec::new()));
    }
    validate_snapshot(&policy.snapshot)?;
    if string_field(policy.snapshot.get("through")) != policy.correction_month {
        issue!(
            "lc142_snapshot_date",
            "snapshot.through",
            "Snapshot pertence a outro mês de referência.",
        );
    }

    // 6. Origem CNIS.
    let cnis = calculation.get("cnis").filter(|v| !v.is_null());
    let Some(cnis) = cnis else {
        issue!(
            "lc142_source",
            "cnis",
            "Esta versão do cenário requer origem CNIS preservada.",
        );
        return Ok(blocked_envelope(&blockers, Vec::new()));
    };
    let cnis_links = cnis
        .get("links")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let salary_entries = cnis
        .get("salary_entries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let salary_months: Map<String, Value> = cnis
        .get("salary_months")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if cnis_links.iter().any(|link| {
        link.get("prpps").and_then(Value::as_bool) == Some(true)
            || link
                .get("excluded_from_validated_domain")
                .and_then(Value::as_bool)
                == Some(true)
    }) {
        issue!(
            "lc142_ctc",
            "cnis.links",
            "CTC/regime próprio não são convertidos automaticamente neste cenário.",
        );
    }
    if cnis_links.len() > MAX_VINCULOS || salary_months.len() > MAX_SALARIOS {
        return Err(Lc142Error::new(
            "Quantidade de vínculos/salários excede o cenário suportado.",
        ));
    }
    if salary_entries.iter().any(|entry| {
        entry.get("amount_kind").and_then(Value::as_str) == Some("contribution_column_unresolved")
    }) {
        issue!(
            "lc142_salary_column",
            "cnis.salary_entries",
            "Há valores de contribuição sem salário identificado; não inferir salário pela alíquota.",
        );
    }

    // 7. Trechos de vínculo.
    let manual_links = calculation
        .get("manual_links")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if manual_links.len() > MAX_VINCULOS {
        return Err(Lc142Error::new(
            "Vínculos manuais excedem o limite do cenário (2000).",
        ));
    }
    let mut intervalos: Vec<(String, String)> = Vec::new();
    if manual_links.is_empty() {
        for link in &cnis_links {
            let start_raw = link.get("start_date");
            let Some(Value::String(start_iso)) = start_raw else {
                issue!(
                    "lc142_link_start",
                    "cnis.links",
                    "Início de vínculo ausente."
                );
                continue;
            };
            if start_iso.is_empty() {
                issue!(
                    "lc142_link_start",
                    "cnis.links",
                    "Início de vínculo ausente."
                );
                continue;
            }
            let end_iso: String = match link.get("end_date") {
                Some(Value::String(s)) if !s.is_empty() => s.clone(),
                _ => {
                    if !policy.project_open_links || policy.ongoing_evidence.trim().is_empty() {
                        issue!(
                            "lc142_open_end",
                            "cnis.links",
                            "Fim ausente exige hipótese explícita de continuidade; não será substituído pelo último salário.",
                        );
                    }
                    dib_iso.clone()
                }
            };
            parse_iso_date_lc142(start_iso).map_err(|e| Lc142Error::new(e.0))?;
            parse_iso_date_lc142(&end_iso).map_err(|e| Lc142Error::new(e.0))?;
            if start_iso.as_str() > end_iso.as_str() {
                issue!(
                    "lc142_link_dates",
                    "cnis.links",
                    "Datas de vínculo inconsistentes.",
                );
            } else if start_iso.as_str() <= dib_iso.as_str() {
                let clipped_end = if end_iso.as_str() < dib_iso.as_str() {
                    end_iso
                } else {
                    dib_iso.clone()
                };
                intervalos.push((start_iso.clone(), clipped_end));
            }
        }
    } else {
        for link in &manual_links {
            if link
                .get("source_review")
                .and_then(|r| r.get("excluded"))
                .and_then(Value::as_bool)
                == Some(true)
            {
                continue;
            }
            let confirmed = link.get("confirmed").and_then(Value::as_bool) == Some(true);
            let regime_ok = normalizar_texto(link.get("regime")).to_uppercase() == "RGPS";
            let indicators_ok = match link.get("indicators") {
                Some(Value::String(s)) => s.trim().is_empty(),
                _ => true,
            };
            if !confirmed || !regime_ok || !indicators_ok {
                issue!(
                    "lc142_manual_link_review",
                    "manual_links",
                    "Períodos declarados exigem RGPS, confirmação e indicadores resolvidos.",
                );
            }
            let start_val = link.get("start_date");
            let end_val = link.get("end_date");
            let start_iso = match start_val {
                Some(Value::String(s)) => s.clone(),
                _ => return Err(Lc142Error::new("Data ISO inválida.")),
            };
            let end_iso = match end_val {
                Some(Value::String(s)) => s.clone(),
                _ => return Err(Lc142Error::new("Data ISO inválida.")),
            };
            parse_iso_date_lc142(&start_iso).map_err(|e| Lc142Error::new(e.0))?;
            parse_iso_date_lc142(&end_iso).map_err(|e| Lc142Error::new(e.0))?;
            if start_iso.as_str() > end_iso.as_str() {
                issue!(
                    "lc142_link_dates",
                    "manual_links",
                    "Datas de vínculo inconsistentes.",
                );
            } else if start_iso.as_str() <= dib_iso.as_str() {
                let clipped_end = if end_iso.as_str() < dib_iso.as_str() {
                    end_iso
                } else {
                    dib_iso.clone()
                };
                intervalos.push((start_iso, clipped_end));
            }
        }
    }
    if nascimento.is_some() {
        if let Value::String(birth_iso) = &nascimento_raw {
            if intervalos
                .iter()
                .any(|(inicio, _)| inicio.as_str() < birth_iso.as_str())
            {
                issue!(
                    "lc142_period_before_birth",
                    "cnis.links",
                    "Período anterior ao nascimento; corrija a origem/hipótese.",
                );
            }
        }
    }
    let merged = merge_periods(&intervalos).map_err(|e| Lc142Error::new(e.0))?;
    if merged.is_empty() {
        issue!(
            "lc142_no_periods",
            "cnis.links",
            "Nenhum período de contribuição declarado.",
        );
    }

    // 8. Índices e limites indexados.
    let snapshot_index = index_snapshot(&policy.snapshot);
    let limite_corrente = snapshot_index.limits.get(&policy.correction_month).cloned();
    let Some(limite_corrente_value) = limite_corrente else {
        issue!(
            "lc142_limits",
            "snapshot.limits",
            "Piso/teto do mês de referência não estão disponíveis.",
        );
        return Ok(blocked_envelope(&blockers, Vec::new()));
    };
    if !blockers.is_empty() {
        return Ok(blocked_envelope(&blockers, Vec::new()));
    }

    // 9. Salários manuais exigem livro aplicado e rastreável.
    let manual_salaries = calculation
        .get("manual_salaries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if review.is_none() && !manual_salaries.is_empty() {
        issue!(
            "lc142_unreviewed_salaries",
            "manual_salaries",
            "Salários manuais exigem um livro de contribuições aplicado e rastreável; não serão ignorados nem substituirão a origem silenciosamente.",
        );
        return Ok(blocked_envelope(&blockers, Vec::new()));
    }

    // 10. Mapa de salários por competência.
    struct SalarioOrigem {
        valor: Decimal,
        origem: String,
    }
    let mut salarios: BTreeMap<String, SalarioOrigem> = BTreeMap::new();
    if review.is_some() {
        for salary in &manual_salaries {
            let Some(competence) = salary.get("competence").and_then(Value::as_str) else {
                return Err(Lc142Error::new("Competência AAAA-MM inválida."));
            };
            if salarios.contains_key(competence) {
                return Err(Lc142Error::new(
                    "Salário duplicado exige consolidação documental.",
                ));
            }
            let valor = from_reais_para_decimal(salary.get("amount").unwrap_or(&Value::Null))?;
            salarios.insert(
                competence.to_string(),
                SalarioOrigem {
                    valor,
                    origem: "reviewed_overlay".to_string(),
                },
            );
        }
    } else {
        for (competence, month) in &salary_months {
            let valor = from_centavos_para_decimal(
                month.get("amount_sum_centavos").unwrap_or(&Value::Null),
            )?;
            salarios.insert(
                competence.clone(),
                SalarioOrigem {
                    valor,
                    origem: "imported".to_string(),
                },
            );
        }
    }

    // 11. PBC.
    let primeira_competencia = salarios
        .keys()
        .find(|month| month.as_str() >= "1994-07")
        .cloned();
    let Some(primeira_competencia) = primeira_competencia else {
        return Err(Lc142Error::new("Sem salários no PBC suportado."));
    };
    let mes_dib = format!("{:04}-{:02}", dib.year, dib.month);
    let mut linhas: Vec<LinhaPbc> = Vec::new();
    let mut preenchidos_minimo = 0i64;
    let mut projecoes = 0i64;
    let mut cursor = primeira_competencia;
    let fonte = string_field(policy.snapshot.get("source_url"));
    while cursor.as_str() < mes_dib.as_str() {
        if linhas.len() >= MAX_COMPETENCIAS_PBC {
            return Err(Lc142Error::new("PBC excede 1.200 competências."));
        }
        let dentro = merged.iter().any(|(inicio, fim)| {
            let inicio_mes = &inicio[0..7];
            let fim_mes = &fim[0..7];
            inicio_mes <= cursor.as_str() && cursor.as_str() <= fim_mes
        });
        if !dentro {
            cursor = next_competence_lc142(&cursor).map_err(|e| Lc142Error::new(e.0))?;
            continue;
        }
        let competencia_conhecida = if cursor.as_str() > policy.correction_month.as_str() {
            policy.correction_month.clone()
        } else {
            cursor.clone()
        };
        let Some(limite) = snapshot_index.limits.get(&competencia_conhecida) else {
            return Err(Lc142Error::new(
                "Snapshot sem piso/teto da competência; não extrapolar.",
            ));
        };
        let teto = parse_hipotese_decimal(limite.get("ceiling"))?;
        let piso = parse_hipotese_decimal(limite.get("minimum"))?;
        let salario_conhecido = salarios.get(&cursor);
        let (nominal, origem) = if let Some(salario) = salario_conhecido {
            (salario.valor.clone(), salario.origem.clone())
        } else if cursor.as_str() < policy.correction_month.as_str() {
            if !policy.fill_missing_minimum || policy.missing_salary_evidence.trim().is_empty() {
                issue!(
                    "lc142_missing_salary",
                    "competencias",
                    "Há competência sem salário; escolha e documente a hipótese antes de preencher.",
                );
                break;
            }
            preenchidos_minimo += 1;
            (piso.clone(), "declared_missing_minimum".to_string())
        } else {
            if !policy.project_at_known_ceiling || policy.projection_evidence.trim().is_empty() {
                issue!(
                    "lc142_projection",
                    "projection",
                    "Salário futuro exige projeção explícita; não é contribuição observada.",
                );
                break;
            }
            projecoes += 1;
            let teto_corrente = parse_hipotese_decimal(limite_corrente_value.get("ceiling"))?;
            (teto_corrente, "declared_projection".to_string())
        };
        let zero = Decimal::zero();
        if nominal.lt(&zero) {
            return Err(Lc142Error::new("Salário negativo não é suportado."));
        }
        let considerado = if nominal.lte(&teto) {
            nominal.clone()
        } else {
            teto.clone()
        };
        let fator = fator_de_correcao(
            &cursor,
            &policy.correction_month,
            &snapshot_index.rates,
            &policy_value,
        )?;
        let corrigido = round_to(&mul(&considerado, &fator), 2, RoundingMode::HalfUp)
            .map_err(|e| Lc142Error::new(e.to_string()))?;
        let dias = salary_days_30_360(&merged, &cursor).map_err(|e| Lc142Error::new(e.0))?;
        linhas.push(LinhaPbc {
            competencia: cursor.clone(),
            salario: money_2(&nominal),
            teto: money_2(&teto),
            considerado: money_2(&considerado),
            indice: fator_truncado_6(&fator),
            corrigido: money_2(&corrigido),
            origem,
            dias,
            fonte: fonte.clone(),
            descartada: false,
        });
        cursor = next_competence_lc142(&cursor).map_err(|e| Lc142Error::new(e.0))?;
    }
    if !blockers.is_empty() {
        return Ok(blocked_envelope(&blockers, Vec::new()));
    }
    if linhas.is_empty() {
        return Err(Lc142Error::new("Sem parcelas no PBC."));
    }
    let consideradas = linhas.len() * 80 / 100;
    if consideradas == 0 {
        return Err(Lc142Error::new("PBC insuficiente para a média de 80%."));
    }

    // 12. Seleção dos 80% maiores, desempate cronológico.
    let mut ordenado: Vec<(usize, Decimal)> = Vec::new();
    for (indice, linha) in linhas.iter().enumerate() {
        let valor = parse_dec(&linha.corrigido).map_err(|e| Lc142Error::new(e.to_string()))?;
        ordenado.push((indice, valor));
    }
    ordenado.sort_by(|a, b| b.1.cmp_dec(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut selecionadas = std::collections::BTreeSet::new();
    for (indice, _) in ordenado.iter().take(consideradas) {
        selecionadas.insert(*indice);
    }
    let mut soma = Decimal::zero();
    let mut descartadas: Vec<String> = Vec::new();
    for (indice, linha) in linhas.iter_mut().enumerate() {
        let escolhida = selecionadas.contains(&indice);
        linha.descartada = !escolhida;
        if escolhida {
            let valor = parse_dec(&linha.corrigido).map_err(|e| Lc142Error::new(e.to_string()))?;
            soma = add(&soma, &valor);
        } else {
            descartadas.push(linha.competencia.clone());
        }
    }
    let media_raw = div(&soma, &Decimal::from_i64(consideradas as i64))
        .map_err(|e| Lc142Error::new(e.to_string()))?;
    let media = round_to(&media_raw, 2, RoundingMode::HalfUp)
        .map_err(|e| Lc142Error::new(e.to_string()))?;

    // 13. Tempo, carência e elegibilidade.
    let tempo_total = duration_until(&merged, &dib_iso).map_err(|e| Lc142Error::new(e.0))?;
    let tempo_sem_projecao =
        duration_until(&merged, &policy_calculation_date).map_err(|e| Lc142Error::new(e.0))?;
    let competencias_cobertas = covered_competences(&merged).map_err(|e| Lc142Error::new(e.0))?;
    let elegivel =
        tempo_total.days_30_360 >= anos_exigidos * 360 && competencias_cobertas.len() >= 180;

    // 14. RMI com piso/teto do mês de correção.
    let teto_corrente = parse_hipotese_decimal(limite_corrente_value.get("ceiling"))?;
    let piso_corrente = parse_hipotese_decimal(limite_corrente_value.get("minimum"))?;
    let mut rmi = if media.lte(&teto_corrente) {
        media.clone()
    } else {
        teto_corrente.clone()
    };
    if rmi.lt(&piso_corrente) {
        rmi = piso_corrente.clone();
    }

    let warnings: Vec<String> = vec![
        "SIMULAÇÃO com premissas declaradas, não concessão ou validação jurídica.".to_string(),
        "LC 142: apenas grau constante em todos os períodos; não suporta conversões por graus mistos, atividade especial, CTC automática ou fator previdenciário.".to_string(),
        format!(
            "{preenchidos_minimo} competências preenchidas por hipótese de mínimo; {projecoes} projetadas pelo teto conhecido. Não são salários extraídos."
        ),
        "Períodos abertos são continuados somente por hipótese explícita. Limites futuros são congelados no snapshot conhecido, não valores oficiais futuros.".to_string(),
        "Contagem de tempo adota convenção declarada 30/360 inclusiva, com união das sobreposições; revisar a aplicação profissional.".to_string(),
    ];
    let warnings_json: Vec<Value> = warnings.iter().map(|w| json!(w)).collect();

    let parcelas_json: Vec<Value> = linhas
        .iter()
        .map(|linha| {
            json!({
                "competencia": linha.competencia,
                "salario": linha.salario,
                "teto": linha.teto,
                "considerado": linha.considerado,
                "indice": linha.indice,
                "corrigido": linha.corrigido,
                "origem": linha.origem,
                "dias": linha.dias,
                "fonte": linha.fonte,
                "descartada": linha.descartada
            })
        })
        .collect();
    let descartadas_json: Vec<Value> = descartadas.iter().map(|d| json!(d)).collect();
    let vinculos_json: Vec<Value> = merged
        .iter()
        .map(|(inicio, fim)| {
            let dias = period_days_30_360(inicio, fim).unwrap_or(0);
            json!({
                "inicio": inicio,
                "fim": fim,
                "dias_30_360": dias
            })
        })
        .collect();
    let source_sha256 = cnis
        .get("metadata")
        .and_then(|m| m.get("source_sha256"))
        .cloned()
        .unwrap_or(Value::Null);
    let snapshot_sha256 = policy
        .snapshot
        .get("response_sha256")
        .cloned()
        .unwrap_or(Value::Null);
    let native_result = json!({
        "engine_id": LC142_ENGINE_ID,
        "resumo": {
            "competencias": linhas.len(),
            "carencia_meses": competencias_cobertas.len(),
            "soma_salarios": money_2(&soma),
            "salario_beneficio": money_2(&media),
            "coeficiente": LC142_COEFICIENTE,
            "rmi_bruta": money_2(&media),
            "rmi": if elegivel { Value::String(money_2(&rmi)) } else { Value::Null },
            "teto": money_2(&teto_corrente),
            "piso": money_2(&piso_corrente)
        },
        "parametros": {
            "divisor": consideradas,
            "correcao_ativa": true,
            "referencia_correcao": policy.correction_month,
            "descarte_aplicado": true,
            "divisor_minimo_aplicado": false,
            "coeficiente": LC142_COEFICIENTE
        },
        "correcao": {
            "referencia": policy.correction_month,
            "pbc": linhas.len(),
            "consideradas": consideradas,
            "descartadas": descartadas.len(),
            "parcelas": parcelas_json,
            "parcelas_descartadas": descartadas_json,
            "soma_considerada": money_2(&soma),
            "media": money_2(&media),
            "salario_beneficio": money_2(&media),
            "descarte_aplicado": true
        },
        "tempo": {
            "total": {
                "days_30_360": tempo_total.days_30_360,
                "years": tempo_total.years,
                "months": tempo_total.months,
                "days": tempo_total.days
            },
            "sem_projecao": {
                "days_30_360": tempo_sem_projecao.days_30_360,
                "years": tempo_sem_projecao.years,
                "months": tempo_sem_projecao.months,
                "days": tempo_sem_projecao.days
            },
            "carencia_meses": competencias_cobertas.len(),
            "convention": "declared_30_360_inclusive_union",
            "vinculos": vinculos_json
        },
        "pcd": {
            "grau": grau,
            "anos_exigidos": anos_exigidos,
            "tempo_atingido_no_cenario": elegivel,
            "calculation_date": policy.calculation_date,
            "projection_count": projecoes,
            "filled_minimum_count": preenchidos_minimo,
            "source_sha256": source_sha256,
            "snapshot_sha256": snapshot_sha256,
            "disability_evidence": policy.disability_evidence,
            "review_evidence": policy.review_evidence,
            "assumptions_confirmed": true,
            "actual_entitlement_verified": false
        },
        "memoria": [
            {
                "tipo": "regra",
                "descricao": "LC 142, grau constante; média dos 80% maiores salários e coeficiente declarado de 100%",
                "valor": money_2(&media)
            }
        ],
        "avisos": warnings_json
    });

    Ok(json!({
        "status": "experimental",
        "legal_validation_performed": false,
        "rule_review_status": "declared_scenario_assumptions",
        "warnings": warnings_json,
        "data": { "native_result": native_result }
    }))
}

/// Ponto de entrada compatível com `calculate_case` do motor de origem.
pub fn calculate_case(calculation: &Value) -> Result<Value, Lc142Error> {
    let raw_policy = calculation
        .get("options")
        .and_then(|o| o.get("rule_policy"));
    let policy = parse_rule_policy(raw_policy)?;
    if let Some(policy_value) = &policy {
        if let Some(lc142) = policy_value.get("lc142").filter(|v| !v.is_null()) {
            return calculate_lc142(calculation, Some(lc142));
        }
    }
    let mut blockers = Vec::new();
    let version = policy
        .as_ref()
        .and_then(|p| p.get("version"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if version != LC142_POLICY_VERSION {
        blockers.push(Blocker {
            code: "case_policy_missing".to_string(),
            field: "options.rule_policy".to_string(),
            message: "Informar JSON de política versionada e evidência de revisão; não inferir do nome do cenário."
                .to_string(),
        });
    }
    blockers.push(Blocker {
        code: "lc142_policy_missing".to_string(),
        field: "options.rule_policy.lc142".to_string(),
        message: "Cenário não declara o perfil LC 142 de grau constante; este motor não calcula outro perfil."
            .to_string(),
    });
    Ok(blocked_envelope(&blockers, Vec::new()))
}
