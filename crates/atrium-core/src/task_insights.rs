//! Insights determinísticos da carteira de tarefas (sem modelo, sem escrita).
//!
//! Portado de `lib/tasks/task-insights.mjs` do Senda:
//! 1. **Consistência** — só entra em `fixes` a incoerência com evidência
//!    inequívoca e correção aditiva em campo seguro (ex.: concluída sem
//!    `completedAt`); tudo que exigiria apagar/reinterpretar dado humano vira
//!    `suggestions`.
//! 2. **Carteira** — resumo em linguagem (abertas, atrasadas, vencendo, sem
//!    responsável, aguardando terceiros). Informa; não decide, não prioriza
//!    e não cria prazo.
//! 3. **Responsável** — sugestão de quem já concluiu tarefas do mesmo tipo no
//!    escritório, com a base declarada e sem atribuir nada.
//!
//! O módulo é puro: não lê relógio nem estado oficial; o instante `now` é
//! sempre injetado pelo chamador.

use crate::calendar::{date_to_serial, is_valid_date_only, parse_iso_timestamp_ms, serial_to_date};
use crate::entities::Tarefa;
use crate::text::strip_accents_lowercase;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const TERMINAL_STATUSES: [&str; 2] = ["concluida", "cancelada"];
const MS_PER_DAY: i64 = 86_400_000;
const SAO_PAULO_OFFSET_HOURS: i64 = 3;

fn js_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Null => String::new(),
                other => js_string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

fn extra_raw(task: &Tarefa, key: &str) -> Option<String> {
    let value = task.extra.get(key);
    if js_truthy(value) {
        value.map(js_string)
    } else {
        None
    }
}

fn extra_text(task: &Tarefa, key: &str) -> String {
    extra_raw(task, key)
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

fn task_status(task: &Tarefa) -> &str {
    task.status.trim()
}

fn task_title(task: &Tarefa) -> &str {
    task.title.trim()
}

fn task_responsible(task: &Tarefa) -> String {
    task.responsible
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

fn task_deadline(task: &Tarefa) -> &str {
    task.deadline.as_deref().map(str::trim).unwrap_or("")
}

fn task_fatal_deadline(task: &Tarefa) -> &str {
    task.fatal_deadline.as_deref().map(str::trim).unwrap_or("")
}

fn is_open(task: &Tarefa) -> bool {
    if !task.active || js_truthy(task.extra.get("absorbedInto")) {
        return false;
    }
    !TERMINAL_STATUSES.contains(&task_status(task))
}

fn date_noon_timestamp(value: &str) -> i64 {
    let raw = value.trim();
    if raw.is_empty() {
        return 0;
    }
    if is_valid_date_only(raw) {
        return match date_to_serial(raw) {
            Some(serial) => serial * MS_PER_DAY + 12 * 3_600_000,
            None => 0,
        };
    }
    let Some(parsed) = parse_iso_timestamp_ms(raw) else {
        return 0;
    };
    // Data civil em America/Sao_Paulo (UTC-03:00 desde o fim do horário de verão).
    let local_ms = parsed - SAO_PAULO_OFFSET_HOURS * 3_600_000;
    let date = serial_to_date(local_ms.div_euclid(MS_PER_DAY));
    match date_to_serial(&date) {
        Some(serial) => serial * MS_PER_DAY + 12 * 3_600_000,
        None => 0,
    }
}

fn days_until(date_value: &str, today: &str) -> Option<i64> {
    let alvo = date_noon_timestamp(date_value);
    let base = date_noon_timestamp(today);
    if alvo == 0 || base == 0 {
        return None;
    }
    Some((alvo - base + MS_PER_DAY / 2).div_euclid(MS_PER_DAY))
}

fn plural(count: usize, singular: &str, plural_form: &str) -> String {
    format!(
        "{count} {}",
        if count == 1 { singular } else { plural_form }
    )
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

/// Correção aditiva com evidência (nunca sobrescreve dado humano).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskConsistencyFix {
    /// Tarefa afetada.
    pub task_id: String,
    /// Campo seguro a preencher.
    pub field: String,
    /// Valor atual (vazio).
    pub current: String,
    /// Valor proposto a partir de dado já existente.
    pub proposed: String,
    /// Evidência declarada.
    pub evidence: String,
    /// Título resumido (até 120 caracteres).
    pub title: String,
}

/// Apontamento sem alteração automática.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskConsistencySuggestion {
    /// Tarefa afetada.
    pub task_id: String,
    /// Campo apontado.
    pub field: String,
    /// Valor atual.
    pub current: String,
    /// Evidência declarada.
    pub evidence: String,
    /// Título resumido (até 120 caracteres).
    pub title: String,
}

/// Plano de consistência de tarefas (`fixes` e `suggestions`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskConsistencyPlan {
    /// Correções aditivas seguras.
    pub fixes: Vec<TaskConsistencyFix>,
    /// Sugestões que exigiriam decisão humana.
    pub suggestions: Vec<TaskConsistencySuggestion>,
}

fn user_names(users: &[Value]) -> Vec<String> {
    users
        .iter()
        .filter_map(|user| {
            let raw = if js_truthy(user.get("name")) {
                user.get("name").map(js_string)
            } else if js_truthy(user.get("displayName")) {
                user.get("displayName").map(js_string)
            } else {
                None
            }?;
            let normalized = raw.trim().to_lowercase();
            if normalized.is_empty() {
                None
            } else {
                Some(normalized)
            }
        })
        .collect()
}

/// Plano de consistência: `fixes` (correção aditiva com evidência) e
/// `suggestions` (só aponta). `now` é usado apenas quando a tarefa concluída
/// não tem `updatedAt`/`createdAt` para preencher `completedAt`.
pub fn plan_task_consistency(tasks: &[Tarefa], users: &[Value], now: &str) -> TaskConsistencyPlan {
    let mut fixes = Vec::new();
    let mut suggestions = Vec::new();
    let nomes = user_names(users);
    let por_id: std::collections::HashSet<String> = tasks
        .iter()
        .filter_map(|task| {
            let id = task.id.trim();
            if id.is_empty() {
                None
            } else {
                Some(id.to_string())
            }
        })
        .collect();

    for task in tasks {
        let task_id = task.id.trim();
        if task_id.is_empty() {
            continue;
        }
        let title = truncate_chars(task_title(task), 120);
        if task_status(task) == "concluida" {
            let completed_at = extra_text(task, "completedAt");
            if completed_at.is_empty() {
                let proposed = {
                    let raw = extra_raw(task, "updatedAt").or_else(|| extra_raw(task, "createdAt"));
                    let trimmed = raw.as_deref().map(str::trim).unwrap_or("");
                    if trimmed.is_empty() {
                        now.to_string()
                    } else {
                        trimmed.to_string()
                    }
                };
                fixes.push(TaskConsistencyFix {
                    task_id: task_id.to_string(),
                    field: "completedAt".into(),
                    current: String::new(),
                    proposed,
                    evidence: "tarefa está em \"concluida\" e sem data de conclusão registrada"
                        .into(),
                    title: title.clone(),
                });
            }
        }
        let responsavel = task_responsible(task);
        if !responsavel.is_empty()
            && !nomes.is_empty()
            && !nomes.contains(&responsavel.to_lowercase())
        {
            suggestions.push(TaskConsistencySuggestion {
                task_id: task_id.to_string(),
                field: "responsible".into(),
                current: responsavel.clone(),
                evidence: "responsável não consta na equipe do escritório".into(),
                title: title.clone(),
            });
        }
        if let Some(raw_absorbed) = extra_raw(task, "absorbedInto") {
            let absorbed = raw_absorbed.trim();
            if !por_id.contains(absorbed) {
                suggestions.push(TaskConsistencySuggestion {
                    task_id: task_id.to_string(),
                    field: "absorbedInto".into(),
                    current: absorbed.to_string(),
                    evidence: "oficial apontada pela absorção não existe mais no acervo".into(),
                    title: title.clone(),
                });
            }
        }
        let status = task_status(task);
        if is_open(task) && status == "concluida" {
            suggestions.push(TaskConsistencySuggestion {
                task_id: task_id.to_string(),
                field: "status".into(),
                current: status.to_string(),
                evidence: "estado inconsistente".into(),
                title,
            });
        }
    }
    TaskConsistencyPlan { fixes, suggestions }
}

/// Contadores do resumo da carteira.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortfolioCounts {
    /// Tarefas abertas.
    pub abertas: usize,
    /// Processos distintos entre as tarefas abertas.
    pub processos: usize,
    /// Tarefas atrasadas.
    pub atrasadas: usize,
    /// Tarefas vencendo em até 7 dias.
    pub vencendo: usize,
    /// Tarefas abertas sem responsável.
    pub sem_responsavel: usize,
    /// Tarefas aguardando terceiro/documento.
    pub aguardando: usize,
    /// Tarefas abertas sem prazo informado.
    pub sem_prazo: usize,
}

/// Resumo em linguagem da carteira.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioBrief {
    /// Linhas de resumo, prontas para exibição.
    pub lines: Vec<String>,
    /// Contadores declarados.
    pub counts: PortfolioCounts,
}

/// Resumo da carteira em linguagem (relatório assistido — não decide nada).
pub fn build_portfolio_brief(tasks: &[Tarefa], now: &str) -> PortfolioBrief {
    let abertas: Vec<&Tarefa> = tasks.iter().filter(|task| is_open(task)).collect();
    let mut com_prazo: Vec<(&Tarefa, Option<i64>)> = Vec::new();
    for task in &abertas {
        let fatal = task_fatal_deadline(task);
        let prazo = if fatal.is_empty() {
            task_deadline(task)
        } else {
            fatal
        };
        let dias = if prazo.is_empty() {
            None
        } else {
            days_until(prazo, now)
        };
        com_prazo.push((task, dias));
    }
    let atrasadas: Vec<&Tarefa> = com_prazo
        .iter()
        .filter(|(_, dias)| matches!(dias, Some(d) if *d < 0))
        .map(|(task, _)| *task)
        .collect();
    let vencendo = com_prazo
        .iter()
        .filter(|(_, dias)| matches!(dias, Some(d) if (0..=7).contains(d)))
        .count();
    let sem_responsavel = abertas
        .iter()
        .filter(|task| task_responsible(task).is_empty())
        .count();
    let aguardando = abertas
        .iter()
        .filter(|task| matches!(task_status(task), "aguardando" | "aguardando-terceiros"))
        .count();
    let sem_prazo = abertas
        .iter()
        .filter(|task| task_fatal_deadline(task).is_empty() && task_deadline(task).is_empty())
        .count();
    let mut processos: std::collections::HashSet<String> = std::collections::HashSet::new();
    for task in &abertas {
        let process = task.process.trim();
        if !process.is_empty() {
            processos.insert(process.to_string());
        }
    }

    let mut linhas = Vec::new();
    linhas.push(format!(
        "Carteira: {} em {}.",
        plural(abertas.len(), "tarefa aberta", "tarefas abertas"),
        plural(processos.len(), "processo", "processos")
    ));
    if atrasadas.is_empty() {
        linhas.push("Nenhuma tarefa atrasada no momento.".into());
    } else {
        let amostra: Vec<String> = atrasadas
            .iter()
            .take(3)
            .map(|task| truncate_chars(task_title(task), 60))
            .collect();
        let extra = if atrasadas.len() > 3 {
            format!(" · e mais {}", atrasadas.len() - 3)
        } else {
            String::new()
        };
        linhas.push(format!(
            "Atrasadas: {} — {}{}.",
            atrasadas.len(),
            amostra.join(" · "),
            extra
        ));
    }
    if vencendo == 0 {
        linhas.push("Nada vencendo nos próximos 7 dias.".into());
    } else {
        linhas.push(format!("Vencem em até 7 dias: {vencendo}."));
    }
    if sem_responsavel == 0 {
        linhas.push("Toda tarefa aberta tem responsável definido.".into());
    } else {
        linhas.push(format!("Sem responsável definido: {sem_responsavel}."));
    }
    if aguardando == 0 {
        linhas.push("Nada parado por terceiro.".into());
    } else {
        linhas.push(format!("Aguardando terceiro ou documento: {aguardando}."));
    }
    if sem_prazo == 0 {
        linhas.push("Todas as tarefas abertas têm prazo informado.".into());
    } else {
        linhas.push(format!(
            "Sem prazo informado: {sem_prazo} (o prazo é decisão humana; nada é estimado aqui)."
        ));
    }
    PortfolioBrief {
        lines: linhas,
        counts: PortfolioCounts {
            abertas: abertas.len(),
            processos: processos.len(),
            atrasadas: atrasadas.len(),
            vencendo,
            sem_responsavel,
            aguardando,
            sem_prazo,
        },
    }
}

/// Sugestão declarada de responsável (nunca atribui nada).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskAssignmentSuggestion {
    /// Tarefa aberta sem responsável.
    pub task_id: String,
    /// Nome sugerido.
    pub name: String,
    /// Fatia de conclusões daquele tipo pelo membro (0..1).
    pub confidence: f64,
    /// Base declarada da sugestão.
    pub basis: String,
}

/// Lista de sugestões de responsável.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TaskAssignmentSuggestions {
    /// Sugestões limitadas pelo chamador.
    pub suggestions: Vec<TaskAssignmentSuggestion>,
}

fn task_type_key(task: &Tarefa) -> String {
    let value = extra_raw(task, "actionType")
        .or_else(|| extra_raw(task, "taskDefinition"))
        .or_else(|| extra_raw(task, "category"))
        .unwrap_or_else(|| "geral".into());
    value.trim().to_lowercase()
}

fn locale_compare(left: &str, right: &str) -> std::cmp::Ordering {
    let left_norm = strip_accents_lowercase(left);
    let right_norm = strip_accents_lowercase(right);
    match left_norm.cmp(&right_norm) {
        std::cmp::Ordering::Equal => {
            for (left_char, right_char) in left.chars().zip(right.chars()) {
                if left_char != right_char {
                    let left_key = (u8::from(!left_char.is_lowercase()), left_char);
                    let right_key = (u8::from(!right_char.is_lowercase()), right_char);
                    return left_key.cmp(&right_key);
                }
            }
            left.cmp(right)
        }
        other => other,
    }
}

/// Quem já concluiu tarefas do mesmo tipo (com 2+ conclusões), com a base
/// declarada. Nunca atribui — só sugere.
pub fn suggest_task_assignments(
    tasks: &[Tarefa],
    users: &[Value],
    max_suggestions: Option<i64>,
) -> TaskAssignmentSuggestions {
    let mut por_tipo: std::collections::HashMap<String, std::collections::HashMap<String, usize>> =
        std::collections::HashMap::new();
    for task in tasks {
        if task_status(task) != "concluida" {
            continue;
        }
        let autor = extra_text(task, "completedBy");
        if autor.is_empty() {
            continue;
        }
        let tipo = task_type_key(task);
        *por_tipo
            .entry(tipo)
            .or_default()
            .entry(autor.to_string())
            .or_insert(0) += 1;
    }
    let membros: std::collections::HashSet<String> = user_names(users).into_iter().collect();
    let mut sugestoes = Vec::new();
    for task in tasks {
        if !is_open(task) || !task_responsible(task).is_empty() {
            continue;
        }
        let tipo = task_type_key(task);
        let Some(balde) = por_tipo.get(&tipo) else {
            continue;
        };
        let mut entries: Vec<(&String, &usize)> = balde.iter().collect();
        entries.sort_by(|(left_name, left_count), (right_name, right_count)| {
            right_count
                .cmp(left_count)
                .then_with(|| locale_compare(left_name, right_name))
        });
        let Some((nome, total)) = entries.first() else {
            continue;
        };
        let total_tipo: usize = balde.values().sum();
        if **total < 2 || total_tipo == 0 {
            continue;
        }
        if !membros.is_empty() && !membros.contains(&nome.to_lowercase()) {
            continue;
        }
        let confidence = ((**total as f64 / total_tipo as f64) * 100.0).round() / 100.0;
        sugestoes.push(TaskAssignmentSuggestion {
            task_id: task.id.trim().to_string(),
            name: (*nome).clone(),
            confidence,
            basis: format!(
                "{} de {} por {}",
                **total,
                plural(
                    total_tipo,
                    "tarefa deste tipo concluída",
                    "tarefas deste tipo concluídas"
                ),
                nome
            ),
        });
    }
    let limit = match max_suggestions {
        None | Some(0) => 10,
        Some(value) => value.max(1) as usize,
    };
    sugestoes.truncate(limit);
    TaskAssignmentSuggestions {
        suggestions: sugestoes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tarefa(overrides: impl FnOnce(&mut Tarefa)) -> Tarefa {
        let mut extra = serde_json::Map::new();
        extra.insert("source".into(), json!("eproc"));
        extra.insert("createdAt".into(), json!("2026-09-20T10:00:00.000Z"));
        extra.insert("updatedAt".into(), json!("2026-09-25T10:00:00.000Z"));
        let mut task = Tarefa {
            id: "tarefa-insight-1".into(),
            title: "Minutar contestação".into(),
            process: "0000101-11.2026.8.21.0001".into(),
            status: "andamento".into(),
            priority: "normal".into(),
            active: true,
            deadline: Some("2026-10-08".into()),
            extra,
            ..Tarefa::default()
        };
        overrides(&mut task);
        task
    }

    #[test]
    fn consistencia_so_corrige_com_evidencia() {
        let sem_marco = tarefa(|task| {
            task.id = "sem-marco".into();
            task.status = "concluida".into();
            task.extra
                .insert("updatedAt".into(), json!("2026-09-28T12:00:00.000Z"));
            task.extra.remove("completedAt");
        });
        let responsavel_fora = tarefa(|task| {
            task.id = "responsavel-fora".into();
            task.responsible = Some("Pessoa Que Saiu".into());
        });
        let absorvida_orfa = tarefa(|task| {
            task.id = "absorvida-orfa".into();
            task.extra
                .insert("absorbedInto".into(), json!("nao-existe"));
        });
        let saudavel = tarefa(|task| task.id = "saudavel".into());
        let plano = plan_task_consistency(
            &[sem_marco, responsavel_fora, absorvida_orfa, saudavel],
            &[json!({"name": "Advogada Teste"})],
            "2026-09-30T00:00:00Z",
        );
        assert_eq!(plano.fixes.len(), 1);
        assert_eq!(plano.fixes[0].task_id, "sem-marco");
        assert_eq!(plano.fixes[0].proposed, "2026-09-28T12:00:00.000Z");
        assert!(plano
            .suggestions
            .iter()
            .any(|item| item.task_id == "responsavel-fora" && item.field == "responsible"));
        assert!(plano
            .suggestions
            .iter()
            .any(|item| item.task_id == "absorvida-orfa" && item.field == "absorbedInto"));
        assert!(!plano.fixes.iter().any(|item| item.field == "responsible"));
    }

    #[test]
    fn carteira_resume_sem_estimar_prazo() {
        let tarefas = vec![
            tarefa(|task| {
                task.id = "atrasada".into();
                task.deadline = Some("2026-09-25".into());
            }),
            tarefa(|task| {
                task.id = "vencendo".into();
                task.deadline = Some("2026-10-02".into());
            }),
            tarefa(|task| {
                task.id = "sem-responsavel".into();
                task.deadline = Some("2026-11-01".into());
            }),
            tarefa(|task| {
                task.id = "aguardando".into();
                task.status = "aguardando".into();
                task.deadline = Some(String::new());
            }),
            tarefa(|task| {
                task.id = "concluida".into();
                task.status = "concluida".into();
            }),
        ];
        let brief = build_portfolio_brief(&tarefas, "2026-09-30");
        assert_eq!(brief.counts.abertas, 4);
        assert_eq!(brief.counts.atrasadas, 1);
        assert_eq!(brief.counts.vencendo, 1);
        assert_eq!(brief.counts.sem_responsavel, 4);
        assert!(brief.lines[0].starts_with("Carteira:"));
        assert!(brief
            .lines
            .iter()
            .any(|linha| linha.contains("Atrasadas: 1")));
        assert!(brief
            .lines
            .iter()
            .any(|linha| linha.contains("prazo é decisão humana")));
    }

    #[test]
    fn responsavel_sugere_com_base_declarada() {
        let hist = |id: &str, by: &str| {
            tarefa(|task| {
                task.id = id.into();
                task.status = "concluida".into();
                task.extra
                    .insert("taskDefinition".into(), json!("Minutar contestação"));
                task.extra.insert("completedBy".into(), json!(by));
            })
        };
        let aberta = tarefa(|task| {
            task.id = "aberta".into();
            task.extra
                .insert("taskDefinition".into(), json!("Minutar contestação"));
        });
        let tasks = vec![
            hist("hist-1", "Advogada A"),
            hist("hist-2", "Advogada A"),
            hist("hist-3", "Advogado B"),
            aberta,
        ];
        let users = vec![json!({"name": "Advogada A"}), json!({"name": "Advogado B"})];
        let out = suggest_task_assignments(&tasks, &users, None);
        assert_eq!(out.suggestions.len(), 1);
        assert_eq!(out.suggestions[0].name, "Advogada A");
        assert_eq!(out.suggestions[0].confidence, 0.67);
        assert!(out.suggestions[0].basis.starts_with("2 de 3 tarefa"));
    }

    #[test]
    fn bordas_de_fallback_espacos_locale_e_limite() {
        let concluida = tarefa(|task| {
            task.id = "c".into();
            task.status = "concluida".into();
            task.extra.remove("completedAt");
            task.extra.insert("updatedAt".into(), json!(" "));
            task.extra
                .insert("createdAt".into(), json!("2026-01-01T00:00:00Z"));
        });
        let plano = plan_task_consistency(&[concluida], &[], "AGORA");
        assert_eq!(plano.fixes.len(), 1);
        assert_eq!(
            plano.fixes[0].proposed, "AGORA",
            "updatedAt só com espaço é truthy e não cai para createdAt"
        );

        assert!(user_names(&[json!({"name": " ", "displayName": "Ana"})]).is_empty());
        assert_eq!(user_names(&[json!({"name": 123})]), vec!["123"]);

        let mut tipo_espaco = tarefa(|_| {});
        tipo_espaco.extra.insert("actionType".into(), json!(" "));
        tipo_espaco
            .extra
            .insert("taskDefinition".into(), json!("Definição"));
        assert_eq!(task_type_key(&tipo_espaco), "");

        assert_eq!(
            locale_compare("ana", "Ana"),
            std::cmp::Ordering::Less,
            "desempate pt-BR aproximado: minúscula antes de maiúscula"
        );
        assert_eq!(locale_compare("Ávila", "Zoraide"), std::cmp::Ordering::Less);

        let hist = |id: &str, by: &str| {
            tarefa(|task| {
                task.id = id.into();
                task.status = "concluida".into();
                task.extra
                    .insert("taskDefinition".into(), json!("Minutar contestação"));
                task.extra.insert("completedBy".into(), json!(by));
            })
        };
        let aberta = |id: &str| {
            tarefa(|task| {
                task.id = id.into();
                task.extra
                    .insert("taskDefinition".into(), json!("Minutar contestação"));
            })
        };
        let tasks = vec![
            hist("h1", "Advogada A"),
            hist("h2", "Advogada A"),
            aberta("a1"),
            aberta("a2"),
            aberta("a3"),
        ];
        let users = vec![json!({"name": "Advogada A"})];
        assert_eq!(
            suggest_task_assignments(&tasks, &users, Some(-1))
                .suggestions
                .len(),
            1
        );
        assert_eq!(
            suggest_task_assignments(&tasks, &users, Some(0))
                .suggestions
                .len(),
            3
        );
    }
}
