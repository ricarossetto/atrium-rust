//! Contexto determinístico do processo/publicação no corpo da tarefa.
//!
//! Portado de `lib/tasks/task-context-brief.mjs` do Senda: gera de 1 a 5
//! linhas curtas, cada uma declarando a própria origem (`Publicação:`,
//! `Processo:`, `Fonte oficial:`, `Andamento:`, `Histórico:`). Nada é inferido
//! e nenhum prazo é criado — a linha da fonte apenas relata a data declarada.
//!
//! Defesa em profundidade para segredo de justiça: se **qualquer** dos três
//! registros recebidos (`publication`, `process` ou `task`) sinalizar segredo
//! de justiça via [`extra_is_secret`] ou `nivelSigilo > 0` na raiz do objeto,
//! os três são copiados e mascarados com [`mask_secret_value`] **e** recebem
//! mascaramento explícito na própria camada de formatação (sem depender de
//! `is_safe_metadata_key` nem do tipo JSON). Assim, partes, títulos, eventos,
//! assuntos, vara/`court`, andamentos, datas de andamento e histórico nunca
//! são expostos sem máscara (substituídos por [`SEGREDO_PLACEHOLDER`] ou
//! omitidos).
//!
//! Os chamadores devem fornecer apenas registros já autorizados/projetados
//! para o principal solicitante.

use crate::privacy::{extra_is_secret, mask_secret_value, SEGREDO_PLACEHOLDER};
use serde_json::Value;

/// Quantidade máxima padrão de linhas no contexto da tarefa.
pub const DEFAULT_TASK_CONTEXT_LIMIT: usize = 5;
/// Limite de caracteres do título/evento da publicação na linha de contexto.
pub const TASK_CONTEXT_TITLE_LIMIT: usize = 160;
/// Limite de caracteres do último andamento na linha de contexto.
pub const TASK_CONTEXT_MOVEMENT_LIMIT: usize = 160;
/// Limite de caracteres do último ato do histórico na linha de contexto.
pub const TASK_CONTEXT_HISTORY_LIMIT: usize = 140;

fn value_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => String::new(),
        Some(Value::Bool(true)) => "true".to_string(),
        Some(Value::Number(n)) => {
            if n.as_f64() == Some(0.0) {
                String::new()
            } else {
                n.to_string()
            }
        }
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => String::new(),
    }
}

fn first_text(obj: Option<&Value>, fields: &[&str]) -> String {
    let Some(map) = obj.and_then(Value::as_object) else {
        return String::new();
    };
    for field in fields {
        let candidate = value_text(map.get(*field));
        if !candidate.is_empty() {
            return candidate;
        }
    }
    String::new()
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn is_secret_value(value: Option<&Value>) -> bool {
    value.and_then(Value::as_object).is_some_and(|map| {
        extra_is_secret(map)
            || map
                .get("nivelSigilo")
                .and_then(Value::as_f64)
                .is_some_and(|n| n > 0.0)
    })
}

fn mask_if_needed(value: Option<&Value>, is_secret: bool) -> Option<Value> {
    let v = value.filter(|v| v.is_object())?;
    if is_secret {
        Some(mask_secret_value(v))
    } else {
        Some(v.clone())
    }
}

/// Formata datas prefixadas por `AAAA-MM-DD` para `DD/MM/AAAA`.
/// Textos que não iniciam com data ISO permanecem inalterados (com `trim`).
pub fn format_date_br(value: &str) -> String {
    let text = value.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 10 {
        return text.to_string();
    }
    let is_iso_prefix = bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit);
    if !is_iso_prefix {
        return text.to_string();
    }
    // Índices 0..10 são exclusivamente dígitos ASCII e '-'.
    let day = std::str::from_utf8(&bytes[8..10]).unwrap_or("");
    let month = std::str::from_utf8(&bytes[5..7]).unwrap_or("");
    let year = std::str::from_utf8(&bytes[0..4]).unwrap_or("");
    format!("{day}/{month}/{year}")
}

/// Monta até `limit` linhas determinísticas de contexto para a tarefa.
///
/// Ordem: publicação, processo, fonte oficial (referência, nunca prazo),
/// último andamento e último ato do histórico. Se `limit == 0`, usa
/// [`DEFAULT_TASK_CONTEXT_LIMIT`] (5), espelhando `Math.max(1, Number(limit) || 5)`.
///
/// Sob segredo de justiça em qualquer uma das entradas, todos os campos
/// sensíveis são mascarados com [`SEGREDO_PLACEHOLDER`] sem alterar os valores
/// de entrada.
pub fn build_task_context_lines(
    publication: Option<&Value>,
    process: Option<&Value>,
    task: Option<&Value>,
    limit: usize,
) -> Vec<String> {
    let is_case_secret =
        is_secret_value(publication) || is_secret_value(process) || is_secret_value(task);

    let pub_val = mask_if_needed(publication, is_case_secret);
    let proc_val = mask_if_needed(process, is_case_secret);
    let task_val = mask_if_needed(task, is_case_secret);

    let publicacao = pub_val.as_ref();
    let processo = proc_val.as_ref();
    let tarefa = task_val.as_ref();

    let mut linhas: Vec<String> = Vec::with_capacity(DEFAULT_TASK_CONTEXT_LIMIT);

    let titulo_publicacao = first_text(publicacao, &["title", "event", "subject"]);
    if !titulo_publicacao.is_empty() {
        let origem_raw = first_text(publicacao, &["source"]);
        let origem = if origem_raw.is_empty() {
            "fonte não informada"
        } else {
            origem_raw.as_str()
        };
        let quando_raw = first_text(publicacao, &["publishedAt", "disponibilizadoEm"]);
        let quando = format_date_br(&quando_raw);
        let titulo = if is_case_secret {
            SEGREDO_PLACEHOLDER.to_string()
        } else {
            truncate_chars(&titulo_publicacao, TASK_CONTEXT_TITLE_LIMIT)
        };
        if !quando.is_empty() {
            linhas.push(format!("Publicação: {titulo} · {origem}, {quando}"));
        } else {
            linhas.push(format!("Publicação: {titulo} · {origem}"));
        }
    }

    let numero = {
        let from_proc = first_text(processo, &["number"]);
        if from_proc.is_empty() {
            first_text(tarefa, &["process"])
        } else {
            from_proc
        }
    };
    if !numero.is_empty() {
        let cliente_raw = {
            let from_proc = first_text(processo, &["client", "clientName"]);
            if from_proc.is_empty() {
                first_text(tarefa, &["client"])
            } else {
                from_proc
            }
        };
        let cliente = if cliente_raw.is_empty() {
            "cliente não vinculado"
        } else if is_case_secret {
            SEGREDO_PLACEHOLDER
        } else {
            cliente_raw.as_str()
        };
        let vara_raw = first_text(processo, &["courtUnit", "court"]);
        if !is_case_secret && !vara_raw.is_empty() {
            linhas.push(format!("Processo: {numero} · {cliente} · {vara_raw}"));
        } else {
            linhas.push(format!("Processo: {numero} · {cliente}"));
        }
    }

    let prazo_fonte_raw = {
        let from_task = first_text(tarefa, &["sourceReportedDeadlineAt"]);
        if from_task.is_empty() {
            first_text(publicacao, &["sourceReportedDeadlineAt"])
        } else {
            from_task
        }
    };
    let prazo_fonte = format_date_br(&prazo_fonte_raw);
    if !prazo_fonte.is_empty() {
        let vigente = format_date_br(&first_text(tarefa, &["deadline"]));
        let divergente = !vigente.is_empty() && vigente != prazo_fonte;
        if divergente {
            linhas.push(format!(
                "Fonte oficial: declarou {prazo_fonte} · a tarefa está com {vigente} (digitação humana preservada)"
            ));
        } else {
            linhas.push(format!(
                "Fonte oficial: declarou {prazo_fonte} (referência, não é prazo)"
            ));
        }
    }

    let first_movement = processo
        .and_then(|p| p.get("movements"))
        .and_then(Value::as_array)
        .and_then(|items| items.first());
    let andamento = {
        let from_proc = first_text(processo, &["lastMovement"]);
        if from_proc.is_empty() {
            first_text(first_movement, &["text"])
        } else {
            from_proc
        }
    };
    if !andamento.is_empty() {
        if is_case_secret {
            linhas.push(format!("Andamento: {SEGREDO_PLACEHOLDER}"));
        } else {
            let quando_raw = {
                let from_proc = first_text(processo, &["lastMovementAt"]);
                if from_proc.is_empty() {
                    first_text(first_movement, &["date"])
                } else {
                    from_proc
                }
            };
            let quando_andamento = format_date_br(&quando_raw);
            let resumo = truncate_chars(&andamento, TASK_CONTEXT_MOVEMENT_LIMIT);
            if !quando_andamento.is_empty() {
                linhas.push(format!("Andamento: {resumo} · {quando_andamento}"));
            } else {
                linhas.push(format!("Andamento: {resumo}"));
            }
        }
    }

    let ultimo_ato = tarefa
        .and_then(|t| t.get("history"))
        .and_then(Value::as_array)
        .and_then(|items| items.last());
    let action = first_text(ultimo_ato, &["action"]);
    if !action.is_empty() {
        if is_case_secret {
            linhas.push(format!("Histórico: {SEGREDO_PLACEHOLDER}"));
        } else {
            let actor = first_text(ultimo_ato, &["actor"]);
            let acao = truncate_chars(&action, TASK_CONTEXT_HISTORY_LIMIT);
            if !actor.is_empty() {
                linhas.push(format!("Histórico: {acao} · {actor}"));
            } else {
                linhas.push(format!("Histórico: {acao}"));
            }
        }
    }

    let effective_limit = if limit == 0 {
        DEFAULT_TASK_CONTEXT_LIMIT
    } else {
        limit
    };
    linhas.truncate(effective_limit);
    linhas
}

/// Bloco textual pronto para anexar à descrição da tarefa.
/// Retorna string vazia quando não houver linhas de contexto.
pub fn build_task_context_block(
    publication: Option<&Value>,
    process: Option<&Value>,
    task: Option<&Value>,
) -> String {
    let linhas = build_task_context_lines(publication, process, task, DEFAULT_TASK_CONTEXT_LIMIT);
    if linhas.is_empty() {
        return String::new();
    }
    let body = linhas
        .iter()
        .map(|linha| format!("- {linha}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!("\n\nContexto da conferência:\n{body}")
}
