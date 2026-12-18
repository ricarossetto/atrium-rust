//! Da providência à tarefa específica (publicação → catálogo oficial).
//!
//! Portado de `lib/tasks/publication-action-map.mjs` do Senda. O item do
//! catálogo é escolhido por mapeador determinístico sobre
//! `configuration.taskDefinitions` do escritório: o modelo nunca inventa nome
//! de tarefa e o item sugerido é sempre um registro que já existe no catálogo.
//! Nada aqui cria prazo, tarefa, tratamento ou ciência.

use crate::entities::Publicacao;
use crate::text::strip_accents_lowercase;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Vocabulário fixo do esquema `publication_action` (mesma ordem do schema).
pub const PUBLICATION_ACTION_IDS: [&str; 10] = [
    "contestar",
    "recorrer",
    "manifestar",
    "cumprir",
    "pagar_guia",
    "juntar_documento",
    "peticao_intermediaria",
    "preparar_audiencia",
    "cumprimento_sentenca",
    "outro",
];

/// Rótulos legíveis por natureza escolhida (UI e resposta da API).
pub const PUBLICATION_ACTION_LABELS: [(&str, &str); 10] = [
    ("contestar", "Contestar"),
    ("recorrer", "Recorrer"),
    ("manifestar", "Manifestar"),
    ("cumprir", "Cumprir determinação"),
    ("pagar_guia", "Pagar guia ou custas"),
    ("juntar_documento", "Juntar documento"),
    ("peticao_intermediaria", "Petição intermediária"),
    ("preparar_audiencia", "Preparar audiência"),
    ("cumprimento_sentenca", "Cumprimento de sentença"),
    ("outro", "Outro"),
];

/// Rótulo legível de uma natureza (ou `None` para valor desconhecido).
pub fn publication_action_label(action: &str) -> Option<&'static str> {
    PUBLICATION_ACTION_LABELS
        .iter()
        .find(|(id, _)| *id == action.trim())
        .map(|(_, label)| *label)
}

struct ActionRule {
    action: &'static str,
    keywords: &'static [&'static str],
    areas: &'static [&'static str],
}

const PUBLICATION_ACTION_RULES: [ActionRule; 10] = [
    ActionRule {
        action: "contestar",
        keywords: &["contest", "defesa", "impugn", "resposta"],
        areas: &["Cível", "Consumidor"],
    },
    ActionRule {
        action: "recorrer",
        keywords: &[
            "recurs",
            "apela",
            "agravo",
            "embargos",
            "inominado",
            "recurso",
        ],
        areas: &["Recursal"],
    },
    ActionRule {
        action: "manifestar",
        keywords: &[
            "manifest",
            "prestar informac",
            "peticao intermediaria",
            "parecer",
        ],
        areas: &["Cível"],
    },
    ActionRule {
        action: "cumprir",
        keywords: &["cumpr", "determinac", "providenc", "regulariz"],
        areas: &[],
    },
    ActionRule {
        action: "pagar_guia",
        keywords: &[
            "guia",
            "custas",
            "preparo",
            "taxa",
            "pagamento",
            "recolhimento",
        ],
        areas: &["Financeiro"],
    },
    ActionRule {
        action: "juntar_documento",
        keywords: &[
            "document",
            "procura",
            "certidao",
            "comprovante",
            "substabelecimento",
            "juntada",
        ],
        areas: &[],
    },
    ActionRule {
        action: "peticao_intermediaria",
        keywords: &[
            "peticao",
            "requerimento",
            "habilitac",
            "desistencia",
            "petição",
        ],
        areas: &[],
    },
    ActionRule {
        action: "preparar_audiencia",
        keywords: &[
            "audiencia",
            "preparar",
            "instrucao",
            "conciliac",
            "custodia",
        ],
        areas: &["Audiência"],
    },
    ActionRule {
        action: "cumprimento_sentenca",
        keywords: &["cumprimento", "sentenca", "execuc", "execução"],
        areas: &[],
    },
    ActionRule {
        action: "outro",
        keywords: &[],
        areas: &[],
    },
];

fn normalize(value: &str) -> String {
    strip_accents_lowercase(value).trim().to_string()
}

pub(crate) fn serialize_number<S>(
    value: &f64,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if value.is_finite()
        && value.fract() == 0.0
        && *value >= i64::MIN as f64
        && *value <= i64::MAX as f64
    {
        serializer.serialize_i64(*value as i64)
    } else {
        serializer.serialize_f64(*value)
    }
}

fn clean(value: &str) -> String {
    value.trim().to_string()
}

fn value_str<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn js_number(value: Option<&Value>) -> f64 {
    let parsed = match value {
        None | Some(Value::Null) => 0.0,
        Some(Value::Bool(true)) => 1.0,
        Some(Value::Bool(false)) => 0.0,
        Some(Value::Number(number)) => number.as_f64().unwrap_or(0.0),
        Some(Value::String(text)) => text.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    if parsed.is_finite() {
        parsed
    } else {
        0.0
    }
}

/// Definição de tarefa do catálogo do escritório.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogDefinition {
    /// Nome oficial do modelo.
    pub name: String,
    /// Pontuação do modelo.
    #[serde(serialize_with = "serialize_number")]
    pub points: f64,
    /// Área do direito.
    pub area: String,
    /// Fase do fluxo.
    pub phase: String,
    /// Tempo estimado em minutos.
    #[serde(serialize_with = "serialize_number")]
    pub estimated_minutes: f64,
}

/// Nome oficial do modelo (`name`) com o catálogo íntegro; ignora registros
/// sem nome.
pub fn catalog_definitions(task_definitions: &[Value]) -> Vec<CatalogDefinition> {
    task_definitions
        .iter()
        .filter_map(|definition| {
            if !definition.is_object() {
                return None;
            }
            let name = clean(value_str(definition, "name"));
            if name.is_empty() {
                return None;
            }
            Some(CatalogDefinition {
                name,
                points: js_number(definition.get("points")),
                area: clean(value_str(definition, "area")),
                phase: clean(value_str(definition, "phase")),
                estimated_minutes: js_number(definition.get("estimatedMinutes")),
            })
        })
        .collect()
}

/// Item do catálogo escolhido para uma natureza.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MappedTaskDefinition {
    /// Nome oficial do modelo.
    pub name: String,
    /// Pontuação do modelo.
    #[serde(serialize_with = "serialize_number")]
    pub points: f64,
    /// Área do modelo.
    pub area: String,
    /// Palavras-chave que casaram (até três, separadas por vírgula).
    pub matched_by: String,
}

/// Item do catálogo para a natureza escolhida, ou `None` quando nenhum modelo
/// do escritório casa (a UI pede escolha humana; nunca inventa nome).
pub fn map_publication_action_to_task_definition(
    action: &str,
    task_definitions: &[Value],
) -> Option<MappedTaskDefinition> {
    let natureza = action.trim();
    let regra = PUBLICATION_ACTION_RULES
        .iter()
        .find(|rule| rule.action == natureza)?;
    let catalogo = catalog_definitions(task_definitions);
    if catalogo.is_empty() {
        return None;
    }
    if natureza == "outro" || regra.keywords.is_empty() {
        return None;
    }
    let areas: Vec<String> = regra.areas.iter().map(|area| normalize(area)).collect();
    let mut pontuados: Vec<(usize, &CatalogDefinition, i64, Vec<&str>)> = catalogo
        .iter()
        .enumerate()
        .filter_map(|(index, definition)| {
            let nome = normalize(&definition.name);
            let mut score = 0i64;
            let mut casadas = Vec::new();
            for palavra in regra.keywords {
                if nome.contains(&normalize(palavra)) {
                    score += 3;
                    casadas.push(*palavra);
                }
            }
            if score > 0 && areas.contains(&normalize(&definition.area)) {
                score += 1;
            }
            if score > 0 {
                Some((index, definition, score, casadas))
            } else {
                None
            }
        })
        .collect();
    if pontuados.is_empty() {
        return None;
    }
    // Empate resolve pela ordem do catálogo: mesma entrada, mesma saída.
    pontuados.sort_by(|left, right| right.2.cmp(&left.2).then_with(|| left.0.cmp(&right.0)));
    let (_, winner, _, casadas) = &pontuados[0];
    Some(MappedTaskDefinition {
        name: winner.name.clone(),
        points: winner.points,
        area: winner.area.clone(),
        matched_by: casadas
            .iter()
            .take(3)
            .copied()
            .collect::<Vec<_>>()
            .join(", "),
    })
}

/// Rascunho de tarefa construído a partir do item do catálogo.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvidenciaTask {
    /// Título (sempre o nome exato do catálogo).
    pub title: String,
    /// Descrição com contexto humano-legível e referência declarada.
    pub description: String,
    /// Referência da data declarada pela fonte (não é prazo).
    pub source_deadline_reference: String,
    /// Prazo (sempre em branco — decisão humana).
    pub deadline: String,
    /// Prazo fatal (sempre em branco — decisão humana).
    pub fatal_deadline: String,
    /// Status inicial (`triagem`).
    pub status: String,
    /// Prioridade inicial (`normal`).
    pub priority: String,
    /// Apontamentos (vazio).
    pub time_logs: Vec<Value>,
    /// Histórico (vazio).
    pub history: Vec<Value>,
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

/// Título da tarefa criada: sempre o nome exato do modelo do catálogo. A
/// providência entra na descrição como contexto, junto da **referência** da
/// data declarada pela fonte quando existir — referência não é prazo: o campo
/// `deadline` continua vazio e o valor fica em `sourceDeadlineReference`.
pub fn build_providencia_task(
    definition_name: &str,
    action: &str,
    publication: &Publicacao,
    source_deadline_reference: &str,
    context_block: &str,
) -> Option<ProvidenciaTask> {
    let titulo = clean(definition_name);
    if titulo.is_empty() {
        return None;
    }
    let rotulo = publication_action_label(action).unwrap_or("Providência");
    let publicacao = {
        let raw = if !publication.title.trim().is_empty() {
            publication.title.trim()
        } else if !publication.event.trim().is_empty() {
            publication.event.trim()
        } else {
            publication.id.trim()
        };
        truncate_chars(raw, 160)
    };
    let referencia = source_deadline_reference.trim().to_string();
    let bytes = referencia.as_bytes();
    let is_date_prefix = bytes.len() >= 10
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit);
    let legivel = if is_date_prefix {
        format!(
            "{}/{}/{}",
            &referencia[8..10],
            &referencia[5..7],
            &referencia[0..4]
        )
    } else {
        referencia.clone()
    };
    let origem = if publicacao.is_empty() {
        String::new()
    } else {
        format!(" a partir da publicação: {publicacao}")
    };
    let contexto = format!(
        "Providência \"{rotulo}\"{origem}. Criada do prazo à providência — prazo em branco, para conferência humana."
    );
    let nota_referencia = if legivel.is_empty() {
        String::new()
    } else {
        format!(
            " Referência da fonte: {legivel} (não é o prazo; registre a data se ela continuar valendo)."
        )
    };
    let bloco = truncate_chars(context_block, 2_000);
    Some(ProvidenciaTask {
        title: titulo,
        description: format!("{contexto}{nota_referencia}{bloco}"),
        source_deadline_reference: referencia,
        deadline: String::new(),
        fatal_deadline: String::new(),
        status: "triagem".into(),
        priority: "normal".into(),
        time_logs: Vec::new(),
        history: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn catalogo() -> Vec<Value> {
        vec![
            json!({"name": "Minutar contestação", "points": 30, "area": "Cível"}),
            json!({"name": "Interpor recurso de apelação", "points": 25, "area": "Recursal"}),
            json!({"name": "Prestar informações ao juízo", "points": 15, "area": "Cível"}),
            json!({"name": "Emitir e pagar guia de custas", "points": 8, "area": "Financeiro"}),
            json!({"name": "Juntar procuração aos autos", "points": 6, "area": "Cível"}),
            json!({"name": "Protocolar petição intermediária", "points": 12, "area": "Cível"}),
            json!({"name": "Preparar audiência de instrução", "points": 20, "area": "Audiência"}),
            json!({"name": "Requerer cumprimento de sentença", "points": 22, "area": "Cível"}),
        ]
    }

    #[test]
    fn mapeia_oito_naturezas_e_recusa_inventar() {
        let casos = [
            ("contestar", "Minutar contestação"),
            ("recorrer", "Interpor recurso de apelação"),
            ("manifestar", "Prestar informações ao juízo"),
            ("pagar_guia", "Emitir e pagar guia de custas"),
            ("juntar_documento", "Juntar procuração aos autos"),
            ("peticao_intermediaria", "Protocolar petição intermediária"),
            ("preparar_audiencia", "Preparar audiência de instrução"),
            ("cumprimento_sentenca", "Requerer cumprimento de sentença"),
        ];
        for (acao, esperado) in casos {
            let escolhido = map_publication_action_to_task_definition(acao, &catalogo());
            assert_eq!(
                escolhido.as_ref().map(|item| item.name.as_str()),
                Some(esperado)
            );
        }
        assert!(map_publication_action_to_task_definition("outro", &catalogo()).is_none());
        assert!(map_publication_action_to_task_definition("contestar", &[]).is_none());
        assert!(map_publication_action_to_task_definition(
            "contestar",
            &[json!({"name": "Rotina administrativa", "points": 3})]
        )
        .is_none());
        let empate = map_publication_action_to_task_definition(
            "contestar",
            &[
                json!({"name": "Contestar prazo", "points": 5}),
                json!({"name": "Contestar mérito", "points": 9}),
            ],
        );
        assert_eq!(empate.map(|item| item.name), Some("Contestar prazo".into()));
    }

    #[test]
    fn tarefa_de_providencia_nasce_sem_prazo_e_com_referencia() {
        let publicacao = Publicacao {
            title: "Intimação eproc".into(),
            ..Default::default()
        };
        let tarefa = build_providencia_task(
            "Minutar contestação",
            "contestar",
            &publicacao,
            "2026-10-08",
            "",
        );
        let tarefa = tarefa.unwrap_or_default();
        assert_eq!(tarefa.title, "Minutar contestação");
        assert_eq!(tarefa.deadline, "");
        assert_eq!(tarefa.fatal_deadline, "");
        assert_eq!(tarefa.status, "triagem");
        assert!(tarefa
            .description
            .contains("prazo em branco, para conferência humana"));
        assert!(tarefa
            .description
            .contains("Referência da fonte: 08/10/2026"));
        assert!(tarefa.description.contains("não é o prazo"));
    }

    #[test]
    fn pontos_decimais_e_espacos_internos_seguem_o_senda() {
        let mapped = map_publication_action_to_task_definition(
            "contestar",
            &[json!({"name": "Contestar prazo", "points": 12.5, "area": "Cível"})],
        );
        assert_eq!(mapped.as_ref().map(|item| item.points), Some(12.5));
        let serialized = serde_json::to_value(MappedTaskDefinition {
            name: "Contestar prazo".into(),
            points: 12.5,
            area: "Cível".into(),
            matched_by: "contest".into(),
        })
        .unwrap_or(Value::Null);
        assert_eq!(serialized["points"], json!(12.5));

        let mapped_inteiro = map_publication_action_to_task_definition(
            "contestar",
            &[json!({"name": "Contestar prazo", "points": 30})],
        );
        let serialized_inteiro =
            serde_json::to_value(mapped_inteiro.unwrap_or_default()).unwrap_or(Value::Null);
        assert_eq!(serialized_inteiro["points"], json!(30));

        assert!(
            map_publication_action_to_task_definition(
                "manifestar",
                &[json!({"name": "Prestar  informações ao juízo", "points": 12.5})],
            )
            .is_none(),
            "normalização do Senda só faz trim e não colapsa espaços internos"
        );
    }
}
