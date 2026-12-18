//! Playbook de providências por ato (publicação → rascunhos de tarefa).
//!
//! Portado de `lib/tasks/task-playbook.mjs` do Senda. Determinístico e sem
//! modelo: a partir do **ato** da publicação (e do catálogo do escritório),
//! propõe as providências típicas daquele ato, cada uma já mapeada para um
//! item EXISTENTE de `configuration.taskDefinitions` pelo mesmo mapeador do
//! fluxo "do prazo à providência" (`publication-action-map`). O nome da tarefa
//! nunca é inventado: quando nenhum item do catálogo casa, a providência sai
//! sem modelo e a pessoa escolhe.
//!
//! Cada item é um **rascunho**: prazo em branco, sem prazo fatal, status
//! triagem — a criação continua sendo uma confirmação humana item a item.

use crate::act_remedies::{build_act_remedies, find_model, related_base_titles};
use crate::entities::Publicacao;
use crate::publication_action_map::{
    build_providencia_task, catalog_definitions, map_publication_action_to_task_definition,
    publication_action_label, CatalogDefinition, PUBLICATION_ACTION_IDS,
};
use crate::text::normalize_search_text;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::LazyLock;

/// Teto de itens do playbook.
pub const PLAYBOOK_MAX_ITEMS: usize = 5;

struct ActRule {
    action: &'static str,
    keywords: &'static [&'static str],
}

const ACT_RULES: [ActRule; 9] = [
    ActRule {
        action: "contestar",
        keywords: &[
            "contestac",
            "contest",
            "defesa",
            "impugnac",
            "embargos de declaracao nao",
        ],
    },
    ActRule {
        action: "recorrer",
        keywords: &[
            "recurso",
            "apelac",
            "agravo",
            "embargos",
            "inominado",
            "recursal",
        ],
    },
    ActRule {
        action: "preparar_audiencia",
        keywords: &["audiencia", "instrucao", "conciliac", "custodia", "una"],
    },
    ActRule {
        action: "cumprimento_sentenca",
        keywords: &["cumprimento", "execuc", "execução", "sentenca", "liquida"],
    },
    ActRule {
        action: "pagar_guia",
        keywords: &[
            "custas",
            "preparo",
            "guia",
            "taxa",
            "recolhimento",
            "dare",
            "grerj",
        ],
    },
    ActRule {
        action: "juntar_documento",
        keywords: &[
            "juntada",
            "document",
            "procurac",
            "certidao",
            "comprovante",
            "substabelecimento",
        ],
    },
    ActRule {
        action: "manifestar",
        keywords: &[
            "manifestac",
            "manifest",
            "intimac",
            "intima",
            "ciencia",
            "informac",
            "parecer",
        ],
    },
    ActRule {
        action: "cumprir",
        keywords: &[
            "despacho",
            "determinac",
            "cumprir",
            "providenc",
            "regulariz",
            "emenda",
        ],
    },
    ActRule {
        action: "peticao_intermediaria",
        keywords: &[
            "peticao",
            "requerimento",
            "habilitac",
            "desistencia",
            "juntada de peticao",
        ],
    },
];

fn normalize(value: &str) -> String {
    normalize_search_text(value)
}

fn positive_limit(value: Option<i64>, fallback: usize) -> usize {
    match value {
        None | Some(0) => fallback,
        Some(limit) => limit.max(1) as usize,
    }
}

/// Naturezas do playbook para um ato — determinístico e estável para a mesma
/// entrada.
pub fn map_act_to_playbook_actions(act_label: &str, max: Option<i64>) -> Vec<String> {
    let texto = normalize(act_label);
    if texto.is_empty() {
        return Vec::new();
    }
    let mut acoes: Vec<String> = Vec::new();
    for rule in &ACT_RULES {
        if !rule
            .keywords
            .iter()
            .any(|keyword| texto.contains(&normalize(keyword)))
        {
            continue;
        }
        if PUBLICATION_ACTION_IDS.contains(&rule.action)
            && !acoes.iter().any(|item| item == rule.action)
        {
            acoes.push(rule.action.to_string());
        }
    }
    acoes.truncate(positive_limit(max, PLAYBOOK_MAX_ITEMS));
    acoes
}

fn extra_str<'a>(publication: &'a Publicacao, key: &str) -> &'a str {
    publication
        .extra
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
}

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

fn extra_raw(publication: &Publicacao, key: &str) -> Option<String> {
    let value = publication.extra.get(key);
    if js_truthy(value) {
        value.map(js_string)
    } else {
        None
    }
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

static DATE_PREFIX: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\d{2}/\d{2}/\d{4}").ok());
static GENERIC_ACT_WORDS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)intima[cç][aã]o|notifica[cç][aã]o|ci[eê]ncia|outros").ok());

/// Definição resumida do modelo aplicada ao rascunho.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookDefinition {
    /// Nome oficial do modelo.
    pub name: String,
    /// Pontuação do modelo.
    #[serde(serialize_with = "crate::publication_action_map::serialize_number")]
    pub points: f64,
    /// Área do modelo.
    pub area: String,
}

/// Rascunho de tarefa (prazo sempre em branco).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookDraft {
    /// Título do rascunho.
    pub title: String,
    /// Prazo (vazio).
    pub deadline: String,
}

/// Item do playbook de uma publicação.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationPlaybookItem {
    /// Natureza fixa da providência.
    pub action: String,
    /// Rótulo legível.
    pub label: String,
    /// Dispositivo legal de referência.
    pub legal: String,
    /// Base (não usada na edição aberta; mantida vazia).
    pub base: String,
    /// Modelo do catálogo, quando houver.
    pub definition: Option<PlaybookDefinition>,
    /// Rascunho pronto para confirmação humana.
    pub draft: Option<PlaybookDraft>,
}

/// Playbook da publicação (itens prontos para virar tarefa).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationPlaybook {
    /// Ato identificado (até 160 caracteres).
    pub act: String,
    /// Tipo do ato identificado.
    pub act_kind: String,
    /// Rótulo legível do tipo do ato.
    pub act_label: String,
    /// Justificativa da classificação.
    pub reason: String,
    /// Nota informativa.
    pub note: String,
    /// Temas da base jurídica relacionados (vazio na edição aberta).
    pub references: Vec<String>,
    /// Itens do playbook.
    pub items: Vec<PublicationPlaybookItem>,
}

fn catalog_to_values(catalogo: &[CatalogDefinition]) -> Vec<Value> {
    catalogo
        .iter()
        .filter_map(|definition| serde_json::to_value(definition).ok())
        .collect()
}

fn to_item(
    action: &str,
    label: &str,
    legal: &str,
    models: &[String],
    catalogo: &[CatalogDefinition],
    publication: &Publicacao,
    fallback_to_action: bool,
) -> PublicationPlaybookItem {
    let model = find_model(models, catalogo);
    let definition: Option<(String, f64, String)> = if let Some(model) = model {
        Some((model.name, model.points, model.area))
    } else if fallback_to_action && models.is_empty() {
        let catalog_values = catalog_to_values(catalogo);
        map_publication_action_to_task_definition(action, &catalog_values)
            .map(|mapped| (mapped.name, mapped.points, mapped.area))
    } else {
        None
    };
    let playbook_definition = definition
        .as_ref()
        .map(|(name, points, area)| PlaybookDefinition {
            name: name.clone(),
            points: *points,
            area: area.clone(),
        });
    let draft = definition.as_ref().and_then(|(name, _, _)| {
        build_providencia_task(name, action, publication, "", "").map(|task| PlaybookDraft {
            title: task.title,
            deadline: task.deadline,
        })
    });
    PublicationPlaybookItem {
        action: action.to_string(),
        label: label.to_string(),
        legal: legal.to_string(),
        base: String::new(),
        definition: playbook_definition,
        draft,
    }
}

/// Playbook da publicação: itens prontos para virar tarefa, com o modelo do
/// catálogo quando houver. `definition: None` significa "escolha o modelo" —
/// nunca um nome inventado.
pub fn build_publication_playbook(
    publication: &Publicacao,
    task_definitions: &[Value],
    max_items: Option<i64>,
) -> PublicationPlaybook {
    let subject = extra_str(publication, "subject");
    let event = publication.event.trim();
    let title = publication.title.trim();
    let ato = [event, subject.trim(), title]
        .into_iter()
        .map(str::trim)
        .find(|part| {
            if part.is_empty() {
                return false;
            }
            !DATE_PREFIX
                .as_ref()
                .as_ref()
                .is_some_and(|re| re.is_match(part))
        })
        .unwrap_or("")
        .to_string();
    let texto = extra_raw(publication, "fullText")
        .or_else(|| {
            if !publication.text.is_empty() {
                Some(publication.text.clone())
            } else {
                None
            }
        })
        .or_else(|| extra_raw(publication, "sourceText"))
        .or_else(|| {
            if !publication.description.is_empty() {
                Some(publication.description.clone())
            } else {
                None
            }
        })
        .unwrap_or_default();
    let catalogo = catalog_definitions(task_definitions);
    let process = if !publication.process.is_empty() {
        publication.process.clone()
    } else {
        extra_raw(publication, "processNumber")
            .or_else(|| extra_raw(publication, "number"))
            .unwrap_or_default()
    };
    let label = [event, subject.trim(), title].join(" · ");
    let analise = build_act_remedies(&label, &texto, &process);

    let mut items: Vec<PublicationPlaybookItem> = analise
        .items
        .iter()
        .map(|item| {
            to_item(
                &item.action,
                &item.label,
                &item.legal,
                &item.models,
                &catalogo,
                publication,
                true,
            )
        })
        .collect();
    let limit = positive_limit(max_items, PLAYBOOK_MAX_ITEMS);
    if items.is_empty() && analise.kind == "desconhecido" {
        let especifico = GENERIC_ACT_WORDS
            .as_ref()
            .as_ref()
            .map(|re| re.replace_all(&ato, " ").to_string())
            .unwrap_or_else(|| ato.clone());
        items = map_act_to_playbook_actions(&especifico, max_items)
            .into_iter()
            .map(|action| {
                let label = publication_action_label(&action)
                    .unwrap_or(&action)
                    .to_string();
                to_item(&action, &label, "", &[], &catalogo, publication, true)
            })
            .collect();
    }
    items.truncate(limit);
    PublicationPlaybook {
        act: truncate_chars(&ato, 160),
        act_kind: analise.kind,
        act_label: analise.act_label,
        reason: analise.reason,
        note: analise.note,
        references: related_base_titles(&texto, 3),
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn catalogo() -> Vec<Value> {
        [
            "AGRAVO DE INSTRUMENTO",
            "AGRAVO INTERNO",
            "CONTESTAÇÃO COM MODELO",
            "ELABORAR CONTRARRAZÕES",
            "EMBARGOS DE DECLARAÇÃO",
            "RECURSO DE APELAÇÃO/INOMINADO",
            "RÉPLICA/IMPUGNAÇÃO À CONTESTAÇÃO",
        ]
        .iter()
        .map(|name| json!({"name": name, "points": 30, "area": ""}))
        .collect()
    }

    #[test]
    fn playbook_de_decisao_e_sentenca_nao_inventa_prazo() {
        let publicacao = Publicacao {
            event: "Intimação · DESPACHO/DECISÃO".into(),
            text: "Indefiro o pedido de tutela de urgência.".into(),
            process: "5000000-00.2026.8.21.0001".into(),
            ..Default::default()
        };
        let decisao = build_publication_playbook(&publicacao, &catalogo(), None);
        let nomes: Vec<&str> = decisao
            .items
            .iter()
            .filter_map(|item| item.definition.as_ref().map(|def| def.name.as_str()))
            .collect();
        assert_eq!(
            nomes,
            vec!["AGRAVO DE INSTRUMENTO", "EMBARGOS DE DECLARAÇÃO"]
        );
        assert_eq!(decisao.act_label, "Decisão interlocutória");
        assert!(decisao.reason.contains("indefiro"));
        assert!(decisao.items.iter().all(|item| item
            .draft
            .as_ref()
            .is_some_and(|draft| draft.deadline.is_empty())));

        let sentenca = build_publication_playbook(
            &Publicacao {
                event: "Intimação · Sentença".into(),
                process: "5000000-00.2026.8.21.0001".into(),
                ..Default::default()
            },
            &catalogo(),
            None,
        );
        assert_eq!(
            sentenca.items[0]
                .definition
                .as_ref()
                .map(|def| def.name.as_str()),
            Some("RECURSO DE APELAÇÃO/INOMINADO")
        );
    }

    #[test]
    fn playbook_generico_nao_inventa_providencia_e_data_nao_e_ato() {
        let generica = build_publication_playbook(
            &Publicacao {
                event: "Intimação · Notificação".into(),
                text: "Notificação de movimentação no processo.".into(),
                process: "5000000-00.2026.8.21.0001".into(),
                ..Default::default()
            },
            &catalogo(),
            None,
        );
        assert!(generica.items.is_empty());

        let data_evento = build_publication_playbook(
            &Publicacao {
                event: "06/10/2026 23:59:59".into(),
                title: "Intimação · Sentença".into(),
                process: "5000000-00.2026.8.21.0001".into(),
                ..Default::default()
            },
            &catalogo(),
            None,
        );
        assert_eq!(data_evento.act, "Intimação · Sentença");
        assert_eq!(data_evento.act_label, "Sentença");

        let sem_modelo = build_publication_playbook(
            &Publicacao {
                event: "Intimação · Sentença".into(),
                process: "0000000-00.2026.5.04.0001".into(),
                ..Default::default()
            },
            &catalogo(),
            None,
        );
        assert_eq!(sem_modelo.items[0].label, "Recurso ordinário");
        assert!(sem_modelo.items[0].definition.is_none());
    }

    #[test]
    fn acoes_do_playbook_sao_estaveis_e_enxutas() {
        let acoes = map_act_to_playbook_actions("Intimação eproc — apresentar contestação", None);
        assert!(acoes.contains(&"contestar".to_string()));
        assert!(acoes.len() <= PLAYBOOK_MAX_ITEMS);
        assert_eq!(
            map_act_to_playbook_actions("Intimação eproc — apresentar contestação", None),
            acoes
        );
        assert!(map_act_to_playbook_actions("", None).is_empty());
        assert!(
            map_act_to_playbook_actions("Intimação para audiência de instrução", None)
                .contains(&"preparar_audiencia".to_string())
        );
        assert!(
            map_act_to_playbook_actions("Cumpra-se, providencie a juntada de documento", None)
                .contains(&"juntar_documento".to_string())
        );
        let contestacao = build_publication_playbook(
            &Publicacao {
                title: "Intimação — apresentar contestação".into(),
                ..Default::default()
            },
            &catalogo(),
            None,
        );
        assert!(contestacao
            .items
            .iter()
            .any(|item| item.action == "contestar"));
        let sem_catalogo = build_publication_playbook(
            &Publicacao {
                title: "Intimação — apresentar contestação".into(),
                ..Default::default()
            },
            &[],
            None,
        );
        assert!(sem_catalogo
            .items
            .iter()
            .any(|item| item.action == "contestar" && item.definition.is_none()));
    }

    #[test]
    fn limite_negativo_vira_um_e_espacos_no_fulltext_nao_caem_para_text() {
        let acoes = map_act_to_playbook_actions(
            "Intimação — apresentar contestação e interpor recurso",
            Some(-1),
        );
        assert_eq!(acoes.len(), 1, "Math.max(1, -1) do Senda");
        let playbook = build_publication_playbook(
            &Publicacao {
                title: "Intimação — apresentar contestação".into(),
                ..Default::default()
            },
            &catalogo(),
            Some(-1),
        );
        assert_eq!(playbook.items.len(), 1);

        let mut publication = Publicacao {
            event: "Intimação · Notificação".into(),
            text: "Indefiro o pedido de tutela de urgência.".into(),
            process: "5000000-00.2026.8.21.0001".into(),
            ..Default::default()
        };
        publication
            .extra
            .insert("fullText".into(), Value::String("   ".into()));
        let bloqueado = build_publication_playbook(&publication, &catalogo(), None);
        assert_eq!(bloqueado.act_kind, "desconhecido");
        assert!(bloqueado.items.is_empty());
    }
}
