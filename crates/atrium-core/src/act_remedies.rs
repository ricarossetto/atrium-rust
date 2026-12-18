//! Tipo do ato e providências cabíveis (publicação → recurso ou resposta).
//!
//! Portado de `lib/tasks/act-remedies.mjs` do Senda. Determinístico e sem
//! modelo: lê o rótulo e o texto da publicação, identifica o tipo do ato e
//! aponta o que cabe contra ele, com o dispositivo legal e o modelo de tarefa
//! do escritório. Só o cabimento em tese: quem decide recorrer é a pessoa.
//!
//! Nada aqui calcula prazo. Nenhum texto cita quantidade de dias.

use crate::publication_action_map::CatalogDefinition;
use crate::text::normalize_search_text;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

fn re_is_match(regex: &LazyLock<Option<Regex>>, text: &str) -> bool {
    regex.as_ref().as_ref().is_some_and(|re| re.is_match(text))
}

fn re_find(regex: &LazyLock<Option<Regex>>, text: &str) -> Option<String> {
    regex
        .as_ref()
        .as_ref()
        .and_then(|re| re.find(text))
        .map(|found| found.as_str().to_string())
}

fn normalize(value: &str) -> String {
    normalize_search_text(value)
}

/// Rótulos legíveis dos tipos de ato.
pub fn act_kind_label(kind: &str) -> &'static str {
    match kind {
        "acordao" => "Acórdão",
        "sentenca" => "Sentença",
        "decisao_monocratica" => "Decisão monocrática",
        "decisao_interlocutoria" => "Decisão interlocutória",
        "decisao_ou_despacho" => "Despacho ou decisão",
        "despacho" => "Despacho",
        _ => "",
    }
}

/// Resultado da classificação do ato.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActClassification {
    /// Tipo identificado (`sentenca`, `acordao`, `despacho` etc.).
    pub kind: String,
    /// Justificativa declarada.
    pub reason: String,
}

static TEXT_ACORDAO: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\bacordam\b|\bpor unanimidade\b|\bpor maioria\b|\bvistos,? relatados\b").ok()
});
static TEXT_SENTENCA: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\bjulgo (?:\w+ ){0,2}(?:im)?procedente|\bjulgo extint|\bextingo o (?:processo|feito)|\bresolvo o merito\b|\bhomologo [^.]{0,60}(?:acordo|desistencia|transacao)").ok()
});
static TEXT_MONOCRATICA: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\bdecisao monocratica\b|\bnego (?:seguimento|provimento)\b|\bnao conheco do recurso\b|\bart\.? ?932\b").ok()
});
static TEXT_INTERLOCUTORIA: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\b(?:in)?defiro\b|\bdecido\b|\bconcedo\b|\brevogo\b|\bacolho\b|\brejeito\b|\bdecisao interlocutoria\b").ok()
});
static TEXT_DESPACHO: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\bintime-se\b|\bintimem-se\b|\bcite-se\b|\bcumpra-se\b|\bmanifeste-se\b|\bmanifestem-se\b|\bdiga a parte\b|\bdigam as partes\b|\bvista as partes\b|\bvista a parte\b").ok()
});

static LABEL_ACORDAO: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\bacordao\b").ok());
static LABEL_SENTENCA: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\bsentenca\b").ok());
static LABEL_MONOCRATICA: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bmonocratica\b").ok());
static LABEL_INTERLOCUTORIA: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bdecisao\b").ok());
static LABEL_DESPACHO: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bdespacho\b|\bato ordinatorio\b").ok());
static AMBIGUOUS_LABEL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"despacho\s*/\s*decisao|decisao\s*/\s*despacho").ok());

const SHORT_NOTICE_CHARS: usize = 400;

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

/// Tipo do ato. O rótulo da fonte manda quando é claro; "DESPACHO/DECISÃO" não
/// diz nada e aí vale o texto. "Cumprimento de sentença" é classe do processo,
/// não sentença.
pub fn classify_act(label: &str, text: &str) -> ActClassification {
    let corpo = truncate_chars(&normalize(text), 12_000);
    let aviso_curto = if corpo.chars().count() <= SHORT_NOTICE_CHARS {
        corpo.clone()
    } else {
        String::new()
    };
    let rotulo =
        format!("{} {}", normalize(label), aviso_curto).replace("cumprimento de sentenca", "");
    let ambiguo = re_is_match(&AMBIGUOUS_LABEL, &rotulo);
    if !ambiguo {
        for (kind, regex) in [
            ("acordao", &LABEL_ACORDAO),
            ("sentenca", &LABEL_SENTENCA),
            ("decisao_monocratica", &LABEL_MONOCRATICA),
            ("decisao_interlocutoria", &LABEL_INTERLOCUTORIA),
            ("despacho", &LABEL_DESPACHO),
        ] {
            if re_is_match(regex, &rotulo) {
                return ActClassification {
                    kind: kind.into(),
                    reason: "Pelo rótulo informado pela fonte.".into(),
                };
            }
        }
    }
    for (kind, regex) in [
        ("acordao", &TEXT_ACORDAO),
        ("sentenca", &TEXT_SENTENCA),
        ("decisao_monocratica", &TEXT_MONOCRATICA),
        ("decisao_interlocutoria", &TEXT_INTERLOCUTORIA),
    ] {
        if let Some(found) = re_find(regex, &corpo) {
            return ActClassification {
                kind: kind.into(),
                reason: format!("O texto traz \"{}\".", truncate_chars(&found, 60)),
            };
        }
    }
    if re_is_match(&TEXT_DESPACHO, &corpo) {
        return ActClassification {
            kind: "despacho".into(),
            reason: "O texto só traz comandos de andamento, sem decidir pedido.".into(),
        };
    }
    if ambiguo {
        return ActClassification {
            kind: "decisao_ou_despacho".into(),
            reason: "A fonte não separa despacho de decisão e o texto não permite distinguir."
                .into(),
        };
    }
    ActClassification {
        kind: "desconhecido".into(),
        reason: String::new(),
    }
}

static BRANCH_TRABALHISTA: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\d{7}-?\d{2}\.?\d{4}\.?5\.").ok());
static BRANCH_JUIZADO: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\bjuizado especial\b|\bjuizados especiais\b|\blei (?:n\.? ?)?9\.099\b|\brecurso inominado\b").ok()
});
static BRANCH_CRIMINAL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\bdenuncia\b|\bacao penal\b|\breu preso\b|\bpena de reclusao\b|\bpena de detencao\b",
    )
    .ok()
});

/// Ramo que muda o recurso cabível. A Justiça do Trabalho vem do número CNJ.
pub fn detect_branch(process_number: &str, text: &str) -> String {
    if re_is_match(&BRANCH_TRABALHISTA, process_number.trim()) {
        return "trabalhista".into();
    }
    let corpo = truncate_chars(&normalize(text), 12_000);
    if re_is_match(&BRANCH_JUIZADO, &corpo) {
        return "juizado".into();
    }
    if re_is_match(&BRANCH_CRIMINAL, &corpo) {
        return "criminal".into();
    }
    "civel".into()
}

struct RemedyDef {
    id: &'static str,
    label: &'static str,
    action: &'static str,
    legal: &'static str,
    models: &'static [&'static str],
}

const REMEDIES: [RemedyDef; 15] = [
    RemedyDef {
        id: "apelacao",
        label: "Apelação",
        action: "recorrer",
        legal: "CPC, art. 1.009",
        models: &["recurso de apelacao", "apelacao"],
    },
    RemedyDef {
        id: "agravo",
        label: "Agravo de instrumento",
        action: "recorrer",
        legal: "CPC, art. 1.015; conferir o rol e o Tema 988 do STJ",
        models: &["agravo de instrumento"],
    },
    RemedyDef {
        id: "embargos",
        label: "Embargos de declaração",
        action: "recorrer",
        legal: "CPC, art. 1.022",
        models: &["embargos de declaracao"],
    },
    RemedyDef {
        id: "agravo_interno",
        label: "Agravo interno",
        action: "recorrer",
        legal: "CPC, art. 1.021",
        models: &["agravo interno"],
    },
    RemedyDef {
        id: "resp",
        label: "Recurso especial",
        action: "recorrer",
        legal: "CF, art. 105, III; CPC, art. 1.029",
        models: &["recurso especial"],
    },
    RemedyDef {
        id: "re",
        label: "Recurso extraordinário",
        action: "recorrer",
        legal: "CF, art. 102, III; CPC, art. 1.029",
        models: &["recurso extraordinario"],
    },
    RemedyDef {
        id: "recurso_ordinario",
        label: "Recurso ordinário",
        action: "recorrer",
        legal: "CLT, art. 895",
        models: &["recurso ordinario"],
    },
    RemedyDef {
        id: "recurso_revista",
        label: "Recurso de revista",
        action: "recorrer",
        legal: "CLT, art. 896",
        models: &["recurso de revista"],
    },
    RemedyDef {
        id: "agravo_peticao",
        label: "Agravo de petição",
        action: "recorrer",
        legal: "CLT, art. 897, \"a\"",
        models: &["agravo de peticao"],
    },
    RemedyDef {
        id: "embargos_trabalhista",
        label: "Embargos de declaração",
        action: "recorrer",
        legal: "CLT, art. 897-A",
        models: &["embargos de declaracao"],
    },
    RemedyDef {
        id: "inominado",
        label: "Recurso inominado",
        action: "recorrer",
        legal: "Lei 9.099/95, art. 41",
        models: &["recurso inominado", "apelacao/inominado"],
    },
    RemedyDef {
        id: "embargos_juizado",
        label: "Embargos de declaração",
        action: "recorrer",
        legal: "Lei 9.099/95, art. 48",
        models: &["embargos de declaracao"],
    },
    RemedyDef {
        id: "apelacao_criminal",
        label: "Apelação criminal",
        action: "recorrer",
        legal: "CPP, art. 593",
        models: &["recurso de apelacao", "apelacao"],
    },
    RemedyDef {
        id: "rese",
        label: "Recurso em sentido estrito",
        action: "recorrer",
        legal: "CPP, art. 581",
        models: &["recurso em sentido estrito"],
    },
    RemedyDef {
        id: "embargos_criminal",
        label: "Embargos de declaração",
        action: "recorrer",
        legal: "CPP, art. 619",
        models: &["embargos de declaracao"],
    },
];

fn remedies_by_branch(branch: &str, kind: &str) -> &'static [&'static str] {
    match (branch, kind) {
        ("civel", "sentenca") => &["apelacao", "embargos"],
        ("civel", "decisao_interlocutoria") => &["agravo", "embargos"],
        ("civel", "decisao_ou_despacho") => &["agravo", "embargos"],
        ("civel", "decisao_monocratica") => &["agravo_interno", "embargos"],
        ("civel", "acordao") => &["embargos", "resp", "re"],
        ("trabalhista", "sentenca") => &["recurso_ordinario", "embargos_trabalhista"],
        ("trabalhista", "decisao_interlocutoria")
        | ("trabalhista", "decisao_ou_despacho")
        | ("trabalhista", "decisao_monocratica") => &["embargos_trabalhista"],
        ("trabalhista", "acordao") => &["embargos_trabalhista", "recurso_revista"],
        ("juizado", "sentenca") => &["inominado", "embargos_juizado"],
        ("juizado", "decisao_interlocutoria")
        | ("juizado", "decisao_ou_despacho")
        | ("juizado", "decisao_monocratica") => &["embargos_juizado"],
        ("juizado", "acordao") => &["embargos_juizado", "re"],
        ("criminal", "sentenca") => &["apelacao_criminal", "embargos_criminal"],
        ("criminal", "decisao_interlocutoria") | ("criminal", "decisao_ou_despacho") => {
            &["rese", "embargos_criminal"]
        }
        ("criminal", "decisao_monocratica") => &["agravo_interno", "embargos_criminal"],
        ("criminal", "acordao") => &["embargos_criminal", "resp", "re"],
        _ => &[],
    }
}

fn branch_note(branch: &str, kind: &str) -> &'static str {
    match (branch, kind) {
        ("trabalhista", "decisao_interlocutoria") | ("trabalhista", "decisao_ou_despacho") => {
            "No processo do trabalho, a decisão interlocutória em regra não admite recurso imediato (CLT, art. 893, § 1º). Em execução, confira o agravo de petição."
        }
        ("juizado", "decisao_interlocutoria") | ("juizado", "decisao_ou_despacho") => {
            "No juizado especial, a decisão interlocutória em regra não admite recurso próprio. Confira a hipótese de mandado de segurança."
        }
        _ => "",
    }
}

struct DeterminationDef {
    label: &'static str,
    action: &'static str,
    signal: Option<Regex>,
    legal: &'static str,
    models: &'static [&'static str],
}

fn determination(
    label: &'static str,
    action: &'static str,
    pattern: &'static str,
    legal: &'static str,
    models: &'static [&'static str],
) -> DeterminationDef {
    DeterminationDef {
        label,
        action,
        signal: Regex::new(pattern).ok(),
        legal,
        models,
    }
}

static DETERMINATIONS: LazyLock<Vec<DeterminationDef>> = LazyLock::new(|| {
    vec![
        determination(
            "Contrarrazões",
            "manifestar",
            r"\b(?:apresent|oferec|intim)\w* [^.]{0,80}(?:contrarraz|contraminuta)|\bpara (?:as )?(?:contrarraz|contraminuta)|\bvista para contrarraz|\bvista a\(?s?\)? parte\(?s?\)? (?:agravad|apelad|recorrid|embargad)|\bimpugnacao d[oa]s? (?:agravo|recurso|apelacao|embargos)",
            "CPC, art. 1.010, § 1º",
            &["elaborar contrarrazoes", "contrarrazoes"],
        ),
        determination(
            "Réplica",
            "manifestar",
            r"\bpara replica\b|\bintim\w* [^.]{0,60}\breplica\b|\bmanifest[\w-]* [^.]{0,40}sobre a contestacao\b|\bimpugnar a contestacao\b",
            "CPC, art. 351",
            &["replica/impugnacao a contestacao", "replica"],
        ),
        determination(
            "Contestação",
            "contestar",
            r"\b(?:apresentar|oferecer) (?:contestacao|resposta)\b|\bpara contestar\b|\bcite-se\b",
            "CPC, art. 335",
            &["contestacao com modelo", "contestacao"],
        ),
        determination(
            "Emenda à inicial",
            "cumprir",
            r"\bemenda a inicial\b|\bemendar a inicial\b|\bemende a inicial\b",
            "CPC, art. 321",
            &["emenda a inicial"],
        ),
        determination(
            "Alegações finais",
            "manifestar",
            r"\b(?:apresent|oferec|intim)\w* [^.]{0,60}(?:alegacoes finais|memoriais)\b",
            "CPC, art. 364",
            &["alegacoes finais simples", "alegacoes finais"],
        ),
        determination(
            "Manifestação sobre o laudo",
            "manifestar",
            r"\bmanifest[\w-]* [^.]{0,60}\blaudo\b|\bsobre o laudo\b",
            "CPC, art. 477",
            &["impugnacao a pericia judicial"],
        ),
        determination(
            "Manifestação sobre o cálculo",
            "manifestar",
            r"\bsobre (?:o|os) calculos?\b|\bimpugnar (?:o|os) calculos?\b",
            "",
            &["impugnacao ao calculo"],
        ),
        determination(
            "Impugnação à penhora",
            "manifestar",
            r"\bimpugn\w* [^.]{0,40}\bpenhora\b|\bintim\w* [^.]{0,60}\bpenhora\b",
            "CPC, art. 525, § 11",
            &["impugnacao a penhora"],
        ),
        determination(
            "Especificar provas",
            "manifestar",
            r"\bespecifi\w+ [^.]{0,40}provas\b|\bprovas que pretende\b",
            "CPC, art. 348",
            &["peticao intermediaria"],
        ),
        determination(
            "Preparar audiência",
            "preparar_audiencia",
            r"\bdesigno audiencia\b|\bdesignada audiencia\b|\baudiencia designada\b|\bintim\w* [^.]{0,80}\baudiencia\b|\baudiencia de (?:conciliacao|mediacao) destinatari",
            "",
            &[],
        ),
        determination(
            "Recolher custas ou preparo",
            "pagar_guia",
            r"\b(?:recolh|complement|comprov)\w* [^.]{0,40}(?:custas|preparo|guia)\b",
            "",
            &[],
        ),
        determination(
            "Juntar documento",
            "juntar_documento",
            r"\bjunte\b|\bjuntem\b|\bjuntar (?:o|os|a|as|aos) ",
            "",
            &[],
        ),
        determination(
            "Manifestação",
            "manifestar",
            r"\bmanifest(?:e|em)-se\b|\bpara se manifestar\b|\bpara manifestacao\b|\bdiga a parte\b|\bdigam as partes\b|\bvista as partes\b|\bvista a parte\b",
            "",
            &["peticao intermediaria"],
        ),
        determination(
            "Cumprir determinação",
            "cumprir",
            r"\bregularize\b|\bregularizar\b|\bcumpra a determinacao\b|\bcumprir a determinacao\b",
            "",
            &["cumprimento de exigencias"],
        ),
    ]
});

/// Modelo do catálogo pelo nome, na ordem de preferência. Nunca inventa nome.
pub fn find_model(models: &[String], catalogo: &[CatalogDefinition]) -> Option<CatalogDefinition> {
    for wanted in models {
        let alvo = normalize(wanted);
        if let Some(exact) = catalogo
            .iter()
            .find(|definition| normalize(&definition.name) == alvo)
        {
            return Some(exact.clone());
        }
        if let Some(partial) = catalogo
            .iter()
            .find(|definition| normalize(&definition.name).contains(&alvo))
        {
            return Some(partial.clone());
        }
    }
    None
}

/// Item de providência cabível.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActRemedyItem {
    /// Rótulo da providência.
    pub label: String,
    /// Natureza fixa (`manifestar`, `recorrer`, ...).
    pub action: String,
    /// Dispositivo legal de referência.
    pub legal: String,
    /// Modelos de tarefa do catálogo que casam.
    pub models: Vec<String>,
}

/// Providências cabíveis para um ato.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActRemedies {
    /// Tipo do ato identificado.
    pub kind: String,
    /// Rótulo legível do tipo do ato.
    pub act_label: String,
    /// Justificativa da classificação.
    pub reason: String,
    /// Ramo do direito (`civel`, `trabalhista`, `juizado`, `criminal`).
    pub branch: String,
    /// Nota informativa do ramo/ato.
    pub note: String,
    /// Providências na ordem de apresentação.
    pub items: Vec<ActRemedyItem>,
}

fn describe_remedy(remedy: &RemedyDef) -> ActRemedyItem {
    ActRemedyItem {
        label: remedy.label.into(),
        action: remedy.action.into(),
        legal: remedy.legal.into(),
        models: remedy.models.iter().map(|model| (*model).into()).collect(),
    }
}

/// Providências cabíveis: primeiro o que o juízo mandou fazer, depois o
/// recurso. Despacho e determinação de contrarrazões não abrem recurso.
pub fn build_act_remedies(label: &str, text: &str, process_number: &str) -> ActRemedies {
    let classification = classify_act(label, text);
    let kind = classification.kind.as_str();
    let branch = detect_branch(process_number, text);
    let corpo = truncate_chars(&normalize(&format!("{label} {text}")), 12_000);
    let mut determinations: Vec<&DeterminationDef> = if kind == "sentenca" || kind == "acordao" {
        Vec::new()
    } else {
        DETERMINATIONS
            .iter()
            .filter(|item| {
                item.signal
                    .as_ref()
                    .is_some_and(|regex| regex.is_match(&corpo))
            })
            .collect()
    };
    if determinations
        .iter()
        .any(|item| item.label == "Contrarrazões")
    {
        determinations.retain(|item| item.label != "Manifestação");
    }
    let mut items: Vec<ActRemedyItem> = determinations
        .iter()
        .map(|def| ActRemedyItem {
            label: def.label.into(),
            action: def.action.into(),
            legal: def.legal.into(),
            models: def.models.iter().map(|model| (*model).into()).collect(),
        })
        .collect();
    for id in remedies_by_branch(&branch, kind) {
        if let Some(remedy) = REMEDIES.iter().find(|remedy| remedy.id == *id) {
            items.push(describe_remedy(remedy));
        }
    }
    let act_label = act_kind_label(kind).to_string();
    let mut note = branch_note(&branch, kind).to_string();
    if kind == "despacho" {
        note = "Despacho de mero expediente não admite recurso (CPC, art. 1.001). Se ele decidir algum pedido, trate como decisão.".into();
    }
    if kind == "decisao_ou_despacho" && note.is_empty() {
        note = "Confira no texto se houve decisão. Se for só despacho, não há recurso (CPC, art. 1.001).".into();
    }
    ActRemedies {
        kind: classification.kind,
        act_label,
        reason: classification.reason,
        branch,
        note,
        items,
    }
}

/// Temas da base jurídica ligados ao texto. Na edição aberta não há catálogo
/// de base jurídica embarcado; retorna vazio.
pub fn related_base_titles(_text: &str, _limit: usize) -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(items: &[ActRemedyItem]) -> Vec<&str> {
        items.iter().map(|item| item.label.as_str()).collect()
    }

    const CIVEL: &str = "5000000-00.2026.8.21.0001";
    const TRABALHO: &str = "0000000-00.2026.5.04.0001";

    #[test]
    fn classifica_tipo_do_ato() {
        assert_eq!(classify_act("Intimação · Sentença", "").kind, "sentenca");
        assert_eq!(classify_act("Intimação · Acórdão", "").kind, "acordao");
        assert_eq!(
            classify_act("Intimação · Decisão", "").kind,
            "decisao_interlocutoria"
        );
        assert_eq!(
            classify_act(
                "Intimação · DESPACHO/DECISÃO",
                "Ante o exposto, julgo parcialmente procedente o pedido."
            )
            .kind,
            "sentenca"
        );
        assert_eq!(
            classify_act(
                "Intimação · DESPACHO/DECISÃO",
                "Indefiro o pedido de tutela."
            )
            .kind,
            "decisao_interlocutoria"
        );
        assert_eq!(
            classify_act("Intimação · DESPACHO/DECISÃO", "Intime-se a parte autora.").kind,
            "despacho"
        );
        assert_eq!(
            classify_act("Intimação · DESPACHO/DECISÃO", "").kind,
            "decisao_ou_despacho"
        );
        assert_eq!(
            classify_act("Cumprimento de sentença", "").kind,
            "desconhecido"
        );
        assert_eq!(
            classify_act("Intimação · Notificação", "Notificação de movimentação.").kind,
            "desconhecido"
        );
    }

    #[test]
    fn classifica_ramo() {
        assert_eq!(detect_branch(TRABALHO, ""), "trabalhista");
        assert_eq!(
            detect_branch(CIVEL, "Juizado Especial Cível da comarca"),
            "juizado"
        );
        assert_eq!(
            detect_branch(CIVEL, "Recebo a denúncia oferecida."),
            "criminal"
        );
        assert_eq!(detect_branch(CIVEL, "Ação de cobrança."), "civel");
    }

    #[test]
    fn remedios_por_ato_e_ramo() {
        assert_eq!(
            labels(&build_act_remedies("Intimação · Sentença", "", CIVEL).items),
            vec!["Apelação", "Embargos de declaração"]
        );
        assert_eq!(
            labels(&build_act_remedies("Intimação · Decisão", "", CIVEL).items),
            vec!["Agravo de instrumento", "Embargos de declaração"]
        );
        assert_eq!(
            labels(&build_act_remedies("Intimação · Acórdão", "", CIVEL).items),
            vec![
                "Embargos de declaração",
                "Recurso especial",
                "Recurso extraordinário"
            ]
        );
        assert_eq!(
            labels(&build_act_remedies("Decisão monocrática", "", CIVEL).items),
            vec!["Agravo interno", "Embargos de declaração"]
        );
        assert_eq!(
            labels(&build_act_remedies("Intimação · Sentença", "", TRABALHO).items),
            vec!["Recurso ordinário", "Embargos de declaração"]
        );
        assert_eq!(
            labels(&build_act_remedies("Intimação · Acórdão", "", TRABALHO).items),
            vec!["Embargos de declaração", "Recurso de revista"]
        );
        assert_eq!(
            labels(
                &build_act_remedies("Intimação · Sentença", "Juizado Especial Cível", CIVEL).items
            ),
            vec!["Recurso inominado", "Embargos de declaração"]
        );
        assert_eq!(
            labels(&build_act_remedies("Intimação · Decisão", "Recebo a denúncia.", CIVEL).items),
            vec!["Recurso em sentido estrito", "Embargos de declaração"]
        );
        assert!(build_act_remedies("Intimação · Decisão", "", TRABALHO)
            .note
            .contains("893"));
    }

    #[test]
    fn determinacoes_vem_antes_e_despacho_nao_abre_recurso() {
        let despacho = build_act_remedies(
            "Intimação · DESPACHO/DECISÃO",
            "Intime-se a parte para contrarrazões.",
            CIVEL,
        );
        assert_eq!(despacho.kind, "despacho");
        assert_eq!(labels(&despacho.items), vec!["Contrarrazões"]);
        assert!(despacho.note.contains("1.001"));
        let puro = build_act_remedies("Despacho", "Aguarde-se.", CIVEL);
        assert!(puro.items.is_empty());
        let replica = build_act_remedies(
            "Intimação",
            "Manifeste-se a parte autora sobre a contestação.",
            CIVEL,
        );
        assert_eq!(replica.items[0].label, "Réplica");
        let laudo = build_act_remedies(
            "Despacho",
            "Intime-se a parte para se manifestar sobre o laudo.",
            CIVEL,
        );
        assert!(labels(&laudo.items).contains(&"Manifestação sobre o laudo"));
        let vista = build_act_remedies(
            "Intimação · VISTA à(s) parte(s) agravada(s) para impugnação do Agravo Interno (AgInt)",
            "",
            CIVEL,
        );
        assert_eq!(labels(&vista.items), vec!["Contrarrazões"]);
    }

    #[test]
    fn sentenca_e_acordao_nao_viram_ordem_por_mencao() {
        let historia = build_act_remedies(
            "Acórdão",
            "Houve laudo, contrarrazões, alegações finais e penhora. Por unanimidade, negaram provimento.",
            CIVEL,
        );
        assert_eq!(
            labels(&historia.items),
            vec![
                "Embargos de declaração",
                "Recurso especial",
                "Recurso extraordinário"
            ]
        );
        let narrada = build_act_remedies(
            "Decisão",
            "O laudo foi juntado e houve penhora. Indefiro o pedido.",
            CIVEL,
        );
        assert_eq!(
            labels(&narrada.items),
            vec!["Agravo de instrumento", "Embargos de declaração"]
        );
    }

    #[test]
    fn aviso_curto_vale_como_rotulo_e_texto_longo_nao() {
        assert_eq!(
            classify_act("", "Intimação Eletrônica - Expedida/Certificada - Sentença").kind,
            "sentenca"
        );
        assert_eq!(
            classify_act(
                "",
                "Intimação Eletrônica - Expedida/Certificada - Despacho/Decisão"
            )
            .kind,
            "decisao_ou_despacho"
        );
        let longo = format!(
            "{} Conforme a sentença anterior, aguarde-se.",
            "Relatório do processo. ".repeat(40)
        );
        assert_eq!(classify_act("", &longo).kind, "desconhecido");
        assert_eq!(
            classify_act("Evento", "Intimação em cumprimento de sentença.").kind,
            "desconhecido"
        );
    }
}
