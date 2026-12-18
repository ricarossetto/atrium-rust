//! Identidades estáveis de intimações e normalizadores de identidade judicial.
//!
//! Porta os helpers puros de:
//! - `lib/publications/intimation-identity.mjs` (chaves deterministicas para
//!   dedupe e candidatos de revisão humana, sem fusão automática por
//!   aproximação);
//! - `lib/judicial/judicial-identities.mjs` (normalização de OAB/UF/rótulo e
//!   mascaramento de inscrição, sem qualquer segredo de certificado);
//! - `lib/office/monitoring-scope.mjs` (comparação de dono de registro privado).
//!
//! A autoridade de privacidade/merge continua no `atrium-core`; este módulo
//! fornece apenas as identidades e o agrupamento puro usados pelos parsers.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hash::sha256_hex_texto;
use crate::text::{collapse_whitespace, digits_only, normalize_identity_text};

/// Tolerância de datas (±1 dia) para candidatos de revisão humana, nunca fusão.
pub const DATE_TOLERANCE_DAYS: i64 = 1;
/// Tamanho máximo do prefixo de texto usado na chave fraca `fallback`.
pub const TEXT_KEY_MAX_CHARS: usize = 160;
/// Identificador da identidade principal do escritório no cofre.
pub const OFFICE_PRIMARY_IDENTITY_ID: &str = "office-primary";
/// Limite de identidades judiciais por workspace.
pub const MAX_JUDICIAL_IDENTITIES: usize = 30;

const ELIGIBLE_PREFIXES: [(&str, &str); 8] = [
    ("djen:", "djen"),
    ("eproc:", "eproc"),
    ("domicilio:", "domicilio"),
    ("pje:", "pje"),
    ("intimation:eproc:", "eproc"),
    ("intimation:djen:", "djen"),
    ("intimation:domicilio:", "domicilio"),
    ("intimation:pje:", "pje"),
];

// ---------------------------------------------------------------------
// Identidades judiciais (OAB/UF, rótulos e privacidade de sessão)
// ---------------------------------------------------------------------

/// Mantém apenas os dígitos da inscrição OAB, limitada a 12.
pub fn normalize_oab(valor: &str) -> String {
    digits_only(valor).chars().take(12).collect()
}

/// UF em maiúsculas com exatamente duas letras; vazio se inválida.
pub fn normalize_uf(valor: &str) -> String {
    let uf = valor.trim().to_ascii_uppercase();
    if uf.len() == 2 && uf.chars().all(|c| c.is_ascii_alphabetic()) {
        uf
    } else {
        String::new()
    }
}

/// Rótulo em uma linha, com espaços colapsados e limite de 80 caracteres.
pub fn normalize_label(valor: &str, fallback: &str) -> String {
    let rotulo = collapse_whitespace(valor, 80);
    if rotulo.is_empty() {
        collapse_whitespace(fallback, 80)
    } else {
        rotulo
    }
}

/// Mascara a inscrição OAB preservando apenas os três últimos dígitos e a UF
/// (ex.: `000000` + `RS` → `***000/RS`). Nunca revela a inscrição completa.
pub fn mask_oab(oab: &str, uf: &str) -> String {
    let digitos = normalize_oab(oab);
    if digitos.is_empty() {
        return String::new();
    }
    let inicio = digitos.len().saturating_sub(3);
    let sufixo = &digitos[inicio..];
    let uf = normalize_uf(uf);
    if uf.is_empty() {
        format!("***{sufixo}")
    } else {
        format!("***{sufixo}/{uf}")
    }
}

/// Dados mínimos de sessão usados para comparar dono de registro privado.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionIdentity {
    pub id: Option<String>,
    pub user_id: Option<String>,
    pub username: Option<String>,
}

/// `true` quando o dono gravado coincide com id, userId ou username da sessão.
/// Espelha `ownerMatchesUser` de `lib/office/monitoring-scope.mjs`.
pub fn owner_matches_user(owner: &str, session: &SessionIdentity) -> bool {
    let valor = owner.trim();
    if valor.is_empty() {
        return false;
    }
    [&session.id, &session.user_id, &session.username]
        .into_iter()
        .flatten()
        .any(|candidato| candidato.trim() == valor)
}

/// Normaliza um polo processual textual para `active`, `passive`, `attorney`
/// ou o próprio texto em maiúsculas quando desconhecido.
pub fn normalize_party_pole(valor: &str) -> String {
    let polo = collapse_whitespace(valor, 80).to_ascii_uppercase();
    match polo.as_str() {
        "A" | "AT" | "ATIVO" | "AUTOR" | "EXEQUENTE" | "REQUERENTE" | "EMBARGANTE"
        | "IMPETRANTE" | "APELANTE" => "ACTIVE".to_string(),
        "P" | "PA" | "PASSIVO" | "RÉU" | "REU" | "EXECUTADO" | "REQUERIDO" | "EMBARGADO"
        | "IMPETRADO" | "APELADO" => "PASSIVE".to_string(),
        "ADVOGADO" | "PROCURADOR" => "ATTORNEY".to_string(),
        outro => outro.to_string(),
    }
}

/// Normaliza documento (CPF/CNPJ) para comparação: apenas alfanumérico ASCII
/// em minúsculas, como `normalizeDocument` do adaptador DataJud.
pub fn normalize_document_identity(valor: &str) -> String {
    valor
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

// ---------------------------------------------------------------------
// Identidade de intimações (dedupe / candidatos)
// ---------------------------------------------------------------------

/// Identidade determinística de uma intimação para agrupamento de duplicatas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntimationIdentity {
    pub external_id: String,
    pub source: String,
    pub scope_partition: String,
    pub cnj: String,
    #[serde(rename = "dataISO")]
    pub data_iso: Option<String>,
    pub event_key: String,
    pub text_key: String,
    pub full_text_key: Option<String>,
    pub strong: Option<String>,
    pub fallback: Option<String>,
    pub eligible: bool,
    pub matchable: bool,
}

fn primeiro_texto_nao_vazio(record: &Value, chaves: &[&str]) -> Option<String> {
    for chave in chaves {
        if let Some(valor) = record.get(*chave) {
            let texto = match valor {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => String::new(),
            };
            if !texto.is_empty() {
                return Some(texto);
            }
        }
    }
    None
}

fn texto_ou_vazio(record: &Value, chaves: &[&str]) -> String {
    primeiro_texto_nao_vazio(record, chaves).unwrap_or_default()
}

fn date_only(valor: &str) -> Option<String> {
    let bruto = valor.trim();
    if bruto.len() < 10 {
        return None;
    }
    let candidato: String = bruto.chars().take(10).collect();
    let data = crate::dates::DateOnly::parse_iso(&candidato)?;
    Some(data.to_iso_string())
}

fn resolve_data_iso(record: &Value, source: &str) -> Option<String> {
    let disponibilizado = date_only(&texto_ou_vazio(record, &["disponibilizadoEm"]));
    let published = date_only(&texto_ou_vazio(record, &["publishedAt"]));
    let source_reported = date_only(&texto_ou_vazio(record, &["sourceReportedAt"]));
    let collected = date_only(&texto_ou_vazio(record, &["sourceCollectedAt"]))
        .or_else(|| date_only(&texto_ou_vazio(record, &["createdAt"])))
        .or_else(|| date_only(&texto_ou_vazio(record, &["firstSeenAt"])));
    match source {
        "djen" => disponibilizado
            .or(published)
            .or(source_reported)
            .or(collected),
        "eproc" | "domicilio" | "pje" => source_reported.or(published).or(collected),
        _ => published.or(source_reported).or(collected),
    }
}

fn source_for_external_id(external_id: &str) -> Option<&'static str> {
    ELIGIBLE_PREFIXES
        .iter()
        .find(|(prefixo, _)| external_id.starts_with(prefixo))
        .map(|(_, fonte)| *fonte)
}

/// Calcula a identidade oficial de uma intimação (mesmo contrato de
/// `computeIntimationIdentity` do Senda). Entradas ausentes/ inválidas não
/// lançam: viram identidade inelegível ou sem chave calculável.
pub fn compute_intimation_identity(record: &Value) -> IntimationIdentity {
    let objeto = record.as_object();
    let vazio = Value::Object(serde_json::Map::new());
    let registro = if objeto.is_some() { record } else { &vazio };

    let external_id = texto_ou_vazio(registro, &["externalId", "id"])
        .trim()
        .to_string();
    let source = source_for_external_id(&external_id);
    let source_str = source.unwrap_or("").to_string();
    let cnj = digits_only(&texto_ou_vazio(
        registro,
        &["process", "processNumber", "numeroProcesso", "cnj"],
    ));
    let data_iso = resolve_data_iso(registro, &source_str);
    let event_key = normalize_identity_text(&texto_ou_vazio(registro, &["event", "title"]));
    let normalized_text = normalize_identity_text(&texto_ou_vazio(
        registro,
        &["text", "sourceText", "description"],
    ));
    let text_key: String = normalized_text.chars().take(TEXT_KEY_MAX_CHARS).collect();
    let capture_suppressed = registro
        .get("captureSuppressed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let eligible = source.is_some() && !capture_suppressed;

    let scope_partition = if registro.get("scope").and_then(Value::as_str) == Some("private") {
        let dono = texto_ou_vazio(registro, &["privateOwnerUserId", "ownerUserId"]);
        format!("private:{}", dono.trim())
    } else {
        "office".to_string()
    };
    let scope_parts: Vec<&str> = if scope_partition == "office" {
        Vec::new()
    } else {
        vec![scope_partition.as_str()]
    };

    let cnj_valido = cnj.len() == 20;
    let parts_hash = |ultimo: &str| {
        let mut partes = scope_parts.clone();
        partes.push(cnj.as_str());
        if let Some(data) = data_iso.as_deref() {
            partes.push(data);
        }
        partes.push(ultimo);
        sha256_hex_texto(&partes.join("|"))
    };

    let strong = if eligible && cnj_valido && data_iso.is_some() && !event_key.is_empty() {
        Some(parts_hash(&event_key))
    } else {
        None
    };
    let full_text_key =
        if eligible && cnj_valido && data_iso.is_some() && !normalized_text.is_empty() {
            let mut partes = scope_parts.clone();
            partes.push(cnj.as_str());
            if let Some(data) = data_iso.as_deref() {
                partes.push(data);
            }
            partes.push(normalized_text.as_str());
            Some(partes.join("|"))
        } else {
            None
        };
    let fallback = if eligible && cnj_valido && data_iso.is_some() && !text_key.is_empty() {
        Some(parts_hash(&text_key))
    } else {
        None
    };
    let matchable = strong.is_some() || fallback.is_some();

    IntimationIdentity {
        external_id,
        source: source_str,
        scope_partition,
        cnj,
        data_iso,
        event_key,
        text_key,
        full_text_key,
        strong,
        fallback,
        eligible,
        matchable,
    }
}

/// Resumo de um membro em grupos e candidatos (sem PII: apenas chaves/ids).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntimationMemberSummary {
    pub index: usize,
    pub external_id: String,
    pub source: String,
    pub cnj: String,
    pub data_iso: Option<String>,
    pub strong: Option<String>,
    pub fallback: Option<String>,
}

/// Grupo de duplicatas exatas apto a fusão automática segura.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroup {
    pub id: String,
    pub members: Vec<IntimationMemberSummary>,
    pub sources: Vec<String>,
    pub source_pair: String,
    pub strong_keys: Vec<String>,
    pub fallback_keys: Vec<String>,
}

/// Par dentro de um grupo exato.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicatePair {
    pub group: String,
    pub a: usize,
    pub b: usize,
    pub pair_type: String,
    pub exact: String,
}

/// Candidato por proximidade de data (±1 dia), sempre revisão humana.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearDateCandidate {
    pub a: IntimationMemberSummary,
    pub b: IntimationMemberSummary,
    pub day_gap: i64,
    pub matched_by: String,
    pub auto_safe: bool,
}

/// Candidato por prefixo de 160 caracteres (`fallback`), sempre revisão humana.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FallbackCandidate {
    pub a: IntimationMemberSummary,
    pub b: IntimationMemberSummary,
    pub matched_by: String,
    pub auto_safe: bool,
}

/// Estatísticas do agrupamento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateStats {
    pub total: usize,
    pub eligible: usize,
    pub matchable: usize,
    pub grouped: usize,
    pub groups: usize,
    pub strong_groups: usize,
    pub fallback_groups: usize,
    pub exact_pairs: usize,
    pub near_date_candidates: usize,
    pub fallback_candidates: usize,
}

/// Resultado completo de `groupDuplicateCandidates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateAnalysis {
    pub groups: Vec<DuplicateGroup>,
    pub pairs: Vec<DuplicatePair>,
    pub source_matrix: BTreeMap<String, usize>,
    pub near_date_candidates: Vec<NearDateCandidate>,
    pub fallback_candidates: Vec<FallbackCandidate>,
    pub stats: DuplicateStats,
}

fn pair_type_of(a: &str, b: &str) -> String {
    let mut fontes = [a, b];
    fontes.sort_unstable();
    format!("{}×{}", fontes[0], fontes[1])
}

fn member_summary(index: usize, identity: &IntimationIdentity) -> IntimationMemberSummary {
    IntimationMemberSummary {
        index,
        external_id: identity.external_id.clone(),
        source: identity.source.clone(),
        cnj: identity.cnj.clone(),
        data_iso: identity.data_iso.clone(),
        strong: identity.strong.clone(),
        fallback: identity.fallback.clone(),
    }
}

fn shared_keys(
    members: &[IntimationMemberSummary],
    campo: fn(&IntimationMemberSummary) -> &Option<String>,
) -> Vec<String> {
    let mut contagem: HashMap<String, usize> = HashMap::new();
    for membro in members {
        if let Some(valor) = campo(membro) {
            *contagem.entry(valor.clone()).or_insert(0) += 1;
        }
    }
    let mut chaves: Vec<String> = contagem
        .into_iter()
        .filter(|(_, quantidade)| *quantidade >= 2)
        .map(|(chave, _)| chave)
        .collect();
    chaves.sort();
    chaves
}

fn exact_relation(a: &IntimationMemberSummary, b: &IntimationMemberSummary) -> String {
    let strong = matches!((&a.strong, &b.strong), (Some(x), Some(y)) if x == y);
    let fallback = matches!((&a.fallback, &b.fallback), (Some(x), Some(y)) if x == y);
    match (strong, fallback) {
        (true, true) => "strong+fallback",
        (true, false) => "strong",
        (false, true) => "fallback",
        (false, false) => "transitive",
    }
    .to_string()
}

struct Uniao {
    pai: Vec<usize>,
}

impl Uniao {
    fn new(n: usize) -> Self {
        Self {
            pai: (0..n).collect(),
        }
    }

    fn encontrar(&mut self, mut posicao: usize) -> usize {
        let mut raiz = posicao;
        while self.pai[raiz] != raiz {
            raiz = self.pai[raiz];
        }
        while self.pai[posicao] != posicao {
            let proximo = self.pai[posicao];
            self.pai[posicao] = raiz;
            posicao = proximo;
        }
        raiz
    }

    fn unir(&mut self, a: usize, b: usize) {
        let raiz_a = self.encontrar(a);
        let raiz_b = self.encontrar(b);
        if raiz_a != raiz_b {
            let (maior, menor) = if raiz_a > raiz_b {
                (raiz_a, raiz_b)
            } else {
                (raiz_b, raiz_a)
            };
            self.pai[maior] = menor;
        }
    }
}

fn add_days_iso(date: &str, days: i64) -> Option<String> {
    let data = crate::dates::DateOnly::parse_iso(date)?;
    Some(data.add_days(days).to_iso_string())
}

/// Agrupa candidatos duplicados segundo o contrato do Senda:
/// - auto-fusão só por chave forte (`strong`) ou texto integral idêntico
///   (`fullTextKey`);
/// - igualdade apenas do prefixo `fallback` vira `fallbackCandidates`
///   (`autoSafe: false`);
/// - datas adjacentes (±1 dia) com evento ou texto coincidente viram
///   `nearDateCandidates` (`autoSafe: false`).
pub fn group_duplicate_candidates(intimations: &[Value]) -> DuplicateAnalysis {
    let identidades: Vec<IntimationIdentity> = intimations
        .iter()
        .map(compute_intimation_identity)
        .collect();
    let items: Vec<usize> = identidades
        .iter()
        .enumerate()
        .filter(|(_, identidade)| identidade.eligible && identidade.matchable)
        .map(|(indice, _)| indice)
        .collect();

    let mut uniao = Uniao::new(items.len());
    for chave in ["strong", "fullTextKey"] {
        let mut primeiro: HashMap<String, usize> = HashMap::new();
        for (posicao, indice_registro) in items.iter().enumerate() {
            let valor = if chave == "strong" {
                identidades[*indice_registro].strong.clone()
            } else {
                identidades[*indice_registro].full_text_key.clone()
            };
            if let Some(valor) = valor {
                if let Some(&anterior) = primeiro.get(&valor) {
                    uniao.unir(posicao, anterior);
                } else {
                    primeiro.insert(valor, posicao);
                }
            }
        }
    }

    let raizes: Vec<usize> = (0..items.len()).map(|p| uniao.encontrar(p)).collect();
    let mut componentes: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (posicao, raiz) in raizes.iter().enumerate() {
        componentes.entry(*raiz).or_default().push(posicao);
    }

    let mut grupos: Vec<DuplicateGroup> = componentes
        .into_values()
        .filter(|posicoes| posicoes.len() >= 2)
        .map(|posicoes| {
            let mut membros: Vec<IntimationMemberSummary> = posicoes
                .iter()
                .map(|posicao| member_summary(items[*posicao], &identidades[items[*posicao]]))
                .collect();
            membros.sort_by_key(|membro| membro.index);
            let mut fontes: Vec<String> = membros
                .iter()
                .map(|membro| membro.source.clone())
                .filter(|fonte| !fonte.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            fontes.sort();
            let source_pair = if fontes.len() == 1 {
                format!("{}×{}", fontes[0], fontes[0])
            } else {
                pair_type_of(
                    fontes.first().map(String::as_str).unwrap_or(""),
                    fontes.get(1).map(String::as_str).unwrap_or(""),
                )
            };
            let strong_keys = shared_keys(&membros, |m| &m.strong);
            let fallback_keys = shared_keys(&membros, |m| &m.fallback);
            DuplicateGroup {
                id: String::new(),
                members: membros,
                sources: fontes,
                source_pair,
                strong_keys,
                fallback_keys,
            }
        })
        .collect();
    grupos.sort_by_key(|grupo| grupo.members.first().map(|m| m.index).unwrap_or(usize::MAX));
    for (posicao, grupo) in grupos.iter_mut().enumerate() {
        grupo.id = format!("dup-{}", posicao + 1);
    }

    let mut source_matrix: BTreeMap<String, usize> = BTreeMap::new();
    for chave in ["djen×djen", "djen×eproc", "eproc×eproc"] {
        source_matrix.insert(chave.to_string(), 0);
    }
    let mut pairs = Vec::new();
    for grupo in &grupos {
        for i in 0..grupo.members.len() {
            for j in (i + 1)..grupo.members.len() {
                let a = &grupo.members[i];
                let b = &grupo.members[j];
                let pair_type = pair_type_of(&a.source, &b.source);
                *source_matrix.entry(pair_type.clone()).or_insert(0) += 1;
                pairs.push(DuplicatePair {
                    group: grupo.id.clone(),
                    a: a.index,
                    b: b.index,
                    pair_type,
                    exact: exact_relation(a, b),
                });
            }
        }
    }

    // Candidatos por ±1 dia: buckets por escopo/CNJ/data, comparando datas adjacentes.
    let mut near_date_candidates = Vec::new();
    let mut buckets_por_cnj: BTreeMap<String, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for (posicao, indice_registro) in items.iter().enumerate() {
        let identidade = &identidades[*indice_registro];
        if identidade.cnj.is_empty() {
            continue;
        }
        let Some(data) = identidade.data_iso.as_deref() else {
            continue;
        };
        let chave = format!("{}|{}", identidade.scope_partition, identidade.cnj);
        buckets_por_cnj
            .entry(chave)
            .or_default()
            .entry(data.to_string())
            .or_default()
            .push(posicao);
    }
    for buckets in buckets_por_cnj.values() {
        for (data, posicoes) in buckets {
            let Some(proxima) = add_days_iso(data, DATE_TOLERANCE_DAYS) else {
                continue;
            };
            let Some(proximas_posicoes) = buckets.get(&proxima) else {
                continue;
            };
            for posicao_a in posicoes {
                for posicao_b in proximas_posicoes {
                    if raizes[*posicao_a] == raizes[*posicao_b] {
                        continue;
                    }
                    let a = &identidades[items[*posicao_a]];
                    let b = &identidades[items[*posicao_b]];
                    let event_match = !a.event_key.is_empty() && a.event_key == b.event_key;
                    let text_match = !a.text_key.is_empty() && a.text_key == b.text_key;
                    if !event_match && !text_match {
                        continue;
                    }
                    let matched_by = match (event_match, text_match) {
                        (true, true) => "event+text",
                        (true, false) => "event",
                        _ => "text",
                    };
                    near_date_candidates.push(NearDateCandidate {
                        a: member_summary(items[*posicao_a], a),
                        b: member_summary(items[*posicao_b], b),
                        day_gap: DATE_TOLERANCE_DAYS,
                        matched_by: matched_by.to_string(),
                        auto_safe: false,
                    });
                }
            }
        }
    }

    // Igualdade apenas de prefixo `fallback` não funde: fica como candidatura.
    let mut first_by_fallback: HashMap<String, usize> = HashMap::new();
    let mut fallback_candidates = Vec::new();
    for (posicao, indice_registro) in items.iter().enumerate() {
        let identidade = &identidades[*indice_registro];
        let Some(valor) = identidade.fallback.as_ref() else {
            continue;
        };
        match first_by_fallback.get(valor).copied() {
            None => {
                first_by_fallback.insert(valor.clone(), posicao);
            }
            Some(anterior) => {
                if raizes[anterior] != raizes[posicao] {
                    let a = &identidades[items[anterior]];
                    let b = identidade;
                    fallback_candidates.push(FallbackCandidate {
                        a: member_summary(items[anterior], a),
                        b: member_summary(*indice_registro, b),
                        matched_by: "fallback".to_string(),
                        auto_safe: false,
                    });
                }
            }
        }
    }

    let stats = DuplicateStats {
        total: intimations.len(),
        eligible: identidades.iter().filter(|i| i.eligible).count(),
        matchable: items.len(),
        grouped: grupos.iter().map(|g| g.members.len()).sum(),
        groups: grupos.len(),
        strong_groups: grupos.iter().filter(|g| !g.strong_keys.is_empty()).count(),
        fallback_groups: grupos
            .iter()
            .filter(|g| !g.fallback_keys.is_empty())
            .count(),
        exact_pairs: pairs.len(),
        near_date_candidates: near_date_candidates.len(),
        fallback_candidates: fallback_candidates.len(),
    };

    DuplicateAnalysis {
        groups: grupos,
        pairs,
        source_matrix,
        near_date_candidates,
        fallback_candidates,
        stats,
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use serde_json::json;

    const CNJ_A: &str = "5001234-18.2024.8.21.0001";
    const CNJ_B: &str = "5001234-56.2024.8.21.0002";

    #[test]
    fn oab_uf_rotulo_e_mascara() {
        assert_eq!(normalize_oab("OAB/RS 000.000"), "000000");
        assert_eq!(normalize_oab("123456789012345"), "123456789012");
        assert_eq!(normalize_uf("rs"), "RS");
        assert_eq!(normalize_uf("R1"), "");
        assert_eq!(
            normalize_label("  Certificado\n\ndo   escritório ", "x"),
            "Certificado do escritório"
        );
        assert_eq!(
            normalize_label("   ", "Certificado do escritório"),
            "Certificado do escritório"
        );
        assert_eq!(mask_oab("000000", "RS"), "***000/RS");
        assert_eq!(mask_oab("000123", ""), "***123");
        assert_eq!(mask_oab("", "RS"), "");
    }

    #[test]
    fn dono_e_polo_normalizados() {
        let sessao = SessionIdentity {
            id: Some("usr-1".to_string()),
            user_id: None,
            username: Some("advogada.teste".to_string()),
        };
        assert!(owner_matches_user("usr-1", &sessao));
        assert!(owner_matches_user("advogada.teste", &sessao));
        assert!(!owner_matches_user("usr-2", &sessao));
        assert!(!owner_matches_user("", &sessao));
        assert_eq!(normalize_party_pole("Ativo"), "ACTIVE");
        assert_eq!(normalize_party_pole("P"), "PASSIVE");
        assert_eq!(normalize_party_pole("Advogado"), "ATTORNEY");
        assert_eq!(normalize_party_pole("Terceiro"), "TERCEIRO");
        assert_eq!(normalize_document_identity("000.000.000-00"), "00000000000");
    }

    #[test]
    fn identidade_forte_e_fallback_deterministicos() {
        let record = json!({
            "externalId": "djen:1001",
            "process": CNJ_A,
            "publishedAt": "2026-09-10",
            "title": "Intimação · Decisão",
            "text": "Fica a parte intimada a manifestar-se, querendo, no prazo legal."
        });
        let identity = compute_intimation_identity(&record);
        assert!(identity.eligible);
        assert!(identity.matchable);
        assert_eq!(identity.source, "djen");
        assert_eq!(identity.cnj, "50012341820248210001");
        assert_eq!(identity.data_iso.as_deref(), Some("2026-09-10"));
        assert_eq!(identity.event_key, "intimacao decisao");
        let esperado_strong = sha256_hex_texto(&format!(
            "{}|2026-09-10|{}",
            identity.cnj, identity.event_key
        ));
        assert_eq!(identity.strong.as_deref(), Some(esperado_strong.as_str()));
        let texto_norm = normalize_identity_text(
            "Fica a parte intimada a manifestar-se, querendo, no prazo legal.",
        );
        let esperado_fallback =
            sha256_hex_texto(&format!("{}|2026-09-10|{}", identity.cnj, texto_norm));
        assert_eq!(
            identity.fallback.as_deref(),
            Some(esperado_fallback.as_str())
        );
        assert_eq!(identity.strong, compute_intimation_identity(&record).strong);
    }

    #[test]
    fn data_iso_por_fonte_e_validacao_de_calendario() {
        let djen = compute_intimation_identity(&json!({
            "externalId": "djen:1003", "process": CNJ_A,
            "publishedAt": "2026-09-11", "sourceReportedAt": "2026-09-12",
            "title": "Ato", "text": "Texto."
        }));
        assert_eq!(djen.data_iso.as_deref(), Some("2026-09-11"));

        let eproc = compute_intimation_identity(&json!({
            "externalId": "eproc:tjrs:aaaa1111", "processNumber": CNJ_A,
            "publishedAt": "2026-09-13", "sourceReportedAt": "2026-09-11",
            "sourceCollectedAt": "2026-09-14T18:30:00.000Z",
            "event": "Intimação", "sourceText": "Texto."
        }));
        assert_eq!(eproc.data_iso.as_deref(), Some("2026-09-11"));

        let invalida = compute_intimation_identity(&json!({
            "externalId": "djen:1004", "process": CNJ_A,
            "publishedAt": "2026-02-31", "createdAt": "2026-09-16T09:00:00.000Z",
            "title": "Ato", "text": "Texto."
        }));
        assert_eq!(invalida.data_iso.as_deref(), Some("2026-09-16"));

        let domicilio = compute_intimation_identity(&json!({
            "externalId": "domicilio:555", "process": CNJ_A,
            "sourceReportedAt": "2026-09-10", "event": "Ato", "text": "Texto."
        }));
        assert_eq!(domicilio.source, "domicilio");
        assert!(domicilio.matchable);
    }

    #[test]
    fn inelegiveis_e_legados() {
        let manual = compute_intimation_identity(&json!({
            "id": "int-1", "process": CNJ_A, "publishedAt": "2026-09-10",
            "title": "Ato", "text": "Texto."
        }));
        assert!(!manual.eligible);
        assert!(!manual.matchable);
        assert!(manual.strong.is_none());
        assert!(manual.fallback.is_none());

        let pje = compute_intimation_identity(&json!({
            "externalId": "pje:pje-tjmt-2g:id:90000001", "process": CNJ_A,
            "sourceReportedAt": "2026-09-10", "event": "Ato", "text": "Texto."
        }));
        assert!(pje.eligible);
        assert_eq!(pje.source, "pje");

        let legado = compute_intimation_identity(&json!({
            "externalId": "intimation:eproc:00001011120268210", "process": CNJ_A,
            "publishedAt": "2026-09-10", "event": "Ato", "text": "Texto."
        }));
        assert!(legado.eligible);
        assert_eq!(legado.source, "eproc");

        let sem_cnj = compute_intimation_identity(&json!({
            "externalId": "djen:9999", "publishedAt": "2026-09-10",
            "title": "Ato", "text": "Texto."
        }));
        assert!(sem_cnj.eligible);
        assert!(!sem_cnj.matchable);
    }

    #[test]
    fn agrupamento_exato_e_sem_fusao_por_aproximacao() {
        let registros = vec![
            json!({"externalId": "djen:1", "process": CNJ_A, "publishedAt": "2026-09-10", "title": "Intimação · Decisão", "text": "Texto A."}),
            json!({"externalId": "djen:2", "process": CNJ_A, "publishedAt": "2026-09-10", "title": "Intimação · Decisão", "text": "Texto A."}),
            json!({"externalId": "eproc:tjrs:x1", "processNumber": CNJ_A, "sourceReportedAt": "2026-09-10", "event": "Intimação · Decisão", "sourceText": "Texto A."}),
            json!({"externalId": "eproc:tjrs:x2", "processNumber": CNJ_B, "sourceReportedAt": "2026-09-12", "event": "Despacho", "sourceText": "Texto B."}),
            json!({"externalId": "eproc:tjrs:x3", "processNumber": CNJ_B, "sourceReportedAt": "2026-09-12", "event": "Despacho", "sourceText": "Texto B."}),
            json!({"externalId": "domicilio:4001", "processNumber": CNJ_A, "sourceReportedAt": "2026-09-10", "event": "Intimação · Decisão", "sourceText": "Texto A."}),
        ];
        let resultado = group_duplicate_candidates(&registros);
        assert_eq!(resultado.groups.len(), 2);
        let grupo_a = resultado
            .groups
            .iter()
            .find(|g| g.members.iter().any(|m| m.index == 0))
            .unwrap();
        let indices: Vec<usize> = grupo_a.members.iter().map(|m| m.index).collect();
        assert_eq!(indices, vec![0, 1, 2, 5]);
        assert_eq!(grupo_a.sources, vec!["djen", "domicilio", "eproc"]);
        assert_eq!(grupo_a.strong_keys.len(), 1);
        assert_eq!(grupo_a.fallback_keys.len(), 1);
        assert_eq!(grupo_a.source_pair, "djen×domicilio");
        let grupo_b = resultado
            .groups
            .iter()
            .find(|g| g.members.iter().any(|m| m.index == 3))
            .unwrap();
        assert_eq!(
            grupo_b.members.iter().map(|m| m.index).collect::<Vec<_>>(),
            vec![3, 4]
        );
        assert_eq!(grupo_b.source_pair, "eproc×eproc");
        assert_eq!(resultado.source_matrix.get("djen×djen"), Some(&1));
        assert_eq!(resultado.source_matrix.get("djen×domicilio"), Some(&2));
        assert_eq!(resultado.source_matrix.get("djen×eproc"), Some(&2));
        assert_eq!(resultado.source_matrix.get("domicilio×eproc"), Some(&1));
        assert_eq!(resultado.source_matrix.get("eproc×eproc"), Some(&1));
        assert_eq!(resultado.stats.total, 6);
        assert_eq!(resultado.stats.eligible, 6);
        assert_eq!(resultado.stats.matchable, 6);
        assert_eq!(resultado.stats.groups, 2);
        assert_eq!(resultado.stats.grouped, 6);
        assert_eq!(resultado.stats.exact_pairs, 7);

        // Prefixo de 160 chars sem texto integral idêntico: só candidatura humana.
        let prefixo = "corpo ".repeat(30);
        let base = || json!({"process": "5001234-56.2024.8.21.0003", "publishedAt": "2026-09-14", "title": "Publicação"});
        let mut a = base();
        a["externalId"] = json!("djen:60");
        a["text"] = json!(format!("{prefixo}desfecho A"));
        let mut b = base();
        b["externalId"] = json!("eproc:tjrs:y9");
        b["event"] = json!("Despacho");
        b["sourceReportedAt"] = json!("2026-09-14");
        b["sourceText"] = json!(format!("{prefixo}desfecho B"));
        let resultado = group_duplicate_candidates(&[a, b]);
        assert!(resultado.groups.is_empty());
        assert_eq!(resultado.fallback_candidates.len(), 1);
        assert!(!resultado.fallback_candidates[0].auto_safe);

        // ±1 dia com evento+texto iguais: apenas candidato, nunca grupo.
        let resultado = group_duplicate_candidates(&[
            json!({"externalId": "djen:20", "process": "5001234-56.2024.8.21.0003", "publishedAt": "2026-09-15", "title": "Publicação X", "text": "Conteúdo C."}),
            json!({"externalId": "eproc:tjrs:z1", "processNumber": "5001234-56.2024.8.21.0003", "sourceReportedAt": "2026-09-16", "event": "Publicação X", "sourceText": "Conteúdo C."}),
        ]);
        assert!(resultado.groups.is_empty());
        assert_eq!(resultado.near_date_candidates.len(), 1);
        assert_eq!(resultado.near_date_candidates[0].day_gap, 1);
        assert_eq!(resultado.near_date_candidates[0].matched_by, "event+text");
        assert!(!resultado.near_date_candidates[0].auto_safe);
    }

    #[test]
    fn manuais_e_entradas_invalidas_nao_entram() {
        let registros = vec![
            json!({"externalId": "djen:30", "process": CNJ_A, "publishedAt": "2026-09-10", "title": "Ato", "text": "Texto."}),
            json!({"externalId": "djen:31", "process": CNJ_A, "publishedAt": "2026-09-10", "title": "Ato", "text": "Texto."}),
            json!({"id": "manual-30", "process": CNJ_A, "publishedAt": "2026-09-10", "title": "Ato", "text": "Texto."}),
            json!({"process": CNJ_A, "publishedAt": "2026-09-10", "title": "Ato", "text": "Texto."}),
        ];
        let resultado = group_duplicate_candidates(&registros);
        assert_eq!(resultado.groups.len(), 1);
        assert_eq!(resultado.stats.eligible, 2);
        let vazio = group_duplicate_candidates(&[Value::Null]);
        assert!(vazio.groups.is_empty());
        assert_eq!(vazio.stats.total, 1);
        assert_eq!(vazio.stats.eligible, 0);
    }

    #[test]
    fn identidade_serializa_contrato_camel_case() {
        let record = json!({
            "externalId": "djen:1001",
            "process": CNJ_A,
            "publishedAt": "2026-09-10",
            "title": "Intimação · Decisão",
            "text": "Texto sintético."
        });
        let valor = serde_json::to_value(compute_intimation_identity(&record)).unwrap();
        assert_eq!(valor["externalId"], "djen:1001");
        assert_eq!(valor["scopePartition"], "office");
        assert_eq!(valor["dataISO"], "2026-09-10");
        assert_eq!(valor["eventKey"], "intimacao decisao");
        assert!(valor["textKey"]
            .as_str()
            .unwrap()
            .starts_with("texto sintetico"));
        assert!(valor["fullTextKey"].is_string());
        assert!(valor["strong"].is_string());
        assert!(valor["fallback"].is_string());
        assert!(valor.get("external_id").is_none());
        assert!(valor.get("scope_partition").is_none());
        assert!(valor.get("data_iso").is_none());
        assert!(valor.get("dataIso").is_none());
        assert!(valor.get("event_key").is_none());
        assert!(valor.get("text_key").is_none());
        assert!(valor.get("full_text_key").is_none());
    }
}
