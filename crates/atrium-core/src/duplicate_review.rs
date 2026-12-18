//! Revisão assistiva de publicações duplicadas.
//!
//! Portado de `lib/publications/duplicate-review.mjs` do Senda. Arquivo
//! **derivado** por workspace (`duplicate-review.json`), nunca oficial, nunca
//! fonte de verdade. Puro: os pares vêm do agrupador oficial de identidade
//! (`merge::group_auto_merge`, `fallback_candidates`, `near_date_candidates`) e
//! o texto vai redigido para o classificador. Nenhuma fusão acontece aqui: o
//! merge oficial continua sendo o único caminho de escrita, decidido por
//! pessoa.
//!
//! Semântica: cada par recebe um veredito (`mesma`/`diferente`/`incerto`) com
//! confiança e o `payloadHash` do texto comparado; par sem hash atual é
//! reavaliado; par que deixa de ser candidato é podado.

use crate::entities::Publicacao;
use crate::merge::{compute_identity, fallback_candidates, group_auto_merge, near_date_candidates};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Versão do arquivo derivado de revisão de duplicatas.
pub const DUPLICATE_REVIEW_VERSION: u64 = 1;
/// Teto de entradas persistidas no derivado.
pub const DUPLICATE_REVIEW_LIMIT: usize = 500;
/// Teto de pares por lote.
pub const DUPLICATE_REVIEW_BATCH_LIMIT: usize = 50;

fn value_str<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn value_f64(value: &Value, key: &str) -> f64 {
    value
        .get(key)
        .and_then(Value::as_f64)
        .filter(|number| number.is_finite())
        .unwrap_or(0.0)
}

fn clean_entry(entry: &Value, at: Option<&str>) -> Value {
    let given_at = value_str(entry, "at");
    let resolved_at = if !given_at.is_empty() {
        given_at
    } else {
        at.unwrap_or("")
    };
    let action = value_str(entry, "action");
    let mut map = Map::new();
    map.insert(
        "verdict".into(),
        Value::String(value_str(entry, "verdict").into()),
    );
    map.insert(
        "confidence".into(),
        Value::from(value_f64(entry, "confidence")),
    );
    map.insert(
        "action".into(),
        Value::String(if action.is_empty() {
            "abstain".into()
        } else {
            action.into()
        }),
    );
    map.insert(
        "reason".into(),
        Value::String(value_str(entry, "reason").into()),
    );
    map.insert(
        "pairType".into(),
        Value::String(value_str(entry, "pairType").into()),
    );
    map.insert(
        "payloadHash".into(),
        Value::String(value_str(entry, "payloadHash").into()),
    );
    map.insert("at".into(), Value::String(resolved_at.into()));
    Value::Object(map)
}

fn normalize_entries(raw: Option<&Value>) -> Map<String, Value> {
    let mut entries = Map::new();
    let Some(source) = raw
        .and_then(|value| value.get("entries"))
        .and_then(Value::as_object)
    else {
        return entries;
    };
    for (key, entry) in source {
        if entry.is_object() {
            entries.insert(key.clone(), clean_entry(entry, None));
        }
    }
    entries
}

/// Normaliza o derivado de revisão de duplicatas.
pub fn normalize_duplicate_review_store(value: Option<&Value>) -> Value {
    let raw = value.filter(|value| value.is_object());
    let generated_at = raw
        .map(|value| value_str(value, "generatedAt"))
        .unwrap_or("");
    let mut out = Map::new();
    out.insert("version".into(), Value::from(DUPLICATE_REVIEW_VERSION));
    out.insert("generatedAt".into(), Value::String(generated_at.into()));
    out.insert("entries".into(), Value::Object(normalize_entries(raw)));
    Value::Object(out)
}

/// Atualiza (ou cria) a entrada de um par e respeita o teto de
/// [`DUPLICATE_REVIEW_LIMIT`], removendo primeiro as mais antigas por `at`.
pub fn upsert_duplicate_review_entry(
    store: Option<&Value>,
    key: &str,
    entry: &Value,
    now: &str,
) -> Value {
    let current = normalize_duplicate_review_store(store);
    let mut entries = current
        .get("entries")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    entries.insert(key.to_string(), clean_entry(entry, Some(now)));
    if entries.len() > DUPLICATE_REVIEW_LIMIT {
        let mut keys: Vec<String> = entries.keys().cloned().collect();
        keys.sort_by(|left, right| {
            let at_left = entries
                .get(left)
                .map(|entry| value_str(entry, "at"))
                .unwrap_or("");
            let at_right = entries
                .get(right)
                .map(|entry| value_str(entry, "at"))
                .unwrap_or("");
            at_left.cmp(at_right)
        });
        let excess = keys.len() - DUPLICATE_REVIEW_LIMIT;
        for stale in keys.into_iter().take(excess) {
            entries.remove(&stale);
        }
    }
    let mut out = Map::new();
    out.insert("version".into(), Value::from(DUPLICATE_REVIEW_VERSION));
    out.insert("generatedAt".into(), Value::String(now.into()));
    out.insert("entries".into(), Value::Object(entries));
    Value::Object(out)
}

/// Remove pares que deixaram de ser candidatos (`valid_keys`).
pub fn prune_duplicate_review_store(store: Option<&Value>, valid_keys: &[String]) -> Value {
    let mut next = normalize_duplicate_review_store(store);
    let keep: std::collections::HashSet<&str> = valid_keys.iter().map(String::as_str).collect();
    if keep.is_empty() {
        return next;
    }
    let Some(entries) = next.get_mut("entries").and_then(Value::as_object_mut) else {
        return next;
    };
    let mut removed = 0usize;
    let keys: Vec<String> = entries.keys().cloned().collect();
    for key in keys {
        if !keep.contains(key.as_str()) {
            entries.remove(&key);
            removed += 1;
        }
    }
    if let Some(map) = next.as_object_mut() {
        map.insert("removed".into(), Value::from(removed));
    }
    next
}

/// Chave estável do par (os dois ids ordenados separados por `|`).
pub fn pair_key(id_a: &str, id_b: &str) -> String {
    let left = id_a.trim();
    let right = id_b.trim();
    if left.is_empty() || right.is_empty() {
        return String::new();
    }
    let mut parts = [left.to_string(), right.to_string()];
    parts.sort();
    parts.join("|")
}

fn publication_id(record: &Publicacao) -> String {
    let id = record.id.trim();
    if !id.is_empty() {
        id.to_string()
    } else {
        record.external_id.trim().to_string()
    }
}

fn publication_source(record: &Publicacao) -> &str {
    let source = record.source.trim();
    if !source.is_empty() {
        source
    } else {
        record.pub_type.trim()
    }
}

fn extra_str<'a>(record: &'a Publicacao, key: &str) -> &'a str {
    record
        .extra
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
}

fn first_non_empty<'a>(candidates: &[&'a str]) -> &'a str {
    candidates
        .iter()
        .copied()
        .find(|value| !value.trim().is_empty())
        .map(str::trim)
        .unwrap_or("")
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn record_text(record: &Publicacao) -> String {
    let mut parts: Vec<String> = Vec::new();
    let first = first_non_empty(&[&record.event, &record.title]);
    if !first.is_empty() {
        parts.push(first.to_string());
    }
    let process = first_non_empty(&[&record.process, extra_str(record, "processNumber")]);
    if !process.is_empty() {
        parts.push(process.to_string());
    }
    let date = first_non_empty(&[
        record.source_reported_at.as_deref().unwrap_or(""),
        &record.published_at,
        extra_str(record, "date"),
    ]);
    if !date.is_empty() {
        parts.push(date.to_string());
    }
    if !record.source.trim().is_empty() {
        parts.push(record.source.trim().to_string());
    }
    let body = first_non_empty(&[&record.text, extra_str(record, "fullText")]);
    if !body.is_empty() {
        parts.push(truncate_chars(body, 600));
    }
    parts.join(" · ")
}

fn review_text(left: &Publicacao, right: &Publicacao) -> String {
    let left_source = {
        let source = publication_source(left);
        if source.is_empty() {
            "fonte"
        } else {
            source
        }
    };
    let right_source = {
        let source = publication_source(right);
        if source.is_empty() {
            "fonte"
        } else {
            source
        }
    };
    format!(
        "LEITURA A ({left_source})\n{}\n\nLEITURA B ({right_source})\n{}",
        record_text(left),
        record_text(right)
    )
}

/// Par candidato a duplicata, pronto para conferência humana.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateReviewPair {
    /// Chave estável do par (`idA|idB` ordenados).
    pub key: String,
    /// Grupo de auto-fusão (`dup-N`), quando houver.
    pub group: String,
    /// Id do lado A.
    pub a_id: String,
    /// Id do lado B.
    pub b_id: String,
    /// Fonte do lado A.
    pub a_source: String,
    /// Fonte do lado B.
    pub b_source: String,
    /// Tipo do par (`near-date`, `fallback` ou relação de fonte).
    pub pair_type: String,
    /// Verdadeiro quando a relação é exata.
    pub exact: bool,
    /// Verdadeiro quando a fusão automática é segura.
    pub auto_safe: bool,
    /// Critério que casou (candidatos de revisão).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_by: Option<String>,
    /// Distância em dias (candidatos de revisão).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub day_gap: Option<i64>,
    /// Texto comparado redigido (sem PII além do teor já redigido).
    pub text: String,
}

fn pair_type_of(source_a: &str, source_b: &str) -> String {
    let mut parts = [source_a.to_string(), source_b.to_string()];
    parts.sort();
    parts.join("×")
}

fn pair_exact_relation(
    a: &crate::merge::IntimationIdentity,
    b: &crate::merge::IntimationIdentity,
) -> &'static str {
    let strong = a.strong.is_some() && a.strong == b.strong;
    let fallback = a.fallback.is_some() && a.fallback == b.fallback;
    if strong && fallback {
        "strong+fallback"
    } else if strong {
        "strong"
    } else if fallback {
        "fallback"
    } else {
        "transitive"
    }
}

/// Pares candidatos a duplicata, prontos para conferência. Usa o agrupador
/// oficial, que já é conservador: só agrupa chave forte ou texto integral
/// idêntico; tolerância de data e prefixo aparecem como candidatos de revisão.
pub fn duplicate_review_pairs(
    intimations: &[Publicacao],
    limit: Option<usize>,
) -> Vec<DuplicateReviewPair> {
    let records: Vec<Publicacao> = intimations
        .iter()
        .filter(|record| !record.is_alias() && !record.capture_suppressed)
        .cloned()
        .collect();
    let identities: Vec<_> = records.iter().map(compute_identity).collect();
    let mut pairs: Vec<DuplicateReviewPair> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (group_index, group) in group_auto_merge(&records).into_iter().enumerate() {
        let group_id = format!("dup-{}", group_index + 1);
        let members = group.member_indices;
        for i in 0..members.len() {
            for j in (i + 1)..members.len() {
                let a_index = members[i];
                let b_index = members[j];
                let left = &records[a_index];
                let right = &records[b_index];
                let id_a = publication_id(left);
                let id_b = publication_id(right);
                let key = pair_key(&id_a, &id_b);
                if key.is_empty() || !seen.insert(key.clone()) {
                    continue;
                }
                let identity_a = &identities[a_index];
                let identity_b = &identities[b_index];
                pairs.push(DuplicateReviewPair {
                    key,
                    group: group_id.clone(),
                    a_id: id_a,
                    b_id: id_b,
                    a_source: publication_source(left).to_string(),
                    b_source: publication_source(right).to_string(),
                    pair_type: pair_type_of(&identity_a.source, &identity_b.source),
                    exact: pair_exact_relation(identity_a, identity_b) != "transitive",
                    auto_safe: true,
                    matched_by: None,
                    day_gap: None,
                    text: review_text(left, right),
                });
            }
        }
    }

    let push_candidate = |pairs: &mut Vec<DuplicateReviewPair>,
                          seen: &mut std::collections::HashSet<String>,
                          left: &Publicacao,
                          right: &Publicacao,
                          pair_type: &str,
                          matched_by: &str,
                          day_gap: i64| {
        let id_a = publication_id(left);
        let id_b = publication_id(right);
        let key = pair_key(&id_a, &id_b);
        if key.is_empty() || !seen.insert(key.clone()) {
            return;
        }
        pairs.push(DuplicateReviewPair {
            key,
            group: String::new(),
            a_id: id_a,
            b_id: id_b,
            a_source: publication_source(left).to_string(),
            b_source: publication_source(right).to_string(),
            pair_type: pair_type.to_string(),
            exact: false,
            auto_safe: false,
            matched_by: Some(matched_by.to_string()),
            day_gap: Some(day_gap),
            text: review_text(left, right),
        });
    };

    for candidate in near_date_candidates(&records) {
        if let (Some(left), Some(right)) = (records.get(candidate.a), records.get(candidate.b)) {
            push_candidate(
                &mut pairs,
                &mut seen,
                left,
                right,
                "near-date",
                candidate.matched_by,
                candidate.day_gap,
            );
        }
    }
    for candidate in fallback_candidates(&records) {
        if let (Some(left), Some(right)) = (records.get(candidate.a), records.get(candidate.b)) {
            push_candidate(
                &mut pairs, &mut seen, left, right, "fallback", "fallback", 0,
            );
        }
    }
    let size = limit
        .filter(|value| *value > 0)
        .unwrap_or(DUPLICATE_REVIEW_BATCH_LIMIT)
        .clamp(1, DUPLICATE_REVIEW_BATCH_LIMIT);
    pairs.truncate(size);
    pairs
}

/// Par pendente com o hash calculado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDuplicateReviewPair {
    /// Par candidato.
    #[serde(flatten)]
    pub pair: DuplicateReviewPair,
    /// Hash do texto comparado.
    pub hash: String,
}

type ReviewHashFn<'a> = dyn Fn(&str, &DuplicateReviewPair) -> String + 'a;

/// Pares cujo hash atual difere do persistido (inclui os sem entrada).
pub fn duplicate_review_pending(
    pairs: &[DuplicateReviewPair],
    store: Option<&Value>,
    hash_of: Option<&ReviewHashFn<'_>>,
) -> Vec<PendingDuplicateReviewPair> {
    let entries = normalize_entries(store);
    let mut pending = Vec::new();
    for pair in pairs {
        if pair.key.is_empty() {
            continue;
        }
        let hash = hash_of.map(|f| f(&pair.text, pair)).unwrap_or_default();
        if let Some(current) = entries.get(&pair.key) {
            if !hash.is_empty() && value_str(current, "payloadHash") == hash {
                continue;
            }
        }
        pending.push(PendingDuplicateReviewPair {
            pair: pair.clone(),
            hash,
        });
    }
    pending
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::Publicacao;

    const CNJ: &str = "5001234-56.2026.8.21.0001";

    fn base_record(id: &str, external_id: &str, source: &str) -> Publicacao {
        Publicacao {
            id: id.into(),
            external_id: external_id.into(),
            source: source.into(),
            process: CNJ.into(),
            ..Default::default()
        }
    }

    #[test]
    fn fallback_entra_como_revisao_humana() {
        let mut a = base_record("eproc:a", "eproc:tjrs-eproc-1g:aaa", "eproc");
        a.event = "Intimação A".into();
        a.source_reported_at = Some("2026-09-25".into());
        a.text = format!(
            "{}desfecho A",
            "Intimação sintética para conferência. ".repeat(8)
        );
        let mut b = base_record("eproc:b", "eproc:tjrs-eproc-1g:bbb", "eproc");
        b.event = "Intimação B".into();
        b.source_reported_at = Some("2026-09-25".into());
        b.text = format!(
            "{}desfecho B",
            "Intimação sintética para conferência. ".repeat(8)
        );
        let pairs = duplicate_review_pairs(&[a, b], Some(10));
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].pair_type, "fallback");
        assert!(!pairs[0].auto_safe);
        assert_eq!(pairs[0].a_source, "eproc");
        assert!(pairs[0].key.contains('|'));
        assert!(pairs[0].text.contains("LEITURA A"));
    }

    #[test]
    fn tolerancia_de_data_entra_como_revisao_humana() {
        let mut a = base_record("djen:1", "djen:111", "djen");
        a.event = "Intimação · Decisão".into();
        a.published_at = "2026-09-24".into();
        a.text = "Teor sintético idêntico para conferência.".into();
        let mut b = base_record("eproc:2", "eproc:tjrs-eproc-1g:ccc", "eproc");
        b.event = "Intimação · Decisão".into();
        b.source_reported_at = Some("2026-09-25".into());
        b.text = "Teor sintético idêntico para conferência.".into();
        let pairs = duplicate_review_pairs(&[a, b], Some(10));
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].pair_type, "near-date");
        assert!(!pairs[0].auto_safe);
        assert_eq!(pairs[0].day_gap, Some(1));
        assert!(!pairs[0].a_id.is_empty() && !pairs[0].b_id.is_empty());
    }

    #[test]
    fn chave_forte_continua_auto_segura_e_absorvido_nao_entra() {
        let mut a = base_record("djen:10", "djen:1010", "djen");
        a.event = "Intimação · Sentença".into();
        a.published_at = "2026-09-20".into();
        a.text = "Teor A.".into();
        let mut b = base_record("eproc:10", "eproc:tjrs-eproc-1g:ddd", "eproc");
        b.event = "Intimação · Sentença".into();
        b.source_reported_at = Some("2026-09-20".into());
        b.text = "Teor B.".into();
        let pairs = duplicate_review_pairs(&[a.clone(), b.clone()], Some(10));
        assert_eq!(pairs.len(), 1);
        assert!(pairs[0].auto_safe);
        assert_eq!(pairs[0].text.matches("LEITURA A").count(), 1);

        let mut merged = a;
        merged.merged_into = Some("eproc:10".into());
        assert!(duplicate_review_pairs(&[merged, b], Some(10)).is_empty());
    }

    #[test]
    fn store_normaliza_poda_e_pendencia_por_hash() {
        let mut a = base_record("djen:20", "djen:2020", "djen");
        a.event = "Intimação · Decisão".into();
        a.published_at = "2026-09-20".into();
        a.text = "Teor A.".into();
        let mut b = base_record("eproc:20", "eproc:tjrs-eproc-1g:eee", "eproc");
        b.event = "Intimação · Decisão".into();
        b.source_reported_at = Some("2026-09-20".into());
        b.text = "Teor B.".into();
        let pairs = duplicate_review_pairs(&[a, b], Some(10));
        assert_eq!(pairs.len(), 1);
        let hash = |text: &str, _pair: &DuplicateReviewPair| format!("h-{}", text.len());
        let pending = duplicate_review_pending(&pairs, None, Some(&hash));
        assert_eq!(pending.len(), 1);
        let store = upsert_duplicate_review_entry(
            None,
            &pairs[0].key,
            &serde_json::json!({"verdict": "mesma", "confidence": 0.9, "payloadHash": pending[0].hash}),
            "2026-09-29T10:00:00Z",
        );
        assert!(duplicate_review_pending(&pairs, Some(&store), Some(&hash)).is_empty());
        let pruned = prune_duplicate_review_store(Some(&store), &[]);
        assert_eq!(
            pruned
                .get("entries")
                .and_then(Value::as_object)
                .map(|entries| entries.len()),
            Some(1)
        );
    }
}
