//! Revisão assistiva de publicações duplicadas.
//!
//! Portado de `lib/publications/duplicate-review.mjs` do Senda. Arquivo
//! **derivado** por workspace (`duplicate-review.json`), nunca oficial, nunca
//! fonte de verdade. Puro: os pares vêm do agrupador oficial de identidade
//! (`merge::group_auto_merge`/`compute_identity`) e o texto vai redigido para o
//! classificador. Nenhuma fusão acontece aqui: o merge oficial continua sendo
//! o único caminho de escrita, decidido por pessoa.
//!
//! Semântica: cada par recebe um veredito (`mesma`/`diferente`/`incerto`) com
//! confiança e o `payloadHash` do texto comparado; par sem hash atual é
//! reavaliado; par que deixa de ser candidato é podado.

use crate::entities::Publicacao;
use crate::merge::{compute_identity, group_auto_merge, IntimationIdentity};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Versão do arquivo derivado de revisão de duplicatas.
pub const DUPLICATE_REVIEW_VERSION: u64 = 1;
/// Teto de entradas persistidas no derivado.
pub const DUPLICATE_REVIEW_LIMIT: usize = 500;
/// Teto de pares por lote.
pub const DUPLICATE_REVIEW_BATCH_LIMIT: usize = 50;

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

fn js_or_string(value: Option<&Value>) -> String {
    if js_truthy(value) {
        value.map(js_string).unwrap_or_default()
    } else {
        String::new()
    }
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

fn value_str<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn clean_entry(entry: &Value, at: Option<&str>) -> Value {
    let given_at = js_or_string(entry.get("at"));
    let resolved_at = if !given_at.is_empty() {
        given_at
    } else {
        at.unwrap_or("").to_string()
    };
    let action = js_or_string(entry.get("action"));
    let mut map = Map::new();
    map.insert(
        "verdict".into(),
        Value::String(js_or_string(entry.get("verdict"))),
    );
    map.insert(
        "confidence".into(),
        Value::from(js_number(entry.get("confidence"))),
    );
    map.insert(
        "action".into(),
        Value::String(if action.is_empty() {
            "abstain".into()
        } else {
            action
        }),
    );
    map.insert(
        "reason".into(),
        Value::String(js_or_string(entry.get("reason"))),
    );
    map.insert(
        "pairType".into(),
        Value::String(js_or_string(entry.get("pairType"))),
    );
    map.insert(
        "payloadHash".into(),
        Value::String(js_or_string(entry.get("payloadHash"))),
    );
    map.insert("at".into(), Value::String(resolved_at));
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
        if entry.is_object() || entry.is_array() {
            entries.insert(key.clone(), clean_entry(entry, None));
        }
    }
    entries
}

/// Normaliza o derivado de revisão de duplicatas.
pub fn normalize_duplicate_review_store(value: Option<&Value>) -> Value {
    let raw = value.filter(|value| value.is_object() || value.is_array());
    let generated_at = raw
        .map(|value| js_or_string(value.get("generatedAt")))
        .unwrap_or_default();
    let mut out = Map::new();
    out.insert("version".into(), Value::from(DUPLICATE_REVIEW_VERSION));
    out.insert("generatedAt".into(), Value::String(generated_at));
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
    let raw = if !record.id.is_empty() {
        &record.id
    } else {
        &record.external_id
    };
    raw.trim().to_string()
}

fn publication_source(record: &Publicacao) -> &str {
    record.source.as_str()
}

fn source_or_fonte(record: &Publicacao) -> &str {
    if record.source.is_empty() {
        "fonte"
    } else {
        record.source.as_str()
    }
}

fn first_raw_trim(candidates: Vec<Option<String>>) -> String {
    candidates
        .into_iter()
        .flatten()
        .next()
        .map(|candidate| candidate.trim().to_string())
        .unwrap_or_default()
}

fn typed_raw(candidate: &str) -> Option<String> {
    if candidate.is_empty() {
        None
    } else {
        Some(candidate.to_string())
    }
}

fn extra_raw(record: &Publicacao, key: &str) -> Option<String> {
    let value = record.extra.get(key);
    if js_truthy(value) {
        value.map(js_string)
    } else {
        None
    }
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn record_text(record: &Publicacao) -> String {
    let mut parts: Vec<String> = Vec::new();
    let first = first_raw_trim(vec![typed_raw(&record.event), typed_raw(&record.title)]);
    if !first.is_empty() {
        parts.push(first);
    }
    let process = first_raw_trim(vec![
        typed_raw(&record.process),
        extra_raw(record, "processNumber"),
    ]);
    if !process.is_empty() {
        parts.push(process);
    }
    let date = first_raw_trim(vec![
        record.source_reported_at.as_deref().and_then(typed_raw),
        typed_raw(&record.published_at),
        extra_raw(record, "date"),
    ]);
    if !date.is_empty() {
        parts.push(date);
    }
    let source = record.source.trim();
    if !source.is_empty() {
        parts.push(source.to_string());
    }
    let body = first_raw_trim(vec![typed_raw(&record.text), extra_raw(record, "fullText")]);
    if !body.is_empty() {
        parts.push(truncate_chars(&body, 600));
    }
    parts.join(" · ")
}

fn review_text(left: &Publicacao, right: &Publicacao) -> String {
    format!(
        "LEITURA A ({})\n{}\n\nLEITURA B ({})\n{}",
        source_or_fonte(left),
        record_text(left),
        source_or_fonte(right),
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
    /// Fonte do lado A (`source` bruto, como no Senda).
    pub a_source: String,
    /// Fonte do lado B (`source` bruto, como no Senda).
    pub b_source: String,
    /// Tipo do par (`near-date`, `fallback` ou relação de fonte).
    pub pair_type: String,
    /// Relação exata booleana como no Senda (`pair.exact === true`).
    ///
    /// No agrupador oficial `pair.exact` é uma string de relação
    /// (`strong+fallback`, `strong`, `fallback`, `transitive`), de modo que o
    /// `=== true` do Senda resulta sempre `false` também para pares fortes.
    /// O porte mantém esse contrato de saída.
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

fn js_batch_limit(limit: Option<i64>, batch: usize) -> usize {
    match limit {
        None => batch,
        Some(0) => batch,
        Some(value) => value.min(batch as i64).max(1) as usize,
    }
}

struct DateBuckets {
    key: String,
    dates: Vec<(String, Vec<usize>)>,
}

fn ordered_bucket<'a>(buckets: &'a mut Vec<DateBuckets>, key: &str) -> &'a mut DateBuckets {
    if let Some(position) = buckets.iter().position(|bucket| bucket.key == key) {
        return &mut buckets[position];
    }
    buckets.push(DateBuckets {
        key: key.to_string(),
        dates: Vec::new(),
    });
    let last = buckets.len() - 1;
    &mut buckets[last]
}

fn push_date(bucket: &mut DateBuckets, date: &str, index: usize) {
    if let Some((_, positions)) = bucket.dates.iter_mut().find(|(key, _)| key == date) {
        positions.push(index);
    } else {
        bucket.dates.push((date.to_string(), vec![index]));
    }
}

fn same_group(root_of: &std::collections::HashMap<usize, usize>, a: usize, b: usize) -> bool {
    matches!(
        (root_of.get(&a), root_of.get(&b)),
        (Some(left), Some(right)) if left == right
    )
}

/// Pares candidatos a duplicata, prontos para conferência. Usa o agrupador
/// oficial, que já é conservador: só agrupa chave forte ou texto integral
/// idêntico; tolerância de data e prefixo aparecem como candidatos de revisão,
/// preservando a ordem e a orientação do Senda.
pub fn duplicate_review_pairs(
    intimations: &[Publicacao],
    limit: Option<i64>,
) -> Vec<DuplicateReviewPair> {
    let records: Vec<Publicacao> = intimations
        .iter()
        .filter(|record| !record.is_alias() && !record.capture_suppressed)
        .cloned()
        .collect();
    let identities: Vec<IntimationIdentity> = records.iter().map(compute_identity).collect();
    let groups = group_auto_merge(&records);
    let mut root_of: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for (group_index, group) in groups.iter().enumerate() {
        for member in &group.member_indices {
            root_of.insert(*member, group_index);
        }
    }
    let mut pairs: Vec<DuplicateReviewPair> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (group_index, group) in groups.iter().enumerate() {
        let group_id = format!("dup-{}", group_index + 1);
        let members = &group.member_indices;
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
                    // Espelho fiel de `pair.exact === true` no Senda: a
                    // relação do agrupador é string, então o booleano é false.
                    exact: false,
                    auto_safe: true,
                    matched_by: None,
                    day_gap: None,
                    text: review_text(left, right),
                });
            }
        }
    }

    let mut push_candidate =
        |left: &Publicacao, right: &Publicacao, pair_type: &str, matched_by: &str, day_gap: i64| {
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

    // Candidatos por ±1 dia: mesma construção de `groupDuplicateCandidates`
    // (Map por partição+CNJ e por data, inserção preservada), com `a` no dia
    // anterior e `b` no dia seguinte, sem reordenar por índice.
    let mut buckets: Vec<DateBuckets> = Vec::new();
    for (index, identity) in identities.iter().enumerate() {
        if !identity.eligible || !identity.matchable {
            continue;
        }
        if identity.cnj.is_empty() {
            continue;
        }
        let partition = if identity.scope_partition.is_empty() {
            "office"
        } else {
            identity.scope_partition.as_str()
        };
        let key = format!("{partition}|{}", identity.cnj);
        let bucket = ordered_bucket(&mut buckets, &key);
        if identity.data_iso.is_empty() {
            continue;
        }
        push_date(bucket, &identity.data_iso, index);
    }
    for bucket in &buckets {
        for (date, positions) in &bucket.dates {
            let Some(next_date) = crate::calendar::add_days(date, 1) else {
                continue;
            };
            let Some((_, next_positions)) = bucket
                .dates
                .iter()
                .find(|(candidate, _)| candidate == &next_date)
            else {
                continue;
            };
            for &a_index in positions {
                for &b_index in next_positions {
                    if same_group(&root_of, a_index, b_index) {
                        continue;
                    }
                    let a = &identities[a_index];
                    let b = &identities[b_index];
                    let event_match = !a.event_key.is_empty() && a.event_key == b.event_key;
                    let text_match = !a.text_key.is_empty() && a.text_key == b.text_key;
                    if !event_match && !text_match {
                        continue;
                    }
                    let matched_by = if event_match && text_match {
                        "event+text"
                    } else if event_match {
                        "event"
                    } else {
                        "text"
                    };
                    push_candidate(
                        &records[a_index],
                        &records[b_index],
                        "near-date",
                        matched_by,
                        1,
                    );
                }
            }
        }
    }

    // Fallback: primeira ocorrência por chave fraca, na ordem de inserção dos
    // itens; só vira candidato quando o segundo item está em outro grupo.
    let mut first_by_fallback: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for (index, identity) in identities.iter().enumerate() {
        if !identity.eligible || !identity.matchable {
            continue;
        }
        let Some(fallback) = &identity.fallback else {
            continue;
        };
        if let Some(&first) = first_by_fallback.get(fallback) {
            if !same_group(&root_of, first, index) {
                push_candidate(&records[first], &records[index], "fallback", "fallback", 0);
            }
        } else {
            first_by_fallback.insert(fallback.clone(), index);
        }
    }

    let size = js_batch_limit(limit, DUPLICATE_REVIEW_BATCH_LIMIT);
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

    #[test]
    fn exact_false_e_source_sem_fallback_para_type() {
        let mut a = base_record("djen:30", "djen:3030", "");
        a.pub_type = "eproc".into();
        a.event = "Intimação · Sentença".into();
        a.published_at = "2026-09-20".into();
        a.text = "Teor A.".into();
        let mut b = base_record("eproc:30", "eproc:tjrs-eproc-1g:fff", "djen");
        b.event = "Intimação · Sentença".into();
        b.source_reported_at = Some("2026-09-20".into());
        b.text = "Teor B.".into();
        let pairs = duplicate_review_pairs(&[a, b], Some(10));
        assert_eq!(pairs.len(), 1);
        assert!(
            !pairs[0].exact,
            "pair.exact === true no Senda é sempre false"
        );
        assert_eq!(pairs[0].a_source, "", "não cai para pubType/type");
        assert_eq!(pairs[0].b_source, "djen");
        assert!(pairs[0].text.starts_with("LEITURA A (fonte)"));
        assert!(pairs[0].text.contains("LEITURA B (djen)"));
    }

    #[test]
    fn near_date_preserva_orientacao_do_dia_anterior_para_o_seguinte() {
        let mut late = base_record("eproc:late", "eproc:tjrs-eproc-1g:late", "eproc");
        late.event = "Intimação · Decisão".into();
        late.source_reported_at = Some("2026-09-25".into());
        late.text = "Teor sintético idêntico para conferência.".into();
        let mut early = base_record("djen:early", "djen:early", "djen");
        early.event = "Intimação · Decisão".into();
        early.published_at = "2026-09-24".into();
        early.text = "Teor sintético idêntico para conferência.".into();
        let pairs = duplicate_review_pairs(&[late, early], Some(10));
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].a_id, "djen:early");
        assert_eq!(pairs[0].b_id, "eproc:late");
    }

    #[test]
    fn fallback_preserva_ordem_de_insercao_e_limite() {
        let longo = |prefixo: &str, sufixo: &str| format!("{} {sufixo}", prefixo.repeat(40));
        let make = |id: &str, event: &str, text: String| {
            let mut record = base_record(id, id, "eproc");
            record.event = event.into();
            record.source_reported_at = Some("2026-09-25".into());
            record.text = text;
            record
        };
        let records = vec![
            make("eproc:0", "Evento 0", longo("alpha", "fim-a1")),
            make("eproc:1", "Evento 1", longo("beta", "fim-b1")),
            make("eproc:2", "Evento 2", longo("beta", "fim-b2")),
            make("eproc:3", "Evento 3", longo("alpha", "fim-a2")),
        ];
        let pairs = duplicate_review_pairs(&records, Some(10));
        let fallbacks: Vec<(&str, &str)> = pairs
            .iter()
            .filter(|pair| pair.pair_type == "fallback")
            .map(|pair| (pair.a_id.as_str(), pair.b_id.as_str()))
            .collect();
        assert_eq!(
            fallbacks,
            vec![("eproc:1", "eproc:2"), ("eproc:0", "eproc:3")],
            "ordem de ocorrência do Senda, não ordenada por (a,b)"
        );
        let first = duplicate_review_pairs(&records, Some(1));
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].a_id, "eproc:1");
        assert_eq!(first[0].b_id, "eproc:2");
    }

    #[test]
    fn store_coerce_valores_e_record_text_nao_cai_em_campo_vazio() {
        let store = normalize_duplicate_review_store(Some(&serde_json::json!({
            "generatedAt": 123,
            "entries": {
                "k": {
                    "verdict": 1,
                    "confidence": "0.75",
                    "action": false,
                    "reason": 42,
                    "pairType": true
                }
            }
        })));
        let entry = store
            .get("entries")
            .and_then(Value::as_object)
            .and_then(|entries| entries.get("k"))
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(entry["verdict"], "1");
        assert_eq!(entry["confidence"], 0.75);
        assert_eq!(entry["action"], "abstain");
        assert_eq!(entry["reason"], "42");
        assert_eq!(entry["pairType"], "true");
        assert_eq!(store["generatedAt"], "123");

        let mut record = base_record("eproc:40", "eproc:40", "eproc");
        record.event = "   ".into();
        record.title = "Título que não deve entrar".into();
        record.text = "   ".into();
        record.extra.insert(
            "fullText".into(),
            Value::String("Full que não deve entrar".into()),
        );
        let text = record_text(&record);
        assert!(!text.contains("Título que não deve entrar"));
        assert!(!text.contains("Full que não deve entrar"));
    }
}
