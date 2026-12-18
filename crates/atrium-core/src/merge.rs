//! Identidade estável e fusão de publicações duplicadas.
//!
//! Port de `lib/publications/intimation-identity.mjs` e
//! `lib/publications/intimation-merge-engine.mjs` do Senda:
//!
//! - **elegíveis**: `externalId` em `djen:`/`eproc:`/`domicilio:`/`pje:`
//!   (e legados `intimation:<fonte>:`), exceto suprimidos da captura;
//!   registros manuais nunca são elegíveis;
//! - **`strong`**: SHA-256 de `CNJ|dataISO|evento normalizado` (com a
//!   partição de escopo quando particular) — chave de auto-fusão;
//! - **`fullTextKey`**: `CNJ|dataISO|texto normalizado integral` — chave de
//!   auto-fusão somente quando o texto coincide do início ao fim;
//! - **`fallback`**: SHA-256 dos 160 primeiros caracteres do texto
//!   normalizado — chave **fraca** de candidatura humana, nunca de fusão;
//! - a data de identidade é a da fonte: DJEN usa `disponibilizadoEm` (com
//!   fallback para `publishedAt`), demais usam `sourceReportedAt`;
//! - particulares de donos diferentes nunca fundem entre si nem com o
//!   acervo do escritório.
//!
//! A fusão produz registro enriquecido + alias reversível (`mergedInto`),
//! sem remoção física. Conteúdo prefere DJEN; texto integral vence pelo
//! maior; cliente/processo preferem eproc/curadoria; arrays de vínculos
//! são união deduplicada; conflito `treated` × `discarded` impede a fusão;
//! prazo humano do keeper prevalece e `fatalDeadline` nunca é inferido.

use crate::calendar::parse_iso_timestamp_ms;
use crate::cnj::clean_cnj;
use crate::entities::{Publicacao, TreatmentStatus};
use crate::error::{CoreError, Result};
use crate::privacy::{is_private_scope, publication_is_secret, scope_partition};
use crate::state::AppState;
use crate::text::normalize_identity_text;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Tolerância de dias para candidaturas por data próxima (somente revisão).
pub const DATE_TOLERANCE_DAYS: i64 = 1;
const TEXT_KEY_MAX_CHARS: usize = 160;
/// Motivo padrão da absorção por duplicidade.
pub const DUPLICATE_REASON: &str = "duplicate-identity";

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

/// Identidade calculada de uma publicação para fins de casamento/fusão.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntimationIdentity {
    /// `externalId` (ou `id`) usado na derivação.
    pub external_id: String,
    /// Fonte derivada do prefixo (`djen`, `eproc`, `domicilio`, `pje`).
    pub source: String,
    /// Partição de escopo (`office` ou `private:<dono>`).
    pub scope_partition: String,
    /// CNJ somente dígitos, quando houver 20 dígitos.
    pub cnj: String,
    /// Data oficial da fonte em `AAAA-MM-DD`, quando resolvível.
    pub data_iso: String,
    /// Evento/título normalizado.
    pub event_key: String,
    /// 160 primeiros caracteres do texto normalizado.
    pub text_key: String,
    /// Chave de texto integral normalizado (auto-fusão exata).
    pub full_text_key: Option<String>,
    /// Chave forte (auto-fusão): SHA-256 hex.
    pub strong: Option<String>,
    /// Chave fraca de candidatura humana: SHA-256 hex.
    pub fallback: Option<String>,
    /// Elegível ao casamento por prefixo de fonte.
    pub eligible: bool,
    /// Elegível e com alguma chave calculável.
    pub matchable: bool,
}

fn sha256_hex(parts: &[&str]) -> String {
    let joined = parts.join("|");
    let digest = Sha256::digest(joined.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn nonempty(value: &str) -> bool {
    !value.trim().is_empty()
}

fn extra_str<'a>(record: &'a Publicacao, key: &str) -> Option<&'a str> {
    record
        .extra
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extra_nonempty_str<'a>(record: &'a Publicacao, key: &str) -> Option<&'a str> {
    record
        .extra
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| nonempty(s))
}

fn date_only(value: &str) -> Option<String> {
    let raw = value.trim();
    if raw.len() < 10 {
        return None;
    }
    let head = raw.get(0..10)?;
    crate::calendar::is_valid_date_only(head).then(|| head.to_string())
}

fn resolve_data_iso(record: &Publicacao, source: &str) -> String {
    let available = record.disponibilizado_em.as_deref().and_then(date_only);
    let published = date_only(&record.published_at);
    let reported = record.source_reported_at.as_deref().and_then(date_only);
    let collected = record
        .source_collected_at
        .as_deref()
        .and_then(date_only)
        .or_else(|| record.created_at.as_deref().and_then(date_only))
        .or_else(|| extra_str(record, "firstSeenAt").and_then(date_only));
    let chosen = match source {
        "djen" => available.or(published).or(reported),
        "eproc" | "domicilio" | "pje" => reported.or(published),
        _ => published.or(reported),
    };
    chosen.or(collected).unwrap_or_default()
}

/// Calcula a identidade de uma publicação (espelho de
/// `computeIntimationIdentity` do Senda).
pub fn compute_identity(record: &Publicacao) -> IntimationIdentity {
    let external_id = record.source_key();
    let source = ELIGIBLE_PREFIXES
        .iter()
        .find(|(prefix, _)| external_id.starts_with(prefix))
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_default();
    let process_raw = if nonempty(&record.process) {
        record.process.clone()
    } else {
        [
            extra_str(record, "processNumber"),
            extra_str(record, "numeroProcesso"),
            extra_str(record, "cnj"),
        ]
        .into_iter()
        .flatten()
        .next()
        .unwrap_or("")
        .to_string()
    };
    let cnj_digits = clean_cnj(&process_raw);
    let cnj = if cnj_digits.len() == 20 {
        cnj_digits
    } else {
        String::new()
    };
    let data_iso = resolve_data_iso(record, &source);
    let event_raw = if nonempty(&record.event) {
        record.event.as_str()
    } else {
        record.title.as_str()
    };
    let event_key = normalize_identity_text(event_raw);
    let text_raw = if nonempty(&record.text) {
        record.text.as_str()
    } else if let Some(source_text) = extra_str(record, "sourceText") {
        source_text
    } else {
        record.description.as_str()
    };
    let normalized_text = normalize_identity_text(text_raw);
    let text_key: String = normalized_text.chars().take(TEXT_KEY_MAX_CHARS).collect();
    let partition = scope_partition(
        record.scope.as_deref(),
        record.private_owner_user_id.as_deref(),
        record.owner_user_id.as_deref(),
    );
    let eligible = !source.is_empty() && !record.capture_suppressed;
    let strong = if eligible && !cnj.is_empty() && !data_iso.is_empty() && !event_key.is_empty() {
        Some(match partition.as_str() {
            "office" => sha256_hex(&[&cnj, &data_iso, &event_key]),
            _ => sha256_hex(&[&partition, &cnj, &data_iso, &event_key]),
        })
    } else {
        None
    };
    let full_text_key =
        if eligible && !cnj.is_empty() && !data_iso.is_empty() && !normalized_text.is_empty() {
            Some(match partition.as_str() {
                "office" => format!("{cnj}|{data_iso}|{normalized_text}"),
                _ => format!("{partition}|{cnj}|{data_iso}|{normalized_text}"),
            })
        } else {
            None
        };
    let fallback = if eligible && !cnj.is_empty() && !data_iso.is_empty() && !text_key.is_empty() {
        Some(match partition.as_str() {
            "office" => sha256_hex(&[&cnj, &data_iso, &text_key]),
            _ => sha256_hex(&[&partition, &cnj, &data_iso, &text_key]),
        })
    } else {
        None
    };
    IntimationIdentity {
        matchable: strong.is_some() || fallback.is_some(),
        eligible,
        external_id,
        source,
        scope_partition: partition,
        cnj,
        data_iso,
        event_key,
        text_key,
        full_text_key,
        strong,
        fallback,
    }
}

/// Grupo de duplicatas auto-fundíveis (componente conexo por chave forte
/// ou texto integral exato).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateGroup {
    /// Índices dos membros no vetor de entrada, em ordem crescente.
    pub member_indices: Vec<usize>,
}

/// Candidatura fraca por igualdade apenas do `fallback` (revisão humana).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackCandidate {
    /// Primeiro membro.
    pub a: usize,
    /// Segundo membro.
    pub b: usize,
}

/// Candidatura por data próxima (±1 dia), somente revisão humana.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NearDateCandidate {
    /// Primeiro membro.
    pub a: usize,
    /// Segundo membro.
    pub b: usize,
    /// Distância em dias.
    pub day_gap: i64,
    /// Critério que casou (`event+text`, `event` ou `text`).
    pub matched_by: &'static str,
    /// Nunca é fusão automática.
    pub auto_safe: bool,
}

/// Agrupa duplicatas auto-fundíveis por igualdade exata de `strong` ou
/// `fullTextKey` (união transitiva), apenas entre elegíveis casáveis.
pub fn group_auto_merge(records: &[Publicacao]) -> Vec<DuplicateGroup> {
    let identities: Vec<IntimationIdentity> = records.iter().map(compute_identity).collect();
    let items: Vec<usize> = identities
        .iter()
        .enumerate()
        .filter(|(_, id)| id.eligible && id.matchable)
        .map(|(i, _)| i)
        .collect();
    let n = items.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            let next = parent[x];
            parent[x] = parent[next];
            x = next;
        }
        x
    }
    fn union(parent: &mut [usize], a: usize, b: usize) {
        let ra = find(parent, a);
        let rb = find(parent, b);
        if ra != rb {
            let (hi, lo) = if ra > rb { (ra, rb) } else { (rb, ra) };
            parent[hi] = lo;
        }
    }
    for key_kind in 0..2 {
        let mut first_by_key: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for (pos, &idx) in items.iter().enumerate() {
            let key = match key_kind {
                0 => identities[idx].strong.clone(),
                _ => identities[idx].full_text_key.clone(),
            };
            let Some(key) = key else { continue };
            match first_by_key.get(&key) {
                Some(&first) => union(&mut parent, pos, first),
                None => {
                    first_by_key.insert(key, pos);
                }
            }
        }
    }
    let mut components: std::collections::HashMap<usize, Vec<usize>> =
        std::collections::HashMap::new();
    for (pos, &idx) in items.iter().enumerate() {
        let root = find(&mut parent, pos);
        components.entry(root).or_default().push(idx);
    }
    let mut groups: Vec<DuplicateGroup> = components
        .into_values()
        .filter(|members| members.len() >= 2)
        .map(|mut members| {
            members.sort_unstable();
            DuplicateGroup {
                member_indices: members,
            }
        })
        .collect();
    groups.sort_by_key(|g| g.member_indices[0]);
    groups
}

/// Pares que compartilham apenas o `fallback`: candidatos de revisão
/// humana, **nunca** auto-fusão (`autoSafe: false` no Senda).
pub fn fallback_candidates(records: &[Publicacao]) -> Vec<FallbackCandidate> {
    let identities: Vec<IntimationIdentity> = records.iter().map(compute_identity).collect();
    let mut first_by_fallback: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut out = Vec::new();
    for (index, identity) in identities.iter().enumerate() {
        if !identity.eligible || !identity.matchable {
            continue;
        }
        let Some(fallback) = &identity.fallback else {
            continue;
        };
        match first_by_fallback.get(fallback) {
            Some(&first) => {
                let same_strong = identities[first].strong.is_some()
                    && identities[first].strong == identity.strong;
                let same_full = identities[first].full_text_key.is_some()
                    && identities[first].full_text_key == identity.full_text_key;
                if !same_strong && !same_full {
                    out.push(FallbackCandidate { a: first, b: index });
                }
            }
            None => {
                first_by_fallback.insert(fallback.clone(), index);
            }
        }
    }
    out.sort_by_key(|c| (c.a, c.b));
    out
}

/// Candidaturas por data oficial adjacente (±1 dia) com evento ou texto
/// compatível. Sempre revisão humana (`auto_safe: false`).
pub fn near_date_candidates(records: &[Publicacao]) -> Vec<NearDateCandidate> {
    let identities: Vec<IntimationIdentity> = records.iter().map(compute_identity).collect();
    let mut in_same_group: std::collections::HashMap<usize, usize> =
        std::collections::HashMap::new();
    for (group_index, group) in group_auto_merge(records).into_iter().enumerate() {
        for member in group.member_indices {
            in_same_group.insert(member, group_index);
        }
    }
    let mut by_cnj: std::collections::HashMap<(String, String), Vec<usize>> =
        std::collections::HashMap::new();
    for (index, identity) in identities.iter().enumerate() {
        if !identity.eligible || identity.cnj.is_empty() {
            continue;
        }
        by_cnj
            .entry((identity.scope_partition.clone(), identity.cnj.clone()))
            .or_default()
            .push(index);
    }
    let mut out: Vec<NearDateCandidate> = Vec::new();
    for members in by_cnj.values() {
        for &a_idx in members {
            let a = &identities[a_idx];
            let Some(next_date) = crate::calendar::add_days(&a.data_iso, 1) else {
                continue;
            };
            for &b_idx in members {
                if b_idx == a_idx {
                    continue;
                }
                let b = &identities[b_idx];
                if b.data_iso != next_date {
                    continue;
                }
                if let (Some(ga), Some(gb)) = (in_same_group.get(&a_idx), in_same_group.get(&b_idx))
                {
                    if ga == gb {
                        continue;
                    }
                }
                let event_match = !a.event_key.is_empty() && a.event_key == b.event_key;
                let text_match = !a.text_key.is_empty() && a.text_key == b.text_key;
                if !event_match && !text_match {
                    continue;
                }
                out.push(NearDateCandidate {
                    a: a_idx.min(b_idx),
                    b: a_idx.max(b_idx),
                    day_gap: DATE_TOLERANCE_DAYS,
                    matched_by: if event_match && text_match {
                        "event+text"
                    } else if event_match {
                        "event"
                    } else {
                        "text"
                    },
                    auto_safe: false,
                });
            }
        }
    }
    out.sort_by_key(|c| (c.a, c.b));
    out.dedup_by_key(|c| (c.a, c.b));
    out
}

/// Alias reversível deixado pelo perdedor de uma fusão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeAlias {
    /// Chave do perdedor absorvido.
    pub loser_key: String,
    /// Chave do keeper que o absorveu.
    pub merged_into: String,
    /// Instante da absorção (ISO informado pelo chamador ou preservado do
    /// alias existente).
    pub merged_at: String,
    /// Motivo (`duplicate-identity`).
    pub reason: String,
    /// Identificadores alternativos absorvidos.
    pub source_aliases: Vec<String>,
}

/// Reapontamento de tarefa do perdedor para o keeper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskLinkRewrite {
    /// Tarefa a reapontar.
    pub task_id: String,
    /// Publicação de origem antiga.
    pub from: String,
    /// Publicação de destino.
    pub to: String,
}

/// Plano puro de fusão de duas publicações.
#[derive(Debug, Clone, PartialEq)]
pub struct MergePlan {
    /// Registro fundido (keeper enriquecido).
    pub merged: Publicacao,
    /// Alias reversível do perdedor.
    pub alias: MergeAlias,
    /// Tarefas do perdedor a reapontar.
    pub task_link_rewrites: Vec<TaskLinkRewrite>,
}

/// Registro resumido de uma fusão efetiva (sem PII, para auditoria/digest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeRecord {
    /// Identificador/keeper resultante.
    pub keeper_id: String,
    /// Identificador do perdedor absorvido.
    pub loser_id: String,
    /// Motivo da absorção.
    pub reason: String,
    /// Fontes dos dois registros.
    pub sources: Vec<String>,
}

/// Conflito de fusão registrado para revisão humana (sem PII).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflictInfo {
    /// Keeper candidato.
    pub keeper_id: String,
    /// Perdedor candidato.
    pub loser_id: String,
    /// Motivo (`scope-conflict` ou `treatment-conflict`).
    pub reason: String,
}

/// Resultado de aplicar a deduplicação ao estado oficial.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MergeReport {
    /// Houve mudança efetiva no estado.
    pub changed: bool,
    /// Fusões efetuadas.
    pub merges: Vec<MergeRecord>,
    /// Conflitos mantidos sem fusão.
    pub conflicts: Vec<MergeConflictInfo>,
    /// Tarefas reapontadas.
    pub rewritten_task_ids: Vec<String>,
}

fn is_present_opt(value: &Option<String>) -> bool {
    value.as_deref().is_some_and(nonempty)
}

fn has_json_value(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => nonempty(s),
        Value::Array(items) => !items.is_empty(),
        _ => true,
    }
}

fn has_extra_value(record: &Publicacao, key: &str) -> bool {
    record.extra.get(key).is_some_and(has_json_value)
}

fn treatment_timestamp_ms(record: &Publicacao) -> i64 {
    [
        record.treated_at.as_deref(),
        record.discarded_at.as_deref(),
        record.treatment_started_at.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(parse_iso_timestamp_ms)
    .max()
    .unwrap_or(0)
}

fn treatment_conflict(a: &Publicacao, b: &Publicacao) -> bool {
    let status_conflict = (a.treatment_status == TreatmentStatus::Treated
        && b.treatment_status == TreatmentStatus::Discarded)
        || (a.treatment_status == TreatmentStatus::Discarded
            && b.treatment_status == TreatmentStatus::Treated);
    let timestamp_conflict = (is_present_opt(&a.treated_at) && is_present_opt(&b.discarded_at))
        || (is_present_opt(&a.discarded_at) && is_present_opt(&b.treated_at));
    status_conflict || timestamp_conflict
}

fn linked_task_ids_of(record: &Publicacao) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in &record.linked_task_ids {
        let trimmed = id.trim();
        if !trimmed.is_empty() && !out.iter().any(|item| item == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    if let Some(task_id) = extra_str(record, "taskId") {
        if !out.iter().any(|item| item == task_id) {
            out.push(task_id.to_string());
        }
    }
    out
}

fn filled_field_count(record: &Publicacao) -> usize {
    let Ok(Value::Object(map)) = serde_json::to_value(record) else {
        return 0;
    };
    map.values()
        .filter(|value| match value {
            Value::Array(items) => !items.is_empty(),
            other => has_json_value(other),
        })
        .count()
}

/// Pontuação do keeper (espelho de `keeperScore`): eproc vale mais;
/// registros já tratados, com prazo, portalId ou vínculos vencem.
pub fn keeper_score(record: &Publicacao) -> i64 {
    let identity = compute_identity(record);
    let mut score: i64 = if identity.source == "eproc" {
        10_000
    } else {
        0
    };
    if has_extra_value(record, "portalId") {
        score += 2_000;
    }
    if is_present_opt(&record.treated_at)
        || is_present_opt(&record.discarded_at)
        || is_present_opt(&record.treatment_started_at)
    {
        score += 800;
    }
    if record.treatment_status != TreatmentStatus::Untreated {
        score += 200;
    }
    if is_present_opt(&record.deadline) || is_present_opt(&record.fatal_deadline) {
        score += 500;
    }
    score += (linked_task_ids_of(record).len() as i64 * 100).min(300);
    score += (filled_field_count(record) as i64).min(120);
    score
}

fn record_timestamp_ms(record: &Publicacao) -> i64 {
    [
        record.updated_at.as_deref(),
        extra_str(record, "lastSeenAt"),
        record.created_at.as_deref(),
    ]
    .into_iter()
    .flatten()
    .find_map(parse_iso_timestamp_ms)
    .unwrap_or(0)
}

fn is_usable_keeper(record: &Publicacao) -> bool {
    !record.is_alias() && !record.capture_suppressed
}

/// Segunda opção vence a primeira? Empate fica com a primeira.
fn second_beats_first(first: &Publicacao, second: &Publicacao) -> bool {
    if !is_usable_keeper(first) && !is_usable_keeper(second) {
        return false;
    }
    if !is_usable_keeper(first) {
        return true;
    }
    if !is_usable_keeper(second) {
        return false;
    }
    let score_first = keeper_score(first);
    let score_second = keeper_score(second);
    if score_first != score_second {
        return score_second > score_first;
    }
    let time_first = record_timestamp_ms(first);
    let time_second = record_timestamp_ms(second);
    time_second > time_first
}

/// Escolhe o keeper entre dois registros; `None` quando nenhum é utilizável
/// (ambos absorvidos ou suprimidos).
pub fn choose_keeper<'a>(a: &'a Publicacao, b: &'a Publicacao) -> Option<&'a Publicacao> {
    let usable_a = is_usable_keeper(a);
    let usable_b = is_usable_keeper(b);
    match (usable_a, usable_b) {
        (false, false) => None,
        (true, false) => Some(a),
        (false, true) => Some(b),
        (true, true) => {
            if second_beats_first(a, b) {
                Some(b)
            } else {
                Some(a)
            }
        }
    }
}

fn pick_content<'a>(
    keeper: &'a Publicacao,
    loser: &'a Publicacao,
    keeper_is_djen: bool,
    loser_is_djen: bool,
    get: impl Fn(&'a Publicacao) -> &'a str,
) -> Option<&'a str> {
    let kv = get(keeper);
    let lv = get(loser);
    if keeper_is_djen && nonempty(kv) {
        return Some(kv);
    }
    if loser_is_djen && nonempty(lv) {
        return Some(lv);
    }
    if nonempty(kv) {
        return Some(kv);
    }
    if nonempty(lv) {
        return Some(lv);
    }
    None
}

fn pick_json_by_source(
    keeper: &Publicacao,
    loser: &Publicacao,
    keeper_is_eproc: bool,
    loser_is_eproc: bool,
    key: &str,
) -> Option<Value> {
    let kv = keeper.extra.get(key).filter(|v| has_json_value(v));
    let lv = loser.extra.get(key).filter(|v| has_json_value(v));
    if keeper_is_eproc {
        if let Some(v) = kv {
            return Some(v.clone());
        }
    }
    if loser_is_eproc {
        if let Some(v) = lv {
            return Some(v.clone());
        }
    }
    kv.or(lv).cloned()
}

fn union_strings(first: &[String], second: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in first.iter().chain(second.iter()) {
        let trimmed = value.trim();
        if !trimmed.is_empty() && !out.iter().any(|item| item == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn dedup_key(value: &Value) -> String {
    if let Some(id) = value.get("id").and_then(Value::as_str) {
        if !id.trim().is_empty() {
            return format!("id:{}", id.trim());
        }
    }
    serde_json::to_string(value).unwrap_or_default()
}

fn union_values(first: &[Value], second: &[Value]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    for value in first.iter().chain(second.iter()) {
        let key = dedup_key(value);
        if keys.insert(key) {
            out.push(value.clone());
        }
    }
    out
}

fn is_authoritative_contact_source(record: &Publicacao, identity: &IntimationIdentity) -> bool {
    if identity.source == "eproc" {
        return true;
    }
    let markers: [Option<&Value>; 5] = [
        record.extra.get("origin"),
        record.extra.get("collectionSource"),
        record
            .extra
            .get("sourceProvenance")
            .and_then(|p| p.get("system")),
        record
            .extra
            .get("sourceProvenance")
            .and_then(|p| p.get("action")),
        record
            .extra
            .get("sourceProvenance")
            .and_then(|p| p.get("path")),
    ];
    markers.into_iter().flatten().any(|marker| {
        marker
            .as_str()
            .map(|s| s.to_lowercase().contains("curadoria"))
            .unwrap_or(false)
    })
}

fn choose_contact_value(
    keeper_value: Option<&str>,
    loser_value: Option<&str>,
    keeper_auth: bool,
    loser_auth: bool,
    keeper_is_djen: bool,
    loser_is_djen: bool,
    field: &str,
) -> Option<String> {
    let kv = keeper_value.filter(|s| nonempty(s));
    let lv = loser_value.filter(|s| nonempty(s));
    if keeper_auth {
        if let Some(v) = kv {
            return Some(v.to_string());
        }
    }
    if loser_auth {
        if let Some(v) = lv {
            return Some(v.to_string());
        }
    }
    if !is_djen_client_raw(keeper_is_djen, field) {
        if let Some(v) = kv {
            return Some(v.to_string());
        }
    }
    if !is_djen_client_raw(loser_is_djen, field) {
        if let Some(v) = lv {
            return Some(v.to_string());
        }
    }
    None
}

fn is_djen_client_raw(is_djen: bool, field: &str) -> bool {
    is_djen && field == "client"
}

fn merge_treatment_notes(keeper_note: Option<&str>, loser_note: Option<&str>) -> Option<String> {
    let mut notes: Vec<String> = Vec::new();
    let keeper_text = keeper_note.unwrap_or("").trim();
    if !keeper_text.is_empty() {
        notes.push(keeper_text.to_string());
    }
    let loser_text = loser_note.unwrap_or("").trim();
    if !loser_text.is_empty() {
        let existing: std::collections::HashSet<String> = notes
            .iter()
            .flat_map(|note| note.split('\n'))
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();
        let incoming: Vec<String> = loser_text
            .split('\n')
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();
        if incoming.iter().any(|line| !existing.contains(line)) {
            notes.push(loser_text.to_string());
        }
    }
    if notes.is_empty() {
        None
    } else {
        Some(notes.join("\n"))
    }
}

/// Computa o plano de fusão keeper+perdedor sem mutar as entradas.
///
/// Erros: escopos diferentes (`scope-conflict`) ou tratamentos divergentes
/// `treated` × `discarded` resultam em [`CoreError::MergeConflict`].
pub fn merge_pair(keeper: &Publicacao, loser: &Publicacao, merged_at: &str) -> Result<MergePlan> {
    let keeper_partition = scope_partition(
        keeper.scope.as_deref(),
        keeper.private_owner_user_id.as_deref(),
        keeper.owner_user_id.as_deref(),
    );
    let loser_partition = scope_partition(
        loser.scope.as_deref(),
        loser.private_owner_user_id.as_deref(),
        loser.owner_user_id.as_deref(),
    );
    if keeper_partition != loser_partition {
        return Err(CoreError::MergeConflict(
            "Escopo incompatível para fusão de publicações (particular do escritório não funde com particular de outro dono).".into(),
        ));
    }
    if treatment_conflict(keeper, loser) {
        return Err(CoreError::MergeConflict(
            "Tratamento divergente (tratada × descartada) impede a fusão automática.".into(),
        ));
    }
    let k_id = compute_identity(keeper);
    let l_id = compute_identity(loser);
    let keeper_is_djen = k_id.source == "djen";
    let loser_is_djen = l_id.source == "djen";
    let keeper_is_eproc = k_id.source == "eproc";
    let loser_is_eproc = l_id.source == "eproc";
    let mut merged = keeper.clone();
    merged.merged_into = None;
    merged.merged_at = None;
    merged.merge_reason = None;
    merged.extra.remove("mergedInto");
    merged.extra.remove("mergedAt");
    merged.extra.remove("mergeReason");

    // Conteúdo: DJEN vence quando presente; sem DJEN, keeper prevalece e
    // campos vazios são preenchidos pelo perdedor.
    if let Some(v) = pick_content(keeper, loser, keeper_is_djen, loser_is_djen, |p| &p.text) {
        merged.text = v.to_string();
    }
    if let Some(v) = pick_content(keeper, loser, keeper_is_djen, loser_is_djen, |p| &p.title) {
        merged.title = v.to_string();
    }
    if let Some(v) = pick_content(keeper, loser, keeper_is_djen, loser_is_djen, |p| {
        &p.published_at
    }) {
        merged.published_at = v.to_string();
    }
    if !nonempty(&merged.description) && nonempty(&loser.description) {
        merged.description = loser.description.clone();
    }
    for key in ["rawHtml", "date"] {
        let k_val = keeper.extra.get(key).filter(|v| has_json_value(v));
        let l_val = loser.extra.get(key).filter(|v| has_json_value(v));
        let chosen = if keeper_is_djen && k_val.is_some() {
            k_val
        } else if loser_is_djen && l_val.is_some() {
            l_val
        } else if k_val.is_some() {
            k_val
        } else {
            l_val
        };
        if let Some(v) = chosen {
            merged.extra.insert(key.to_string(), v.clone());
        }
    }

    // Texto integral (`fullText`/`fullTextSource`): longer-wins aditivo, sem
    // sobrescrever `text` da publicação DJEN.
    let k_full = extra_nonempty_str(keeper, "fullText");
    let l_full = extra_nonempty_str(loser, "fullText");
    match (k_full, l_full) {
        (None, None) => {
            if !keeper.extra.contains_key("fullText") {
                merged.extra.remove("fullText");
                merged.extra.remove("fullTextSource");
            }
        }
        (Some(k), None) => {
            merged
                .extra
                .insert("fullText".into(), Value::String(k.to_string()));
            merged.extra.insert(
                "fullTextSource".into(),
                keeper
                    .extra
                    .get("fullTextSource")
                    .cloned()
                    .unwrap_or(Value::Null),
            );
        }
        (None, Some(l)) => {
            merged
                .extra
                .insert("fullText".into(), Value::String(l.to_string()));
            merged.extra.insert(
                "fullTextSource".into(),
                loser
                    .extra
                    .get("fullTextSource")
                    .cloned()
                    .unwrap_or(Value::Null),
            );
        }
        (Some(k), Some(l)) => {
            let keeper_wins = k.chars().count() >= l.chars().count();
            let best = if keeper_wins { keeper } else { loser };
            let text = if keeper_wins { k } else { l };
            merged
                .extra
                .insert("fullText".into(), Value::String(text.to_string()));
            merged.extra.insert(
                "fullTextSource".into(),
                best.extra
                    .get("fullTextSource")
                    .cloned()
                    .unwrap_or(Value::Null),
            );
        }
    }

    // Cliente/contato/processo: eproc/curadoria vencem; recipient DJEN nunca
    // vira cliente; vazio nunca apaga valor existente.
    let keeper_auth = is_authoritative_contact_source(keeper, &k_id);
    let loser_auth = is_authoritative_contact_source(loser, &l_id);
    if let Some(v) = choose_contact_value(
        Some(keeper.client.as_str()),
        Some(loser.client.as_str()),
        keeper_auth,
        loser_auth,
        keeper_is_djen,
        loser_is_djen,
        "client",
    ) {
        merged.client = v;
    }
    if let Some(v) = choose_contact_value(
        extra_str(keeper, "clientName"),
        extra_str(loser, "clientName"),
        keeper_auth,
        loser_auth,
        keeper_is_djen,
        loser_is_djen,
        "clientName",
    ) {
        merged.extra.insert("clientName".into(), Value::String(v));
    } else if merged
        .extra
        .get("clientName")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().is_empty())
    {
        merged.extra.remove("clientName");
    }
    if let Some(v) = choose_contact_value(
        keeper.contact_id.as_deref(),
        loser.contact_id.as_deref(),
        keeper_auth,
        loser_auth,
        keeper_is_djen,
        loser_is_djen,
        "contactId",
    ) {
        merged.contact_id = Some(v);
    } else if merged
        .contact_id
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        merged.contact_id = None;
    }
    if let Some(v) = choose_contact_value(
        keeper.process_id.as_deref(),
        loser.process_id.as_deref(),
        keeper_auth,
        loser_auth,
        keeper_is_djen,
        loser_is_djen,
        "processId",
    ) {
        merged.process_id = Some(v);
    } else if merged
        .process_id
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        merged.process_id = None;
    }
    if !nonempty(&merged.process) && nonempty(&loser.process) {
        merged.process = loser.process.clone();
    }

    // Fonte: eproc vence prazo declarado, origem e status; evidência é
    // concatenação cronológica deduplicada.
    let chosen_declared = {
        let k_val = keeper
            .source_reported_deadline_at
            .as_ref()
            .filter(|s| nonempty(s));
        let l_val = loser
            .source_reported_deadline_at
            .as_ref()
            .filter(|s| nonempty(s));
        if keeper_is_eproc && k_val.is_some() {
            k_val.cloned()
        } else if loser_is_eproc && l_val.is_some() {
            l_val.cloned()
        } else {
            k_val.or(l_val).cloned()
        }
    };
    if let Some(date) = &chosen_declared {
        merged.source_reported_deadline_at = Some(date.clone());
        let chosen_source = {
            let k_val = keeper
                .source_reported_deadline_source
                .as_ref()
                .filter(|s| nonempty(s));
            let l_val = loser
                .source_reported_deadline_source
                .as_ref()
                .filter(|s| nonempty(s));
            if keeper_is_eproc && k_val.is_some() {
                k_val.cloned()
            } else if loser_is_eproc && l_val.is_some() {
                l_val.cloned()
            } else {
                k_val.or(l_val).cloned()
            }
        };
        merged.source_reported_deadline_source = chosen_source;
        let is_declared = |source: Option<&str>| -> bool {
            source
                .map(|s| s.trim().to_ascii_lowercase())
                .is_some_and(|s| {
                    crate::deadline::SOURCE_DECLARED_DEADLINE_SOURCES
                        .iter()
                        .any(|declared| *declared == s)
                })
        };
        let keeper_manual =
            is_present_opt(&keeper.deadline) && !is_declared(keeper.deadline_source.as_deref());
        let loser_manual =
            is_present_opt(&loser.deadline) && !is_declared(loser.deadline_source.as_deref());
        if keeper_manual {
            merged.deadline = keeper.deadline.clone();
            merged.deadline_source = keeper.deadline_source.clone();
            if let Some(conference) = keeper.extra.get("conferenceDeadlineAt") {
                merged
                    .extra
                    .insert("conferenceDeadlineAt".into(), conference.clone());
            }
        } else if loser_manual {
            merged.deadline = loser.deadline.clone();
            merged.deadline_source = loser.deadline_source.clone();
            if let Some(conference) = loser.extra.get("conferenceDeadlineAt") {
                merged
                    .extra
                    .insert("conferenceDeadlineAt".into(), conference.clone());
            }
        } else {
            let carriers = [keeper, loser].into_iter().filter(|record| {
                record.deadline_source.as_deref().is_some_and(|s| {
                    crate::deadline::AUTO_APPLIED_DEADLINE_SOURCES
                        .iter()
                        .any(|source| source.eq_ignore_ascii_case(s))
                }) && is_present_opt(&record.deadline)
            });
            let carrier = carriers.into_iter().find(|record| {
                record.source_reported_deadline_at.as_deref() == chosen_declared.as_deref()
            });
            if let Some(record) = carrier {
                merged.deadline = record.deadline.clone();
                merged.deadline_source = record.deadline_source.clone();
                if let Some(conference) = record.extra.get("conferenceDeadlineAt") {
                    merged
                        .extra
                        .insert("conferenceDeadlineAt".into(), conference.clone());
                }
            }
        }
    }

    // Referência de ciência declarada pela fonte: preservada com a mesma
    // preferência, nunca convertida em `deadline`.
    let notice = {
        let k_val = keeper.notice_deadline_at.as_ref().filter(|s| nonempty(s));
        let l_val = loser.notice_deadline_at.as_ref().filter(|s| nonempty(s));
        if keeper_is_eproc && k_val.is_some() {
            k_val.cloned()
        } else if loser_is_eproc && l_val.is_some() {
            l_val.cloned()
        } else {
            k_val.or(l_val).cloned()
        }
    };
    if let Some(value) = notice {
        merged.notice_deadline_at = Some(value);
    }

    let keeper_active = extra_str(keeper, "sourceStatus")
        .map(|s| s.eq_ignore_ascii_case("active"))
        .unwrap_or(false);
    let loser_active = extra_str(loser, "sourceStatus")
        .map(|s| s.eq_ignore_ascii_case("active"))
        .unwrap_or(false);
    if keeper_active || loser_active {
        merged
            .extra
            .insert("sourceStatus".into(), Value::String("active".into()));
        let active_record = if keeper_active { keeper } else { loser };
        if let Some(changed_at) = active_record.extra.get("sourceStatusChangedAt") {
            if has_json_value(changed_at) {
                merged
                    .extra
                    .insert("sourceStatusChangedAt".into(), changed_at.clone());
            }
        }
    } else {
        let fallback = [keeper, loser]
            .into_iter()
            .find(|record| has_extra_value(record, "sourceStatus"));
        if let Some(record) = fallback {
            if let Some(value) = record.extra.get("sourceStatus") {
                merged.extra.insert("sourceStatus".into(), value.clone());
            }
        }
    }
    if let Some(provenance) = pick_json_by_source(
        keeper,
        loser,
        keeper_is_eproc,
        loser_is_eproc,
        "sourceProvenance",
    ) {
        merged.extra.insert("sourceProvenance".into(), provenance);
    }

    // Evidência de fonte: união deduplicada em ordem cronológica estável.
    let mut evidence_entries: Vec<(i64, usize, Value)> = Vec::new();
    let mut order = 0usize;
    for record in [keeper, loser] {
        if let Some(list) = record.extra.get("sourceEvidence").and_then(Value::as_array) {
            for entry in list {
                if entry.is_null() {
                    continue;
                }
                let timestamp = [
                    entry.get("collectedAt"),
                    entry.get("at"),
                    entry.get("sourceReportedAt"),
                ]
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .find_map(parse_iso_timestamp_ms)
                .unwrap_or(0);
                evidence_entries.push((timestamp, order, entry.clone()));
                order += 1;
            }
        }
    }
    evidence_entries.sort_by_key(|(timestamp, order, _)| (*timestamp, *order));
    let mut seen_evidence: std::collections::HashSet<String> = std::collections::HashSet::new();
    let evidence: Vec<Value> = evidence_entries
        .into_iter()
        .filter_map(|(_, _, entry)| {
            let key = serde_json::to_string(&entry).unwrap_or_default();
            seen_evidence.insert(key).then_some(entry)
        })
        .collect();
    if !evidence.is_empty() {
        merged
            .extra
            .insert("sourceEvidence".into(), Value::Array(evidence));
    }

    // União deduplicada de vínculos e notas.
    let keeper_tasks = linked_task_ids_of(keeper);
    let loser_tasks = linked_task_ids_of(loser);
    let task_ids = union_strings(&keeper_tasks, &loser_tasks);
    if !task_ids.is_empty() || !keeper.linked_task_ids.is_empty() {
        merged.linked_task_ids = task_ids;
    }
    merged.linked_work_actions =
        union_values(&keeper.linked_work_actions, &loser.linked_work_actions);
    merged.work_notes = union_values(&keeper.work_notes, &loser.work_notes);
    if extra_str(&merged, "taskId").is_none() {
        if let Some(task_id) = extra_str(loser, "taskId") {
            merged
                .extra
                .insert("taskId".into(), Value::String(task_id.to_string()));
        }
    }

    // Aliases absorvidos (deduplicados e sem repetir a identidade externa).
    let absorbed_raw: Vec<String> = [
        loser.source_aliases.clone(),
        vec![loser.external_id.clone(), loser.id.clone()],
    ]
    .concat()
    .into_iter()
    .map(|value| value.trim().to_string())
    .filter(|value| !value.is_empty() && value != &merged.external_id.trim().to_string())
    .collect();
    let absorbed = union_strings(&[], &absorbed_raw);
    merged.source_aliases = union_strings(&keeper.source_aliases, &absorbed);

    // Tratamento: evento mais recente vence (conflito já recusado acima).
    let k_event = treatment_timestamp_ms(keeper);
    let l_event = treatment_timestamp_ms(loser);
    let loser_wins = if l_event > 0 && (k_event == 0 || l_event > k_event) {
        true
    } else if k_event == 0 && l_event == 0 {
        keeper.treatment_status == TreatmentStatus::Untreated
            && loser.treatment_status != TreatmentStatus::Untreated
    } else {
        false
    };
    let winner = if loser_wins { loser } else { keeper };
    merged.treatment_status = winner.treatment_status;
    merged.treated_at = winner.treated_at.clone();
    merged.treated_by = winner.treated_by.clone();
    merged.discarded_at = winner.discarded_at.clone();
    merged.discarded_by = winner.discarded_by.clone();
    merged.treatment_started_at = winner.treatment_started_at.clone();
    merged.treatment_started_by = winner.treatment_started_by.clone();
    merged.treatment_source = winner.treatment_source.clone();
    merged.treatment_task_id = winner.treatment_task_id.clone();
    let k_note = keeper
        .treatment_note
        .as_deref()
        .filter(|s| nonempty(s))
        .or_else(|| extra_str(keeper, "treatmentNote"));
    let l_note = loser
        .treatment_note
        .as_deref()
        .filter(|s| nonempty(s))
        .or_else(|| extra_str(loser, "treatmentNote"));
    merged.treatment_note = merge_treatment_notes(k_note, l_note);
    merged.extra.remove("treatmentNote");

    // Campos protegidos: prazo humano do keeper prevalece; o do perdedor só
    // é herdado quando o keeper não tem valor e não é prazo aplicado pela
    // fonte; `fatalDeadline` nunca é inferido; `unread` é a união booleana.
    if !is_present_opt(&merged.deadline) && is_present_opt(&loser.deadline) {
        let loser_source_declared = loser
            .deadline_source
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .is_some_and(|s| {
                crate::deadline::SOURCE_DECLARED_DEADLINE_SOURCES
                    .iter()
                    .any(|declared| *declared == s)
            });
        if !loser_source_declared {
            merged.deadline = loser.deadline.clone();
            merged.deadline_source = loser.deadline_source.clone();
            if let Some(conference) = loser.extra.get("conferenceDeadlineAt") {
                merged
                    .extra
                    .insert("conferenceDeadlineAt".into(), conference.clone());
            }
        }
    }
    if !is_present_opt(&merged.fatal_deadline) && is_present_opt(&loser.fatal_deadline) {
        merged.fatal_deadline = loser.fatal_deadline.clone();
    }
    merged.unread = keeper.unread || loser.unread;

    let keeper_key = keeper.record_key();
    let loser_key = loser.record_key();
    let preserved_merged_at = loser
        .merged_at
        .as_deref()
        .filter(|value| parse_iso_timestamp_ms(value).is_some())
        .unwrap_or(merged_at)
        .to_string();
    let alias = MergeAlias {
        loser_key: loser_key.clone(),
        merged_into: keeper_key.clone(),
        merged_at: preserved_merged_at,
        reason: DUPLICATE_REASON.to_string(),
        source_aliases: absorbed,
    };
    let task_link_rewrites = loser_tasks
        .iter()
        .map(|task_id| TaskLinkRewrite {
            task_id: task_id.clone(),
            from: loser_key.clone(),
            to: keeper_key.clone(),
        })
        .collect();
    Ok(MergePlan {
        merged,
        alias,
        task_link_rewrites,
    })
}

struct DedupeOutcome {
    records: Vec<Publicacao>,
    merges: Vec<MergeRecord>,
    conflicts: Vec<MergeConflictInfo>,
    rewrites: Vec<StateTaskRewrite>,
}

struct StateTaskRewrite {
    from_keys: Vec<String>,
    keeper_key: String,
    task_ids: Vec<String>,
}

fn source_label(record: &Publicacao) -> String {
    let key = record.source_key().to_lowercase();
    if key.starts_with("djen:") || key.starts_with("intimation:djen:") {
        "djen".to_string()
    } else if key.starts_with("eproc:") || key.starts_with("intimation:eproc:") {
        "eproc".to_string()
    } else if key.starts_with("domicilio:") || key.starts_with("intimation:domicilio:") {
        "domicilio".to_string()
    } else if key.starts_with("pje:") || key.starts_with("intimation:pje:") {
        "pje".to_string()
    } else {
        let source = record.source.trim();
        if source.is_empty() {
            "desconhecida".to_string()
        } else {
            source.chars().take(40).collect::<String>()
        }
    }
}

fn reference_keys(record: &Publicacao) -> Vec<String> {
    let mut keys = Vec::new();
    for value in [&record.id, &record.external_id] {
        let trimmed = value.trim();
        if !trimmed.is_empty() && !keys.iter().any(|k| k == trimmed) {
            keys.push(trimmed.to_string());
        }
    }
    keys
}

fn dedupe_internal(records: &[Publicacao], merged_at: &str) -> DedupeOutcome {
    let mut out: Vec<Publicacao> = records.to_vec();
    let mut merges = Vec::new();
    let mut conflicts = Vec::new();
    let mut rewrites = Vec::new();
    let groups = group_auto_merge(records);
    for group in groups {
        let members = &group.member_indices;
        if members.len() < 2 {
            continue;
        }
        let mut keeper_idx: Option<usize> = None;
        for &idx in members {
            let Some(record) = out.get(idx) else {
                continue;
            };
            if !is_usable_keeper(record) {
                continue;
            }
            match keeper_idx {
                None => keeper_idx = Some(idx),
                Some(current) => {
                    if out
                        .get(current)
                        .zip(out.get(idx))
                        .is_some_and(|(first, second)| second_beats_first(first, second))
                    {
                        keeper_idx = Some(idx);
                    }
                }
            }
        }
        let Some(current_keeper) = keeper_idx else {
            continue;
        };
        for &other in members {
            if other == current_keeper {
                continue;
            }
            let (Some(keeper_rec), Some(loser_rec)) = (out.get(current_keeper), out.get(other))
            else {
                continue;
            };
            if !is_usable_keeper(loser_rec) || !is_usable_keeper(keeper_rec) {
                continue;
            }
            let keeper_clone = keeper_rec.clone();
            let loser_clone = loser_rec.clone();
            match merge_pair(&keeper_clone, &loser_clone, merged_at) {
                Ok(plan) => {
                    let keeper_key = plan.alias.merged_into.clone();
                    let loser_keys = reference_keys(&loser_clone);
                    let merged_record = plan.merged.clone();
                    if let Some(slot) = out.get_mut(current_keeper) {
                        *slot = merged_record;
                    }
                    if let Some(slot) = out.get_mut(other) {
                        slot.merged_into = Some(plan.alias.merged_into.clone());
                        slot.merged_at = Some(plan.alias.merged_at.clone());
                        slot.merge_reason = Some(plan.alias.reason.clone());
                        slot.source_aliases = plan.alias.source_aliases.clone();
                    }
                    merges.push(MergeRecord {
                        keeper_id: keeper_key.clone(),
                        loser_id: plan.alias.loser_key.clone(),
                        reason: plan.alias.reason.clone(),
                        sources: vec![source_label(&keeper_clone), source_label(&loser_clone)],
                    });
                    let task_ids: Vec<String> = plan
                        .task_link_rewrites
                        .iter()
                        .map(|rewrite| rewrite.task_id.clone())
                        .collect();
                    rewrites.push(StateTaskRewrite {
                        from_keys: loser_keys,
                        keeper_key,
                        task_ids,
                    });
                }
                Err(CoreError::MergeConflict(message)) => {
                    let reason = if message.contains("Escopo") {
                        "scope-conflict"
                    } else {
                        "treatment-conflict"
                    };
                    conflicts.push(MergeConflictInfo {
                        keeper_id: keeper_clone.record_key(),
                        loser_id: loser_clone.record_key(),
                        reason: reason.to_string(),
                    });
                }
                Err(_) => {}
            }
        }
    }
    DedupeOutcome {
        records: out,
        merges,
        conflicts,
        rewrites,
    }
}

/// Deduplica uma lista de publicações fundindo cada grupo auto-fundível.
///
/// Determinístico: escolhe o keeper pelo mesmo critério do Senda e mantém o
/// perdedor na lista como alias (`mergedInto`/`mergedAt`/`mergeReason`),
/// nunca removido fisicamente. Grupos em conflito de tratamento/escopo são
/// mantidos sem fusão.
pub fn dedupe_publications(records: &[Publicacao], merged_at: &str) -> Vec<Publicacao> {
    dedupe_internal(records, merged_at).records
}

/// Aplica a deduplicação ao estado oficial: funde duplicatas, converte
/// perdedores em aliases, reaponta tarefas (`intimationId`,
/// `sourceIntimationId`, `publicationId` e `intimationKey` quando extra) para
/// o keeper, atualiza `linkedTaskIds`/`taskId` do keeper e registra audit
/// sem PII. Idempotente e não remove registros.
pub fn dedupe_state(state: &mut AppState, merged_at: &str) -> MergeReport {
    let original = state.intimations.clone();
    if original.len() < 2 {
        return MergeReport::default();
    }
    let outcome = dedupe_internal(&original, merged_at);
    let mut changed = !outcome.merges.is_empty();
    let mut rewritten_task_ids: Vec<String> = Vec::new();

    let mut intimations = outcome.records;
    if !outcome.merges.is_empty() {
        let mut tasks = state.tasks.clone();
        for rewrite in &outcome.rewrites {
            let mut matched_task_ids: Vec<String> = Vec::new();
            for task in &mut tasks {
                let mut matched = false;
                let fields: [&mut Option<String>; 3] = [
                    &mut task.intimation_id,
                    &mut task.source_intimation_id,
                    &mut task.publication_id,
                ];
                for field in fields {
                    let Some(current) = field.as_deref().map(str::trim) else {
                        continue;
                    };
                    if !current.is_empty() && rewrite.from_keys.iter().any(|k| k == current) {
                        *field = Some(rewrite.keeper_key.clone());
                        matched = true;
                    }
                }
                if let Some(current) = task
                    .extra
                    .get("intimationKey")
                    .and_then(Value::as_str)
                    .map(str::trim)
                {
                    if !current.is_empty() && rewrite.from_keys.iter().any(|k| k == current) {
                        task.extra.insert(
                            "intimationKey".into(),
                            Value::String(rewrite.keeper_key.clone()),
                        );
                        matched = true;
                    }
                }
                if matched && !task.id.trim().is_empty() {
                    let task_id = task.id.trim().to_string();
                    if !matched_task_ids.iter().any(|id| id == &task_id) {
                        matched_task_ids.push(task_id.clone());
                    }
                    if !rewritten_task_ids.iter().any(|id| id == &task_id) {
                        rewritten_task_ids.push(task_id);
                    }
                }
            }
            for task_id in &rewrite.task_ids {
                if let Some(task) = tasks.iter_mut().find(|t| t.id.trim() == task_id.trim()) {
                    let already_matches = rewrite
                        .from_keys
                        .iter()
                        .any(|key| task.intimation_id.as_deref() == Some(key.as_str()));
                    if already_matches || task.intimation_id.is_none() {
                        task.intimation_id = Some(rewrite.keeper_key.clone());
                        if !matched_task_ids.iter().any(|id| id == task_id) {
                            matched_task_ids.push(task_id.clone());
                        }
                        if !rewritten_task_ids.iter().any(|id| id == task_id) {
                            rewritten_task_ids.push(task_id.clone());
                        }
                    }
                }
            }
            if !matched_task_ids.is_empty() {
                if let Some(keeper) = intimations
                    .iter_mut()
                    .find(|record| record.record_key() == rewrite.keeper_key)
                {
                    for task_id in &matched_task_ids {
                        if !keeper.linked_task_ids.iter().any(|id| id == task_id) {
                            keeper.linked_task_ids.push(task_id.clone());
                        }
                    }
                    if extra_str(keeper, "taskId").is_none() {
                        if let Some(first) = matched_task_ids.first() {
                            keeper
                                .extra
                                .insert("taskId".into(), Value::String(first.clone()));
                        }
                    }
                }
            }
        }
        state.intimations = intimations;
        if !rewritten_task_ids.is_empty() {
            state.tasks = tasks;
            changed = true;
        }
    }
    {
        let mut audit_entries: Vec<Value> = Vec::new();
        for (index, merge) in outcome.merges.iter().enumerate() {
            let mut entry = Map::new();
            entry.insert(
                "id".into(),
                Value::String(format!(
                    "aud-merge-{}",
                    sha256_hex(&[
                        merged_at,
                        merge.keeper_id.as_str(),
                        merge.loser_id.as_str(),
                        &index.to_string()
                    ])
                    .chars()
                    .take(16)
                    .collect::<String>()
                )),
            );
            entry.insert("at".into(), Value::String(merged_at.to_string()));
            entry.insert(
                "action".into(),
                Value::String("Publicações duplicadas fundidas".into()),
            );
            entry.insert(
                "detail".into(),
                Value::String(
                    format!(
                        "Registro {} absorveu {} (fontes {}; motivo {}).",
                        merge.keeper_id,
                        merge.loser_id,
                        merge.sources.join("+"),
                        merge.reason
                    )
                    .chars()
                    .take(500)
                    .collect::<String>(),
                ),
            );
            entry.insert("actor".into(), Value::String("Sistema".into()));
            audit_entries.push(Value::Object(entry));
        }
        for conflict in &outcome.conflicts {
            let mut entry = Map::new();
            entry.insert(
                "id".into(),
                Value::String(format!(
                    "aud-merge-conflict-{}",
                    sha256_hex(&[conflict.keeper_id.as_str(), conflict.loser_id.as_str()])
                        .chars()
                        .take(24)
                        .collect::<String>()
                )),
            );
            entry.insert("at".into(), Value::String(merged_at.to_string()));
            entry.insert(
                "action".into(),
                Value::String("Publicações duplicadas com conflito de tratamento".into()),
            );
            entry.insert(
                "detail".into(),
                Value::String(
                    format!(
                        "Revisão manual necessária: {} × {} (motivo {}).",
                        conflict.keeper_id, conflict.loser_id, conflict.reason
                    )
                    .chars()
                    .take(500)
                    .collect::<String>(),
                ),
            );
            entry.insert("actor".into(), Value::String("Sistema".into()));
            let duplicate = state
                .audit
                .iter()
                .any(|existing| existing.get("id") == entry.get("id"));
            if !duplicate {
                audit_entries.push(Value::Object(entry));
            }
        }
        if !audit_entries.is_empty() {
            audit_entries.extend(state.audit.clone());
            audit_entries.truncate(1000);
            state.audit = audit_entries;
            changed = true;
        }
    }
    MergeReport {
        changed,
        merges: outcome.merges,
        conflicts: outcome.conflicts,
        rewritten_task_ids,
    }
}

/// Resolve um identificador de publicação (id interno, `externalId` ou
/// alias) seguindo cadeias de fusão. Ciclos (A→B→C→A) devolvem `None` e
/// nunca retornam o próprio alias.
pub fn resolve_publication_alias<'a>(
    records: &'a [Publicacao],
    identifier: &str,
) -> Option<&'a Publicacao> {
    let mut target = identifier.trim().to_string();
    if target.is_empty() {
        return None;
    }
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    loop {
        if !visited.insert(target.clone()) {
            return None;
        }
        let record = records
            .iter()
            .find(|item| reference_keys(item).iter().any(|key| key == &target))?;
        let next = record
            .merged_into
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match next {
            None => return Some(record),
            Some(keeper) => target = keeper.to_string(),
        }
    }
}

/// Seleciona publicações novas para anúncio/digest: exclui aliases,
/// particulares, suprimidas, segredo de justiça e chaves já conhecidas ou
/// absorvidas na rodada.
pub fn select_new_publication_events<'a>(
    records: &'a [Publicacao],
    previous_keys: &[String],
    absorbed_keys: &[String],
) -> Vec<&'a Publicacao> {
    records
        .iter()
        .filter(|record| {
            if record.is_alias()
                || record.capture_suppressed
                || is_private_scope(
                    record.scope.as_deref(),
                    record.private_owner_user_id.as_deref(),
                    record.owner_user_id.as_deref(),
                )
                || publication_is_secret(record)
            {
                return false;
            }
            let key = record.record_key();
            if key.is_empty() {
                return false;
            }
            !previous_keys.iter().any(|item| item == &key)
                && !absorbed_keys.iter().any(|item| item == &key)
        })
        .collect()
}

/// Chaves (id/externalId) dos perdedores absorvidos numa rodada de fusão.
pub fn absorbed_intimation_keys(merges: &[MergeRecord]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for merge in merges {
        let key = merge.loser_id.trim();
        if !key.is_empty() && !out.iter().any(|item| item == key) {
            out.push(key.to_string());
        }
    }
    out
}

/// Soma `days` a uma data ISO `AAAA-MM-DD` (para candidaturas ±1 dia).
pub fn add_days_iso(date: &str, days: i64) -> Option<String> {
    crate::calendar::add_days(date, days)
}
