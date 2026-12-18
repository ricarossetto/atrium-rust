//! Overlays documentais LC 142: ajuste de vínculo e livro de contribuições.
//! Porta `lib/calc/lc142-overlays.mjs` com validação em `serde_json::Value`.

use crate::calendar::{days_in_month_ym, is_valid_competence_lc142};
use crate::decimal::to_cents;
use crate::lc142::Lc142Error;
use crate::lc142_snapshot::parse_hipotese_decimal;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const REGIMES_VINCULO: [&str; 4] = ["A confirmar", "RGPS", "RPPS", "CTC a revisar"];
const MOEDAS: [&str; 6] = ["unconfirmed", "BRL", "CRUZEIRO", "CRUZADO", "URV", "OTHER"];
const ACOES_HISTORICO: [&str; 9] = [
    "edit", "add", "confirm", "exclude", "restore", "merge", "undo", "currency", "apply",
];

fn rfc3339_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$",
        )
        .expect("regex RFC3339")
    })
}

fn is_rfc3339(value: Option<&Value>) -> bool {
    let Some(Value::String(value)) = value else {
        return false;
    };
    let Some(cap) = rfc3339_re().captures(value) else {
        return false;
    };
    let month = cap
        .get(2)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(0);
    let day = cap
        .get(3)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(0);
    let hour = cap
        .get(4)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(99);
    let minute = cap
        .get(5)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(99);
    let second = cap
        .get(6)
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(99);
    (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60
}

fn char_count(value: Option<&Value>) -> usize {
    match value {
        Some(Value::String(s)) => s.chars().count(),
        _ => 0,
    }
}

fn str_field(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

fn seq_key(value: Option<&Value>) -> String {
    match value {
        Some(Value::Number(n)) => format!("n:{n}"),
        Some(Value::String(s)) => format!("s:{s}"),
        Some(Value::Bool(b)) => format!("b:{b}"),
        _ => "null".to_string(),
    }
}

/// Converte valor de contribuição em centavos exatos (sem ponto flutuante).
pub fn valor_em_centavos(value: &Value) -> Result<i64, Lc142Error> {
    let Value::String(text) = value else {
        return Err(Lc142Error::new(
            "Valor de contribuição deve usar centavos exatos.",
        ));
    };
    let Some((whole, fraction)) = text.split_once('.') else {
        return Err(Lc142Error::new(
            "Valor de contribuição deve usar centavos exatos.",
        ));
    };
    if fraction.contains('.') {
        return Err(Lc142Error::new(
            "Valor de contribuição deve usar centavos exatos.",
        ));
    }
    let whole_ok = !whole.is_empty()
        && whole.len() <= 17
        && !(whole.len() > 1 && whole.starts_with('0'))
        && whole.bytes().all(|b| b.is_ascii_digit());
    let fraction_ok = fraction.len() == 2 && fraction.bytes().all(|b| b.is_ascii_digit());
    if !whole_ok || !fraction_ok {
        return Err(Lc142Error::new("Valor de contribuição não oficial."));
    }
    let whole_num: i64 = whole
        .parse()
        .map_err(|_| Lc142Error::new("Valor de contribuição excede o limite de centavos."))?;
    let frac_num: i64 = fraction
        .parse()
        .map_err(|_| Lc142Error::new("Valor de contribuição não oficial."))?;
    let centavos = whole_num
        .checked_mul(100)
        .and_then(|v| v.checked_add(frac_num))
        .ok_or_else(|| Lc142Error::new("Valor de contribuição excede o limite de centavos."))?;
    if centavos > 9_007_199_254_740_991 {
        return Err(Lc142Error::new(
            "Valor de contribuição excede o limite de centavos.",
        ));
    }
    Ok(centavos)
}

fn chave_valida(key: &Value) -> bool {
    let Value::String(key) = key else {
        return false;
    };
    if key.is_empty() || key.chars().count() > 100 {
        return false;
    }
    key.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '\\' | '_' | '-'))
}

fn competence_valida(value: Option<&Value>) -> bool {
    let Some(Value::String(value)) = value else {
        return false;
    };
    if !is_valid_competence_lc142(value) {
        return false;
    }
    if value.starts_with("0000") {
        return false;
    }
    true
}

fn eh_data_iso_valida(value: Option<&Value>) -> bool {
    let Some(Value::String(value)) = value else {
        return false;
    };
    if value.len() != 10 || !value.bytes().all(|b| b <= 127) {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
        || !bytes[8..10].iter().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let year: i32 = value[0..4].parse().unwrap_or(0);
    let month: u32 = value[5..7].parse().unwrap_or(0);
    let day: u32 = value[8..10].parse().unwrap_or(0);
    if !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    day <= days_in_month_ym(year, month)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotVinculo {
    employer: String,
    start_date: String,
    end_date: String,
    regime: String,
    indicators: String,
    confirmed: bool,
    excluded: bool,
}

fn validar_snapshot_vinculo(snapshot: &Value) -> Result<SnapshotVinculo, Lc142Error> {
    if !snapshot.is_object() {
        return Err(Lc142Error::new("Campos do ajuste de vínculo inválidos."));
    }
    let employer = str_field(snapshot, "employer");
    let indicators = str_field(snapshot, "indicators");
    let regime = snapshot.get("regime").and_then(Value::as_str).unwrap_or("");
    if char_count(snapshot.get("employer")) > 1000 || char_count(snapshot.get("indicators")) > 1000
    {
        return Err(Lc142Error::new("Campos do ajuste de vínculo inválidos."));
    }
    if !REGIMES_VINCULO.contains(&regime) {
        return Err(Lc142Error::new("Campos do ajuste de vínculo inválidos."));
    }
    let mut dates = Vec::new();
    for campo in ["start_date", "end_date"] {
        let date = snapshot.get(campo);
        let Some(Value::String(date_str)) = date else {
            return Err(Lc142Error::new("Data declarada do vínculo inválida."));
        };
        if !date_str.is_empty() && !eh_data_iso_valida(date) {
            return Err(Lc142Error::new("Data declarada do vínculo inválida."));
        }
        dates.push(date_str.clone());
    }
    if !dates[0].is_empty() && !dates[1].is_empty() && dates[0] > dates[1] {
        return Err(Lc142Error::new("Fim do vínculo anterior ao início."));
    }
    Ok(SnapshotVinculo {
        employer,
        start_date: dates[0].clone(),
        end_date: dates[1].clone(),
        regime: regime.to_string(),
        indicators,
        confirmed: snapshot
            .get("confirmed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        excluded: snapshot
            .get("source_review")
            .and_then(|r| r.get("excluded"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || snapshot
                .get("excluded")
                .and_then(Value::as_bool)
                .unwrap_or(false),
    })
}

fn snapshot_do_vinculo_manual(link: &Value) -> SnapshotVinculo {
    let regime = link
        .get("regime")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let excluded = link
        .get("source_review")
        .and_then(|r| r.get("excluded"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    SnapshotVinculo {
        employer: str_field(link, "employer"),
        start_date: str_field(link, "start_date"),
        end_date: str_field(link, "end_date"),
        regime,
        indicators: str_field(link, "indicators"),
        confirmed: link
            .get("confirmed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        excluded,
    }
}

fn mesmo_snapshot_vinculo(a: &SnapshotVinculo, b: &SnapshotVinculo) -> bool {
    a.employer == b.employer
        && a.start_date == b.start_date
        && a.end_date == b.end_date
        && a.regime == b.regime
        && a.indicators == b.indicators
        && a.confirmed == b.confirmed
        && a.excluded == b.excluded
}

/// Valida a cadeia documentada de ajustes de vínculo.
pub fn validate_source_links(calculation: &Value) -> Result<(), Lc142Error> {
    let manual_links = calculation
        .get("manual_links")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut sequences = BTreeSet::new();
    let cnis = calculation.get("cnis").filter(|value| !value.is_null());
    let mut sources: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(cnis) = cnis {
        if let Some(links) = cnis.get("links").and_then(Value::as_array) {
            for link in links {
                sources.insert(seq_key(link.get("sequence")), link.clone());
            }
        }
    }
    let mut operacoes = 0usize;
    for link in &manual_links {
        let Some(review) = link.get("source_review").filter(|v| !v.is_null()) else {
            continue;
        };
        let seq = seq_key(review.get("sequence"));
        let history = review
            .get("history")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let has_history = review.get("history").map(Value::is_array).unwrap_or(false);
        if !sequences.insert(seq.clone()) || !has_history || history.len() > 200 {
            return Err(Lc142Error::new(
                "Ajuste de vínculo duplicado ou histórico excedido.",
            ));
        }
        let Some(cnis) = cnis else {
            return Err(Lc142Error::new("Ajuste de vínculo sem CNIS original."));
        };
        let sha_origem = cnis
            .get("metadata")
            .and_then(|m| m.get("source_sha256"))
            .cloned()
            .unwrap_or(Value::Null);
        let review_sha = review.get("source_sha256").cloned().unwrap_or(Value::Null);
        if sha_origem != review_sha {
            return Err(Lc142Error::new(
                "Ajuste de vínculo aponta a outro documento.",
            ));
        }
        let Some(origem) = sources.get(&seq) else {
            return Err(Lc142Error::new("Vínculo de origem não encontrado."));
        };
        operacoes += history.len();
        if operacoes > 50000 {
            return Err(Lc142Error::new("Histórico de vínculos excede limite."));
        }
        let mut indicadores: Vec<String> = origem
            .get("indicators")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let prpps = origem
            .get("prpps")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if prpps && !indicadores.contains(&"PRPPS".to_string()) {
            indicadores.push("PRPPS".to_string());
        }
        let mut estado = SnapshotVinculo {
            employer: str_field(origem, "raw_employer"),
            start_date: str_field(origem, "start_date"),
            end_date: str_field(origem, "end_date"),
            regime: if prpps { "RPPS" } else { "A confirmar" }.to_string(),
            indicators: indicadores.join(", "),
            confirmed: false,
            excluded: false,
        };
        for change in &history {
            let reason = str_field(change, "reason");
            let at = change.get("at");
            let at_len = char_count(at);
            if reason.trim().is_empty()
                || reason.chars().count() > 1000
                || at_len > 64
                || !is_rfc3339(at)
            {
                return Err(Lc142Error::new(
                    "Ajuste de vínculo exige motivo e data de revisão válidos.",
                ));
            }
            let before = change
                .get("before")
                .ok_or_else(|| Lc142Error::new("Campos do ajuste de vínculo inválidos."))?;
            let before_snapshot = validar_snapshot_vinculo(before)?;
            if !mesmo_snapshot_vinculo(&estado, &before_snapshot) {
                return Err(Lc142Error::new(
                    "Histórico de vínculo não corresponde ao estado anterior.",
                ));
            }
            let after = change
                .get("after")
                .ok_or_else(|| Lc142Error::new("Campos do ajuste de vínculo inválidos."))?;
            estado = validar_snapshot_vinculo(after)?;
        }
        if !mesmo_snapshot_vinculo(&estado, &snapshot_do_vinculo_manual(link)) {
            return Err(Lc142Error::new(
                "Vínculo alterado sem operação documentada.",
            ));
        }
        let confirmed = link
            .get("confirmed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let excluded = review
            .get("excluded")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if (confirmed || excluded) && history.is_empty() {
            return Err(Lc142Error::new(
                "Conferência ou exclusão de vínculo exige justificativa.",
            ));
        }
    }
    Ok(())
}

fn validar_registro_contribuicao(
    record: &Value,
    source_ids: &BTreeSet<String>,
    link_ids: &BTreeSet<String>,
) -> Result<(), Lc142Error> {
    if !record.is_object() || !chave_valida(record.get("key").unwrap_or(&Value::Null)) {
        return Err(Lc142Error::new("Chave de contribuição inválida."));
    }
    if !competence_valida(record.get("competence")) {
        return Err(Lc142Error::new("Competência de contribuição inválida."));
    }
    let amount = record.get("amount").unwrap_or(&Value::Null);
    valor_em_centavos(amount)?;
    let currency = record.get("currency").and_then(Value::as_str).unwrap_or("");
    if !MOEDAS.contains(&currency) {
        return Err(Lc142Error::new("Moeda de contribuição inválida."));
    }
    let confirmed = record
        .get("confirmed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let excluded = record
        .get("excluded")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let evidence_ok = match record.get("evidence") {
        Some(Value::String(s)) => !s.trim().is_empty(),
        _ => false,
    };
    if char_count(record.get("indicators")) > 1000
        || char_count(record.get("evidence")) > 1000
        || ((confirmed || excluded) && !evidence_ok)
    {
        return Err(Lc142Error::new(
            "Confirmação/exclusão exige justificativa dentro do limite.",
        ));
    }
    if let Some(link_seq) = record.get("link_sequence") {
        if !link_seq.is_null() && !link_ids.contains(&seq_key(Some(link_seq))) {
            return Err(Lc142Error::new(
                "Vínculo de contribuição não encontrado na origem.",
            ));
        }
    }
    let indices = record
        .get("source_indices")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if indices.len() > 10000 {
        return Err(Lc142Error::new("Origens de contribuição excedem o limite."));
    }
    let mut vistos = BTreeSet::new();
    for index in indices {
        let key = seq_key(Some(&index));
        if !vistos.insert(key.clone()) || !source_ids.contains(&key) {
            return Err(Lc142Error::new(
                "Origem de contribuição ausente ou duplicada.",
            ));
        }
    }
    Ok(())
}

fn records_iguais(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.get("key") == b.get("key")
                && a.get("competence") == b.get("competence")
                && a.get("amount") == b.get("amount")
                && a.get("currency") == b.get("currency")
                && a.get("link_sequence").cloned().unwrap_or(Value::Null)
                    == b.get("link_sequence").cloned().unwrap_or(Value::Null)
                && a.get("indicators") == b.get("indicators")
                && a.get("confirmed") == b.get("confirmed")
                && a.get("excluded") == b.get("excluded")
                && a.get("evidence") == b.get("evidence")
                && a.get("source_indices") == b.get("source_indices")
        }
        _ => false,
    }
}

/// Projeta as contribuições ativas do livro revisado.
pub fn project_contribution_review(review: &Value) -> Result<Vec<Value>, Lc142Error> {
    let records = review
        .get("records")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut meses = BTreeSet::new();
    let mut projetados = Vec::new();
    for record in &records {
        if record.get("excluded").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let amount = record.get("amount").unwrap_or(&Value::Null);
        valor_em_centavos(amount)?;
        let confirmed = record.get("confirmed").and_then(Value::as_bool) == Some(true);
        let evidence_ok = record
            .get("evidence")
            .and_then(Value::as_str)
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let currency = record.get("currency").and_then(Value::as_str).unwrap_or("");
        let competence = record
            .get("competence")
            .and_then(Value::as_str)
            .unwrap_or("");
        let indicators_ok = record
            .get("indicators")
            .and_then(Value::as_str)
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if !confirmed
            || !evidence_ok
            || currency != "BRL"
            || competence < "1994-07"
            || !indicators_ok
        {
            return Err(Lc142Error::new(
                "Contribuições ativas exigem BRL, revisão, justificativa e indicadores resolvidos.",
            ));
        }
        if !meses.insert(competence.to_string()) {
            return Err(Lc142Error::new(
                "Concomitância exige consolidação documental por competência.",
            ));
        }
        projetados.push(serde_json::json!({
            "competence": competence,
            "amount": amount,
            "indicators": record.get("indicators").cloned().unwrap_or(Value::String(String::new())),
            "confirmed": true
        }));
    }
    if projetados.is_empty() {
        return Err(Lc142Error::new("Livro não possui contribuições ativas."));
    }
    Ok(projetados)
}

fn validar_projecao(review: &Value, salaries: Option<&Value>) -> Result<(), Lc142Error> {
    let esperado = project_contribution_review(review)?;
    let informado = salaries
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let divergente = informado.len() != esperado.len()
        || informado.iter().zip(esperado.iter()).any(|(atual, alvo)| {
            atual.get("competence") != alvo.get("competence")
                || atual.get("amount") != alvo.get("amount")
                || atual.get("indicators") != alvo.get("indicators")
                || atual.get("confirmed") != alvo.get("confirmed")
        });
    if divergente {
        return Err(Lc142Error::new(
            "Salários aplicados divergem do livro de contribuições; reaplique a revisão.",
        ));
    }
    Ok(())
}

/// Valida o livro de contribuições e reconstrói a cadeia de revisão.
pub fn validate_contribution_review(review: &Value, calculation: &Value) -> Result<(), Lc142Error> {
    if !review.is_object() {
        return Err(Lc142Error::new(
            "Versão ou quantidade de registros do livro de contribuições inválida.",
        ));
    }
    let records = review
        .get("records")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let history = review
        .get("history")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if review.get("version").and_then(Value::as_i64) != Some(1)
        || records.len() > 10000
        || history.len() > 200
    {
        return Err(Lc142Error::new(
            "Versão ou quantidade de registros do livro de contribuições inválida.",
        ));
    }
    let cnis = calculation.get("cnis").filter(|v| !v.is_null());
    let sha_origem = cnis
        .and_then(|c| c.get("metadata"))
        .and_then(|m| m.get("source_sha256"))
        .cloned()
        .unwrap_or(Value::Null);
    let review_sha = review.get("source_sha256").cloned().unwrap_or(Value::Null);
    if review_sha != sha_origem {
        return Err(Lc142Error::new(
            "Livro de contribuições não corresponde ao documento de origem.",
        ));
    }
    let salary_entries: Vec<Value> = cnis
        .and_then(|c| c.get("salary_entries"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let links: Vec<Value> = cnis
        .and_then(|c| c.get("links"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut source_ids = BTreeSet::new();
    for entry in &salary_entries {
        if let Some(index) = entry.get("source").and_then(|s| s.get("index")) {
            source_ids.insert(seq_key(Some(index)));
        }
    }
    let mut link_ids = BTreeSet::new();
    for link in &links {
        if let Some(seq) = link.get("sequence") {
            link_ids.insert(seq_key(Some(seq)));
        }
    }
    if !salary_entries.is_empty() && source_ids.len() != salary_entries.len() {
        return Err(Lc142Error::new("Origem contém índices duplicados."));
    }
    let mut chaves = BTreeSet::new();
    let mut origens = BTreeSet::new();
    for record in &records {
        validar_registro_contribuicao(record, &source_ids, &link_ids)?;
        let key = record.get("key").and_then(Value::as_str).unwrap_or("");
        if !chaves.insert(key.to_string()) {
            return Err(Lc142Error::new("Contribuição com chave duplicada."));
        }
        let indices = record
            .get("source_indices")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for index in indices {
            let k = seq_key(Some(&index));
            if !origens.insert(k) {
                return Err(Lc142Error::new(
                    "Origem contabilizada em mais de uma contribuição.",
                ));
            }
        }
    }
    if !salary_entries.is_empty() {
        let todas_presentes = salary_entries.iter().all(|entry| {
            entry
                .get("source")
                .and_then(|s| s.get("index"))
                .map(|i| origens.contains(&seq_key(Some(i))))
                .unwrap_or(false)
        });
        if salary_entries.len() != origens.len() || !todas_presentes {
            return Err(Lc142Error::new(
                "Livro omite lançamentos da origem; exclua da hipótese sem apagar a fonte.",
            ));
        }
    }
    let mut linhas_auditoria = 0usize;
    for (index, change) in history.iter().enumerate() {
        let reason = str_field(change, "reason");
        let action = change.get("action").and_then(Value::as_str).unwrap_or("");
        let seq_ok = change.get("sequence").and_then(Value::as_i64) == Some((index + 1) as i64);
        let at = change.get("at");
        if !seq_ok
            || !ACOES_HISTORICO.contains(&action)
            || reason.trim().is_empty()
            || reason.chars().count() > 1000
            || char_count(at) > 64
            || !is_rfc3339(at)
        {
            return Err(Lc142Error::new(
                "Operação de revisão inválida ou sem justificativa.",
            ));
        }
        let antes = change
            .get("before")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let depois = change
            .get("after")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        linhas_auditoria += antes.len() + depois.len();
        if linhas_auditoria > 50000 {
            return Err(Lc142Error::new("Histórico de contribuições excede limite."));
        }
        for lado in [&antes, &depois] {
            let mut vistas = BTreeSet::new();
            for record in lado {
                validar_registro_contribuicao(record, &source_ids, &link_ids)?;
                let key = record.get("key").and_then(Value::as_str).unwrap_or("");
                if !vistas.insert(key.to_string()) {
                    return Err(Lc142Error::new("Histórico contém chave duplicada."));
                }
            }
        }
    }
    let mut estado: BTreeMap<String, Value> = BTreeMap::new();
    for record in &records {
        let key = record.get("key").and_then(Value::as_str).unwrap_or("");
        estado.insert(key.to_string(), record.clone());
    }
    for change in history.iter().rev() {
        let antes = change
            .get("before")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let depois = change
            .get("after")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut afetadas = BTreeSet::new();
        for record in antes.iter().chain(depois.iter()) {
            if let Some(key) = record.get("key").and_then(Value::as_str) {
                afetadas.insert(key.to_string());
            }
        }
        for key in &afetadas {
            let esperado = depois
                .iter()
                .find(|r| r.get("key").and_then(Value::as_str) == Some(key.as_str()));
            let atual = estado.get(key);
            if !records_iguais(atual, esperado) {
                return Err(Lc142Error::new(
                    "Histórico não corresponde ao estado das contribuições.",
                ));
            }
        }
        for key in &afetadas {
            estado.remove(key);
        }
        for record in &antes {
            if let Some(key) = record.get("key").and_then(Value::as_str) {
                estado.insert(key.to_string(), record.clone());
            }
        }
    }
    for entry in &salary_entries {
        let index_value = entry
            .get("source")
            .and_then(|s| s.get("index"))
            .cloned()
            .unwrap_or(Value::Null);
        let key = format!(
            "source:{}",
            match &index_value {
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            }
        );
        let Some(record) = estado.get(&key) else {
            return Err(Lc142Error::new(
                "Preparação inicial omite origem de contribuição.",
            ));
        };
        let indices = record
            .get("source_indices")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let amount_value = record.get("amount").cloned().unwrap_or(Value::Null);
        let amount_centavos = valor_em_centavos(&amount_value).unwrap_or(-1);
        let entry_amount = entry
            .get("amount_centavos")
            .and_then(Value::as_i64)
            .unwrap_or(-2);
        let link_seq_rec = record.get("link_sequence").cloned().unwrap_or(Value::Null);
        let link_seq_entry = entry.get("link_sequence").cloned().unwrap_or(Value::Null);
        let evidence_ok = record
            .get("evidence")
            .and_then(Value::as_str)
            .map(|s| s.is_empty())
            .unwrap_or(true);
        let ok = indices.len() == 1
            && seq_key(indices.first()) == seq_key(Some(&index_value))
            && record.get("competence").and_then(Value::as_str)
                == entry.get("competence").and_then(Value::as_str)
            && amount_centavos == entry_amount
            && link_seq_rec == link_seq_entry
            && record.get("currency").and_then(Value::as_str) == Some("unconfirmed")
            && record.get("confirmed").and_then(Value::as_bool) == Some(false)
            && record.get("excluded").and_then(Value::as_bool) == Some(false)
            && evidence_ok;
        if !ok {
            return Err(Lc142Error::new(
                "Estado inicial alterou origem sem operação documentada.",
            ));
        }
    }
    for record in estado.values() {
        let indices = record
            .get("source_indices")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if indices.is_empty() {
            let evidence_ok = record
                .get("evidence")
                .and_then(Value::as_str)
                .map(|s| s.is_empty())
                .unwrap_or(true);
            if record.get("currency").and_then(Value::as_str) != Some("unconfirmed")
                || record.get("confirmed").and_then(Value::as_bool) != Some(false)
                || record.get("excluded").and_then(Value::as_bool) != Some(false)
                || !evidence_ok
            {
                return Err(Lc142Error::new(
                    "Preparação manual inicial exige revisão separada.",
                ));
            }
        } else if indices.len() != 1 {
            return Err(Lc142Error::new(
                "Origem consolidada exige operação rastreável.",
            ));
        } else {
            let key_expected = format!(
                "source:{}",
                match &indices[0] {
                    Value::Number(n) => n.to_string(),
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                }
            );
            if record.get("key").and_then(Value::as_str) != Some(key_expected.as_str()) {
                return Err(Lc142Error::new(
                    "Origem consolidada exige operação rastreável.",
                ));
            }
        }
    }
    for entry in &salary_entries {
        let index_value = entry
            .get("source")
            .and_then(|s| s.get("index"))
            .cloned()
            .unwrap_or(Value::Null);
        let key = format!(
            "source:{}",
            match &index_value {
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            }
        );
        let inicial = estado
            .get(&key)
            .ok_or_else(|| Lc142Error::new("Origem inicial ausente."))?;
        let mut indicadores: Vec<String> = entry
            .get("indicators")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let entry_link_seq = entry.get("link_sequence").cloned().unwrap_or(Value::Null);
        let vinculo = links
            .iter()
            .find(|l| l.get("sequence").cloned().unwrap_or(Value::Null) == entry_link_seq);
        let prpps = vinculo
            .and_then(|v| v.get("prpps"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if prpps && !indicadores.contains(&"PRPPS".to_string()) {
            indicadores.push("PRPPS".to_string());
        }
        if entry
            .get("excluded_from_validated_domain")
            .and_then(Value::as_bool)
            == Some(true)
            && !prpps
            && !indicadores.contains(&"origem_excluida_a_revisar".to_string())
        {
            indicadores.push("origem_excluida_a_revisar".to_string());
        }
        let mut unicos = Vec::new();
        let mut vistos = BTreeSet::new();
        for item in indicadores {
            if vistos.insert(item.clone()) {
                unicos.push(item);
            }
        }
        let esperado = unicos.join(", ");
        let atual = inicial
            .get("indicators")
            .and_then(Value::as_str)
            .unwrap_or("");
        if atual != esperado {
            return Err(Lc142Error::new(
                "Indicadores originais foram alterados sem operação de revisão.",
            ));
        }
    }
    if review.get("applied").and_then(Value::as_bool) == Some(true) {
        validar_projecao(review, calculation.get("manual_salaries"))?;
    }
    Ok(())
}

#[allow(dead_code)]
fn _keep(a: Option<&Value>, b: Option<&Value>) -> Result<(), Lc142Error> {
    if let Some(Value::String(text)) = a {
        let _ = parse_hipotese_decimal(b);
        let _ = to_cents(
            &crate::decimal::Decimal::zero(),
            crate::decimal::RoundingMode::HalfUp,
        );
        let _ = text.len();
    }
    Ok(())
}
