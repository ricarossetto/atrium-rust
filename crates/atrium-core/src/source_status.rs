//! Situação das fontes de coleta no estado oficial.
//!
//! Portado de `lib/office/source-status.mjs` do Senda:
//! - o registro mais recente vence pela data `lastCheck` (uma aba aberta há
//!   horas não pode devolver uma verificação antiga ao salvar);
//! - fontes retiradas do produto (`RETIRED_SOURCE_IDS`) nunca voltam ao
//!   estado, nem pela coleta nem pelo navegador;
//! - a mescla é pura e preserva os campos que a coleta não enviou.

use crate::calendar::parse_iso_timestamp_ms;
use crate::entities::Fonte;
use serde_json::{Map, Value};

/// Fontes que saíram do produto e não podem voltar ao estado.
pub const RETIRED_SOURCE_IDS: [&str; 1] = ["tjrs-sidecar-monitor"];

/// Resultado da mescla de verificações de fontes.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceChecksMerge {
    /// Lista mesclada (sem as fontes retiradas).
    pub sources: Vec<Fonte>,
    /// Verdadeiro quando houve inclusão, atualização ou remoção.
    pub changed: bool,
}

fn checked_at(source: &Fonte) -> i64 {
    source
        .last_check
        .as_deref()
        .and_then(parse_iso_timestamp_ms)
        .unwrap_or(0)
}

fn fonte_to_map(source: &Fonte) -> Map<String, Value> {
    match serde_json::to_value(source) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn map_to_fonte(map: Map<String, Value>) -> Fonte {
    serde_json::from_value(Value::Object(map)).unwrap_or_default()
}

/// Remove as fontes retiradas do produto, preservando a ordem relativa.
pub fn without_retired_sources(sources: &[Fonte]) -> Vec<Fonte> {
    sources
        .iter()
        .filter(|source| !RETIRED_SOURCE_IDS.contains(&source.id.as_str()))
        .cloned()
        .collect()
}

/// Mescla verificações recebidas da coleta no estado atual.
///
/// Fonte nova entra; fonte existente só é atualizada quando a verificação
/// recebida é mais recente (`lastCheck` maior). Campos que a coleta não
/// enviou permanecem do registro atual.
pub fn merge_source_checks(current: &[Fonte], incoming: &[Fonte]) -> SourceChecksMerge {
    let mut merged: Vec<Fonte> = current.to_vec();
    let mut changed = false;
    for source in incoming {
        if source.id.is_empty() {
            continue;
        }
        match merged.iter().position(|item| item.id == source.id) {
            None => {
                merged.push(source.clone());
                changed = true;
            }
            Some(index) => {
                if checked_at(source) > checked_at(&merged[index]) {
                    let mut base = fonte_to_map(&merged[index]);
                    for (key, value) in fonte_to_map(source) {
                        base.insert(key, value);
                    }
                    merged[index] = map_to_fonte(base);
                    changed = true;
                }
            }
        }
    }
    let kept = without_retired_sources(&merged);
    let removed = kept.len() != merged.len();
    SourceChecksMerge {
        sources: kept,
        changed: changed || removed,
    }
}

/// Ao salvar pelo navegador: mantém a lista enviada, mas nunca recua uma
/// verificação já mais recente no estado.
pub fn keep_newest_source_checks(current: Option<&[Fonte]>, incoming: &[Fonte]) -> Vec<Fonte> {
    let Some(current) = current else {
        return without_retired_sources(incoming);
    };
    let kept: Vec<Fonte> = incoming
        .iter()
        .map(|source| {
            let stored = current.iter().find(|item| item.id == source.id);
            match stored {
                Some(stored) if checked_at(stored) > checked_at(source) => {
                    let mut next = source.clone();
                    next.status = stored.status.clone();
                    next.detail = stored.detail.clone();
                    next.last_check = stored.last_check.clone();
                    next
                }
                _ => source.clone(),
            }
        })
        .collect();
    without_retired_sources(&kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fonte(id: &str, name: &str, status: &str, detail: &str, last_check: &str) -> Fonte {
        Fonte {
            id: id.into(),
            name: name.into(),
            status: status.into(),
            detail: detail.into(),
            last_check: Some(last_check.into()),
            ..Default::default()
        }
    }

    #[test]
    fn verificacao_nova_atualiza_e_preserva_campos_nao_enviados() {
        let antiga = fonte(
            "djen-cnj",
            "DJEN",
            "attention",
            "antes",
            "2026-10-30T10:00:00Z",
        );
        let nova = Fonte {
            id: "djen-cnj".into(),
            status: "ok".into(),
            detail: "agora".into(),
            last_check: Some("2026-11-02T10:00:00Z".into()),
            ..Default::default()
        };
        let out = merge_source_checks(&[antiga], &[nova]);
        assert!(out.changed);
        assert_eq!(out.sources[0].status, "ok");
        assert_eq!(out.sources[0].name, "DJEN");
    }

    #[test]
    fn verificacao_antiga_nao_recua() {
        let nova = fonte("djen-cnj", "DJEN", "ok", "agora", "2026-11-02T10:00:00Z");
        let antiga = fonte(
            "djen-cnj",
            "DJEN",
            "attention",
            "antes",
            "2026-10-30T10:00:00Z",
        );
        let out = merge_source_checks(&[nova], &[antiga]);
        assert!(!out.changed);
        assert_eq!(out.sources[0].status, "ok");
    }

    #[test]
    fn fonte_nova_entra_e_retirada_sai() {
        let nova = fonte("djen-cnj", "DJEN", "ok", "agora", "2026-11-02T10:00:00Z");
        let out = merge_source_checks(&[], &[nova]);
        assert!(out.changed);
        assert_eq!(out.sources.len(), 1);

        let retirada = fonte(
            "tjrs-sidecar-monitor",
            "TJRS",
            "ok",
            "",
            "2026-11-02T10:00:00Z",
        );
        let out = merge_source_checks(&[], &[retirada]);
        assert!(out.changed);
        assert!(out.sources.is_empty());
    }

    #[test]
    fn navegador_nao_recua_verificacao_e_preserva_edicao() {
        let nova = fonte("djen-cnj", "DJEN", "ok", "agora", "2026-11-02T10:00:00Z");
        let antiga = fonte(
            "djen-cnj",
            "Nome editado",
            "attention",
            "antes",
            "2026-10-30T10:00:00Z",
        );
        let current = [nova];
        let saved = keep_newest_source_checks(Some(&current), &[antiga]);
        assert_eq!(saved[0].last_check.as_deref(), Some("2026-11-02T10:00:00Z"));
        assert_eq!(saved[0].name, "Nome editado");
        assert!(keep_newest_source_checks(Some(&current), &[]).is_empty());
    }

    #[test]
    fn id_so_com_espaco_e_processado_como_no_senda() {
        let source = fonte("   ", "Fonte", "ok", "", "2026-11-02T10:00:00Z");
        let out = merge_source_checks(&[], &[source]);
        assert!(out.changed);
        assert_eq!(out.sources.len(), 1);
        assert_eq!(out.sources[0].id, "   ");
    }
}
