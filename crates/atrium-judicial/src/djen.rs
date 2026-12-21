//! DJEN (Diário de Justiça Eletrônico Nacional) — parser e regras puras de captura.
//!
//! Porta os contratos de `collector/adapters/djen.mjs`,
//! `lib/judicial/djen-window.mjs` e `lib/judicial/djen-capture-errors.mjs` do
//! Senda:
//! - leitura e normalização da resposta JSON de comunicações (texto/HTML,
//!   datas, órgão, processo, destinatários e advogados citados, links seguros);
//! - janela por workspace (60 dias na primeira captura, 2 dias nas seguintes,
//!   sem marca d'água global) e rotação de termos por orçamento;
//! - fila durável de falhas por termo/OAB (pura, sem persistência aqui);
//! - fluxo concreto [`fetch_djen_page`] sobre [`HttpClient`] com endpoint
//!   oficial HTTPS, allowlist, retry/backoff limitado e `Retry-After`.
//!
//! O parser é somente leitura e apenas interpreta payloads; a persistência e a
//! fusão com o estado oficial pertencem ao `atrium-core`/servidor.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cnj::format_cnj;
use crate::dates::{derive_publication_date, DateOnly, PublicationDerivation};
use crate::error::{json_field, json_text, sanitize_error_message, JudicialError};
use crate::http::{
    encode_query_pairs, parse_retry_after_ms, parse_url, HttpClient, HttpRequest,
    TransportErrorCode,
};
use crate::identities::SessionIdentity;
use crate::text::{
    collapse_whitespace, decode_html_entities, digits_only, html_to_text, strip_accents_char,
    truncate_chars,
};

/// Endpoint oficial do DJEN (CNJ).
pub const DJEN_DEFAULT_ENDPOINT: &str = "https://comunicaapi.pje.jus.br/api/v1/comunicacao";
/// Host oficial aceito para o DJEN.
pub const DJEN_OFFICIAL_HOST: &str = "comunicaapi.pje.jus.br";
/// Janela da primeira captura por workspace.
pub const DJEN_INITIAL_LOOKBACK_DAYS: u32 = 60;
/// Janela das capturas seguintes.
pub const DJEN_ROUTINE_LOOKBACK_DAYS: u32 = 2;
/// Orçamento padrão de termos por execução agendada.
pub const DJEN_TERM_BUDGET_PER_RUN: usize = 25;
/// Teto oficial de itens por página da API.
pub const DJEN_PAGE_SIZE_MAX: u32 = 100;
/// Orçamento padrão de itens por termo/execução.
pub const DJEN_MAX_ITEMS_PER_TERM: usize = 2000;
/// Teto de páginas por termo.
pub const DJEN_MAX_PAGES: usize = 200;
/// Limite do texto em texto simples.
pub const DJEN_TEXT_MAX_CHARS: usize = 20_000;
/// Limite do HTML bruto preservado.
pub const DJEN_RAW_HTML_MAX_CHARS: usize = 200_000;
/// Limite de advogados preservados por comunicação.
pub const DJEN_MAX_LAWYERS: usize = 12;

const USER_AGENT: &str = "ATRIUM/1.0 (+monitoramento-judicial-readonly)";

static HTML_TAG_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)<[a-z][^>]*>").ok());

fn texto_normalizado(valor: &str) -> String {
    collapse_whitespace(valor, usize::MAX / 2)
}

/// Identidade textual do DJEN: colapsa espaços, remove acentos e baixa a caixa
/// sem descartar pontuação (como `normalizeIdentity` do adaptador).
pub fn normalize_djen_identity(valor: &str) -> String {
    let mut acumulado = String::new();
    for c in valor.chars() {
        let base = strip_accents_char(c);
        for minusculo in base.to_lowercase() {
            acumulado.push(minusculo);
        }
    }
    texto_normalizado(&acumulado)
}

fn texto_nao_nulo(objeto: &Value, chaves: &[&str]) -> String {
    for chave in chaves {
        if let Some(valor) = objeto.get(*chave) {
            let texto = json_text(valor);
            if !texto.is_empty() {
                return texto;
            }
        }
    }
    String::new()
}

fn valor_u64(valor: Option<&Value>) -> Option<u64> {
    match valor {
        Some(Value::Number(n)) => n.as_u64().or_else(|| {
            if n.as_i64().map(|v| v >= 0).unwrap_or(false) {
                n.as_i64().map(|v| v as u64)
            } else {
                None
            }
        }),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

// ---------------------------------------------------------------------
// Parser de comunicações
// ---------------------------------------------------------------------

/// Advogado citado na comunicação (somente o que o DJEN declara).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DjenLawyer {
    pub name: String,
    pub oab: String,
    pub uf: String,
}

/// Destinatário estruturado da comunicação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DjenRecipient {
    pub name: String,
    pub pole: String,
}

/// Comunicação do DJEN normalizada para leitura/ingestão supervisionada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenCommunication {
    pub id: String,
    pub external_id: String,
    pub process: String,
    pub process_digits: String,
    pub court: String,
    pub communication_type: String,
    pub document_type: String,
    pub class_name: String,
    pub title: String,
    pub text: String,
    /// HTML original limitado da fonte. **Nunca inserir em DOM ativo sem
    /// sandbox/sanitização**; a interface deve usar o texto simples como leitura
    /// oficial ou iframe sandboxed/download sanitizado conforme a spec.
    pub raw_html: Option<String>,
    pub has_html: bool,
    pub description: String,
    pub available_at: String,
    pub published_at: String,
    pub publication_derivation: PublicationDerivation,
    pub recipients: Vec<DjenRecipient>,
    pub recipient_names: String,
    pub publication_lawyers: Vec<DjenLawyer>,
    pub lawyers: String,
    pub canceled_reason: String,
    pub is_canceled: bool,
    pub certificate_url: Option<String>,
    pub official_link: Option<String>,
}

/// Página de resposta do DJEN interpretada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenPage {
    pub announced_count: usize,
    pub items: Vec<DjenCommunication>,
    pub skipped_invalid: usize,
}

/// Extrai os 20 dígitos do processo aceitando as variações de chave do DJEN.
pub fn djen_process_digits(item: &Value) -> String {
    let bruto = texto_nao_nulo(
        item,
        &[
            "numeroprocessocommascara",
            "numeroProcesso",
            "numero_processo",
        ],
    );
    digits_only(&bruto)
}

/// Item válido para ingestão: `id` presente e processo com 20 dígitos.
pub fn valid_djen_item(item: &Value) -> bool {
    let id_ok = item
        .get("id")
        .map(|valor| match valor {
            Value::Null => false,
            Value::String(s) => !s.trim().is_empty(),
            _ => true,
        })
        .unwrap_or(false);
    id_ok && djen_process_digits(item).len() == 20
}

fn normalize_pole_djen(valor: &str) -> String {
    let polo = texto_normalizado(valor).to_ascii_uppercase();
    match polo.as_str() {
        "A" | "AT" | "ATIVO" => "active".to_string(),
        "P" | "PA" | "PASSIVO" => "passive".to_string(),
        outro => outro.to_string(),
    }
}

/// Advogados citados (`destinatarioadvogados`), normalizados e deduplicados.
pub fn extract_djen_lawyers(item: &Value) -> Vec<DjenLawyer> {
    let Some(links) = item.get("destinatarioadvogados").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut advogados = Vec::new();
    let mut vistos: HashSet<String> = HashSet::new();
    for link in links {
        let advogado = link
            .get("advogado")
            .filter(|valor| valor.is_object())
            .unwrap_or(link);
        let nome = truncate_chars(
            &texto_normalizado(&texto_nao_nulo(advogado, &["nome"])),
            160,
        );
        let oab: String = digits_only(&texto_nao_nulo(
            advogado,
            &["numero_oab", "numeroOab", "oab"],
        ))
        .chars()
        .take(12)
        .collect();
        let uf_bruta = texto_normalizado(&texto_nao_nulo(advogado, &["uf_oab", "ufOab", "uf"]))
            .to_ascii_uppercase();
        let uf: String = uf_bruta
            .chars()
            .filter(|c| c.is_ascii_alphabetic())
            .take(2)
            .collect();
        if nome.is_empty() && oab.is_empty() {
            continue;
        }
        let chave = if oab.is_empty() {
            format!("name:{}", normalize_djen_identity(&nome))
        } else {
            format!("oab:{uf}:{oab}")
        };
        if !vistos.insert(chave) {
            continue;
        }
        advogados.push(DjenLawyer {
            name: nome,
            oab,
            uf,
        });
        if advogados.len() >= DJEN_MAX_LAWYERS {
            break;
        }
    }
    advogados
}

/// Rótulo legível de advogados: `Nome (OAB/UF 000000) · ...`.
pub fn format_djen_lawyers(advogados: &[DjenLawyer]) -> String {
    let texto = advogados
        .iter()
        .map(|advogado| {
            let nome = advogado.name.trim();
            let uf = advogado.uf.trim().to_ascii_uppercase();
            let oab: String = digits_only(&advogado.oab);
            if oab.is_empty() {
                return nome.to_string();
            }
            let uf_rotulo = if uf.is_empty() { "UF" } else { &uf };
            if nome.is_empty() {
                format!("(OAB/{uf_rotulo} {oab})")
            } else {
                format!("{nome} (OAB/{uf_rotulo} {oab})")
            }
        })
        .filter(|item| !item.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    truncate_chars(&texto, 400)
}

/// Une advogados de forma deduplicada, preservando os existentes primeiro.
pub fn merge_djen_lawyers(current: &[DjenLawyer], incoming: &[DjenLawyer]) -> Vec<DjenLawyer> {
    let mut unidos = Vec::new();
    let mut vistos = HashSet::new();
    for advogado in current.iter().chain(incoming.iter()) {
        let nome = truncate_chars(advogado.name.trim(), 160);
        let oab: String = digits_only(&advogado.oab).chars().take(12).collect();
        let uf = texto_normalizado(&advogado.uf).to_ascii_uppercase();
        let uf: String = uf.chars().take(2).collect();
        if nome.is_empty() && oab.is_empty() {
            continue;
        }
        let chave = if oab.is_empty() {
            format!("name:{}", normalize_djen_identity(&nome))
        } else {
            format!("oab:{uf}:{oab}")
        };
        if !vistos.insert(chave) {
            continue;
        }
        unidos.push(DjenLawyer {
            name: nome,
            oab,
            uf,
        });
        if unidos.len() >= DJEN_MAX_LAWYERS {
            break;
        }
    }
    unidos
}

fn safe_certificate_url(hash: &Value) -> Option<String> {
    let valor = json_text(hash);
    let valido = (10..=200).contains(&valor.len())
        && valor
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if valido {
        Some(format!("{DJEN_DEFAULT_ENDPOINT}/{valor}/certidao"))
    } else {
        None
    }
}

fn safe_official_link(valor: &str) -> Option<String> {
    let url = parse_url(valor)?;
    if !url.is_https_jus_br() || url.username.is_some() || url.password.is_some() {
        return None;
    }
    Some(url.to_url_string())
}

fn has_html_tag(bruto: &str) -> bool {
    HTML_TAG_RE
        .as_ref()
        .map(|re| re.is_match(bruto))
        .unwrap_or(false)
}

/// Interpreta uma comunicação individual do DJEN. Falha com erro tipado quando
/// o item não tem `id` ou processo com 20 dígitos.
pub fn parse_djen_item(item: &Value) -> Result<DjenCommunication, JudicialError> {
    if !valid_djen_item(item) {
        return Err(JudicialError::parse(
            "DJEN",
            "Item sem identificação estável ou sem processo com 20 dígitos.",
        ));
    }
    let id = json_text(item.get("id").unwrap_or(&Value::Null));
    let external_id = format!("djen:{id}");
    let process_digits = djen_process_digits(item);
    let process = format_cnj(&process_digits);

    let canceled_reason = texto_normalizado(&texto_nao_nulo(
        item,
        &["motivo_cancelamento", "motivoCancelamento"],
    ));
    let texto_bruto = texto_nao_nulo(item, &["texto"]);
    let raw_html_completo: String = texto_bruto.chars().take(DJEN_RAW_HTML_MAX_CHARS).collect();
    let has_html = has_html_tag(&raw_html_completo);
    let text = truncate_chars(
        &decode_html_entities(&html_to_text(&texto_bruto)),
        DJEN_TEXT_MAX_CHARS,
    );

    let recipient_records: Vec<DjenRecipient> = item
        .get("destinatarios")
        .and_then(Value::as_array)
        .map(|lista| {
            lista
                .iter()
                .filter_map(|destinatario| {
                    let nome = texto_normalizado(&texto_nao_nulo(destinatario, &["nome"]));
                    if nome.is_empty() {
                        return None;
                    }
                    let polo = normalize_pole_djen(&texto_nao_nulo(destinatario, &["polo"]));
                    Some(DjenRecipient {
                        name: nome,
                        pole: polo,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let recipient_names = recipient_records
        .iter()
        .map(|destinatario| destinatario.name.as_str())
        .collect::<Vec<_>>()
        .join(" · ");

    let available_raw = texto_nao_nulo(item, &["data_disponibilizacao", "dataDisponibilizacao"]);
    let available_candidate: String = available_raw.trim().chars().take(10).collect();
    let available_at = DateOnly::parse_iso(&available_candidate)
        .map(|data| data.to_iso_string())
        .unwrap_or_default();
    let derivacao = derive_publication_date(&available_at);
    let published_at = derivacao
        .published_at
        .map(|data| data.to_iso_string())
        .unwrap_or_else(|| available_at.clone());

    let communication_type = {
        let bruto = texto_normalizado(&texto_nao_nulo(item, &["tipoComunicacao"]));
        if bruto.is_empty() {
            "Publicação judicial".to_string()
        } else {
            bruto
        }
    };
    let document_type = texto_normalizado(&texto_nao_nulo(item, &["tipoDocumento"]));
    let class_name = texto_normalizado(&texto_nao_nulo(item, &["nomeClasse"]));
    let sigla = texto_normalizado(&texto_nao_nulo(item, &["siglaTribunal"]));
    let orgao = texto_normalizado(&texto_nao_nulo(item, &["nomeOrgao"]));
    let court_bruto = [sigla, orgao]
        .into_iter()
        .filter(|parte| !parte.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    let court = if court_bruto.is_empty() {
        "DJEN/CNJ".to_string()
    } else {
        court_bruto
    };
    let title = if canceled_reason.is_empty() {
        [communication_type.as_str(), document_type.as_str()]
            .into_iter()
            .filter(|parte| !parte.is_empty())
            .collect::<Vec<_>>()
            .join(" · ")
    } else {
        format!("{communication_type} cancelada")
    };
    let title = decode_html_entities(&title);
    let motivo_descricao = if canceled_reason.is_empty() {
        String::new()
    } else {
        format!("Cancelamento: {canceled_reason}")
    };
    let description = decode_html_entities(&texto_normalizado(
        &[
            class_name.as_str(),
            recipient_names.as_str(),
            text.as_str(),
            motivo_descricao.as_str(),
        ]
        .into_iter()
        .filter(|parte| !parte.is_empty())
        .collect::<Vec<_>>()
        .join(" · "),
    ));

    let publication_lawyers = extract_djen_lawyers(item);
    let lawyers = format_djen_lawyers(&publication_lawyers);
    let certificate_url = safe_certificate_url(item.get("hash").unwrap_or(&Value::Null));
    let link_bruto = texto_nao_nulo(item, &["link", "url"]);
    let official_link = if link_bruto.is_empty() {
        None
    } else {
        safe_official_link(&link_bruto)
    };

    Ok(DjenCommunication {
        id,
        external_id,
        process,
        process_digits,
        court,
        communication_type,
        document_type,
        class_name,
        title,
        text,
        raw_html: has_html.then_some(raw_html_completo),
        has_html,
        description,
        available_at,
        published_at,
        publication_derivation: derivacao,
        recipients: recipient_records,
        recipient_names,
        publication_lawyers,
        lawyers,
        is_canceled: !canceled_reason.is_empty(),
        canceled_reason,
        certificate_url,
        official_link,
    })
}

/// Interpreta a resposta JSON paginada do DJEN (`{count, items}`).
/// Itens inválidos (sem `id` ou sem CNJ de 20 dígitos) são contados e ignorados.
pub fn parse_djen_response(payload: &Value) -> Result<DjenPage, JudicialError> {
    let objeto = payload
        .as_object()
        .ok_or_else(|| JudicialError::parse("DJEN", "Resposta não é um objeto JSON."))?;
    let items = objeto
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| JudicialError::parse("DJEN", "Resposta sem a lista de comunicações."))?;
    let announced_count = valor_u64(objeto.get("count")).unwrap_or(0) as usize;
    let mut parsed = Vec::new();
    let mut skipped_invalid = 0usize;
    for item in items {
        if !valid_djen_item(item) {
            skipped_invalid += 1;
            continue;
        }
        match parse_djen_item(item) {
            Ok(comunicacao) => parsed.push(comunicacao),
            Err(_) => skipped_invalid += 1,
        }
    }
    Ok(DjenPage {
        announced_count,
        items: parsed,
        skipped_invalid,
    })
}

/// `true` quando os advogados citados contêm a inscrição OAB/UF monitorada
/// (ou o nome normalizado quando o termo não declara OAB).
pub fn publication_matches_term_oab(
    advogados: &[DjenLawyer],
    term_oab: &str,
    term_uf: &str,
    term_name: &str,
) -> bool {
    let oab_termo = digits_only(term_oab);
    let uf_termo = texto_normalizado(term_uf).to_ascii_uppercase();
    let nome_termo = normalize_djen_identity(term_name);
    advogados.iter().any(|advogado| {
        if !oab_termo.is_empty() && !advogado.oab.is_empty() {
            oab_termo == advogado.oab
                && (uf_termo.is_empty() || advogado.uf.is_empty() || uf_termo == advogado.uf)
        } else {
            !nome_termo.is_empty()
                && !advogado.name.is_empty()
                && nome_termo == normalize_djen_identity(&advogado.name)
        }
    })
}

// ---------------------------------------------------------------------
// Endpoint, janela e requisição (sem rede)
// ---------------------------------------------------------------------

/// Parâmetros de consulta de uma página DJEN (OAB/UF ou processo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DjenQuery {
    pub process_number: Option<String>,
    pub oab_number: Option<String>,
    pub oab_uf: Option<String>,
    pub start: String,
    pub end: String,
}

impl DjenQuery {
    /// Consulta por número de processo (20 dígitos; pontuação é removida).
    pub fn by_process(process_number: &str, start: &str, end: &str) -> Self {
        Self {
            process_number: Some(process_number.to_string()),
            oab_number: None,
            oab_uf: None,
            start: start.to_string(),
            end: end.to_string(),
        }
    }

    /// Consulta por inscrição OAB (UF explícita, sem presunção de seccional).
    pub fn by_oab(oab_number: &str, uf: &str, start: &str, end: &str) -> Self {
        Self {
            process_number: None,
            oab_number: Some(oab_number.to_string()),
            oab_uf: Some(uf.to_string()),
            start: start.to_string(),
            end: end.to_string(),
        }
    }
}

/// Valida e monta a requisição `GET` de uma página do DJEN.
///
/// - aceita somente HTTPS no host oficial `comunicaapi.pje.jus.br`;
/// - exige processo com 20 dígitos ou OAB com UF de duas letras;
/// - página começa em 1 e `itensPorPagina` fica em 1..=100.
pub fn build_djen_page_request(
    endpoint: Option<&str>,
    query: &DjenQuery,
    page: usize,
    page_size: usize,
) -> Result<HttpRequest, JudicialError> {
    build_djen_page_request_with_policy(endpoint, query, page, page_size, false)
}

/// Variante do builder com opção explícita de loopback HTTP para testes
/// sintéticos (`http://127.0.0.1[:porta]`); produção usa o endpoint oficial
/// HTTPS (`build_djen_page_request`).
pub fn build_djen_page_request_with_policy(
    endpoint: Option<&str>,
    query: &DjenQuery,
    page: usize,
    page_size: usize,
    allow_loopback_http: bool,
) -> Result<HttpRequest, JudicialError> {
    let endpoint_bruto = endpoint.unwrap_or(DJEN_DEFAULT_ENDPOINT);
    let url = parse_url(endpoint_bruto).ok_or(JudicialError::EndpointNotAllowed)?;
    let loopback_http = url.scheme.eq_ignore_ascii_case("http")
        && url.host.eq_ignore_ascii_case("127.0.0.1")
        && allow_loopback_http;
    let host_ok = url.host == DJEN_OFFICIAL_HOST || loopback_http;
    if (!url.is_https() && !loopback_http)
        || !host_ok
        || url.username.is_some()
        || url.password.is_some()
    {
        return Err(JudicialError::EndpointNotAllowed);
    }
    let processo = query
        .process_number
        .as_deref()
        .map(digits_only)
        .unwrap_or_default();
    let (chave_numero, valor_numero, uf_oab, uf_chave) = if !processo.is_empty() {
        if processo.len() != 20 {
            return Err(JudicialError::InvalidTerm(
                "O número do processo monitorado no DJEN é inválido.".to_string(),
            ));
        }
        ("numeroProcesso".to_string(), processo, String::new(), "")
    } else {
        let numero: String = query
            .oab_number
            .as_deref()
            .map(digits_only)
            .unwrap_or_default();
        let uf = query
            .oab_uf
            .as_deref()
            .map(|valor| valor.trim().to_ascii_uppercase())
            .unwrap_or_default();
        if numero.is_empty() || uf.len() != 2 || !uf.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(JudicialError::InvalidTerm(
                "O número ou a UF da OAB do monitoramento DJEN é inválido.".to_string(),
            ));
        }
        ("numeroOab".to_string(), numero, uf, "ufOab")
    };
    if query.start.trim().is_empty() || query.end.trim().is_empty() {
        return Err(JudicialError::InvalidWindow(
            "Informe o início e o fim da janela de disponibilização do DJEN.".to_string(),
        ));
    }
    let Some(inicio) = DateOnly::parse_iso(query.start.trim()) else {
        return Err(JudicialError::InvalidWindow(
            "A data inicial da janela de disponibilização do DJEN é inválida.".to_string(),
        ));
    };
    let Some(fim) = DateOnly::parse_iso(query.end.trim()) else {
        return Err(JudicialError::InvalidWindow(
            "A data final da janela de disponibilização do DJEN é inválida.".to_string(),
        ));
    };
    if fim < inicio {
        return Err(JudicialError::InvalidWindow(
            "A janela do DJEN tem data final anterior à inicial.".to_string(),
        ));
    }
    let tamanho_pagina = page_size.clamp(1, DJEN_PAGE_SIZE_MAX as usize);
    let pagina = page.max(1).to_string();
    let tamanho_str = tamanho_pagina.to_string();
    let mut params: Vec<(&str, &str)> = Vec::with_capacity(6);
    params.push((chave_numero.as_str(), valor_numero.as_str()));
    if !uf_oab.is_empty() {
        params.push((uf_chave, uf_oab.as_str()));
    }
    params.push(("dataDisponibilizacaoInicio", query.start.trim()));
    params.push(("dataDisponibilizacaoFim", query.end.trim()));
    params.push(("pagina", pagina.as_str()));
    params.push(("itensPorPagina", tamanho_str.as_str()));
    let query_string = encode_query_pairs(&params);
    let url_final = format!("{}?{}", url.to_url_string(), query_string);
    Ok(HttpRequest::get(url_final)
        .with_header("Accept", "application/json")
        .with_header("User-Agent", USER_AGENT))
}

/// `true` quando o DJEN é consultado no endpoint oficial (HTTPS).
pub fn validate_djen_endpoint(endpoint: &str) -> Result<(), JudicialError> {
    let url = parse_url(endpoint).ok_or(JudicialError::EndpointNotAllowed)?;
    if url.is_https()
        && url.host == DJEN_OFFICIAL_HOST
        && url.username.is_none()
        && url.password.is_none()
    {
        Ok(())
    } else {
        Err(JudicialError::EndpointNotAllowed)
    }
}

/// Data de calendário em `America/Sao_Paulo` para um instante Unix (BRT = UTC-3,
/// sem horário de verão desde 2019). Função pura e determinística para testes.
pub fn sao_paulo_date_from_unix(segundos: i64) -> DateOnly {
    let dias = (segundos - 3 * 3600).div_euclid(86_400);
    DateOnly::from_days(dias)
}

/// Janela de disponibilização (`dataDisponibilizacaoInicio`/`Fim`). `days` é
/// limitado a 1..=365; `cutoff` opcional (AAAA-MM-DD) limita o início ao
/// menor valor entre ele e `end`. Sem relógio interno.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenDateWindow {
    pub start: String,
    pub end: String,
}

pub fn djen_query_window(end: DateOnly, days: Option<i64>, cutoff: Option<&str>) -> DjenDateWindow {
    let end_iso = end.to_iso_string();
    if let Some(cutoff_bruto) = cutoff {
        if let Some(cutoff_data) = DateOnly::parse_iso(cutoff_bruto.trim()) {
            let inicio = if cutoff_data > end { end } else { cutoff_data };
            return DjenDateWindow {
                start: inicio.to_iso_string(),
                end: end_iso,
            };
        }
    }
    let dias = days
        .unwrap_or(DJEN_ROUTINE_LOOKBACK_DAYS as i64)
        .clamp(1, 365);
    let inicio = end.add_days(-(dias - 1));
    DjenDateWindow {
        start: inicio.to_iso_string(),
        end: end_iso,
    }
}

/// Marcador durável de captura do DJEN por workspace (`djen-sync.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenMarker {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_capture_completed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_successful_sync_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub term_cursor: Option<usize>,
}

/// Regra de janela resolvida para uma execução.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenCaptureWindow {
    pub initial_capture: bool,
    pub lookback_days: u32,
    pub intimation_lookback_days: u32,
    pub intimation_tracking_since: Option<String>,
}

/// Resolve a janela de captura por workspace: 60 dias na primeira captura,
/// 2 dias depois, sem marca d'água global. Um override explícito por variável
/// de ambiente (`ATRIUM_DJEN_TRACKING_SINCE`) é preservado quando não vazio.
pub fn resolve_djen_capture_window(
    marker: Option<&DjenMarker>,
    tracking_since_env: Option<&str>,
) -> DjenCaptureWindow {
    let initial_capture = marker
        .and_then(|m| m.initial_capture_completed_at.as_deref())
        .map(str::trim)
        .map(|v| v.is_empty())
        .unwrap_or(true);
    let lookback_days = if initial_capture {
        DJEN_INITIAL_LOOKBACK_DAYS
    } else {
        DJEN_ROUTINE_LOOKBACK_DAYS
    };
    let tracking = tracking_since_env
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    DjenCaptureWindow {
        initial_capture,
        lookback_days,
        intimation_lookback_days: lookback_days,
        intimation_tracking_since: tracking,
    }
}

/// Seleção rotativa de termos para uma execução agendada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DjenTermSelection<T> {
    pub terms: Vec<T>,
    pub next_cursor: usize,
    pub full_cycle_completed: bool,
}

/// Seleciona no máximo `budget` termos (padrão 25), continuando do cursor
/// persistido e dando a volta na lista; lista menor/igual ao orçamento é
/// processada inteira.
pub fn select_djen_terms_for_run<T: Clone>(
    terms: &[T],
    marker: Option<&DjenMarker>,
    budget: Option<usize>,
) -> DjenTermSelection<T> {
    let limite = budget.unwrap_or(DJEN_TERM_BUDGET_PER_RUN).max(1);
    if terms.len() <= limite {
        return DjenTermSelection {
            terms: terms.to_vec(),
            next_cursor: 0,
            full_cycle_completed: true,
        };
    }
    let cursor_bruto = marker
        .and_then(|m| m.term_cursor)
        .filter(|valor| *valor > 0)
        .unwrap_or(0);
    let cursor = cursor_bruto % terms.len();
    let mut rotacionados: Vec<T> = Vec::with_capacity(terms.len());
    rotacionados.extend_from_slice(&terms[cursor..]);
    rotacionados.extend_from_slice(&terms[..cursor]);
    let selecionados = rotacionados.into_iter().take(limite).collect::<Vec<_>>();
    let next_cursor = (cursor + selecionados.len()) % terms.len();
    DjenTermSelection {
        terms: selecionados,
        next_cursor,
        full_cycle_completed: next_cursor == 0,
    }
}

/// Próximo marcador após uma execução. Preserva a data da primeira captura e
/// só a marca quando `initial_capture_completed` for verdadeiro.
pub fn next_djen_marker(
    marker: Option<&DjenMarker>,
    completed_at: &str,
    term_cursor: Option<usize>,
    initial_capture_completed: bool,
) -> DjenMarker {
    let anterior = marker.cloned().unwrap_or_default();
    let initial = anterior
        .initial_capture_completed_at
        .clone()
        .or_else(|| initial_capture_completed.then(|| completed_at.to_string()));
    DjenMarker {
        initial_capture_completed_at: initial,
        last_successful_sync_at: Some(completed_at.to_string()),
        term_cursor: term_cursor.or(anterior.term_cursor),
    }
}

// ---------------------------------------------------------------------
// Fila de falhas de captura (pura)
// ---------------------------------------------------------------------

/// Versão da fila durável de falhas do DJEN.
pub const DJEN_CAPTURE_ERRORS_VERSION: u32 = 1;
/// Teto de termos na fila.
pub const DJEN_CAPTURE_ERRORS_LIMIT: usize = 100;
/// Teto da mensagem de erro sanitizada.
pub const DJEN_CAPTURE_ERROR_MESSAGE_MAX: usize = 200;

const TRIGGERS: [&str; 4] = ["manual", "scheduled", "startup", "retry"];

/// Limpa uma mensagem de erro: espaço colapsado, sem quebras e limitada.
pub fn normalize_capture_error_message(valor: &str, max: usize) -> String {
    collapse_whitespace(valor, max)
}

fn clean_text_valor(valor: Option<&Value>, max: usize) -> String {
    let texto = valor.map(json_text).unwrap_or_default();
    collapse_whitespace(&texto, max)
}

fn campo_limpo(objeto: &Value, chaves: &[&str], max: usize) -> String {
    clean_text_valor(json_field(objeto, chaves), max)
}

/// Fila vazia normalizada.
pub fn empty_djen_capture_errors_queue() -> DjenCaptureErrorsQueue {
    DjenCaptureErrorsQueue {
        version: DJEN_CAPTURE_ERRORS_VERSION,
        updated_at: None,
        last_run: None,
        terms: Vec::new(),
    }
}

/// Identidade estável do termo na fila: `id`/`termId` oficial ou, sem ele, a
/// inscrição `oab:UF:numero`; por último, `process:<20 dígitos>`.
pub fn term_key_for_capture_errors(term: &Value) -> String {
    let id = campo_limpo(term, &["id", "termId"], 80);
    if !id.is_empty() {
        return id;
    }
    let uf = campo_limpo(term, &["oabUf", "uf"], 2).to_ascii_uppercase();
    let numero: String = digits_only(&campo_limpo(term, &["oabNumber", "num"], 20))
        .chars()
        .take(20)
        .collect();
    if uf.len() == 2 && !numero.is_empty() {
        return format!("oab:{uf}:{numero}");
    }
    let processo = digits_only(&campo_limpo(term, &["processNumber", "numeroProcesso"], 40));
    if processo.len() == 20 {
        return format!("process:{processo}");
    }
    String::new()
}

fn scope_of(record: &Value) -> String {
    let scope = campo_limpo(record, &["scope"], 20).to_ascii_lowercase();
    if scope == "private" {
        "private".to_string()
    } else {
        "office".to_string()
    }
}

fn private_owner_of(record: &Value) -> String {
    campo_limpo(record, &["privateOwnerUserId", "ownerUserId"], 80)
}

fn capture_entry_key(record: &Value) -> String {
    let term_id = term_key_for_capture_errors(record);
    if term_id.is_empty() {
        return String::new();
    }
    let scope = scope_of(record);
    let owner = if scope == "private" {
        private_owner_of(record)
    } else {
        String::new()
    };
    format!("{scope}:{owner}:{term_id}")
}

/// Entrada da fila de falhas (sem conteúdo judicial; apenas identificação do
/// termo, janela, contadores e mensagem sanitizada).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenCaptureErrorEntry {
    pub term_id: String,
    #[serde(default)]
    pub oab_uf: String,
    #[serde(default)]
    pub oab_number: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_number: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub registration: String,
    #[serde(default = "default_scope_office")]
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_owner_user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_end: Option<String>,
    #[serde(default)]
    pub message: String,
    #[serde(default = "default_attempts")]
    pub attempts: u32,
    pub first_failed_at: Option<String>,
    pub last_failed_at: Option<String>,
}

fn default_scope_office() -> String {
    "office".to_string()
}

fn default_attempts() -> u32 {
    1
}

/// Resultado resumido da última execução registrada na fila.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenLastRun {
    pub at: Option<String>,
    pub trigger: String,
    pub term_count: usize,
    pub failed_count: usize,
}

/// Fila de falhas de captura do DJEN por termo/OAB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenCaptureErrorsQueue {
    pub version: u32,
    pub updated_at: Option<String>,
    pub last_run: Option<DjenLastRun>,
    pub terms: Vec<DjenCaptureErrorEntry>,
}

impl Default for DjenCaptureErrorsQueue {
    fn default() -> Self {
        empty_djen_capture_errors_queue()
    }
}

fn normalized_trigger(trigger: &Value) -> String {
    let texto = json_text(trigger).trim().to_string();
    if TRIGGERS.contains(&texto.as_str()) {
        texto
    } else {
        "scheduled".to_string()
    }
}

fn failure_sem_contadores(record: &Value) -> Option<DjenCaptureErrorEntry> {
    let term_id = term_key_for_capture_errors(record);
    if term_id.is_empty() {
        return None;
    }
    let scope = scope_of(record);
    let owner = if scope == "private" {
        let valor = private_owner_of(record);
        (!valor.is_empty()).then_some(valor)
    } else {
        None
    };
    let processo = digits_only(&campo_limpo(
        record,
        &["processNumber", "numeroProcesso"],
        40,
    ));
    let window_start = campo_limpo(record, &["windowStart"], 20);
    let window_end = campo_limpo(record, &["windowEnd"], 20);
    Some(DjenCaptureErrorEntry {
        term_id,
        oab_uf: campo_limpo(record, &["oabUf", "uf"], 2).to_ascii_uppercase(),
        oab_number: digits_only(&campo_limpo(record, &["oabNumber", "num"], 20))
            .chars()
            .take(20)
            .collect(),
        process_number: (processo.len() == 20).then_some(processo),
        name: campo_limpo(record, &["name"], 120),
        registration: campo_limpo(record, &["registration"], 60),
        scope,
        private_owner_user_id: owner,
        window_start: (!window_start.is_empty()).then_some(window_start),
        window_end: (!window_end.is_empty()).then_some(window_end),
        message: normalize_capture_error_message(
            &json_text(record.get("message").unwrap_or(&Value::Null)),
            DJEN_CAPTURE_ERROR_MESSAGE_MAX,
        ),
        attempts: 1,
        first_failed_at: None,
        last_failed_at: None,
    })
}

/// Normaliza uma falha individual (sem janela/contadores) para entrada da fila.
pub fn normalize_capture_failure(record: &Value) -> Option<DjenCaptureErrorEntry> {
    failure_sem_contadores(record)
}

/// Normaliza a fila lida de disco/JSON; entradas corruptas ou sem identidade
/// são descartadas, duplicatas por escopo+dono+termo ficam na primeira e o
/// resultado é ordenado por falha mais recente (empate por `termId`).
pub fn normalize_djen_capture_errors_queue(raw: Option<&Value>) -> DjenCaptureErrorsQueue {
    let Some(objeto) = raw.and_then(Value::as_object) else {
        return empty_djen_capture_errors_queue();
    };
    let mut vistos = HashSet::new();
    let mut terms = Vec::new();
    if let Some(lista) = objeto.get("terms").and_then(Value::as_array) {
        for entrada in lista {
            let Some(mut falha) = failure_sem_contadores(entrada) else {
                continue;
            };
            let chave = capture_entry_key(entrada);
            if chave.is_empty() || !vistos.insert(chave) {
                continue;
            }
            falha.attempts = valor_u64(entrada.get("attempts"))
                .map(|v| (v as u32).max(1))
                .unwrap_or(1);
            falha.first_failed_at = {
                let texto = campo_limpo(entrada, &["firstFailedAt"], 40);
                (!texto.is_empty()).then_some(texto)
            };
            falha.last_failed_at = {
                let texto = campo_limpo(entrada, &["lastFailedAt"], 40);
                (!texto.is_empty()).then_some(texto)
            };
            terms.push(falha);
        }
    }
    terms.sort_by(|a, b| {
        let ultimo_a = a.last_failed_at.as_deref().unwrap_or("");
        let ultimo_b = b.last_failed_at.as_deref().unwrap_or("");
        ultimo_b
            .cmp(ultimo_a)
            .then_with(|| a.term_id.cmp(&b.term_id))
    });
    terms.truncate(DJEN_CAPTURE_ERRORS_LIMIT);
    let last_run = objeto.get("lastRun").and_then(Value::as_object).map(|run| {
        let at = run
            .get("at")
            .map(json_text)
            .map(|texto| collapse_whitespace(&texto, 40))
            .filter(|texto| !texto.is_empty());
        DjenLastRun {
            at,
            trigger: normalized_trigger(run.get("trigger").unwrap_or(&Value::Null)),
            term_count: valor_u64(run.get("termCount")).unwrap_or(0) as usize,
            failed_count: valor_u64(run.get("failedCount")).unwrap_or(0) as usize,
        }
    });
    let updated_at = objeto
        .get("updatedAt")
        .map(json_text)
        .map(|texto| collapse_whitespace(&texto, 40))
        .filter(|texto| !texto.is_empty());
    DjenCaptureErrorsQueue {
        version: DJEN_CAPTURE_ERRORS_VERSION,
        updated_at,
        last_run,
        terms,
    }
}

/// Resultado de uma execução a reconciliar na fila.
#[derive(Debug, Clone)]
pub struct DjenCaptureReconciliation<'a> {
    pub attempted_terms: &'a [Value],
    pub failures: &'a [Value],
    pub trigger: &'a str,
    pub scope: &'a str,
    pub now: &'a str,
}

impl Default for DjenCaptureReconciliation<'_> {
    fn default() -> Self {
        Self {
            attempted_terms: &[],
            failures: &[],
            trigger: "scheduled",
            scope: "office",
            now: "",
        }
    }
}

/// Reconcilia a fila com o resultado de uma execução:
/// - termo tentado e bem-sucedido sai da fila;
/// - termo tentado e falho entra/atualiza `attempts`, `lastFailedAt`,
///   preservando `firstFailedAt`;
/// - termo fora do lote tentado permanece intacto;
/// - falha de termo não tentado não altera entrada existente.
pub fn reconcile_djen_capture_errors(
    queue: Option<&Value>,
    reconciliation: &DjenCaptureReconciliation<'_>,
) -> DjenCaptureErrorsQueue {
    let base = normalize_djen_capture_errors_queue(queue);
    let active_scope = if reconciliation.scope.trim().eq_ignore_ascii_case("private") {
        "private"
    } else {
        "office"
    };
    let mut attempted: HashSet<String> = HashSet::new();
    for termo in reconciliation.attempted_terms {
        if scope_of(termo) != active_scope {
            continue;
        }
        let chave = capture_entry_key(termo);
        if !chave.is_empty() {
            attempted.insert(chave);
        }
    }
    let mut failure_map: HashMap<String, DjenCaptureErrorEntry> = HashMap::new();
    let mut failure_order: Vec<String> = Vec::new();
    for registro in reconciliation.failures {
        let Some(falha) = failure_sem_contadores(registro) else {
            continue;
        };
        let chave = capture_entry_key(registro);
        if falha.scope != active_scope || chave.is_empty() || failure_map.contains_key(&chave) {
            continue;
        }
        failure_order.push(chave.clone());
        failure_map.insert(chave, falha);
    }
    let now_iso = collapse_whitespace(reconciliation.now, 40);
    let now_final = if now_iso.is_empty() {
        "".to_string()
    } else {
        now_iso
    };

    let mut terms: Vec<DjenCaptureErrorEntry> = base
        .terms
        .into_iter()
        .filter(|entrada| {
            if entrada.scope != active_scope {
                return true;
            }
            let registro = serde_json::json!({
                "id": entrada.term_id,
                "scope": entrada.scope,
                "privateOwnerUserId": entrada.private_owner_user_id,
            });
            !attempted.contains(&capture_entry_key(&registro))
        })
        .collect();

    // Para localizar uma entrada anterior por chave, usamos uma cópia antes do filtro.
    let mapa_anteriores = normalize_djen_capture_errors_queue(queue);

    for chave in failure_order {
        let Some(falha) = failure_map.get(&chave) else {
            continue;
        };
        if !attempted.contains(&chave) {
            continue;
        }
        let anterior = mapa_anteriores.terms.iter().find(|entrada| {
            let registro = serde_json::json!({
                "id": entrada.term_id,
                "scope": entrada.scope,
                "privateOwnerUserId": entrada.private_owner_user_id,
            });
            capture_entry_key(&registro) == chave
        });
        let mut nova = falha.clone();
        if nova.window_start.is_none() {
            nova.window_start = anterior.and_then(|a| a.window_start.clone());
        }
        if nova.window_end.is_none() {
            nova.window_end = anterior.and_then(|a| a.window_end.clone());
        }
        nova.attempts = anterior.map(|a| a.attempts.saturating_add(1)).unwrap_or(1);
        nova.first_failed_at = anterior
            .and_then(|a| a.first_failed_at.clone())
            .or_else(|| Some(now_final.clone()));
        nova.last_failed_at = Some(now_final.clone());
        terms.push(nova);
    }

    let mut ordenadas = terms;
    ordenadas.sort_by(|a, b| {
        let ultimo_a = a.last_failed_at.as_deref().unwrap_or("");
        let ultimo_b = b.last_failed_at.as_deref().unwrap_or("");
        ultimo_b
            .cmp(ultimo_a)
            .then_with(|| a.term_id.cmp(&b.term_id))
    });
    ordenadas.truncate(DJEN_CAPTURE_ERRORS_LIMIT);

    DjenCaptureErrorsQueue {
        version: DJEN_CAPTURE_ERRORS_VERSION,
        updated_at: Some(now_final.clone()),
        last_run: Some(DjenLastRun {
            at: Some(now_final),
            trigger: normalized_trigger(&Value::String(reconciliation.trigger.to_string())),
            term_count: attempted.len(),
            failed_count: failure_map.len(),
        }),
        terms: ordenadas,
    }
}

fn term_matches_entry(term: &Value, entry: &DjenCaptureErrorEntry) -> bool {
    let term_scope = scope_of(term);
    if !entry.scope.is_empty() && term_scope != entry.scope {
        return false;
    }
    if entry.scope == "private" {
        if let Some(owner_entry) = entry.private_owner_user_id.as_deref() {
            let owner_term = private_owner_of(term);
            if !owner_term.is_empty() {
                let sessao = SessionIdentity {
                    id: Some(owner_entry.to_string()),
                    user_id: None,
                    username: Some(owner_entry.to_string()),
                };
                if !crate::identities::owner_matches_user(&owner_term, &sessao) {
                    return false;
                }
            }
        }
    }
    let id = campo_limpo(term, &["id", "termId"], 80);
    if !id.is_empty() && id == entry.term_id {
        return true;
    }
    let uf = campo_limpo(term, &["oabUf", "uf"], 2).to_ascii_uppercase();
    let numero: String = digits_only(&campo_limpo(term, &["oabNumber", "registration"], 40));
    if uf.len() == 2 && !numero.is_empty() && uf == entry.oab_uf && numero == entry.oab_number {
        return true;
    }
    let processo = digits_only(&campo_limpo(term, &["processNumber", "numeroProcesso"], 40));
    !processo.is_empty()
        && processo.len() == 20
        && entry.process_number.as_deref() == Some(processo.as_str())
}

/// Filtra a fila pelo escopo privado de cada termo: entradas `office` são
/// sempre visíveis; entradas `private` só para o dono resolvido pela sessão.
pub fn filter_capture_errors_for_session(
    queue: Option<&Value>,
    session: &SessionIdentity,
    terms: &[Value],
) -> DjenCaptureErrorsQueue {
    let base = normalize_djen_capture_errors_queue(queue);
    let visiveis = base
        .terms
        .iter()
        .filter(|entrada| {
            if entrada.scope != "private" {
                return true;
            }
            let termo = terms
                .iter()
                .find(|candidato| term_matches_entry(candidato, entrada));
            let owner = termo
                .map(private_owner_of)
                .filter(|valor| !valor.is_empty())
                .or_else(|| entrada.private_owner_user_id.clone())
                .unwrap_or_default();
            crate::identities::owner_matches_user(&owner, session)
        })
        .cloned()
        .collect();
    DjenCaptureErrorsQueue {
        version: base.version,
        updated_at: base.updated_at,
        last_run: base.last_run,
        terms: visiveis,
    }
}

/// Resumo para a interface (sem nomes, OAB ou mensagens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenCaptureErrorsSummary {
    pub count: usize,
    pub updated_at: Option<String>,
    pub last_run_at: Option<String>,
    pub last_run_trigger: Option<String>,
    pub oldest_failed_at: Option<String>,
}

/// Resumo da fila de falhas.
pub fn summarize_djen_capture_errors(queue: Option<&Value>) -> DjenCaptureErrorsSummary {
    let base = normalize_djen_capture_errors_queue(queue);
    DjenCaptureErrorsSummary {
        count: base.terms.len(),
        updated_at: base.updated_at,
        last_run_at: base.last_run.as_ref().and_then(|run| run.at.clone()),
        last_run_trigger: base.last_run.as_ref().map(|run| run.trigger.clone()),
        oldest_failed_at: base
            .terms
            .last()
            .and_then(|entrada| entrada.last_failed_at.clone()),
    }
}

// ---------------------------------------------------------------------
// Fluxo concreto de captura de página DJEN (transporte injetado + parse)
// ---------------------------------------------------------------------

/// Opções do fluxo concreto DJEN (retry/backoff e loopback sintético).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DjenFetchOptions {
    pub max_attempts: u32,
    pub retry_base_delay_ms: u64,
    pub retry_max_delay_ms: u64,
    pub min_retry_after_ms: u64,
    /// Somente testes/config local explícita: aceita `http://127.0.0.1`.
    pub allow_loopback_http_test: bool,
}

impl Default for DjenFetchOptions {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            retry_base_delay_ms: 2_000,
            retry_max_delay_ms: 30_000,
            min_retry_after_ms: 1_000,
            allow_loopback_http_test: false,
        }
    }
}

/// Categoria pública de falha do fluxo DJEN (sem payload/PII).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DjenFetchErrorKind {
    InvalidRequest,
    RateLimited,
    GeoBlocked,
    Server,
    UnexpectedStatus,
    Network,
    Timeout,
    Policy,
    Parse,
    Transport,
}

impl DjenFetchErrorKind {
    /// Código estável em minúsculas.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::RateLimited => "rate_limited",
            Self::GeoBlocked => "geo_blocked",
            Self::Server => "server",
            Self::UnexpectedStatus => "unexpected_status",
            Self::Network => "network",
            Self::Timeout => "timeout",
            Self::Policy => "policy",
            Self::Parse => "parse",
            Self::Transport => "transport",
        }
    }
}

/// Erro tipado e sanitizado do fluxo DJEN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("{message}")]
pub struct DjenFetchError {
    pub kind: DjenFetchErrorKind,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u32>,
}

impl DjenFetchError {
    fn novo(kind: DjenFetchErrorKind, mensagem: impl Into<String>) -> Self {
        Self {
            kind,
            message: sanitize_error_message(&mensagem.into(), &[]),
            status_code: None,
            retry_after_seconds: None,
            attempts: None,
        }
    }

    fn com_status(mut self, status: u16) -> Self {
        self.status_code = Some(status);
        self
    }

    fn com_retry_after(mut self, segundos: Option<u64>) -> Self {
        self.retry_after_seconds = segundos;
        self
    }

    fn com_tentativas(mut self, tentativas: u32) -> Self {
        self.attempts = Some(tentativas);
        self
    }
}

/// Página DJEN confirmada e parseada (com contadores para controle de limites).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenPageOutcome {
    pub page: DjenPage,
    pub status_code: u16,
    pub attempts: u32,
    pub page_number: usize,
    pub page_size: usize,
    pub raw_received: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    pub hops: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_remaining: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

fn agora_ms_djen() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn erro_djen_de_judicial(erro: JudicialError) -> DjenFetchError {
    match erro {
        JudicialError::EndpointNotAllowed => DjenFetchError::novo(
            DjenFetchErrorKind::Policy,
            "Endpoint DJEN bloqueado: somente o endpoint oficial HTTPS do CNJ é permitido.",
        ),
        JudicialError::InvalidTerm(mensagem) | JudicialError::InvalidWindow(mensagem) => {
            DjenFetchError::novo(DjenFetchErrorKind::InvalidRequest, mensagem)
        }
        JudicialError::Parse { detalhe, .. } => {
            DjenFetchError::novo(DjenFetchErrorKind::Parse, detalhe)
        }
        outro => DjenFetchError::novo(DjenFetchErrorKind::InvalidRequest, outro.to_string()),
    }
}

fn classe_erro_transporte_djen(code: TransportErrorCode) -> DjenFetchErrorKind {
    match code {
        TransportErrorCode::Timeout => DjenFetchErrorKind::Timeout,
        TransportErrorCode::NetworkError | TransportErrorCode::TransportError => {
            DjenFetchErrorKind::Network
        }
        TransportErrorCode::TlsError | TransportErrorCode::ResponseTooLarge => {
            DjenFetchErrorKind::Transport
        }
        TransportErrorCode::InvalidUrl
        | TransportErrorCode::InsecureTransport
        | TransportErrorCode::HostNotAllowed
        | TransportErrorCode::RedirectBlocked
        | TransportErrorCode::RedirectInvalid
        | TransportErrorCode::TooManyRedirects => DjenFetchErrorKind::Policy,
    }
}

fn atraso_djen(options: &DjenFetchOptions, tentativa: u32, retry_after_ms: Option<u64>) -> u64 {
    let max_ms = options.retry_max_delay_ms;
    if max_ms == 0 {
        return 0;
    }
    if let Some(ms) = retry_after_ms {
        return ms.max(options.min_retry_after_ms).min(max_ms);
    }
    let expoente = tentativa.saturating_sub(1).min(30);
    let fator = 1u64.checked_shl(expoente).unwrap_or(u64::MAX);
    options
        .retry_base_delay_ms
        .saturating_mul(fator)
        .min(max_ms)
}

/// Busca uma página JSON do DJEN no endpoint oficial (ou loopback sintético
/// explícito), com retry/backoff limitado honrando `Retry-After`, e parseia via
/// [`parse_djen_response`]. A janela (60 dias na primeira captura/2 nas
/// seguintes) é resolvida pelo chamador; este fluxo não mantém watermark.
pub fn fetch_djen_page(
    client: &dyn HttpClient,
    endpoint: Option<&str>,
    query: &DjenQuery,
    page: usize,
    page_size: usize,
    options: &DjenFetchOptions,
) -> Result<DjenPageOutcome, DjenFetchError> {
    let request = build_djen_page_request_with_policy(
        endpoint,
        query,
        page,
        page_size,
        options.allow_loopback_http_test,
    )
    .map_err(erro_djen_de_judicial)?;
    let pagina_efetiva = page.max(1);
    let tamanho_efetivo = page_size.clamp(1, DJEN_PAGE_SIZE_MAX as usize);
    let max_attempts = options.max_attempts.clamp(1, 5);
    let mut tentativa = 1u32;
    loop {
        match client.execute(&request) {
            Ok(resposta) => {
                let status = resposta.status;
                if status == 429 || crate::http::is_transient_http_status(status) {
                    let retry_after_ms = resposta
                        .header("retry-after")
                        .and_then(|valor| parse_retry_after_ms(valor, agora_ms_djen(), 3_600_000));
                    if tentativa < max_attempts {
                        let atraso = atraso_djen(options, tentativa, retry_after_ms);
                        if atraso > 0 {
                            std::thread::sleep(std::time::Duration::from_millis(atraso));
                        }
                        tentativa += 1;
                        continue;
                    }
                    let kind = if status == 429 {
                        DjenFetchErrorKind::RateLimited
                    } else {
                        DjenFetchErrorKind::Server
                    };
                    let mensagem = if status == 429 {
                        "DJEN limitou requisições (HTTP 429). Tente novamente em instantes."
                            .to_string()
                    } else {
                        format!("DJEN respondeu com erro transitório (HTTP {status}).")
                    };
                    return Err(DjenFetchError::novo(kind, mensagem)
                        .com_status(status)
                        .com_retry_after(retry_after_ms.map(|ms| ms.div_ceil(1_000)))
                        .com_tentativas(tentativa));
                }
                if !(200..300).contains(&status) {
                    if status == 403 && crate::http::is_geo_or_waf_blocked_403(&resposta) {
                        return Err(DjenFetchError::novo(
                            DjenFetchErrorKind::GeoBlocked,
                            "O acesso ao DJEN foi bloqueado geograficamente (CloudFront/WAF HTTP 403) a partir do IP atual do servidor. Execute a coleta a partir de um IP brasileiro ou configure ATRIUM_JUDICIAL_EGRESS_PROXY.",
                        )
                        .com_status(status)
                        .com_tentativas(tentativa));
                    }
                    return Err(DjenFetchError::novo(
                        DjenFetchErrorKind::UnexpectedStatus,
                        format!("DJEN respondeu HTTP {status}."),
                    )
                    .com_status(status)
                    .com_tentativas(tentativa));
                }
                let rate_limit_remaining = resposta
                    .header("x-ratelimit-remaining")
                    .and_then(|value| value.trim().parse::<u32>().ok());
                let response_retry_after_ms = resposta
                    .header("retry-after")
                    .and_then(|value| parse_retry_after_ms(value, agora_ms_djen(), 60_000));
                let parse_resultado = if resposta.body.trim().is_empty() {
                    Err(JudicialError::parse("DJEN", "Resposta vazia do DJEN."))
                } else {
                    match serde_json::from_str::<Value>(&resposta.body) {
                        Ok(payload) => parse_djen_response(&payload),
                        Err(_) => Err(JudicialError::parse(
                            "DJEN",
                            "Resposta do DJEN não é um JSON válido.",
                        )),
                    }
                };
                match parse_resultado {
                    Ok(pagina) => {
                        let raw_received = pagina.items.len() + pagina.skipped_invalid;
                        return Ok(DjenPageOutcome {
                            page: pagina,
                            status_code: status,
                            attempts: tentativa,
                            page_number: pagina_efetiva,
                            page_size: tamanho_efetivo,
                            raw_received,
                            final_url: resposta.final_url,
                            hops: resposta.hops,
                            rate_limit_remaining,
                            retry_after_ms: response_retry_after_ms,
                        });
                    }
                    Err(erro) => {
                        if tentativa < max_attempts {
                            let atraso = atraso_djen(options, tentativa, None);
                            if atraso > 0 {
                                std::thread::sleep(std::time::Duration::from_millis(atraso));
                            }
                            tentativa += 1;
                            continue;
                        }
                        let mut falha = erro_djen_de_judicial(erro);
                        falha.status_code = Some(status);
                        falha.attempts = Some(tentativa);
                        return Err(falha);
                    }
                }
            }
            Err(erro) => {
                let kind = classe_erro_transporte_djen(erro.codigo);
                let retentavel = matches!(
                    erro.codigo,
                    TransportErrorCode::Timeout
                        | TransportErrorCode::NetworkError
                        | TransportErrorCode::TransportError
                );
                if retentavel && tentativa < max_attempts {
                    let atraso = atraso_djen(options, tentativa, None);
                    if atraso > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(atraso));
                    }
                    tentativa += 1;
                    continue;
                }
                return Err(DjenFetchError::novo(kind, erro.mensagem).com_tentativas(tentativa));
            }
        }
    }
}

// ---------------------------------------------------------------------
// Coletor multi-página por workspace (OAB/UF e/ou CNJ)
// ---------------------------------------------------------------------

/// Termo monitorado de um workspace para coleta multi-página no DJEN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenWorkspaceTerm {
    pub term_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab_uf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_number: Option<String>,
    #[serde(default = "default_scope_office")]
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_owner_user_id: Option<String>,
}

impl DjenWorkspaceTerm {
    /// Cria um termo de monitoramento por OAB/UF explícita.
    pub fn oab(
        term_id: impl Into<String>,
        oab_number: impl Into<String>,
        oab_uf: impl Into<String>,
    ) -> Self {
        Self {
            term_id: term_id.into(),
            name: String::new(),
            oab_number: Some(oab_number.into()),
            oab_uf: Some(oab_uf.into()),
            process_number: None,
            scope: default_scope_office(),
            private_owner_user_id: None,
        }
    }

    /// Cria um termo de monitoramento por número de processo (CNJ).
    pub fn process(term_id: impl Into<String>, process_number: impl Into<String>) -> Self {
        Self {
            term_id: term_id.into(),
            name: String::new(),
            oab_number: None,
            oab_uf: None,
            process_number: Some(process_number.into()),
            scope: default_scope_office(),
            private_owner_user_id: None,
        }
    }

    fn to_query(&self, start: &str, end: &str) -> Result<DjenQuery, String> {
        if let Some(processo) = self
            .process_number
            .as_deref()
            .map(digits_only)
            .filter(|d| !d.is_empty())
        {
            if processo.len() != 20 {
                return Err("Termo DJEN por processo exige CNJ com 20 dígitos.".to_string());
            }
            return Ok(DjenQuery::by_process(&processo, start, end));
        }
        let numero = self
            .oab_number
            .as_deref()
            .map(digits_only)
            .unwrap_or_default();
        let uf = self
            .oab_uf
            .as_deref()
            .map(|v| v.trim().to_ascii_uppercase())
            .unwrap_or_default();
        if !numero.is_empty() && uf.len() == 2 && uf.chars().all(|c| c.is_ascii_alphabetic()) {
            return Ok(DjenQuery::by_oab(&numero, &uf, start, end));
        }
        Err("Termo DJEN inválido: informe OAB/UF válida ou CNJ de 20 dígitos.".to_string())
    }
}

/// Opções do coletor multi-página por workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DjenWorkspaceCollectionOptions {
    /// Data civil final (injetada; sem relógio global implícito).
    pub end_date: DateOnly,
    /// Instante ISO UTC registrado no marcador e na fila de falhas.
    pub completed_at: String,
    /// Override opcional `ATRIUM_DJEN_TRACKING_SINCE`.
    pub tracking_since_env: Option<String>,
    /// Orçamento de termos por execução (`None` usa `DJEN_TERM_BUDGET_PER_RUN`).
    pub term_budget: Option<usize>,
    /// Tamanho de página (`1..=100`).
    pub page_size: usize,
    /// Limite de páginas por termo (`1..=DJEN_MAX_PAGES`).
    pub max_pages: usize,
    /// Limite de itens por termo (`1..=DJEN_MAX_ITEMS_PER_TERM`).
    pub max_items_per_term: usize,
    /// Espaçamento injetável entre páginas de um mesmo termo (`ZERO` nos testes).
    pub inter_page_delay: Duration,
    /// Espaçamento injetável entre termos consecutivos (`ZERO` nos testes).
    pub inter_term_delay: Duration,
    /// Opções de tentativa/backoff/loopback para cada página.
    pub fetch_options: DjenFetchOptions,
}

impl DjenWorkspaceCollectionOptions {
    /// Cria opções padrão ancoradas na data e instante informados.
    pub fn new(end_date: DateOnly, completed_at: impl Into<String>) -> Self {
        Self {
            end_date,
            completed_at: completed_at.into(),
            tracking_since_env: None,
            term_budget: None,
            page_size: DJEN_PAGE_SIZE_MAX as usize,
            max_pages: DJEN_MAX_PAGES,
            max_items_per_term: DJEN_MAX_ITEMS_PER_TERM,
            inter_page_delay: Duration::ZERO,
            inter_term_delay: Duration::ZERO,
            fetch_options: DjenFetchOptions::default(),
        }
    }
}

/// Resumo de coleta de um termo individual dentro da rodada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenTermCollectionSummary {
    pub term_id: String,
    pub pages_fetched: usize,
    pub items_collected: usize,
    pub raw_received: usize,
    pub duplicates_skipped: usize,
    pub truncated_by_page_limit: bool,
    pub truncated_by_item_limit: bool,
    pub failed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// Resultado consolidado da coleta multi-página de um workspace no DJEN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DjenWorkspaceCollectionOutcome {
    pub window: DjenCaptureWindow,
    pub date_window: DjenDateWindow,
    pub selected_term_count: usize,
    pub total_terms_available: usize,
    pub communications: Vec<DjenCommunication>,
    pub term_results: Vec<DjenTermCollectionSummary>,
    pub failed_terms: Vec<DjenCaptureErrorEntry>,
    pub next_cursor: usize,
    pub full_cycle_completed: bool,
    pub next_marker: DjenMarker,
    pub total_pages_fetched: usize,
    pub duplicates_skipped: usize,
    pub partial: bool,
}

fn djen_communication_dedup_key(item: &DjenCommunication) -> String {
    let id = item.id.trim();
    if !id.is_empty() {
        return format!("id:{id}");
    }
    let ext = item.external_id.trim();
    if !ext.is_empty() {
        return format!("ext:{ext}");
    }
    let payload = format!(
        "{}|{}|{}|{}",
        item.process_digits, item.available_at, item.communication_type, item.text
    );
    format!("sha256:{}", crate::hash::sha256_hex_texto(&payload))
}

fn build_failed_term_entry(
    term: &DjenWorkspaceTerm,
    date_window: &DjenDateWindow,
    message: &str,
    attempts: u32,
    completed_at: &str,
) -> DjenCaptureErrorEntry {
    let oab_uf = term
        .oab_uf
        .as_deref()
        .map(|v| v.trim().to_ascii_uppercase())
        .unwrap_or_default();
    let oab_number = term
        .oab_number
        .as_deref()
        .map(digits_only)
        .unwrap_or_default();
    let process_number = term
        .process_number
        .as_deref()
        .map(digits_only)
        .filter(|v| v.len() == 20);
    let registration = if !oab_uf.is_empty() && !oab_number.is_empty() {
        format!("{oab_number}/{oab_uf}")
    } else {
        String::new()
    };
    let scope = if term.scope.trim().eq_ignore_ascii_case("private") {
        "private".to_string()
    } else {
        default_scope_office()
    };
    let private_owner_user_id = if scope == "private" {
        term.private_owner_user_id.clone()
    } else {
        None
    };
    DjenCaptureErrorEntry {
        term_id: term.term_id.clone(),
        oab_uf,
        oab_number,
        process_number,
        name: term.name.clone(),
        registration,
        scope,
        private_owner_user_id,
        window_start: Some(date_window.start.clone()),
        window_end: Some(date_window.end.clone()),
        message: normalize_capture_error_message(message, DJEN_CAPTURE_ERROR_MESSAGE_MAX),
        attempts: attempts.max(1),
        first_failed_at: Some(completed_at.to_string()),
        last_failed_at: Some(completed_at.to_string()),
    }
}

/// Coleta múltiplas páginas e múltiplos termos (OAB/UF e/ou CNJ) de um
/// workspace no DJEN, sem marca d'água global:
/// - resolve janela de 60 dias na primeira captura ou 2 dias na rotina;
/// - respeita orçamento de termos, `DJEN_MAX_PAGES` e `DJEN_MAX_ITEMS_PER_TERM`;
/// - deduplica comunicações por identificador estável dentro da rodada;
/// - preserva itens já coletados e registra falhas parciais em `failed_terms`
///   sem interromper os demais termos.
pub fn collect_djen_workspace_terms(
    client: &dyn HttpClient,
    endpoint: Option<&str>,
    terms: &[DjenWorkspaceTerm],
    marker: Option<&DjenMarker>,
    options: &DjenWorkspaceCollectionOptions,
) -> DjenWorkspaceCollectionOutcome {
    let window = resolve_djen_capture_window(marker, options.tracking_since_env.as_deref());
    let date_window = djen_query_window(
        options.end_date,
        Some(i64::from(window.lookback_days)),
        window.intimation_tracking_since.as_deref(),
    );
    let selection = select_djen_terms_for_run(terms, marker, options.term_budget);
    let page_size = options.page_size.clamp(1, DJEN_PAGE_SIZE_MAX as usize);
    let max_pages = options.max_pages.clamp(1, DJEN_MAX_PAGES);
    let max_items_per_term = options.max_items_per_term.clamp(1, DJEN_MAX_ITEMS_PER_TERM);

    let mut communications = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut term_results = Vec::with_capacity(selection.terms.len());
    let mut failed_terms = Vec::new();
    let mut total_pages_fetched = 0usize;
    let mut total_duplicates_skipped = 0usize;

    for (term_idx, term) in selection.terms.iter().enumerate() {
        if term_idx > 0 && !options.inter_term_delay.is_zero() {
            std::thread::sleep(options.inter_term_delay);
        }

        let query = match term.to_query(&date_window.start, &date_window.end) {
            Ok(q) => q,
            Err(msg) => {
                let normalized =
                    normalize_capture_error_message(&msg, DJEN_CAPTURE_ERROR_MESSAGE_MAX);
                failed_terms.push(build_failed_term_entry(
                    term,
                    &date_window,
                    &normalized,
                    1,
                    &options.completed_at,
                ));
                term_results.push(DjenTermCollectionSummary {
                    term_id: term.term_id.clone(),
                    pages_fetched: 0,
                    items_collected: 0,
                    raw_received: 0,
                    duplicates_skipped: 0,
                    truncated_by_page_limit: false,
                    truncated_by_item_limit: false,
                    failed: true,
                    error_message: Some(normalized),
                });
                continue;
            }
        };

        let mut pages_fetched = 0usize;
        let mut items_collected = 0usize;
        let mut raw_received = 0usize;
        let mut duplicates_skipped = 0usize;
        let mut truncated_by_page_limit = false;
        let mut truncated_by_item_limit = false;
        let mut failed = false;
        let mut error_message = None;

        for page in 1..=max_pages {
            if page > 1 && !options.inter_page_delay.is_zero() {
                std::thread::sleep(options.inter_page_delay);
            }
            match fetch_djen_page(
                client,
                endpoint,
                &query,
                page,
                page_size,
                &options.fetch_options,
            ) {
                Ok(outcome) => {
                    pages_fetched += 1;
                    total_pages_fetched += 1;
                    raw_received += outcome.raw_received;

                    for item in outcome.page.items {
                        if items_collected >= max_items_per_term {
                            truncated_by_item_limit = true;
                            break;
                        }
                        let key = djen_communication_dedup_key(&item);
                        if seen_keys.insert(key) {
                            communications.push(item);
                            items_collected += 1;
                        } else {
                            duplicates_skipped += 1;
                            total_duplicates_skipped += 1;
                        }
                    }

                    if truncated_by_item_limit {
                        break;
                    }
                    if outcome.raw_received == 0 {
                        break;
                    }
                    if outcome.page.announced_count > 0
                        && raw_received >= outcome.page.announced_count
                    {
                        break;
                    }
                    if outcome.raw_received < page_size {
                        break;
                    }
                    if page == max_pages {
                        truncated_by_page_limit = true;
                    } else if outcome.rate_limit_remaining == Some(0) {
                        let pause_ms = outcome
                            .retry_after_ms
                            .unwrap_or_else(|| {
                                if options.inter_page_delay.is_zero() {
                                    0
                                } else {
                                    options.inter_page_delay.as_millis().min(5_000) as u64
                                }
                            })
                            .min(5_000);
                        if pause_ms > 0 {
                            std::thread::sleep(Duration::from_millis(pause_ms));
                        }
                    }
                }
                Err(err) => {
                    let msg = normalize_capture_error_message(
                        &err.message,
                        DJEN_CAPTURE_ERROR_MESSAGE_MAX,
                    );
                    failed = true;
                    error_message = Some(msg.clone());
                    failed_terms.push(build_failed_term_entry(
                        term,
                        &date_window,
                        &msg,
                        err.attempts.unwrap_or(1),
                        &options.completed_at,
                    ));
                    break;
                }
            }
        }

        term_results.push(DjenTermCollectionSummary {
            term_id: term.term_id.clone(),
            pages_fetched,
            items_collected,
            raw_received,
            duplicates_skipped,
            truncated_by_page_limit,
            truncated_by_item_limit,
            failed,
            error_message,
        });
    }

    let any_term_truncated = term_results
        .iter()
        .any(|t| t.truncated_by_page_limit || t.truncated_by_item_limit);
    let any_term_succeeded = term_results.iter().any(|t| !t.failed);
    let initial_capture_completed = !selection.terms.is_empty()
        && selection.full_cycle_completed
        && failed_terms.is_empty()
        && !any_term_truncated;
    let next_marker = if selection.terms.is_empty() || !any_term_succeeded {
        // Sem termos configurados ou com 100% de falha, preserva o marcador anterior
        // (não grava initial_capture_completed_at nem last_successful_sync_at fictício).
        marker.cloned().unwrap_or_default()
    } else {
        next_djen_marker(
            marker,
            &options.completed_at,
            Some(selection.next_cursor),
            initial_capture_completed,
        )
    };
    let partial = !failed_terms.is_empty() || !selection.full_cycle_completed || any_term_truncated;

    DjenWorkspaceCollectionOutcome {
        window,
        date_window,
        selected_term_count: selection.terms.len(),
        total_terms_available: terms.len(),
        communications,
        term_results,
        failed_terms,
        next_cursor: selection.next_cursor,
        full_cycle_completed: selection.full_cycle_completed,
        next_marker,
        total_pages_fetched,
        duplicates_skipped: total_duplicates_skipped,
        partial,
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use serde_json::json;

    const CNJ_A: &str = "0001234-18.2024.8.21.0001";

    fn item_sintetico() -> Value {
        json!({
            "id": 101,
            "numeroprocessocommascara": CNJ_A,
            "siglaTribunal": "TJRS",
            "nomeOrgao": "1ª Vara Cível de Cidade Teste",
            "tipoComunicacao": "Intimação",
            "tipoDocumento": "Despacho",
            "nomeClasse": "Procedimento Comum Cível",
            "data_disponibilizacao": "2024-03-28",
            "texto": "<p>Fica a parte intimada &amp; consulte os autos.</p><script>x()</script>",
            "hash": "hashSintetico123",
            "link": "https://www.tjrs.jus.br/processo/101",
            "destinatarios": [
                { "nome": "Advogada Teste", "polo": "P" },
                { "nome": "Cliente Teste", "polo": "A" }
            ],
            "destinatarioadvogados": [
                { "advogado": { "nome": "Advogada Teste", "numero_oab": "000.000", "uf_oab": "rs" } },
                { "nome": "Advogada Teste", "numero_oab": "000000", "uf_oab": "RS" },
                { "nome": "Advogado Teste", "numero_oab": "", "uf_oab": "" }
            ]
        })
    }

    #[test]
    fn valida_item_e_normaliza_comunicacao() {
        let item = item_sintetico();
        assert!(valid_djen_item(&item));
        assert_eq!(djen_process_digits(&item), "00012341820248210001");
        let com = parse_djen_item(&item).unwrap();
        assert_eq!(com.external_id, "djen:101");
        assert_eq!(com.process, CNJ_A);
        assert_eq!(com.court, "TJRS · 1ª Vara Cível de Cidade Teste");
        assert_eq!(com.text, "Fica a parte intimada & consulte os autos.");
        assert!(com.has_html);
        assert!(com.raw_html.as_deref().unwrap().contains("<script>"));
        assert_eq!(com.available_at, "2024-03-28");
        assert_eq!(com.published_at, "2024-04-01");
        assert!(com.publication_derivation.shifted);
        assert_eq!(com.recipients.len(), 2);
        assert_eq!(com.recipients[0].pole, "passive");
        assert_eq!(com.recipient_names, "Advogada Teste · Cliente Teste");
        assert_eq!(com.publication_lawyers.len(), 2);
        assert_eq!(com.publication_lawyers[0].oab, "000000");
        assert_eq!(com.publication_lawyers[0].uf, "RS");
        assert_eq!(
            com.lawyers,
            "Advogada Teste (OAB/RS 000000) · Advogado Teste"
        );
        assert_eq!(
            com.certificate_url.as_deref(),
            Some("https://comunicaapi.pje.jus.br/api/v1/comunicacao/hashSintetico123/certidao")
        );
        assert_eq!(
            com.official_link.as_deref(),
            Some("https://www.tjrs.jus.br/processo/101")
        );
        assert!(!com.is_canceled);
        let _ = com.title;
        let _ = com.description;
    }

    #[test]
    fn cancelamento_link_inseguro_e_item_invalido() {
        let mut item = item_sintetico();
        item["motivo_cancelamento"] = json!("Erro material");
        item["link"] = json!("http://www.tjrs.jus.br/inseguro");
        item["hash"] = json!("curto");
        let com = parse_djen_item(&item).unwrap();
        assert!(com.is_canceled);
        assert_eq!(com.title, "Intimação cancelada");
        assert!(!com.description.is_empty());
        assert!(com.official_link.is_none());
        assert!(com.certificate_url.is_none());

        let invalido = json!({"id": 1, "numeroprocessocommascara": "123"});
        assert!(!valid_djen_item(&invalido));
        assert!(parse_djen_item(&invalido).is_err());
    }

    #[test]
    fn resposta_paginada_ignora_invalidos() {
        let payload = json!({
            "count": 3,
            "items": [item_sintetico(), {"id": 2, "numeroprocessocommascara": "123"}, {"sem": "id"}]
        });
        let pagina = parse_djen_response(&payload).unwrap();
        assert_eq!(pagina.announced_count, 3);
        assert_eq!(pagina.items.len(), 1);
        assert_eq!(pagina.skipped_invalid, 2);
        assert!(parse_djen_response(&json!({"items": "x"})).is_err());
        assert!(parse_djen_response(&json!([])).is_err());
    }

    #[test]
    fn janela_e_marcador_por_workspace() {
        let inicial = resolve_djen_capture_window(None, None);
        assert!(inicial.initial_capture);
        assert_eq!(inicial.lookback_days, 60);
        assert_eq!(inicial.intimation_tracking_since, None);

        let marcador = DjenMarker {
            initial_capture_completed_at: Some("2026-09-17T10:00:00.000Z".to_string()),
            last_successful_sync_at: None,
            term_cursor: None,
        };
        let rotina = resolve_djen_capture_window(Some(&marcador), None);
        assert!(!rotina.initial_capture);
        assert_eq!(rotina.lookback_days, 2);
        let override_ = resolve_djen_capture_window(Some(&marcador), Some(" 2026-09-15 "));
        assert_eq!(
            override_.intimation_tracking_since.as_deref(),
            Some("2026-09-15")
        );
        let vazio = resolve_djen_capture_window(None, Some("   "));
        assert_eq!(vazio.intimation_tracking_since, None);

        let primeiro = next_djen_marker(None, "2026-09-17T10:00:00.000Z", None, true);
        assert_eq!(
            primeiro.initial_capture_completed_at.as_deref(),
            Some("2026-09-17T10:00:00.000Z")
        );
        let segundo = next_djen_marker(Some(&primeiro), "2026-09-18T19:00:00.000Z", Some(25), true);
        assert_eq!(
            segundo.initial_capture_completed_at.as_deref(),
            Some("2026-09-17T10:00:00.000Z")
        );
        assert_eq!(
            segundo.last_successful_sync_at.as_deref(),
            Some("2026-09-18T19:00:00.000Z")
        );
        assert_eq!(segundo.term_cursor, Some(25));
        let parcial = next_djen_marker(None, "2026-09-20T07:00:00.000Z", Some(25), false);
        assert_eq!(parcial.initial_capture_completed_at, None);
        let completo = next_djen_marker(Some(&parcial), "2026-09-20T19:00:00.000Z", Some(0), true);
        assert_eq!(
            completo.initial_capture_completed_at.as_deref(),
            Some("2026-09-20T19:00:00.000Z")
        );
    }

    #[test]
    fn rotacao_de_termos_por_orcamento() {
        let termos: Vec<Value> = (0..60)
            .map(|i| json!({"id": format!("term-{i}")}))
            .collect();
        let primeira = select_djen_terms_for_run(&termos, None, None);
        assert_eq!(primeira.terms.len(), DJEN_TERM_BUDGET_PER_RUN);
        assert_eq!(primeira.terms[0]["id"], "term-0");
        assert_eq!(primeira.next_cursor, 25);
        assert!(!primeira.full_cycle_completed);
        let marcador = DjenMarker {
            term_cursor: Some(25),
            ..DjenMarker::default()
        };
        let segunda = select_djen_terms_for_run(&termos, Some(&marcador), None);
        assert_eq!(segunda.terms[0]["id"], "term-25");
        let volta = select_djen_terms_for_run(
            &termos,
            Some(&DjenMarker {
                term_cursor: Some(50),
                ..DjenMarker::default()
            }),
            None,
        );
        assert_eq!(volta.terms.len(), 25);
        assert_eq!(volta.terms[0]["id"], "term-50");
        assert_eq!(volta.terms[24]["id"], "term-14");
        assert_eq!(volta.next_cursor, 15);
        assert!(!volta.full_cycle_completed);
        let pequena = select_djen_terms_for_run(
            &termos[..5],
            Some(&DjenMarker {
                term_cursor: Some(3),
                ..DjenMarker::default()
            }),
            None,
        );
        assert_eq!(pequena.terms.len(), 5);
        assert_eq!(pequena.next_cursor, 0);
        assert!(pequena.full_cycle_completed);
    }

    #[test]
    fn query_djen_monta_requisicao_e_valida_endpoint() {
        let req = build_djen_page_request(
            None,
            &DjenQuery::by_oab("000000", "rs", "2026-09-15", "2026-09-16"),
            2,
            50,
        )
        .unwrap();
        let url = req.url.clone();
        assert!(url.starts_with(
            "https://comunicaapi.pje.jus.br/api/v1/comunicacao?numeroOab=000000&ufOab=RS&dataDisponibilizacaoInicio=2026-09-15&dataDisponibilizacaoFim=2026-09-16&pagina=2&itensPorPagina=50"
        ));
        assert_eq!(req.header("Accept"), Some("application/json"));
        let por_processo = build_djen_page_request(
            None,
            &DjenQuery::by_process(CNJ_A, "2026-09-15", "2026-09-16"),
            1,
            1000,
        )
        .unwrap();
        assert!(por_processo
            .url
            .contains("numeroProcesso=00012341820248210001"));
        assert!(por_processo.url.contains("itensPorPagina=100"));
        assert!(!por_processo.url.contains("ufOab"));

        let endpoint_ruim = build_djen_page_request(
            Some("https://exemplo.test/api"),
            &DjenQuery::by_oab("000000", "RS", "2026-09-15", "2026-09-16"),
            1,
            50,
        );
        assert!(matches!(
            endpoint_ruim,
            Err(JudicialError::EndpointNotAllowed)
        ));
        let processo_ruim = build_djen_page_request(
            None,
            &DjenQuery::by_process("123", "2026-09-15", "2026-09-16"),
            1,
            50,
        );
        assert!(matches!(processo_ruim, Err(JudicialError::InvalidTerm(_))));
        let oab_sem_uf = build_djen_page_request(
            None,
            &DjenQuery::by_oab("000000", "R", "2026-09-15", "2026-09-16"),
            1,
            50,
        );
        assert!(matches!(oab_sem_uf, Err(JudicialError::InvalidTerm(_))));
    }

    #[test]
    fn janela_de_datas_e_fuso() {
        let fim = sao_paulo_date_from_unix(1_789_473_600);
        let janela = djen_query_window(DateOnly::new(2026, 9, 16).unwrap(), Some(60), None);
        assert_eq!(janela.start, "2026-07-19");
        assert_eq!(janela.end, "2026-09-16");
        let com_cutoff = djen_query_window(
            DateOnly::new(2026, 9, 16).unwrap(),
            Some(60),
            Some("2026-09-15"),
        );
        assert_eq!(com_cutoff.start, "2026-09-15");
        let cutoff_futuro = djen_query_window(
            DateOnly::new(2026, 9, 16).unwrap(),
            Some(2),
            Some("2027-01-01"),
        );
        assert_eq!(cutoff_futuro.start, "2026-09-16");
        // 2026-09-15T12:00:00Z -> 2026-09-15 em São Paulo (UTC-3).
        assert_eq!(fim.to_iso_string(), "2026-09-15");
        // 2026-09-17T02:00:00Z ainda é 2026-09-16 em São Paulo (UTC-3).
        let data = sao_paulo_date_from_unix(1_789_610_400);
        assert_eq!(data.to_iso_string(), "2026-09-16");
    }

    #[test]
    fn fila_de_falhas_normaliza_e_reconcilia() {
        assert_eq!(
            normalize_djen_capture_errors_queue(None),
            empty_djen_capture_errors_queue()
        );
        assert_eq!(
            normalize_djen_capture_errors_queue(Some(&json!("lixo"))),
            empty_djen_capture_errors_queue()
        );
        let term_a = json!({
            "id": "term-a", "oabUf": "RS", "oabNumber": "000123",
            "name": "Advogada Teste A", "registration": "OAB/RS 000123"
        });
        let term_b = json!({
            "id": "term-b", "oabUf": "SC", "oabNumber": "000456",
            "name": "Advogado Teste B", "registration": "OAB/SC 000456"
        });
        assert_eq!(term_key_for_capture_errors(&term_a), "term-a");
        assert_eq!(
            term_key_for_capture_errors(&json!({"oabUf": "RS", "oabNumber": "000123"})),
            "oab:RS:000123"
        );
        assert_eq!(term_key_for_capture_errors(&json!({"name": "Sem OAB"})), "");

        let primeira = reconcile_djen_capture_errors(
            None,
            &DjenCaptureReconciliation {
                attempted_terms: &[term_a.clone(), term_b.clone()],
                failures: &[json!({
                    "id": "term-a", "oabUf": "RS", "oabNumber": "000123",
                    "message": "DJEN limitou requisições (HTTP 429). Tente novamente em instantes."
                })],
                trigger: "scheduled",
                scope: "office",
                now: "2026-09-20T07:00:00.000Z",
            },
        );
        assert_eq!(primeira.terms.len(), 1);
        assert_eq!(primeira.terms[0].term_id, "term-a");
        assert_eq!(primeira.terms[0].attempts, 1);
        assert_eq!(
            primeira.updated_at.as_deref(),
            Some("2026-09-20T07:00:00.000Z")
        );
        let run = primeira.last_run.as_ref().unwrap();
        assert_eq!(run.term_count, 2);
        assert_eq!(run.failed_count, 1);
        assert_eq!(run.trigger, "scheduled");

        let primeira_valor = serde_json::to_value(&primeira).unwrap();
        let segunda = reconcile_djen_capture_errors(
            Some(&primeira_valor),
            &DjenCaptureReconciliation {
                attempted_terms: std::slice::from_ref(&term_a),
                failures: &[json!({
                    "id": "term-a", "oabUf": "RS", "oabNumber": "000123",
                    "message": "coleta parcial"
                })],
                trigger: "manual",
                scope: "office",
                now: "2026-09-20T19:00:00.000Z",
            },
        );
        assert_eq!(segunda.terms[0].attempts, 2);
        assert_eq!(
            segunda.terms[0].first_failed_at.as_deref(),
            Some("2026-09-20T07:00:00.000Z")
        );
        assert_eq!(
            segunda.terms[0].last_failed_at.as_deref(),
            Some("2026-09-20T19:00:00.000Z")
        );
        assert_eq!(segunda.terms[0].message, "coleta parcial");
        let segunda_valor = serde_json::to_value(&segunda).unwrap();

        let resolvida = reconcile_djen_capture_errors(
            Some(&segunda_valor),
            &DjenCaptureReconciliation {
                attempted_terms: std::slice::from_ref(&term_a),
                failures: &[],
                trigger: "retry",
                scope: "office",
                now: "2026-09-20T20:00:00.000Z",
            },
        );
        assert!(resolvida.terms.is_empty());

        let intacta = reconcile_djen_capture_errors(
            Some(&segunda_valor),
            &DjenCaptureReconciliation {
                attempted_terms: std::slice::from_ref(&term_b),
                failures: &[json!({"id": "term-a", "message": "falha fora do lote"})],
                trigger: "scheduled",
                scope: "office",
                now: "2026-09-21T07:00:00.000Z",
            },
        );
        assert_eq!(intacta.terms[0].attempts, 2);
        assert_eq!(intacta.last_run.as_ref().unwrap().failed_count, 1);
    }

    #[test]
    fn fila_limita_ordena_resume_e_filtra_privado() {
        let mut many = Vec::new();
        for i in 0..(DJEN_CAPTURE_ERRORS_LIMIT + 25) {
            many.push(json!({
                "id": format!("term-{i}"), "oabUf": "RS",
                "oabNumber": format!("{:06}", 100000 + i),
                "message": format!("falha {i}")
            }));
        }
        let caps = reconcile_djen_capture_errors(
            None,
            &DjenCaptureReconciliation {
                attempted_terms: &many,
                failures: &many,
                trigger: "scheduled",
                scope: "office",
                now: "2026-09-22T07:00:00.000Z",
            },
        );
        assert_eq!(caps.terms.len(), DJEN_CAPTURE_ERRORS_LIMIT);
        assert_eq!(
            caps.terms[0].last_failed_at.as_deref(),
            Some("2026-09-22T07:00:00.000Z")
        );
        assert_eq!(
            normalize_capture_error_message("  Falha\n\ncom   espaços  ", 200),
            "Falha com espaços"
        );
        assert_eq!(
            normalize_capture_error_message(&"x".repeat(500), 200)
                .chars()
                .count(),
            200
        );
        let resumo = summarize_djen_capture_errors(Some(&serde_json::to_value(&caps).unwrap()));
        assert_eq!(resumo.count, DJEN_CAPTURE_ERRORS_LIMIT);
        assert_eq!(resumo.last_run_trigger.as_deref(), Some("scheduled"));

        let fila_escopo = json!({
            "version": 1,
            "updatedAt": "2026-09-23T07:00:00.000Z",
            "lastRun": null,
            "terms": [
                {
                    "termId": "term-private", "oabUf": "RS", "oabNumber": "000123",
                    "name": "Advogada Teste", "registration": "OAB/RS 000123",
                    "scope": "private",
                    "message": "falha", "attempts": 1,
                    "firstFailedAt": "2026-09-23T07:00:00.000Z",
                    "lastFailedAt": "2026-09-23T07:00:00.000Z"
                },
                {
                    "termId": "term-office", "oabUf": "RS", "oabNumber": "000456",
                    "name": "Advogado Teste Dois", "registration": "OAB/RS 000456",
                    "scope": "office", "message": "falha", "attempts": 1,
                    "firstFailedAt": "2026-09-23T07:00:00.000Z",
                    "lastFailedAt": "2026-09-23T07:00:00.000Z"
                }
            ]
        });
        let termos = vec![
            json!({"id": "term-private", "scope": "private", "privateOwnerUserId": "usr-1"}),
            json!({"id": "term-office", "scope": "office"}),
        ];
        let dona = SessionIdentity {
            id: Some("usr-1".to_string()),
            user_id: None,
            username: None,
        };
        let vista_dona = filter_capture_errors_for_session(Some(&fila_escopo), &dona, &termos);
        let mut ids: Vec<String> = vista_dona.terms.iter().map(|t| t.term_id.clone()).collect();
        ids.sort();
        assert_eq!(ids, vec!["term-office", "term-private"]);
        let outra = SessionIdentity {
            id: Some("usr-2".to_string()),
            user_id: None,
            username: None,
        };
        let vista_outra = filter_capture_errors_for_session(Some(&fila_escopo), &outra, &termos);
        assert_eq!(vista_outra.terms.len(), 1);
        assert_eq!(vista_outra.terms[0].term_id, "term-office");
        let sem_termos = filter_capture_errors_for_session(Some(&fila_escopo), &dona, &[]);
        assert_eq!(sem_termos.terms.len(), 1);
    }

    #[test]
    fn djen_detecta_geo_blocked_cloudfront_403() {
        struct CloudFront403Client;
        impl HttpClient for CloudFront403Client {
            fn execute(
                &self,
                _request: &HttpRequest,
            ) -> Result<crate::http::HttpResponse, crate::http::TransportError> {
                let mut resp = crate::http::HttpResponse::new(
                    403,
                    "<html>The Amazon CloudFront distribution is configured to block access from your country.</html>",
                );
                resp.headers
                    .push(("server".to_string(), "CloudFront".to_string()));
                resp.headers
                    .push(("x-cache".to_string(), "Error from cloudfront".to_string()));
                Ok(resp)
            }
        }
        let query = DjenQuery::by_oab("000000", "RS", "2026-12-01", "2026-12-20");
        let err = fetch_djen_page(
            &CloudFront403Client,
            None,
            &query,
            1,
            50,
            &DjenFetchOptions::default(),
        )
        .expect_err("403 CloudFront deve classificar como GeoBlocked");
        assert_eq!(err.kind, DjenFetchErrorKind::GeoBlocked);
        assert_eq!(err.kind.as_str(), "geo_blocked");
        assert_eq!(err.status_code, Some(403));
        assert!(err.message.contains("CloudFront"));
        assert!(err.message.contains("ATRIUM_JUDICIAL_EGRESS_PROXY"));
    }
}
