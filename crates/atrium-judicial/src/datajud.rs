//! DataJud (API Pública do CNJ) — parser de processos, metadados e movimentos.
//!
//! Porta os contratos de `collector/adapters/datajud.mjs`:
//! - normalização de alias de tribunal (`api_publica_*`) e derivação pelo CNJ;
//! - requisições `POST/_search` com a chave pública fornecida em memória (sem
//!   embutir chave padrão no código) e leitura da chave na página oficial do
//!   CNJ;
//! - interpretação de `hits.hits[]._source`, metadados, polos/partes,
//!   advogados e movimentos;
//! - classificação de falhas por categoria (sem expor payload ou segredo);
//! - fluxo concreto [`search_datajud_processes`] sobre [`HttpClient`] com
//!   chave fornecida em runtime, limites/paginação (`size`/`from`), retry
//!   limitado com `Retry-After` e leitura opcional da chave na wiki oficial.
//!
//! Somente leitura: o módulo só monta consultas `_search` (GET da página da
//! chave e leitura de resposta). Processos com `nivelSigilo > 0` são contados
//! como restritos e não entram no resultado da busca pública.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::cnj::{clean_cnj, format_cnj};
use crate::dates::DateOnly;
use crate::error::{json_text, sanitize_error_message, JudicialError};
use crate::http::{parse_retry_after_ms, parse_url, HttpClient, HttpRequest, TransportErrorCode};
use crate::identities::normalize_document_identity;
use crate::text::collapse_whitespace;

/// Base da API Pública do DataJud (CNJ).
pub const DATAJUD_API_BASE: &str = "https://api-publica.datajud.cnj.jus.br";
/// Página oficial de onde a chave pública é lida (nunca embutida aqui).
pub const DATAJUD_KEY_PAGE: &str = "https://datajud-wiki.cnj.jus.br/api-publica/acesso/";
/// Host oficial da API.
pub const DATAJUD_API_HOST: &str = "api-publica.datajud.cnj.jus.br";
/// Host oficial da wiki de acesso.
pub const DATAJUD_KEY_PAGE_HOST: &str = "datajud-wiki.cnj.jus.br";

const USER_AGENT: &str = "ATRIUM/1.0 (+monitoramento-judicial-readonly)";
/// Variável de ambiente sugerida para a chave pública fornecida em runtime
/// (o valor nunca é embutido no crate).
pub const DATAJUD_API_KEY_ENV: &str = "DATAJUD_API_KEY";
pub const DATAJUD_SEARCH_TIMEOUT_MS: u64 = 45_000;
/// Teto operacional planejado para a orquestração multi-lote do chamador
/// (mesmo limite do adaptador do Senda); o fluxo unitário limita o lote a
/// [`DATAJUD_MAX_BATCH_SIZE`] e a orquestração fica no servidor.
pub const DATAJUD_MAX_PROCESSES_PER_RUN: usize = 250;
/// Tamanho máximo de um lote `_search` por alias.
pub const DATAJUD_MAX_BATCH_SIZE: usize = 20;
/// Teto de `size` por requisição `_search`.
pub const DATAJUD_MAX_PAGE_SIZE: usize = 200;
/// Teto de `from` (janela padrão do Elasticsearch).
pub const DATAJUD_MAX_FROM: usize = 10_000;
const DATAJUD_MIN_BATCH_SIZE: usize = 2;

const STATE_ALIASES: [(&str, &str); 27] = [
    ("01", "tjac"),
    ("02", "tjal"),
    ("03", "tjap"),
    ("04", "tjam"),
    ("05", "tjba"),
    ("06", "tjce"),
    ("07", "tjdft"),
    ("08", "tjes"),
    ("09", "tjgo"),
    ("10", "tjma"),
    ("11", "tjmt"),
    ("12", "tjms"),
    ("13", "tjmg"),
    ("14", "tjpa"),
    ("15", "tjpb"),
    ("16", "tjpr"),
    ("17", "tjpe"),
    ("18", "tjpi"),
    ("19", "tjrj"),
    ("20", "tjrn"),
    ("21", "tjrs"),
    ("22", "tjro"),
    ("23", "tjrr"),
    ("24", "tjsc"),
    ("25", "tjse"),
    ("26", "tjsp"),
    ("27", "tjto"),
];

const TRE_ALIASES: [(&str, &str); 27] = [
    ("01", "tre-ac"),
    ("02", "tre-al"),
    ("03", "tre-ap"),
    ("04", "tre-am"),
    ("05", "tre-ba"),
    ("06", "tre-ce"),
    ("07", "tre-df"),
    ("08", "tre-es"),
    ("09", "tre-go"),
    ("10", "tre-ma"),
    ("11", "tre-mt"),
    ("12", "tre-ms"),
    ("13", "tre-mg"),
    ("14", "tre-pa"),
    ("15", "tre-pb"),
    ("16", "tre-pr"),
    ("17", "tre-pe"),
    ("18", "tre-pi"),
    ("19", "tre-rj"),
    ("20", "tre-rn"),
    ("21", "tre-rs"),
    ("22", "tre-ro"),
    ("23", "tre-rr"),
    ("24", "tre-sc"),
    ("25", "tre-se"),
    ("26", "tre-sp"),
    ("27", "tre-to"),
];

const STATE_MILITARY_ALIASES: [(&str, &str); 3] =
    [("13", "tjmmg"), ("21", "tjmrs"), ("26", "tjmsp")];
const SUPERIOR_ALIASES: [&str; 4] = ["tst", "tse", "stj", "stm"];
const FEDERAL_ALIASES: [&str; 6] = ["trf1", "trf2", "trf3", "trf4", "trf5", "trf6"];

static API_KEY_PREFIX_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*(?:authorization\s*:\s*)?apikey\s+").ok());
static WIKI_KEY_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:authorization\s*:\s*)?apikey\s+([A-Za-z0-9_+/=.\-]{20,500})").ok()
});

fn lookup_tabela(tabela: &[(&'static str, &'static str)], chave: &str) -> Option<&'static str> {
    tabela
        .iter()
        .find(|(codigo, _)| *codigo == chave)
        .map(|(_, alias)| *alias)
}

fn aliases_trabalhistas() -> Vec<&'static str> {
    // TRTs de 1 a 24; usamos strings estáticas via tabela explícita.
    const TRTS: [&str; 24] = [
        "trt1", "trt2", "trt3", "trt4", "trt5", "trt6", "trt7", "trt8", "trt9", "trt10", "trt11",
        "trt12", "trt13", "trt14", "trt15", "trt16", "trt17", "trt18", "trt19", "trt20", "trt21",
        "trt22", "trt23", "trt24",
    ];
    TRTS.to_vec()
}

/// Relação completa de aliases de tribunal aceitos pela API Pública do DataJud
/// (inclui CJF; os códigos TR seguem a Resolução CNJ 65/2008).
pub fn datajud_tribunal_aliases() -> Vec<&'static str> {
    let mut aliases: Vec<&'static str> = Vec::with_capacity(92);
    aliases.extend(SUPERIOR_ALIASES);
    aliases.extend(FEDERAL_ALIASES);
    aliases.extend(STATE_ALIASES.iter().map(|(_, alias)| *alias));
    aliases.extend(aliases_trabalhistas());
    aliases.extend(TRE_ALIASES.iter().map(|(_, alias)| *alias));
    aliases.extend(STATE_MILITARY_ALIASES.iter().map(|(_, alias)| *alias));
    aliases.push("cjf");
    aliases
}

/// `true` quando o alias já normalizado pertence à relação oficial.
pub fn is_known_datajud_alias(alias: &str) -> bool {
    if alias == "cjf"
        || SUPERIOR_ALIASES.contains(&alias)
        || FEDERAL_ALIASES.contains(&alias)
        || aliases_trabalhistas().contains(&alias)
    {
        return true;
    }
    STATE_ALIASES.iter().any(|(_, a)| *a == alias)
        || TRE_ALIASES.iter().any(|(_, a)| *a == alias)
        || STATE_MILITARY_ALIASES.iter().any(|(_, a)| *a == alias)
}

/// Endpoints públicos por alias (`https://api-publica.datajud.cnj.jus.br/api_publica_<alias>/_search`).
pub fn datajud_public_endpoints() -> BTreeMap<String, String> {
    datajud_tribunal_aliases()
        .into_iter()
        .map(|alias| {
            (
                alias.to_string(),
                format!("{DATAJUD_API_BASE}/api_publica_{alias}/_search"),
            )
        })
        .collect()
}

fn remover_prefixo_ci(valor: &str, prefixo: &str) -> Option<String> {
    if valor.len() < prefixo.len() {
        return None;
    }
    let inicio = valor.get(..prefixo.len())?;
    if inicio.eq_ignore_ascii_case(prefixo) {
        valor.get(prefixo.len()..).map(str::to_string)
    } else {
        None
    }
}

/// Normaliza sigla, alias ou URL parcial para o alias vivo do DataJud
/// (ex.: `TRE-RS`/`TRERS` → `tre-rs`; `tre-dft` → `tre-df`;
/// `api_publica_tjrs` → `tjrs`). Devolve vazio quando desconhecido.
pub fn normalize_datajud_alias(valor: &str) -> String {
    let mut limpo = valor.trim().to_ascii_lowercase();
    if limpo.is_empty() {
        return String::new();
    }
    if limpo.starts_with("http://") || limpo.starts_with("https://") {
        if let Some(url) = parse_url(&limpo) {
            limpo = url.path;
        } else {
            return String::new();
        }
    }
    if limpo.starts_with('/') {
        limpo = limpo.trim_start_matches('/').to_string();
    }
    if let Some(sem_sufixo) = limpo.strip_suffix("/_search") {
        limpo = sem_sufixo.to_string();
    }
    if let Some(sem_prefixo) = remover_prefixo_ci(&limpo, "api_publica_") {
        limpo = sem_prefixo;
    }
    limpo = limpo.trim().to_string();
    if matches!(limpo.as_str(), "tre-dft" | "tredft" | "tredf") {
        return "tre-df".to_string();
    }
    if limpo.len() == 5 && limpo.starts_with("tre") {
        let sufixo = &limpo[3..];
        if sufixo.chars().all(|c| c.is_ascii_lowercase()) {
            limpo = format!("tre-{sufixo}");
        }
    }
    if is_known_datajud_alias(&limpo) {
        limpo
    } else {
        String::new()
    }
}

/// Remove prefixo `Authorization: APIKey ` de uma chave colada por engano e
/// apara espaços; não altera o conteúdo do segredo em si.
pub fn normalize_api_key(valor: &str) -> String {
    let bruto = valor.trim();
    if let Some(re) = API_KEY_PREFIX_RE.as_ref() {
        if let Some(captura) = re.find(bruto) {
            return bruto[captura.end()..].trim().to_string();
        }
    }
    bruto.to_string()
}

/// Deriva o alias DataJud de um CNJ de 20 dígitos. Devolve `None` para
/// segmentos sem índice público (STF, CNJ, CSJT, circunscrições militares).
pub fn alias_for_process(cnj: &str) -> Option<String> {
    let digitos = clean_cnj(cnj);
    if digitos.len() != 20 {
        return None;
    }
    let justica = &digitos[13..14];
    let tribunal = &digitos[14..16];
    let numero_tribunal: u32 = tribunal.parse().ok()?;
    match justica {
        "1" | "2" => None,
        "3" => (tribunal == "00").then(|| "stj".to_string()),
        "4" => {
            if tribunal == "90" {
                Some("cjf".to_string())
            } else if (1..=6).contains(&numero_tribunal) {
                Some(format!("trf{numero_tribunal}"))
            } else {
                None
            }
        }
        "5" => {
            if tribunal == "00" {
                Some("tst".to_string())
            } else if (1..=24).contains(&numero_tribunal) {
                Some(format!("trt{numero_tribunal}"))
            } else {
                None
            }
        }
        "6" => {
            if tribunal == "00" {
                Some("tse".to_string())
            } else {
                lookup_tabela(&TRE_ALIASES, tribunal).map(str::to_string)
            }
        }
        "7" => (tribunal == "00").then(|| "stm".to_string()),
        "8" => lookup_tabela(&STATE_ALIASES, tribunal).map(str::to_string),
        "9" => lookup_tabela(&STATE_MILITARY_ALIASES, tribunal).map(str::to_string),
        _ => None,
    }
}

/// Extrai a chave pública da página oficial da wiki do CNJ, sem embutir valor
/// padrão. Devolve vazio quando não encontrada.
pub fn extract_public_key_from_wiki_html(html: &str) -> String {
    let texto = crate::text::html_to_text(html);
    let Some(re) = WIKI_KEY_RE.as_ref() else {
        return String::new();
    };
    let Some(capturas) = re.captures(&texto) else {
        return String::new();
    };
    let Some(candidato) = capturas.get(1) else {
        return String::new();
    };
    normalize_api_key(candidato.as_str())
}

/// Endpoint de busca de um alias normalizado.
pub fn datajud_search_endpoint(alias: &str) -> Option<String> {
    let normalizado = normalize_datajud_alias(alias);
    if normalizado.is_empty() {
        None
    } else {
        Some(format!(
            "{DATAJUD_API_BASE}/api_publica_{normalizado}/_search"
        ))
    }
}

/// Requisição `GET` da página oficial da chave pública (HTTPS obrigatório).
pub fn build_datajud_key_page_request(
    url_override: Option<&str>,
) -> Result<HttpRequest, JudicialError> {
    let bruto = url_override.unwrap_or(DATAJUD_KEY_PAGE);
    let url = parse_url(bruto).ok_or(JudicialError::EndpointNotAllowed)?;
    if !url.is_https()
        || url.host != DATAJUD_KEY_PAGE_HOST
        || url.username.is_some()
        || url.password.is_some()
    {
        return Err(JudicialError::EndpointNotAllowed);
    }
    Ok(HttpRequest::get(url.to_url_string())
        .with_header("Accept", "text/html")
        .with_header("User-Agent", USER_AGENT))
}

fn processo_digitos(valor: &str) -> Option<String> {
    let digitos = clean_cnj(valor);
    (digitos.len() == 20).then_some(digitos)
}

fn corpo_busca_datajud(
    aliases_e_numeros: &[(String, String)],
    size: Option<usize>,
    from: Option<usize>,
) -> Value {
    let tamanho_padrao = if aliases_e_numeros.len() == 1 {
        10usize
    } else {
        (aliases_e_numeros.len() * 5).clamp(10, DATAJUD_MAX_PAGE_SIZE)
    };
    let tamanho = size
        .unwrap_or(tamanho_padrao)
        .clamp(1, DATAJUD_MAX_PAGE_SIZE);
    let mut corpo = if aliases_e_numeros.len() == 1 {
        json!({
            "size": tamanho,
            "query": { "match": { "numeroProcesso": aliases_e_numeros[0].1 } }
        })
    } else {
        let should: Vec<Value> = aliases_e_numeros
            .iter()
            .map(|(_, digits)| json!({ "match": { "numeroProcesso": digits } }))
            .collect();
        json!({
            "size": tamanho,
            "query": {
                "bool": {
                    "should": should,
                    "minimum_should_match": 1
                }
            }
        })
    };
    if let (Some(inicio), Some(objeto)) = (from, corpo.as_object_mut()) {
        objeto.insert("from".to_string(), json!(inicio));
    }
    corpo
}

fn validar_api_base_datajud(
    api_base: &str,
    allow_loopback_http: bool,
) -> Result<String, JudicialError> {
    let bruto = api_base.trim().trim_end_matches('/');
    if bruto.is_empty() {
        return Err(JudicialError::EndpointNotAllowed);
    }
    let partes = parse_url(bruto).ok_or(JudicialError::EndpointNotAllowed)?;
    if partes.username.is_some()
        || partes.password.is_some()
        || partes.query.is_some()
        || partes.fragment.is_some()
    {
        return Err(JudicialError::EndpointNotAllowed);
    }
    let oficial_https = partes.is_https() && partes.host.eq_ignore_ascii_case(DATAJUD_API_HOST);
    let loopback =
        partes.scheme.eq_ignore_ascii_case("http") && partes.host.eq_ignore_ascii_case("127.0.0.1");
    if !oficial_https && !(allow_loopback_http && loopback) {
        return Err(JudicialError::EndpointNotAllowed);
    }
    Ok(bruto.to_string())
}

/// Monta a consulta `POST /api_publica_<alias>/_search` para um ou mais
/// processos do mesmo tribunal. Exige alias conhecido, CNJs com 20 dígitos e
/// chave pública não vazia (o segredo fica só em memória e é redigido no Debug).
pub fn build_datajud_search_request(
    alias: &str,
    numbers: &[String],
    api_key: &str,
) -> Result<HttpRequest, JudicialError> {
    build_datajud_search_request_paged_internal(
        DATAJUD_API_BASE,
        false,
        alias,
        numbers,
        api_key,
        None,
        None,
    )
}

/// Igual a [`build_datajud_search_request`], aceitando `size`/`from` dentro dos
/// limites públicos (`1..=200` e `0..=10000`). `from`/`size` nulos preservam o
/// corpo padrão do Senda.
pub fn build_datajud_search_request_paged(
    alias: &str,
    numbers: &[String],
    api_key: &str,
    size: Option<usize>,
    from: Option<usize>,
) -> Result<HttpRequest, JudicialError> {
    build_datajud_search_request_paged_internal(
        DATAJUD_API_BASE,
        false,
        alias,
        numbers,
        api_key,
        size,
        from,
    )
}

/// Variante com base explícita (produção usa `DATAJUD_API_BASE`; testes
/// sintéticos usam `http://127.0.0.1[:porta]`, exigindo allowlist e
/// `allow_insecure_loopback` no [`crate::http::ConcreteHttpClient`]).
pub fn build_datajud_search_request_paged_at(
    api_base: &str,
    alias: &str,
    numbers: &[String],
    api_key: &str,
    size: Option<usize>,
    from: Option<usize>,
) -> Result<HttpRequest, JudicialError> {
    build_datajud_search_request_paged_internal(api_base, true, alias, numbers, api_key, size, from)
}

fn build_datajud_search_request_paged_internal(
    api_base: &str,
    allow_loopback_http: bool,
    alias: &str,
    numbers: &[String],
    api_key: &str,
    size: Option<usize>,
    from: Option<usize>,
) -> Result<HttpRequest, JudicialError> {
    let base = validar_api_base_datajud(api_base, allow_loopback_http)?;
    let alias_normalizado = normalize_datajud_alias(alias);
    if alias_normalizado.is_empty() {
        return Err(JudicialError::UnknownSource);
    }
    if numbers.is_empty() {
        return Err(JudicialError::InvalidTerm(
            "Informe ao menos um número de processo (CNJ) para a consulta DataJud.".to_string(),
        ));
    }
    if let Some(inicio) = from {
        if inicio > DATAJUD_MAX_FROM {
            return Err(JudicialError::InvalidWindow(format!(
                "O deslocamento (from) da consulta DataJud excede o limite de {DATAJUD_MAX_FROM}."
            )));
        }
    }
    let mut numeros = Vec::with_capacity(numbers.len());
    for numero in numbers {
        let Some(digitos) = processo_digitos(numero) else {
            return Err(JudicialError::InvalidCnj);
        };
        numeros.push((alias_normalizado.clone(), digitos));
    }
    let chave = normalize_api_key(api_key);
    if chave.is_empty() {
        return Err(JudicialError::NotAuthenticated);
    }
    let url = format!("{base}/api_publica_{alias_normalizado}/_search");
    let tamanho = size.map(|valor| valor.clamp(1, DATAJUD_MAX_PAGE_SIZE));
    let corpo = serde_json::to_string(&corpo_busca_datajud(&numeros, tamanho, from))
        .map_err(|_| JudicialError::parse("DataJud", "Falha ao serializar consulta."))?;
    Ok(HttpRequest::post_json(url, corpo)
        .with_header("Accept", "application/json")
        .with_header("Content-Type", "application/json")
        .with_header("Authorization", format!("APIKey {chave}"))
        .with_header("User-Agent", USER_AGENT)
        .with_secret(chave))
}

/// Agrupa números por alias para consulta em lote. Números sem alias público
/// são devolvidos à parte (`sem_alias`).
pub fn group_datajud_queries(
    numbers: &[String],
    batch_size: usize,
) -> (BTreeMap<String, Vec<Vec<String>>>, Vec<String>) {
    let tamanho = batch_size.clamp(DATAJUD_MIN_BATCH_SIZE, DATAJUD_MAX_BATCH_SIZE);
    let mut grupos: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut sem_alias = Vec::new();
    let mut vistos = BTreeSet::new();
    for numero in numbers {
        let Some(digitos) = processo_digitos(numero) else {
            sem_alias.push(numero.clone());
            continue;
        };
        if !vistos.insert(digitos.clone()) {
            continue;
        }
        let Some(alias) = alias_for_process(&digitos) else {
            sem_alias.push(digitos);
            continue;
        };
        grupos.entry(alias).or_default().push(digitos);
    }
    let lotes = grupos
        .into_iter()
        .map(|(alias, lista)| {
            let mut lotes = Vec::new();
            let mut cursor = 0;
            while cursor < lista.len() {
                let fim = (cursor + tamanho).min(lista.len());
                lotes.push(lista[cursor..fim].to_vec());
                cursor = fim;
            }
            (alias, lotes)
        })
        .collect();
    (lotes, sem_alias)
}

// ---------------------------------------------------------------------
// Normalização de datas/valores e parser de processo
// ---------------------------------------------------------------------

fn texto_ou_vazio(objeto: &Value, chaves: &[&str]) -> String {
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

fn normalizar_texto(valor: &str) -> String {
    collapse_whitespace(valor, usize::MAX / 2)
}

/// Converte instante ISO/brasileiro simples em UTC fixo (`AAAA-MM-DDTHH:MM:SS.mmmZ`).
/// Datas sem fuso são tratadas como UTC para manter o parser determinístico.
pub fn normalize_datajud_datetime(valor: &str) -> Option<String> {
    let texto = valor.trim();
    if texto.is_empty() {
        return None;
    }
    let data = DateOnly::parse_iso_prefix(texto)?;
    let resto = if texto.len() >= 10 {
        texto.get(10..).unwrap_or("")
    } else {
        ""
    };
    let resto = resto.trim_start_matches(['T', 't', ' ']);
    let (hora_minuto_segundo, fuso) = separar_hora_fuso(resto);
    let (horas, minutos, segundos, millis) = hora_minuto_segundo?;
    let offset_segundos = fuso.unwrap_or(0);
    let total = data.to_days() * 86_400
        + i64::from(horas) * 3_600
        + i64::from(minutos) * 60
        + i64::from(segundos)
        - offset_segundos;
    let dias = total.div_euclid(86_400);
    let segundos_dia = total.rem_euclid(86_400);
    let data_utc = DateOnly::from_days(dias);
    let h = segundos_dia / 3_600;
    let m = (segundos_dia % 3_600) / 60;
    let s = segundos_dia % 60;
    Some(format!(
        "{}T{:02}:{:02}:{:02}.{:03}Z",
        data_utc.to_iso_string(),
        h,
        m,
        s,
        millis
    ))
}

type HoraMinutoSegundoMillis = (u32, u32, u32, u32);

fn separar_hora_fuso(resto: &str) -> (Option<HoraMinutoSegundoMillis>, Option<i64>) {
    if resto.is_empty() {
        return (Some((0, 0, 0, 0)), Some(0));
    }
    let mut fuso: Option<i64> = None;
    let mut parte_tempo = resto;
    for (indice, c) in resto.char_indices() {
        if indice == 0 {
            continue;
        }
        if matches!(c, 'Z' | 'z') {
            fuso = Some(0);
            parte_tempo = &resto[..indice];
            break;
        }
        if c == '+' || c == '-' {
            fuso = Some(parse_offset(&resto[indice..]).unwrap_or(i64::MAX));
            parte_tempo = &resto[..indice];
            break;
        }
    }
    if fuso == Some(i64::MAX) {
        return (None, None);
    }
    let (hms, fracao) = match parte_tempo.split_once('.') {
        Some((hms, fracao)) => (hms, Some(fracao)),
        None => (parte_tempo, None),
    };
    let partes: Vec<&str> = hms.split(':').collect();
    if partes.len() < 2 || partes.len() > 3 {
        return (None, None);
    }
    let horas = partes[0].trim().parse::<u32>().ok();
    let minutos = partes[1].trim().parse::<u32>().ok();
    let segundos = if partes.len() == 3 {
        partes[2].trim().parse::<u32>().ok()
    } else {
        Some(0)
    };
    let millis = match fracao {
        Some(digitos) => {
            let limpo: String = digitos
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .take(3)
                .collect();
            if limpo.is_empty() {
                Some(0)
            } else {
                format!("{limpo:0<3}").parse::<u32>().ok()
            }
        }
        None => Some(0),
    };
    let Some(horas) = horas else {
        return (None, None);
    };
    let Some(minutos) = minutos else {
        return (None, None);
    };
    let Some(segundos) = segundos else {
        return (None, None);
    };
    let Some(millis) = millis else {
        return (None, None);
    };
    if horas > 23 || minutos > 59 || segundos > 59 {
        return (None, None);
    }
    (Some((horas, minutos, segundos, millis)), fuso)
}

fn parse_offset(texto: &str) -> Option<i64> {
    if !texto.is_ascii() {
        return None;
    }
    let sinal = match texto.chars().next()? {
        '+' => 1i64,
        '-' => -1i64,
        _ => return None,
    };
    let resto = texto.get(1..)?;
    let (horas, minutos) = if let Some((h, m)) = resto.split_once(':') {
        (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
    } else if resto.len() >= 4 {
        (
            resto.get(..2)?.parse::<i64>().ok()?,
            resto.get(2..4)?.parse::<i64>().ok()?,
        )
    } else if resto.len() == 2 {
        (resto.parse::<i64>().ok()?, 0)
    } else {
        return None;
    };
    if horas > 23 || minutos > 59 {
        return None;
    }
    Some(sinal * (horas * 3_600 + minutos * 60))
}

/// Converte `dataAjuizamento` (AAAAMMDD, opcionalmente com sufixo) para
/// `AAAA-MM-DD`, validando o calendário. Vazio quando inválida.
pub fn datajud_filed_at(valor: &str) -> String {
    let bruto: String = valor.chars().filter(|c| c.is_ascii_digit()).collect();
    if bruto.len() < 8 {
        return String::new();
    }
    let ano = bruto[0..4].parse::<i32>().ok();
    let mes = bruto[4..6].parse::<u32>().ok();
    let dia = bruto[6..8].parse::<u32>().ok();
    match (ano, mes, dia) {
        (Some(ano), Some(mes), Some(dia)) => DateOnly::new(ano, mes, dia)
            .map(|d| d.to_iso_string())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn datajud_secrecy_level(record: &Value) -> u64 {
    let Some(valor) = record.get("nivelSigilo") else {
        return 0;
    };
    let nivel = match valor {
        Value::Null => return 0,
        Value::Bool(true) => 1.0,
        Value::Bool(false) => 0.0,
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::String(s) => match s.trim().parse::<f64>() {
            Ok(n) => n,
            Err(_) => return 1,
        },
        _ => return 1,
    };
    if !nivel.is_finite() {
        return 1;
    }
    if nivel < 0.0 {
        return 1;
    }
    if nivel == 0.0 {
        return 0;
    }
    nivel.ceil().min(u64::MAX as f64) as u64
}

fn unique_strings(valores: Vec<String>) -> Vec<String> {
    let mut vistos = BTreeSet::new();
    let mut resultado = Vec::new();
    for valor in valores {
        let limpo = normalizar_texto(&valor);
        if limpo.is_empty() {
            continue;
        }
        if vistos.insert(limpo.clone()) {
            resultado.push(limpo);
        }
    }
    resultado
}

fn flatten_assuntos(raw: &Value) -> Vec<Value> {
    let mut resultado = Vec::new();
    match raw {
        Value::Array(itens) => {
            for item in itens {
                if item.is_array() || item.is_object() {
                    resultado.extend(flatten_assuntos(item));
                }
            }
        }
        Value::Object(_) => resultado.push(raw.clone()),
        _ => {}
    }
    resultado
}

fn normalizar_lista_textos(raw: Option<&Value>) -> Vec<String> {
    let itens: Vec<Value> = match raw {
        Some(Value::Array(lista)) => lista.clone(),
        Some(valor @ (Value::String(_) | Value::Number(_))) => vec![valor.clone()],
        _ => Vec::new(),
    };
    unique_strings(itens.iter().map(json_text).collect())
}

fn process_format(record: &Value) -> Option<String> {
    let nome = normalizar_texto(&json_text(
        record
            .get("formato")
            .and_then(|f| f.get("nome"))
            .unwrap_or(&Value::Null),
    ));
    (!nome.is_empty()).then_some(nome)
}

fn court_system(record: &Value) -> Option<String> {
    let nome = normalizar_texto(&json_text(
        record
            .get("sistema")
            .and_then(|s| s.get("nome"))
            .unwrap_or(&Value::Null),
    ));
    if nome.is_empty() {
        return None;
    }
    let minusculo: String = nome
        .chars()
        .map(crate::text::strip_accents_char)
        .flat_map(char::to_lowercase)
        .collect();
    if minusculo == "invalido" {
        None
    } else {
        Some(nome)
    }
}

fn optional_string(valor: &Value) -> Option<String> {
    match valor {
        Value::String(s) if !s.trim().is_empty() => Some(normalizar_texto(s)),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Órgão julgador de um movimento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudMovementOrgan {
    pub code: String,
    pub name: String,
}

/// Complemento tabelado de um movimento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudMovementComplement {
    pub code: String,
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Movimento processual normalizado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudMovement {
    pub code: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organ: Option<DataJudMovementOrgan>,
    pub complements: Vec<DataJudMovementComplement>,
}

/// Advogado declarado em uma parte do DataJud.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudLawyer {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uf: Option<String>,
}

/// Parte processual extraída de `dadosBasicos.polo`/`polos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudParty {
    pub pole: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mobile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub district: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zip: Option<String>,
    pub lawyers: Vec<DataJudLawyer>,
}

/// Processo/metadados/movimentos normalizados do DataJud.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudProcess {
    pub number: String,
    pub process_digits: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub court: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub judicial_degree: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub subject_codes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub court_system: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub judicial_unit_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub municipality_ibge_code: Option<String>,
    pub police_reports: Vec<String>,
    pub police_inquiries: Vec<String>,
    pub movements: Vec<DataJudMovement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_movement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_movement_at: Option<String>,
    pub parties: Vec<DataJudParty>,
    pub secrecy_level: u64,
}

fn parse_party_lawyers(party: &Value) -> Vec<DataJudLawyer> {
    let mut brutos = Vec::new();
    if let Some(lista) = party.get("advogado").and_then(Value::as_array) {
        brutos.extend(lista.iter().cloned());
    }
    if let Some(lista) = party.get("advogados").and_then(Value::as_array) {
        brutos.extend(lista.iter().cloned());
    }
    let mut advogados = Vec::new();
    let mut vistos = BTreeSet::new();
    for bruto in brutos {
        let nome = normalizar_texto(&texto_ou_vazio(&bruto, &["nome"]));
        let inscricao = texto_ou_vazio(&bruto, &["inscricao", "numero", "oab"]);
        let oab: Option<String> = {
            let digitos: String = inscricao.chars().filter(|c| c.is_ascii_digit()).collect();
            (!digitos.is_empty()).then_some(digitos)
        };
        let uf_bruta = texto_ou_vazio(&bruto, &["uf", "oabUf"]);
        let mut uf = normalizar_texto(&uf_bruta).to_ascii_uppercase();
        if uf.len() != 2 || !uf.chars().all(|c| c.is_ascii_alphabetic()) {
            uf = extrair_uf_oab(&inscricao).unwrap_or_default();
        }
        if nome.is_empty() && oab.is_none() {
            continue;
        }
        let chave = format!(
            "{}|{}|{}",
            normalize_document_identity(&nome),
            oab.as_deref().unwrap_or(""),
            uf
        );
        if !vistos.insert(chave) {
            continue;
        }
        advogados.push(DataJudLawyer {
            name: nome,
            oab,
            uf: (!uf.is_empty()).then_some(uf),
        });
    }
    advogados
}

fn extrair_uf_oab(texto: &str) -> Option<String> {
    // Procura "OAB/RS 000000" ou "OAB RS 000000".
    let maiusculo = texto.to_ascii_uppercase();
    let indice = maiusculo.find("OAB")?;
    let resto = maiusculo
        .get(indice + 3..)?
        .trim_start_matches(['/', ':', '-', ' ']);
    let uf: String = resto
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .take(2)
        .collect();
    (uf.len() == 2).then_some(uf)
}

fn parse_parties(record: &Value) -> Vec<DataJudParty> {
    let polos = record
        .get("dadosBasicos")
        .and_then(|basicos| basicos.get("polo"))
        .and_then(Value::as_array)
        .or_else(|| record.get("polos").and_then(Value::as_array));
    let Some(polos) = polos else {
        return Vec::new();
    };
    let mut partes = Vec::new();
    for polo in polos {
        let polo_nome =
            normalizar_texto(&texto_ou_vazio(polo, &["polo", "tipoPolo"])).to_ascii_uppercase();
        let Some(lista) = polo.get("partes").and_then(Value::as_array) else {
            continue;
        };
        for parte in lista {
            let pessoa = parte
                .get("pessoa")
                .filter(|valor| valor.is_object())
                .unwrap_or(parte);
            let nome = normalizar_texto(&texto_ou_vazio(pessoa, &["nome"]));
            if nome.is_empty() {
                continue;
            }
            let documento = {
                let bruto = texto_ou_vazio(
                    pessoa,
                    &["numeroDocumentoPrincipal", "documento", "cpf", "cnpj"],
                );
                if bruto.is_empty() {
                    texto_ou_vazio(parte, &["numeroDocumentoPrincipal", "documento"])
                } else {
                    bruto
                }
            };
            let endereco = pessoa.get("endereco");
            let endereco_texto = match endereco {
                Some(Value::String(s)) => Some(normalizar_texto(s)),
                Some(Value::Object(mapa)) => {
                    let partes_endereco: Vec<String> = ["logradouro", "numero", "complemento"]
                        .iter()
                        .filter_map(|chave| {
                            mapa.get(*chave)
                                .map(json_text)
                                .map(|v| v.trim().to_string())
                                .filter(|v| !v.is_empty())
                        })
                        .collect();
                    if partes_endereco.is_empty() {
                        None
                    } else {
                        Some(partes_endereco.join(", "))
                    }
                }
                _ => None,
            };
            let do_endereco = |chaves: &[&str]| -> Option<String> {
                endereco
                    .and_then(Value::as_object)
                    .and_then(|mapa| chaves.iter().find_map(|chave| mapa.get(*chave)))
                    .map(json_text)
                    .map(|v| normalizar_texto(&v))
                    .filter(|v| !v.is_empty())
            };
            let opt = |chaves: &[&str]| -> Option<String> {
                let valor = texto_ou_vazio(pessoa, chaves);
                let normalizado = normalizar_texto(&valor);
                (!normalizado.is_empty()).then_some(normalizado)
            };
            let opt_com_endereco = |chaves: &[&str], chaves_endereco: &[&str]| -> Option<String> {
                opt(chaves).or_else(|| do_endereco(chaves_endereco))
            };
            partes.push(DataJudParty {
                pole: polo_nome.clone(),
                name: nome,
                document: (!documento.is_empty()).then_some(documento),
                rg: opt(&["rg"]),
                mobile: opt(&["celular"]),
                phone: opt(&["telefone"]),
                email: opt(&["email"]),
                city: opt_com_endereco(&["cidade"], &["municipio"]),
                state: opt_com_endereco(&["uf", "estado"], &["uf"]),
                address: endereco_texto.filter(|v| !v.is_empty()),
                district: opt_com_endereco(&["bairro"], &["bairro"]),
                zip: opt_com_endereco(&["cep"], &["cep"]),
                lawyers: parse_party_lawyers(parte),
            });
        }
    }
    partes
}

fn parse_movements(record: &Value) -> Vec<DataJudMovement> {
    let Some(lista) = record.get("movimentos").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut movimentos: Vec<DataJudMovement> = lista
        .iter()
        .map(|item| {
            let codigo = json_text(item.get("codigo").unwrap_or(&Value::Null));
            let nome = normalizar_texto(&texto_ou_vazio(item, &["nome"]));
            let at = normalize_datajud_datetime(&texto_ou_vazio(item, &["dataHora"]));
            let organ = item
                .get("orgaoJulgador")
                .filter(|valor| valor.is_object())
                .and_then(|orgao| {
                    let codigo_orgao = orgao.get("codigoOrgao").map(json_text);
                    let nome_orgao = normalizar_texto(&texto_ou_vazio(orgao, &["nomeOrgao"]));
                    if codigo_orgao.is_none() && nome_orgao.is_empty() {
                        return None;
                    }
                    Some(DataJudMovementOrgan {
                        code: codigo_orgao.unwrap_or_default(),
                        name: nome_orgao,
                    })
                });
            let complements = item
                .get("complementosTabelados")
                .and_then(Value::as_array)
                .map(|lista| {
                    lista
                        .iter()
                        .take(5)
                        .map(|complemento| {
                            let descricao =
                                normalizar_texto(&texto_ou_vazio(complemento, &["descricao"]));
                            DataJudMovementComplement {
                                code: json_text(complemento.get("codigo").unwrap_or(&Value::Null)),
                                name: normalizar_texto(&texto_ou_vazio(complemento, &["nome"])),
                                value: json_text(complemento.get("valor").unwrap_or(&Value::Null)),
                                description: (!descricao.is_empty()).then_some(descricao),
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            DataJudMovement {
                code: codigo,
                name: nome,
                at,
                organ,
                complements,
            }
        })
        .collect();
    movimentos.sort_by(|a, b| {
        let at_a = a.at.as_deref().unwrap_or("");
        let at_b = b.at.as_deref().unwrap_or("");
        at_b.cmp(at_a)
    });
    movimentos
}

/// Interpreta um `_source` do DataJud. `fallback_number` é usado quando o
/// documento não repete `numeroProcesso` (como no coletor do Senda).
pub fn parse_datajud_record(
    record: &Value,
    fallback_number: Option<&str>,
) -> Result<DataJudProcess, JudicialError> {
    if !record.is_object() {
        return Err(JudicialError::parse(
            "DataJud",
            "Registro de processo não é um objeto JSON.",
        ));
    }
    let numero_bruto = texto_ou_vazio(record, &["numeroProcesso"]);
    let numero_final = if !numero_bruto.is_empty() {
        numero_bruto
    } else {
        fallback_number.unwrap_or("").to_string()
    };
    let digitos = processo_digitos(&numero_final).ok_or(JudicialError::InvalidCnj)?;
    let number = format_cnj(&digitos);
    let alias = alias_for_process(&digitos);
    let updated_at = normalize_datajud_datetime(&texto_ou_vazio(
        record,
        &["dataHoraUltimaAtualizacao", "@timestamp"],
    ));
    let orgao = record.get("orgaoJulgador");
    let tribunal = normalizar_texto(&texto_ou_vazio(record, &["tribunal"]));
    let grau = normalizar_texto(&texto_ou_vazio(record, &["grau"]));
    let orgao_nome = normalizar_texto(&texto_ou_vazio(orgao.unwrap_or(&Value::Null), &["nome"]));
    let court_bruto = [tribunal, grau.clone(), orgao_nome]
        .into_iter()
        .filter(|parte| !parte.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    let court = (!court_bruto.is_empty()).then_some(court_bruto);

    let classe = record.get("classe");
    let action_class = {
        let valor = normalizar_texto(&texto_ou_vazio(classe.unwrap_or(&Value::Null), &["nome"]));
        (!valor.is_empty()).then_some(valor)
    };
    let class_code = classe
        .and_then(|c| c.get("codigo"))
        .and_then(optional_string);

    let assuntos = record
        .get("assuntos")
        .map(flatten_assuntos)
        .unwrap_or_default();
    let subject = {
        let nomes = assuntos
            .iter()
            .map(|item| normalizar_texto(&texto_ou_vazio(item, &["nome"])))
            .filter(|nome| !nome.is_empty())
            .collect();
        let unidos = unique_strings(nomes).join(" · ");
        (!unidos.is_empty()).then_some(unidos)
    };
    let subject_codes = {
        let mut vistos = BTreeSet::new();
        let mut codigos = Vec::new();
        for item in &assuntos {
            if let Some(valor) = item.get("codigo") {
                if valor.is_null() {
                    continue;
                }
                let texto = json_text(valor);
                if !texto.is_empty() && vistos.insert(texto.clone()) {
                    codigos.push(texto);
                }
            }
        }
        codigos
    };

    let filed = datajud_filed_at(&texto_ou_vazio(record, &["dataAjuizamento"]));
    let filed_at = (!filed.is_empty()).then_some(filed);
    let process_format = process_format(record);
    let court_system = court_system(record);
    let judicial_unit_code = orgao
        .and_then(|o| o.get("codigo"))
        .and_then(optional_string);
    let municipality_ibge_code = orgao
        .and_then(|o| o.get("codigoMunicipioIBGE"))
        .and_then(optional_string);
    let basico = record.get("dadosBasicos");
    let police_reports = normalizar_lista_textos(
        record
            .get("numeroBoletimOcorrencia")
            .or_else(|| basico.and_then(|b| b.get("numeroBoletimOcorrencia"))),
    );
    let police_inquiries = normalizar_lista_textos(
        record
            .get("numeroInqueritoPolicial")
            .or_else(|| basico.and_then(|b| b.get("numeroInqueritoPolicial"))),
    );
    let movements = parse_movements(record);
    let latest = movements.first();
    let last_movement = latest
        .map(|m| m.name.clone())
        .filter(|nome| !nome.is_empty());
    let last_movement_at = if last_movement.is_some() {
        latest.and_then(|m| m.at.clone())
    } else {
        None
    };
    let parties = parse_parties(record);
    let secrecy_level = datajud_secrecy_level(record);

    Ok(DataJudProcess {
        number,
        process_digits: digitos,
        alias,
        updated_at,
        court,
        judicial_degree: (!grau.is_empty()).then_some(grau),
        action_class,
        class_code,
        subject,
        subject_codes,
        filed_at,
        process_format,
        court_system,
        judicial_unit_code,
        municipality_ibge_code,
        police_reports,
        police_inquiries,
        movements,
        last_movement,
        last_movement_at,
        parties,
        secrecy_level,
    })
}

/// Resultado interpretado de uma consulta `_search` do DataJud.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudSearchResult {
    pub shards_failed: u64,
    pub hits: Vec<DataJudProcess>,
    pub restricted: usize,
    pub skipped_invalid: usize,
}

/// Interpreta a resposta `{hits:{hits:[{_source:...}], total}, _shards:{failed}}`.
/// Agrupa por processo e escolhe o registro mais recente por
/// `dataHoraUltimaAtualizacao`/`@timestamp` antes de aplicar a guarda de
/// sigilo; o mais recente com `nivelSigilo > 0` é contado como restrito e não
/// entra em `hits`. `fallback_number` aplica-se a hits sem `numeroProcesso` e
/// destina-se a consulta de um único processo (em lote, use `None`).
pub fn parse_datajud_search_response(
    payload: &Value,
    fallback_number: Option<&str>,
) -> Result<DataJudSearchResult, JudicialError> {
    let objeto = payload
        .as_object()
        .ok_or_else(|| JudicialError::parse("DataJud", "Resposta não é um objeto JSON."))?;
    let shards_failed = objeto
        .get("_shards")
        .and_then(|s| s.get("failed"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let hits_valor = objeto
        .get("hits")
        .and_then(Value::as_object)
        .ok_or_else(|| JudicialError::parse("DataJud", "Resposta sem o bloco de resultados."))?;
    let hits_lista = hits_valor
        .get("hits")
        .and_then(Value::as_array)
        .ok_or_else(|| JudicialError::parse("DataJud", "Resposta sem a lista de resultados."))?;
    let mut selecionados: Vec<DataJudProcess> = Vec::new();
    let mut indice_por_processo: BTreeMap<String, usize> = BTreeMap::new();
    let mut skipped_invalid = 0usize;
    for hit in hits_lista {
        let Some(fonte) = hit.get("_source").filter(|valor| valor.is_object()) else {
            skipped_invalid += 1;
            continue;
        };
        match parse_datajud_record(fonte, fallback_number) {
            Ok(processo) => match indice_por_processo.get(&processo.process_digits) {
                Some(indice) => {
                    let atual = &selecionados[*indice];
                    let mais_recente = processo.updated_at.as_deref().unwrap_or("")
                        > atual.updated_at.as_deref().unwrap_or("");
                    if mais_recente {
                        selecionados[*indice] = processo;
                    }
                }
                None => {
                    indice_por_processo.insert(processo.process_digits.clone(), selecionados.len());
                    selecionados.push(processo);
                }
            },
            Err(_) => skipped_invalid += 1,
        }
    }
    let mut hits = Vec::new();
    let mut restricted = 0usize;
    for processo in selecionados {
        if processo.secrecy_level > 0 {
            restricted += 1;
        } else {
            hits.push(processo);
        }
    }
    Ok(DataJudSearchResult {
        shards_failed,
        hits,
        restricted,
        skipped_invalid,
    })
}

// ---------------------------------------------------------------------
// Classificação de falhas (sem payload/segredo)
// ---------------------------------------------------------------------

/// Categoria pública de falha do DataJud (como `classifyDatajudFailure`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataJudFailureKind {
    Alias,
    Forbidden,
    Server,
    Network,
    Other,
}

impl DataJudFailureKind {
    /// Nome estável para telemetria/resumo.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Alias => "alias",
            Self::Forbidden => "forbidden",
            Self::Server => "server",
            Self::Network => "network",
            Self::Other => "other",
        }
    }
}

static HTTP_5XX_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"http 5\d\d").ok());

/// Classifica uma mensagem de falha do DataJud sem expor payload: chave
/// rejeitada/401/403 → `Forbidden`; 429/5xx/execução rejeitada → `Server`;
/// rede/timeout → `Network`; demais → `Other`.
pub fn classify_datajud_failure(mensagem: &str) -> DataJudFailureKind {
    let minuscula = mensagem.to_ascii_lowercase();
    if minuscula.contains("rejeitou a chave")
        || minuscula.contains("401")
        || minuscula.contains("403")
    {
        return DataJudFailureKind::Forbidden;
    }
    if minuscula.contains("429")
        || minuscula.contains("es_rejected_execution_exception")
        || HTTP_5XX_RE
            .as_ref()
            .map(|re| re.is_match(&minuscula))
            .unwrap_or(false)
    {
        return DataJudFailureKind::Server;
    }
    let rede = [
        "fetch failed",
        "econn",
        "enotfound",
        "etimedout",
        "timeout",
        "aborted",
        "network",
        "socket",
    ]
    .iter()
    .any(|marca| minuscula.contains(marca));
    if rede {
        DataJudFailureKind::Network
    } else {
        DataJudFailureKind::Other
    }
}

// ---------------------------------------------------------------------
// Fluxo concreto de consulta `_search` (transporte injetado + parse)
// ---------------------------------------------------------------------

/// Resolve a chave pública fornecida em runtime (argumento/config explícito ou
/// valor de ambiente lido pelo chamador). Nunca existe chave embutida no crate.
pub fn resolve_datajud_api_key(argumento: Option<&str>, ambiente: Option<&str>) -> String {
    [argumento, ambiente]
        .into_iter()
        .flatten()
        .map(normalize_api_key)
        .find(|valor| !valor.is_empty())
        .unwrap_or_default()
}

/// Lê a variável de ambiente `DATAJUD_API_KEY` (valor nunca embutido no crate).
pub fn datajud_api_key_from_env() -> Option<String> {
    std::env::var(DATAJUD_API_KEY_ENV)
        .ok()
        .map(|valor| normalize_api_key(&valor))
        .filter(|valor| !valor.is_empty())
}

/// Resolve a chave pública na ordem argumento explícito → ambiente
/// (`DATAJUD_API_KEY`); devolve vazio quando ausente.
pub fn resolve_datajud_api_key_from_runtime(argumento: Option<&str>) -> String {
    let ambiente = datajud_api_key_from_env();
    resolve_datajud_api_key(argumento, ambiente.as_deref())
}

/// Categoria pública de falha do fluxo concreto DataJud (sem payload/chave).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataJudFlowErrorKind {
    InvalidRequest,
    NotAuthenticated,
    Forbidden,
    RateLimited,
    Server,
    UnexpectedStatus,
    Network,
    Timeout,
    Policy,
    Parse,
    Transport,
}

impl DataJudFlowErrorKind {
    /// Código estável em minúsculas.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::NotAuthenticated => "not_authenticated",
            Self::Forbidden => "forbidden",
            Self::RateLimited => "rate_limited",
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

/// Erro tipado e sanitizado do fluxo DataJud (nunca contém a chave pública nem
/// o corpo remoto).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("{message}")]
pub struct DataJudFlowError {
    pub kind: DataJudFlowErrorKind,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u32>,
}

impl DataJudFlowError {
    fn novo(kind: DataJudFlowErrorKind, mensagem: impl Into<String>, segredos: &[&str]) -> Self {
        Self {
            kind,
            message: sanitize_error_message(&mensagem.into(), segredos),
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

/// Opções do fluxo concreto DataJud (limites e retry/backoff).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataJudSearchOptions {
    /// Tentativas totais (1..=4), como no adaptador do Senda.
    pub max_attempts: u32,
    pub retry_base_delay_ms: u64,
    pub retry_max_delay_ms: u64,
    pub min_retry_after_ms: u64,
    /// `size` explícito (1..=200); `None` usa o padrão do Senda.
    pub size: Option<usize>,
    /// `from` explícito (0..=10000) para paginação dentro do limite.
    pub from: Option<usize>,
}

impl Default for DataJudSearchOptions {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            retry_base_delay_ms: 2_500,
            retry_max_delay_ms: 15_000,
            min_retry_after_ms: 1_000,
            size: None,
            from: None,
        }
    }
}

/// Resultado confirmado de uma consulta `_search` DataJud.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudSearchOutcome {
    pub alias: String,
    pub result: DataJudSearchResult,
    pub status_code: u16,
    pub attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    pub hops: u32,
    pub timed_out: bool,
    pub partial: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_reason: Option<String>,
}

fn agora_ms_datajud() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn erro_datajud_de_judicial(erro: JudicialError) -> DataJudFlowError {
    match erro {
        JudicialError::UnknownSource => DataJudFlowError::novo(
            DataJudFlowErrorKind::InvalidRequest,
            "Alias de tribunal desconhecido para a consulta DataJud.",
            &[],
        ),
        JudicialError::InvalidCnj => DataJudFlowError::novo(
            DataJudFlowErrorKind::InvalidRequest,
            "Número de processo (CNJ) inválido para a consulta DataJud.",
            &[],
        ),
        JudicialError::InvalidTerm(mensagem) => {
            DataJudFlowError::novo(DataJudFlowErrorKind::InvalidRequest, mensagem, &[])
        }
        JudicialError::InvalidWindow(mensagem) => {
            DataJudFlowError::novo(DataJudFlowErrorKind::InvalidRequest, mensagem, &[])
        }
        JudicialError::NotAuthenticated => DataJudFlowError::novo(
            DataJudFlowErrorKind::NotAuthenticated,
            "Chave pública do DataJud não informada em runtime.",
            &[],
        ),
        JudicialError::EndpointNotAllowed => DataJudFlowError::novo(
            DataJudFlowErrorKind::Policy,
            "Endpoint DataJud bloqueado por política de transporte.",
            &[],
        ),
        JudicialError::Parse { detalhe, .. } => {
            DataJudFlowError::novo(DataJudFlowErrorKind::Parse, detalhe, &[])
        }
        JudicialError::Transport(mensagem) => {
            DataJudFlowError::novo(DataJudFlowErrorKind::Network, mensagem, &[])
        }
        JudicialError::WriteForbidden => DataJudFlowError::novo(
            DataJudFlowErrorKind::Policy,
            "Operação de escrita não é permitida na integração DataJud.",
            &[],
        ),
    }
}

fn classe_erro_transporte(code: TransportErrorCode) -> DataJudFlowErrorKind {
    match code {
        TransportErrorCode::Timeout => DataJudFlowErrorKind::Timeout,
        TransportErrorCode::NetworkError | TransportErrorCode::TransportError => {
            DataJudFlowErrorKind::Network
        }
        TransportErrorCode::TlsError | TransportErrorCode::ResponseTooLarge => {
            DataJudFlowErrorKind::Transport
        }
        TransportErrorCode::InvalidUrl
        | TransportErrorCode::InsecureTransport
        | TransportErrorCode::HostNotAllowed
        | TransportErrorCode::RedirectBlocked
        | TransportErrorCode::RedirectInvalid
        | TransportErrorCode::TooManyRedirects => DataJudFlowErrorKind::Policy,
    }
}

fn atraso_datajud(
    options: &DataJudSearchOptions,
    tentativa: u32,
    retry_after_ms: Option<u64>,
) -> u64 {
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

/// Executa `POST /api_publica_<alias>/_search` no endpoint oficial do DataJud
/// com a chave fornecida em runtime, paginação/limites e retry/backoff
/// limitado. Hits com `nivelSigilo > 0` são contados como restritos e não
/// entram em `result.hits`.
pub fn search_datajud_processes(
    client: &dyn HttpClient,
    alias: &str,
    numbers: &[String],
    api_key: &str,
    options: &DataJudSearchOptions,
) -> Result<DataJudSearchOutcome, DataJudFlowError> {
    let mut ignored = false;
    search_datajud_processes_with_deadline(
        client,
        DATAJUD_API_BASE,
        false,
        alias,
        numbers,
        api_key,
        options,
        None,
        &mut ignored,
    )
}

/// Variante com base explícita (`DATAJUD_API_BASE` em produção; servidor
/// sintético `http://127.0.0.1` em testes com allowlist/loopback explícitos).
pub fn search_datajud_processes_at(
    client: &dyn HttpClient,
    api_base: &str,
    alias: &str,
    numbers: &[String],
    api_key: &str,
    options: &DataJudSearchOptions,
) -> Result<DataJudSearchOutcome, DataJudFlowError> {
    let mut ignored = false;
    search_datajud_processes_with_deadline(
        client,
        api_base,
        true,
        alias,
        numbers,
        api_key,
        options,
        None,
        &mut ignored,
    )
}

#[allow(clippy::too_many_arguments)]
fn search_datajud_processes_with_deadline(
    client: &dyn HttpClient,
    api_base: &str,
    allow_loopback_http: bool,
    alias: &str,
    numbers: &[String],
    api_key: &str,
    options: &DataJudSearchOptions,
    deadline: Option<Instant>,
    budget_exhausted: &mut bool,
) -> Result<DataJudSearchOutcome, DataJudFlowError> {
    let chave = normalize_api_key(api_key);
    let segredos: Vec<&str> = if chave.is_empty() {
        Vec::new()
    } else {
        vec![chave.as_str()]
    };
    if numbers.len() > DATAJUD_MAX_BATCH_SIZE {
        return Err(DataJudFlowError::novo(
            DataJudFlowErrorKind::InvalidRequest,
            format!(
                "Lote DataJud excede o limite de {DATAJUD_MAX_BATCH_SIZE} processos por consulta."
            ),
            &segredos,
        ));
    }
    let request = build_datajud_search_request_paged_internal(
        api_base,
        allow_loopback_http,
        alias,
        numbers,
        &chave,
        options.size,
        options.from,
    )
    .map_err(erro_datajud_de_judicial)?;
    let alias_normalizado = normalize_datajud_alias(alias);
    let fallback = if numbers.len() == 1 {
        processo_digitos(&numbers[0])
    } else {
        None
    };
    let max_attempts = options.max_attempts.clamp(1, 4);
    let mut tentativa = 1u32;
    loop {
        let resposta = client.execute(&request);
        match resposta {
            Ok(resposta) => {
                let status = resposta.status;
                if status == 401 || status == 403 {
                    return Err(DataJudFlowError::novo(
                        DataJudFlowErrorKind::Forbidden,
                        format!("DataJud rejeitou a chave pública (HTTP {status})."),
                        &segredos,
                    )
                    .com_status(status)
                    .com_tentativas(tentativa));
                }
                if status == 429 || crate::http::is_transient_http_status(status) {
                    let retry_after_ms = resposta.header("retry-after").and_then(|valor| {
                        parse_retry_after_ms(valor, agora_ms_datajud(), 3_600_000)
                    });
                    if tentativa < max_attempts {
                        let atraso = Duration::from_millis(atraso_datajud(
                            options,
                            tentativa,
                            retry_after_ms,
                        ));
                        if let Some(limit) = deadline {
                            if !dormir_com_deadline(atraso, limit) {
                                *budget_exhausted = true;
                                return Err(DataJudFlowError::novo(
                                    DataJudFlowErrorKind::Timeout,
                                    "Orçamento de tempo da coleta DataJud esgotado durante retentativa.",
                                    &segredos,
                                )
                                .com_status(status)
                                .com_retry_after(retry_after_ms.map(|ms| ms.div_ceil(1_000)))
                                .com_tentativas(tentativa));
                            }
                        } else if !atraso.is_zero() {
                            std::thread::sleep(atraso);
                        }
                        tentativa += 1;
                        continue;
                    }
                    let kind = if status == 429 {
                        DataJudFlowErrorKind::RateLimited
                    } else {
                        DataJudFlowErrorKind::Server
                    };
                    let mensagem = if status == 429 {
                        "O DataJud limitou requisições (HTTP 429). Tente novamente mais tarde."
                            .to_string()
                    } else {
                        format!("DataJud respondeu com erro transitório (HTTP {status}).")
                    };
                    return Err(DataJudFlowError::novo(kind, mensagem, &segredos)
                        .com_status(status)
                        .com_retry_after(retry_after_ms.map(|ms| ms.div_ceil(1_000)))
                        .com_tentativas(tentativa));
                }
                if !(200..300).contains(&status) {
                    return Err(DataJudFlowError::novo(
                        DataJudFlowErrorKind::UnexpectedStatus,
                        format!("DataJud respondeu HTTP {status}."),
                        &segredos,
                    )
                    .com_status(status)
                    .com_tentativas(tentativa));
                }
                if resposta.body.trim().is_empty() {
                    return Err(DataJudFlowError::novo(
                        DataJudFlowErrorKind::Parse,
                        "Resposta vazia do DataJud.",
                        &segredos,
                    )
                    .com_status(status)
                    .com_tentativas(tentativa));
                }
                let payload: Value = serde_json::from_str(&resposta.body).map_err(|_| {
                    DataJudFlowError::novo(
                        DataJudFlowErrorKind::Parse,
                        "Resposta do DataJud não é um JSON válido.",
                        &segredos,
                    )
                    .com_status(status)
                    .com_tentativas(tentativa)
                })?;
                let resultado = parse_datajud_search_response(&payload, fallback.as_deref())
                    .map_err(|erro| {
                        let mut falha = erro_datajud_de_judicial(erro);
                        falha.status_code = Some(status);
                        falha.attempts = Some(tentativa);
                        falha
                    })?;
                let timed_out = payload
                    .get("timed_out")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let shards_total = payload
                    .get("_shards")
                    .and_then(|s| s.get("total"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let shards_successful = payload
                    .get("_shards")
                    .and_then(|s| s.get("successful"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let partial_reason = if timed_out {
                    Some("timed_out")
                } else if resultado.shards_failed > 0 {
                    Some("shards_failed")
                } else if shards_total > 0 && shards_successful == 0 {
                    Some("no_successful_shards")
                } else {
                    None
                };
                return Ok(DataJudSearchOutcome {
                    alias: alias_normalizado,
                    result: resultado,
                    status_code: status,
                    attempts: tentativa,
                    final_url: resposta.final_url,
                    hops: resposta.hops,
                    timed_out,
                    partial: partial_reason.is_some(),
                    partial_reason: partial_reason.map(str::to_string),
                });
            }
            Err(erro) => {
                let kind = classe_erro_transporte(erro.codigo);
                let retentavel = matches!(
                    kind,
                    DataJudFlowErrorKind::Timeout | DataJudFlowErrorKind::Network
                ) && matches!(
                    erro.codigo,
                    TransportErrorCode::Timeout
                        | TransportErrorCode::NetworkError
                        | TransportErrorCode::TransportError
                );
                if retentavel && tentativa < max_attempts {
                    let atraso = Duration::from_millis(atraso_datajud(options, tentativa, None));
                    if let Some(limit) = deadline {
                        if !dormir_com_deadline(atraso, limit) {
                            *budget_exhausted = true;
                            return Err(DataJudFlowError::novo(
                                DataJudFlowErrorKind::Timeout,
                                "Orçamento de tempo da coleta DataJud esgotado durante retentativa.",
                                &segredos,
                            )
                            .com_tentativas(tentativa));
                        }
                    } else if !atraso.is_zero() {
                        std::thread::sleep(atraso);
                    }
                    tentativa += 1;
                    continue;
                }
                return Err(DataJudFlowError::novo(kind, erro.mensagem, &segredos)
                    .com_tentativas(tentativa));
            }
        }
    }
}

/// `GET` da página oficial da wiki do CNJ para ler a chave pública atual (sem
/// chave embutida). Requer que o cliente permita `datajud-wiki.cnj.jus.br` na
/// allowlist.
pub fn fetch_datajud_public_key(client: &dyn HttpClient) -> Result<String, DataJudFlowError> {
    let request = build_datajud_key_page_request(None).map_err(erro_datajud_de_judicial)?;
    executar_busca_chave_datajud(client, &request)
}

/// Variante de [`fetch_datajud_public_key`] com override explícito de URL e
/// suporte controlado a HTTP loopback (`127.0.0.1`/`localhost`) em testes.
pub fn fetch_datajud_public_key_at(
    client: &dyn HttpClient,
    url_override: Option<&str>,
    allow_loopback_http_for_tests: bool,
) -> Result<String, DataJudFlowError> {
    let request = match url_override {
        Some(raw) => {
            let url = parse_url(raw)
                .ok_or_else(|| erro_datajud_de_judicial(JudicialError::EndpointNotAllowed))?;
            let is_official = url.is_https()
                && url.host == DATAJUD_KEY_PAGE_HOST
                && url.username.is_none()
                && url.password.is_none();
            let is_test_loopback = allow_loopback_http_for_tests
                && url.scheme == "http"
                && crate::sidecar::is_loopback_host(&url.host)
                && url.username.is_none()
                && url.password.is_none();
            if !is_official && !is_test_loopback {
                return Err(erro_datajud_de_judicial(JudicialError::EndpointNotAllowed));
            }
            HttpRequest::get(url.to_url_string())
                .with_header("Accept", "text/html")
                .with_header("User-Agent", USER_AGENT)
        }
        None => build_datajud_key_page_request(None).map_err(erro_datajud_de_judicial)?,
    };
    executar_busca_chave_datajud(client, &request)
}

fn executar_busca_chave_datajud(
    client: &dyn HttpClient,
    request: &HttpRequest,
) -> Result<String, DataJudFlowError> {
    let resposta = client.execute(request).map_err(|erro| {
        DataJudFlowError::novo(classe_erro_transporte(erro.codigo), erro.mensagem, &[])
    })?;
    if !resposta.is_success() {
        return Err(DataJudFlowError::novo(
            DataJudFlowErrorKind::UnexpectedStatus,
            format!(
                "A página oficial da chave DataJud respondeu HTTP {}.",
                resposta.status
            ),
            &[],
        )
        .com_status(resposta.status));
    }
    let chave = extract_public_key_from_wiki_html(&resposta.body);
    if chave.is_empty() {
        return Err(DataJudFlowError::novo(
            DataJudFlowErrorKind::Parse,
            "A chave pública não foi localizada na página oficial do DataJud.",
            &[],
        )
        .com_status(resposta.status));
    }
    Ok(chave)
}

fn fetch_datajud_public_key_for_run(
    client: &dyn HttpClient,
    key_page_url: Option<&str>,
    allow_loopback_http_for_tests: bool,
) -> Result<Zeroizing<String>, DataJudFlowError> {
    match key_page_url {
        None => fetch_datajud_public_key(client).map(Zeroizing::new),
        Some(url_bruta) => {
            let url = parse_url(url_bruta).ok_or_else(|| {
                DataJudFlowError::novo(
                    DataJudFlowErrorKind::Policy,
                    "URL da página de chave DataJud inválida.",
                    &[],
                )
            })?;
            let loopback_ok = allow_loopback_http_for_tests
                && url.scheme.eq_ignore_ascii_case("http")
                && url.host.eq_ignore_ascii_case("127.0.0.1");
            let official_ok = url.is_https() && url.host == DATAJUD_KEY_PAGE_HOST;
            if (!official_ok && !loopback_ok) || url.username.is_some() || url.password.is_some() {
                return Err(DataJudFlowError::novo(
                    DataJudFlowErrorKind::Policy,
                    "Endpoint de atualização de chave DataJud bloqueado por política.",
                    &[],
                ));
            }
            let req = HttpRequest::get(url.to_url_string())
                .with_header("Accept", "text/html")
                .with_header("User-Agent", USER_AGENT);
            executar_busca_chave_datajud(client, &req).map(Zeroizing::new)
        }
    }
}

/// Opções da coleta multi-lote DataJud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataJudBatchOptions {
    /// Tamanho de lote por alias (`2..=20`, conforme `DATAJUD_MIN_BATCH_SIZE..=DATAJUD_MAX_BATCH_SIZE`).
    pub batch_size: usize,
    /// Teto de processos por execução (`1..=250`; valores maiores são limitados a 250).
    pub max_processes: usize,
    /// Opções por consulta `_search` (tentativas, backoff, `size`/`from`).
    pub search_options: DataJudSearchOptions,
    /// Orçamento total de tempo da execução multi-lote.
    pub max_run_duration: Duration,
    /// Espaçamento injetável entre lotes consecutivos (`Duration::ZERO` nos testes).
    pub inter_batch_delay: Duration,
    /// Atualiza a chave pública via [`fetch_datajud_public_key`] no máximo 1 vez
    /// caso algum lote receba HTTP `401`/`403`.
    pub refresh_key_on_auth_error: bool,
}

impl Default for DataJudBatchOptions {
    fn default() -> Self {
        Self {
            batch_size: DATAJUD_MAX_BATCH_SIZE,
            max_processes: DATAJUD_MAX_PROCESSES_PER_RUN,
            search_options: DataJudSearchOptions::default(),
            max_run_duration: Duration::from_secs(120),
            inter_batch_delay: Duration::ZERO,
            refresh_key_on_auth_error: false,
        }
    }
}

/// Falha registrada para um lote específico (sem chave pública nem payload bruto).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudBatchFailure {
    pub alias: String,
    pub batch_index: usize,
    pub process_count: usize,
    pub processes: Vec<String>,
    pub error: DataJudFlowError,
}

/// Resultado consolidado de uma coleta multi-lote DataJud.
///
/// Nunca expõe a chave pública (inicial ou atualizada).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataJudBatchOutcome {
    pub requested_count: usize,
    pub accepted_count: usize,
    pub truncated_count: usize,
    pub truncated: Vec<String>,
    pub unmapped: Vec<String>,
    pub batches_planned: usize,
    pub batches_executed: usize,
    pub batches_succeeded: usize,
    pub batches_failed: usize,
    pub restricted_count: usize,
    pub shards_failed: usize,
    pub hits: Vec<DataJudProcess>,
    pub outcomes: Vec<DataJudSearchOutcome>,
    pub failed_batches: Vec<DataJudBatchFailure>,
    pub key_refresh_attempted: bool,
    pub key_refreshed: bool,
    pub budget_exhausted: bool,
    pub partial: bool,
}

fn sanitizar_erro_datajud(mut erro: DataJudFlowError, segredos: &[&str]) -> DataJudFlowError {
    erro.message = sanitize_error_message(&erro.message, segredos);
    erro
}

fn dormir_com_deadline(atraso: Duration, deadline: Instant) -> bool {
    let agora = Instant::now();
    if agora >= deadline {
        return false;
    }
    if atraso.is_zero() {
        return true;
    }
    let restante = deadline.saturating_duration_since(agora);
    if atraso > restante {
        return false;
    }
    std::thread::sleep(atraso);
    Instant::now() < deadline
}

/// Executa coleta multi-lote DataJud no endpoint oficial (`DATAJUD_API_BASE`),
/// respeitando o teto de 250 processos, lotes de até 20 por alias, orçamento
/// de tempo, `Retry-After` e atualização opcional única da chave em `401/403`.
pub fn run_datajud_batch_collection(
    client: &dyn HttpClient,
    numbers: &[String],
    api_key: &str,
    options: &DataJudBatchOptions,
) -> DataJudBatchOutcome {
    run_datajud_batch_collection_internal(
        client,
        DATAJUD_API_BASE,
        None,
        false,
        numbers,
        api_key,
        options,
    )
}

/// Variante com base explícita e URL opcional de refresh de chave para testes
/// locais em `127.0.0.1` (sem rede externa).
pub fn run_datajud_batch_collection_at(
    client: &dyn HttpClient,
    api_base: &str,
    key_page_url: Option<&str>,
    allow_loopback_http_for_tests: bool,
    numbers: &[String],
    api_key: &str,
    options: &DataJudBatchOptions,
) -> DataJudBatchOutcome {
    run_datajud_batch_collection_internal(
        client,
        api_base,
        key_page_url,
        allow_loopback_http_for_tests,
        numbers,
        api_key,
        options,
    )
}

fn run_datajud_batch_collection_internal(
    client: &dyn HttpClient,
    api_base: &str,
    key_page_url: Option<&str>,
    allow_loopback_http_for_tests: bool,
    numbers: &[String],
    api_key: &str,
    options: &DataJudBatchOptions,
) -> DataJudBatchOutcome {
    let deadline = Instant::now()
        .checked_add(options.max_run_duration)
        .unwrap_or_else(Instant::now);
    let max_processes = options
        .max_processes
        .clamp(1, DATAJUD_MAX_PROCESSES_PER_RUN);
    let batch_size = options
        .batch_size
        .clamp(DATAJUD_MIN_BATCH_SIZE, DATAJUD_MAX_BATCH_SIZE);

    let mut accepted = Vec::new();
    let mut truncated = Vec::new();
    let mut unmapped = Vec::new();
    let mut seen_cnj = BTreeSet::new();

    for raw in numbers {
        let Some(digitos) = processo_digitos(raw) else {
            unmapped.push(raw.clone());
            continue;
        };
        if alias_for_process(&digitos).is_none() {
            unmapped.push(digitos);
            continue;
        }
        if !seen_cnj.insert(digitos.clone()) {
            continue;
        }
        if accepted.len() < max_processes {
            accepted.push(digitos);
        } else {
            truncated.push(digitos);
        }
    }

    let (grouped, mut extra_unmapped) = group_datajud_queries(&accepted, batch_size);
    unmapped.append(&mut extra_unmapped);

    let mut work: Vec<(String, usize, Vec<String>)> = Vec::new();
    for (alias, lotes) in grouped {
        for (idx, lote) in lotes.into_iter().enumerate() {
            work.push((alias.clone(), idx, lote));
        }
    }

    let batches_planned = work.len();
    let initial_key = Zeroizing::new(normalize_api_key(api_key));
    let mut current_key = initial_key.clone();
    let mut refreshed_key: Option<Zeroizing<String>> = None;

    let mut key_refresh_attempted = false;
    let mut key_refreshed = false;
    let mut budget_exhausted = false;
    let mut batches_executed = 0usize;
    let mut batches_succeeded = 0usize;
    let mut batches_failed = 0usize;
    let mut restricted_count = 0usize;
    let mut shards_failed = 0usize;
    let mut hits = Vec::new();
    let mut seen_hits = BTreeSet::new();
    let mut outcomes = Vec::new();
    let mut failed_batches = Vec::new();

    let mut pending_wait = Duration::ZERO;

    for (pos, (alias, batch_index, lote)) in work.into_iter().enumerate() {
        if pos > 0 {
            let wait = pending_wait.max(options.inter_batch_delay);
            pending_wait = Duration::ZERO;
            if !dormir_com_deadline(wait, deadline) {
                budget_exhausted = true;
                let segredos = coletar_segredos_datajud(
                    initial_key.as_str(),
                    refreshed_key.as_ref().map(|k| k.as_str()),
                );
                failed_batches.push(DataJudBatchFailure {
                    alias,
                    batch_index,
                    process_count: lote.len(),
                    processes: lote,
                    error: sanitizar_erro_datajud(
                        DataJudFlowError::novo(
                            DataJudFlowErrorKind::Timeout,
                            "Orçamento de tempo da coleta multi-lote DataJud esgotado antes do lote.",
                            &segredos,
                        ),
                        &segredos,
                    ),
                });
                batches_failed += 1;
                continue;
            }
        } else if Instant::now() >= deadline {
            budget_exhausted = true;
            let segredos = coletar_segredos_datajud(
                initial_key.as_str(),
                refreshed_key.as_ref().map(|k| k.as_str()),
            );
            failed_batches.push(DataJudBatchFailure {
                alias,
                batch_index,
                process_count: lote.len(),
                processes: lote,
                error: sanitizar_erro_datajud(
                    DataJudFlowError::novo(
                        DataJudFlowErrorKind::Timeout,
                        "Orçamento de tempo da coleta multi-lote DataJud esgotado.",
                        &segredos,
                    ),
                    &segredos,
                ),
            });
            batches_failed += 1;
            continue;
        }

        batches_executed += 1;
        let mut attempt_result = search_datajud_processes_with_deadline(
            client,
            api_base,
            allow_loopback_http_for_tests,
            &alias,
            &lote,
            current_key.as_str(),
            &options.search_options,
            Some(deadline),
            &mut budget_exhausted,
        );

        let should_try_refresh = options.refresh_key_on_auth_error
            && !key_refresh_attempted
            && matches!(
                attempt_result.as_ref().err().and_then(|e| e.status_code),
                Some(401 | 403)
            );

        if should_try_refresh && Instant::now() < deadline {
            key_refresh_attempted = true;
            if let Ok(nova_chave_bruta) = fetch_datajud_public_key_for_run(
                client,
                key_page_url,
                allow_loopback_http_for_tests,
            ) {
                let nova_chave = Zeroizing::new(normalize_api_key(nova_chave_bruta.as_str()));
                if !nova_chave.is_empty() && nova_chave.as_str() != current_key.as_str() {
                    current_key = nova_chave.clone();
                    refreshed_key = Some(nova_chave);
                    key_refreshed = true;
                    attempt_result = search_datajud_processes_with_deadline(
                        client,
                        api_base,
                        allow_loopback_http_for_tests,
                        &alias,
                        &lote,
                        current_key.as_str(),
                        &options.search_options,
                        Some(deadline),
                        &mut budget_exhausted,
                    );
                }
            }
        }

        match attempt_result {
            Ok(outcome) => {
                batches_succeeded += 1;
                restricted_count = restricted_count.saturating_add(outcome.result.restricted);
                shards_failed = shards_failed.saturating_add(
                    usize::try_from(outcome.result.shards_failed).unwrap_or(usize::MAX),
                );
                for hit in &outcome.result.hits {
                    let dedup_key = if !hit.process_digits.is_empty() {
                        hit.process_digits.clone()
                    } else {
                        hit.number.clone()
                    };
                    if seen_hits.insert(dedup_key) {
                        hits.push(hit.clone());
                    }
                }
                outcomes.push(outcome);
            }
            Err(err) => {
                let segredos = coletar_segredos_datajud(
                    initial_key.as_str(),
                    refreshed_key.as_ref().map(|k| k.as_str()),
                );
                let sanitized = sanitizar_erro_datajud(err, &segredos);
                if let Some(secs) = sanitized.retry_after_seconds {
                    let max_wait = Duration::from_millis(options.search_options.retry_max_delay_ms);
                    let requested = Duration::from_secs(secs);
                    pending_wait = if max_wait.is_zero() {
                        Duration::ZERO
                    } else {
                        requested.min(max_wait)
                    };
                }
                if sanitized.kind == DataJudFlowErrorKind::Timeout && Instant::now() >= deadline {
                    budget_exhausted = true;
                }
                batches_failed += 1;
                failed_batches.push(DataJudBatchFailure {
                    alias,
                    batch_index,
                    process_count: lote.len(),
                    processes: lote,
                    error: sanitized,
                });
            }
        }
    }

    let partial = batches_failed > 0
        || !truncated.is_empty()
        || budget_exhausted
        || outcomes.iter().any(|o| o.partial);

    DataJudBatchOutcome {
        requested_count: numbers.len(),
        accepted_count: accepted.len(),
        truncated_count: truncated.len(),
        truncated,
        unmapped,
        batches_planned,
        batches_executed,
        batches_succeeded,
        batches_failed,
        restricted_count,
        shards_failed,
        hits,
        outcomes,
        failed_batches,
        key_refresh_attempted,
        key_refreshed,
        budget_exhausted,
        partial,
    }
}

fn coletar_segredos_datajud<'a>(inicial: &'a str, atualizada: Option<&'a str>) -> Vec<&'a str> {
    let mut segredos = Vec::new();
    if !inicial.is_empty() {
        segredos.push(inicial);
    }
    if let Some(chave) = atualizada {
        if !chave.is_empty() && !segredos.contains(&chave) {
            segredos.push(chave);
        }
    }
    segredos
}

#[cfg(test)]
mod test {
    use super::*;
    use serde_json::json;

    const CNJ_TJRS: &str = "0001234-18.2024.8.21.0001";
    const CNJ_TRF4: &str = "0000042-26.2025.4.04.0000";
    const CNJ_TRE_DF: &str = "0031337-74.2021.8.07.0042";

    #[test]
    fn aliases_e_endpoints_oficiais() {
        let aliases = datajud_tribunal_aliases();
        assert!(aliases.len() >= 90);
        assert!(is_known_datajud_alias("tjrs"));
        assert!(is_known_datajud_alias("tre-df"));
        assert!(is_known_datajud_alias("cjf"));
        let endpoints = datajud_public_endpoints();
        assert_eq!(
            endpoints.get("tjrs").map(String::as_str),
            Some("https://api-publica.datajud.cnj.jus.br/api_publica_tjrs/_search")
        );
        assert_eq!(normalize_datajud_alias("api_publica_tjrs"), "tjrs");
        assert_eq!(normalize_datajud_alias("TRE-RS"), "tre-rs");
        assert_eq!(normalize_datajud_alias("TRERS"), "tre-rs");
        assert_eq!(normalize_datajud_alias("tre-dft"), "tre-df");
        assert_eq!(normalize_datajud_alias("tredf"), "tre-df");
        assert_eq!(
            normalize_datajud_alias(
                "https://api-publica.datajud.cnj.jus.br/api_publica_tjrs/_search"
            ),
            "tjrs"
        );
        assert_eq!(normalize_datajud_alias("inexistente"), "");
        assert_eq!(alias_for_process(CNJ_TJRS).as_deref(), Some("tjrs"));
        assert_eq!(alias_for_process(CNJ_TRF4).as_deref(), Some("trf4"));
        assert_eq!(alias_for_process(CNJ_TRE_DF).as_deref(), Some("tjdft"));
        assert_eq!(
            alias_for_process("0001234-18.2024.5.04.0001").as_deref(),
            Some("trt4")
        );
        assert_eq!(
            alias_for_process("0001234-18.2024.8.07.0042").as_deref(),
            Some("tjdft")
        );
        assert_eq!(
            alias_for_process("0001234-18.2024.6.21.0001").as_deref(),
            Some("tre-rs")
        );
        assert_eq!(
            alias_for_process("0001234-18.2024.9.21.0001").as_deref(),
            Some("tjmrs")
        );
        assert_eq!(alias_for_process("0001234-18.2024.1.00.0001"), None);
        assert_eq!(alias_for_process("123"), None);
        assert_eq!(
            alias_for_process("0001234-18.2024.4.90.0001").as_deref(),
            Some("cjf")
        );
    }

    #[test]
    fn chave_publica_e_requisicoes() {
        let html = "<html><body><pre>Authorization: APIKey chavePublicaSintetica0000000001</pre></body></html>";
        assert_eq!(
            extract_public_key_from_wiki_html(html),
            "chavePublicaSintetica0000000001"
        );
        assert_eq!(
            normalize_api_key("  Authorization: APIKey chave-sintetica-0001 "),
            "chave-sintetica-0001"
        );
        assert_eq!(
            normalize_api_key("chave-sintetica-0002"),
            "chave-sintetica-0002"
        );
        assert_eq!(
            extract_public_key_from_wiki_html("<p>sem chave aqui</p>"),
            ""
        );

        let req_um = build_datajud_search_request(
            "api_publica_tjrs",
            &[CNJ_TJRS.to_string()],
            "chave-sintetica-0001",
        )
        .unwrap();
        assert_eq!(
            req_um.url,
            "https://api-publica.datajud.cnj.jus.br/api_publica_tjrs/_search"
        );
        assert_eq!(req_um.header("Content-Type"), Some("application/json"));
        assert_eq!(
            req_um.header("Authorization"),
            Some("APIKey chave-sintetica-0001")
        );
        let corpo: Value = serde_json::from_str(req_um.body.as_deref().unwrap()).unwrap();
        assert_eq!(corpo["size"], 10);
        assert_eq!(
            corpo["query"]["match"]["numeroProcesso"],
            "00012341820248210001"
        );
        let debug = format!("{req_um:?}");
        assert!(!debug.contains("chave-sintetica-0001"));
        assert!(debug.contains("***"));

        let req_lote = build_datajud_search_request(
            "tjrs",
            &[
                CNJ_TJRS.to_string(),
                "0001234-18.2024.8.21.0001".to_string(),
            ],
            "chave-sintetica-0001",
        )
        .unwrap();
        let corpo: Value = serde_json::from_str(req_lote.body.as_deref().unwrap()).unwrap();
        assert_eq!(corpo["size"], 10);
        assert_eq!(corpo["query"]["bool"]["minimum_should_match"], 1);
        assert_eq!(
            corpo["query"]["bool"]["should"].as_array().unwrap().len(),
            2
        );

        assert!(matches!(
            build_datajud_search_request("desconhecido", &[CNJ_TJRS.to_string()], "k"),
            Err(JudicialError::UnknownSource)
        ));
        assert!(matches!(
            build_datajud_search_request("tjrs", &["123".to_string()], "k"),
            Err(JudicialError::InvalidCnj)
        ));
        assert!(matches!(
            build_datajud_search_request("tjrs", &[CNJ_TJRS.to_string()], "   "),
            Err(JudicialError::NotAuthenticated)
        ));

        let pagina = build_datajud_key_page_request(None).unwrap();
        assert_eq!(pagina.url, DATAJUD_KEY_PAGE);
        assert_eq!(pagina.header("Accept"), Some("text/html"));
        assert!(matches!(
            build_datajud_key_page_request(Some("http://datajud-wiki.cnj.jus.br/")),
            Err(JudicialError::EndpointNotAllowed)
        ));
    }

    #[test]
    fn agrupamento_em_lotes_por_alias() {
        let numeros = vec![
            CNJ_TJRS.to_string(),
            "00012341820248210001".to_string(),
            CNJ_TRF4.to_string(),
            "0001234-18.2024.1.00.0001".to_string(),
            "invalido".to_string(),
        ];
        let (lotes, sem_alias) = group_datajud_queries(&numeros, 10);
        assert_eq!(lotes.get("tjrs").map(Vec::len), Some(1));
        assert_eq!(
            lotes.get("tjrs").unwrap()[0].len(),
            1,
            "duplicatas são deduplicadas"
        );
        assert_eq!(lotes.get("trf4").map(Vec::len), Some(1));
        assert_eq!(sem_alias.len(), 2);
    }

    #[test]
    fn datas_e_filed_at() {
        assert_eq!(
            normalize_datajud_datetime("2024-03-05T10:30:00.000Z").as_deref(),
            Some("2024-03-05T10:30:00.000Z")
        );
        assert_eq!(
            normalize_datajud_datetime("2024-03-05T10:30:00-03:00").as_deref(),
            Some("2024-03-05T13:30:00.000Z")
        );
        assert_eq!(
            normalize_datajud_datetime("2024-03-05T10:30:00+00:00").as_deref(),
            Some("2024-03-05T10:30:00.000Z")
        );
        assert_eq!(
            normalize_datajud_datetime("2024-03-05").as_deref(),
            Some("2024-03-05T00:00:00.000Z")
        );
        assert_eq!(
            normalize_datajud_datetime("2024-03-05 10:30").as_deref(),
            Some("2024-03-05T10:30:00.000Z")
        );
        assert!(normalize_datajud_datetime("2024-02-31T10:00:00Z").is_none());
        assert!(normalize_datajud_datetime("texto").is_none());
        assert_eq!(datajud_filed_at("20240210"), "2024-02-10");
        assert_eq!(datajud_filed_at("20240210 extra"), "2024-02-10");
        assert_eq!(datajud_filed_at("2024"), "");
        assert_eq!(datajud_filed_at("20240231"), "");
    }

    fn registro_sintetico() -> Value {
        json!({
            "numeroProcesso": "00012341820248210001",
            "dataHoraUltimaAtualizacao": "2024-03-05T12:00:00.000Z",
            "tribunal": "TJRS",
            "grau": "1º grau",
            "nivelSigilo": 0,
            "classe": {"codigo": 7, "nome": "Procedimento Comum Cível"},
            "assuntos": [
                {"codigo": 10, "nome": "Obrigação de fazer"},
                {"codigo": 12, "nome": "Consumidor"}
            ],
            "dataAjuizamento": "20240210",
            "formato": {"nome": "Eletrônico"},
            "sistema": {"nome": "PJe"},
            "orgaoJulgador": {
                "codigo": 1234,
                "nome": "1ª Vara Cível de Cidade Teste",
                "codigoMunicipioIBGE": 4300000
            },
            "numeroBoletimOcorrencia": ["BO-0001"],
            "numeroInqueritoPolicial": "INQ-0001",
            "movimentos": [
                {
                    "codigo": 22,
                    "nome": "Juntada de petição",
                    "dataHora": "2024-03-04T09:00:00-03:00",
                    "orgaoJulgador": {"codigoOrgao": 99, "nomeOrgao": "Cartório Teste"},
                    "complementosTabelados": [
                        {"codigo": 1, "nome": "Tipo", "valor": "Petição", "descricao": "Documento"}
                    ]
                },
                {
                    "codigo": 10,
                    "nome": "Distribuição",
                    "dataHora": "2024-02-10T16:00:00Z"
                }
            ],
            "dadosBasicos": {
                "polo": [
                    {
                        "polo": "AT",
                        "partes": [
                            {
                                "pessoa": {
                                    "nome": "Cliente Teste",
                                    "numeroDocumentoPrincipal": "000.000.000-00",
                                    "rg": "RG-TESTE",
                                    "celular": "0000000000",
                                    "telefone": "0000000001",
                                    "email": "teste@example.test",
                                    "cidade": "Cidade Teste",
                                    "uf": "RS",
                                    "bairro": "Centro",
                                    "cep": "00000-000",
                                    "endereco": {"logradouro": "Rua Teste", "numero": "1", "complemento": "Sala 2"}
                                },
                                "advogado": [
                                    {"nome": "Advogada Teste", "inscricao": "OAB/RS 000000", "uf": "RS"}
                                ]
                            }
                        ]
                    },
                    {
                        "polo": "PA",
                        "partes": [
                            {
                                "pessoa": {
                                    "nome": "Empresa Teste S/A",
                                    "numeroDocumentoPrincipal": "00.000.000/0001-00"
                                }
                            }
                        ]
                    }
                ]
            }
        })
    }

    #[test]
    fn parser_de_processo_metadados_movimentos_e_partes() {
        let processo = parse_datajud_record(&registro_sintetico(), None).unwrap();
        assert_eq!(processo.number, CNJ_TJRS);
        assert_eq!(processo.process_digits, "00012341820248210001");
        assert_eq!(processo.alias.as_deref(), Some("tjrs"));
        assert_eq!(
            processo.updated_at.as_deref(),
            Some("2024-03-05T12:00:00.000Z")
        );
        assert_eq!(
            processo.court.as_deref(),
            Some("TJRS · 1º grau · 1ª Vara Cível de Cidade Teste")
        );
        assert_eq!(processo.judicial_degree.as_deref(), Some("1º grau"));
        assert_eq!(
            processo.action_class.as_deref(),
            Some("Procedimento Comum Cível")
        );
        assert_eq!(processo.class_code.as_deref(), Some("7"));
        assert_eq!(
            processo.subject.as_deref(),
            Some("Obrigação de fazer · Consumidor")
        );
        assert_eq!(processo.subject_codes, vec!["10", "12"]);
        assert_eq!(processo.filed_at.as_deref(), Some("2024-02-10"));
        assert_eq!(processo.process_format.as_deref(), Some("Eletrônico"));
        assert_eq!(processo.court_system.as_deref(), Some("PJe"));
        assert_eq!(processo.judicial_unit_code.as_deref(), Some("1234"));
        assert_eq!(processo.municipality_ibge_code.as_deref(), Some("4300000"));
        assert_eq!(processo.police_reports, vec!["BO-0001"]);
        assert_eq!(processo.police_inquiries, vec!["INQ-0001"]);
        assert_eq!(processo.movements.len(), 2);
        assert_eq!(processo.movements[0].name, "Juntada de petição");
        assert_eq!(
            processo.movements[0].at.as_deref(),
            Some("2024-03-04T12:00:00.000Z")
        );
        assert_eq!(
            processo.movements[0]
                .organ
                .as_ref()
                .map(|o| o.code.as_str()),
            Some("99")
        );
        assert_eq!(processo.movements[0].complements.len(), 1);
        assert_eq!(processo.movements[0].complements[0].value, "Petição");
        assert_eq!(
            processo.last_movement.as_deref(),
            Some("Juntada de petição")
        );
        assert_eq!(
            processo.last_movement_at.as_deref(),
            Some("2024-03-04T12:00:00.000Z")
        );
        assert_eq!(processo.parties.len(), 2);
        let cliente = &processo.parties[0];
        assert_eq!(cliente.pole, "AT");
        assert_eq!(cliente.name, "Cliente Teste");
        assert_eq!(cliente.document.as_deref(), Some("000.000.000-00"));
        assert_eq!(cliente.city.as_deref(), Some("Cidade Teste"));
        assert_eq!(cliente.address.as_deref(), Some("Rua Teste, 1, Sala 2"));
        assert_eq!(cliente.lawyers.len(), 1);
        assert_eq!(cliente.lawyers[0].name, "Advogada Teste");
        assert_eq!(cliente.lawyers[0].oab.as_deref(), Some("000000"));
        assert_eq!(cliente.lawyers[0].uf.as_deref(), Some("RS"));
        assert_eq!(processo.secrecy_level, 0);

        let com_fallback =
            parse_datajud_record(&json!({"grau": "1º grau"}), Some(CNJ_TJRS)).unwrap();
        assert_eq!(com_fallback.number, CNJ_TJRS);
        assert!(parse_datajud_record(&json!({"numeroProcesso": "123"}), None).is_err());
        assert!(parse_datajud_record(&json!([]), None).is_err());
    }

    #[test]
    fn busca_extrai_hits_e_ignora_restritos() {
        let mut restrito = registro_sintetico();
        restrito["nivelSigilo"] = json!(2);
        restrito["numeroProcesso"] = json!("00313377420218070042");
        let payload = json!({
            "_shards": {"failed": 1},
            "hits": {
                "total": {"value": 3},
                "hits": [
                    {"_source": registro_sintetico()},
                    {"_source": restrito},
                    {"_source": {"numeroProcesso": "123"}},
                    {"sem_source": true}
                ]
            }
        });
        let resultado = parse_datajud_search_response(&payload, None).unwrap();
        assert_eq!(resultado.shards_failed, 1);
        assert_eq!(resultado.hits.len(), 1);
        assert_eq!(resultado.restricted, 1);
        assert_eq!(resultado.skipped_invalid, 2);
        assert!(parse_datajud_search_response(&json!({}), None).is_err());
        assert!(parse_datajud_search_response(&json!([]), None).is_err());
    }

    #[test]
    fn nivel_de_sigilo_fracionario_texto_booleano_e_falha_fechada() {
        assert!(datajud_secrecy_level(&json!({"nivelSigilo": 0.5})) > 0);
        assert!(datajud_secrecy_level(&json!({"nivelSigilo": "2.0"})) > 0);
        assert!(datajud_secrecy_level(&json!({"nivelSigilo": true})) > 0);
        assert!(datajud_secrecy_level(&json!({"nivelSigilo": "desconhecido"})) > 0);
        assert!(datajud_secrecy_level(&json!({"nivelSigilo": {"nivel": 1}})) > 0);
        assert!(datajud_secrecy_level(&json!({"nivelSigilo": -1})) > 0);
        assert!(datajud_secrecy_level(&json!({"nivelSigilo": "-0.5"})) > 0);
        assert_eq!(datajud_secrecy_level(&json!({"nivelSigilo": 0})), 0);
        assert_eq!(datajud_secrecy_level(&json!({"nivelSigilo": "0"})), 0);
        assert_eq!(datajud_secrecy_level(&json!({"nivelSigilo": false})), 0);
        assert_eq!(datajud_secrecy_level(&json!({"nivelSigilo": null})), 0);
        assert_eq!(datajud_secrecy_level(&json!({})), 0);
    }

    #[test]
    fn classificacao_de_falhas() {
        assert_eq!(
            classify_datajud_failure("DataJud rejeitou a chave pública (HTTP 403)."),
            DataJudFailureKind::Forbidden
        );
        assert_eq!(
            classify_datajud_failure("HTTP 401"),
            DataJudFailureKind::Forbidden
        );
        assert_eq!(
            classify_datajud_failure("HTTP 503 es_rejected_execution_exception"),
            DataJudFailureKind::Server
        );
        assert_eq!(
            classify_datajud_failure("HTTP 429"),
            DataJudFailureKind::Server
        );
        assert_eq!(
            classify_datajud_failure("fetch failed: socket hang up"),
            DataJudFailureKind::Network
        );
        assert_eq!(
            classify_datajud_failure("timeout ao consultar"),
            DataJudFailureKind::Network
        );
        assert_eq!(
            classify_datajud_failure("erro inesperado"),
            DataJudFailureKind::Other
        );
    }

    #[test]
    fn escolhe_registro_mais_recente_por_processo() {
        let payload = json!({
            "hits": {"hits": [
                {"_source": {
                    "numeroProcesso": "00012341820248210001",
                    "dataHoraUltimaAtualizacao": "2024-03-01T10:00:00Z",
                    "tribunal": "TJRS", "nivelSigilo": 0
                }},
                {"_source": {
                    "numeroProcesso": "00012341820248210001",
                    "dataHoraUltimaAtualizacao": "2024-03-05T10:00:00Z",
                    "tribunal": "TJRS", "nivelSigilo": 0
                }},
                {"_source": {
                    "numeroProcesso": "00313377420218070042",
                    "dataHoraUltimaAtualizacao": "2024-03-01T10:00:00Z",
                    "tribunal": "TJDFT", "nivelSigilo": 0
                }},
                {"_source": {
                    "numeroProcesso": "00313377420218070042",
                    "dataHoraUltimaAtualizacao": "2024-03-06T10:00:00Z",
                    "tribunal": "TJDFT", "nivelSigilo": 2
                }}
            ]}
        });
        let resultado = parse_datajud_search_response(&payload, None).unwrap();
        assert_eq!(resultado.hits.len(), 1, "um processo por CNJ");
        assert_eq!(resultado.hits[0].process_digits, "00012341820248210001");
        assert_eq!(
            resultado.hits[0].updated_at.as_deref(),
            Some("2024-03-05T10:00:00.000Z"),
            "escolhe o hit mais recente, não o primeiro"
        );
        assert_eq!(
            resultado.restricted, 1,
            "mais recente restrito não entra em hits"
        );
        assert_eq!(resultado.skipped_invalid, 0);

        let payload_restrito_antigo = json!({
            "hits": {"hits": [
                {"_source": {
                    "numeroProcesso": "00012341820248210001",
                    "dataHoraUltimaAtualizacao": "2024-03-01T10:00:00Z",
                    "tribunal": "TJRS", "nivelSigilo": 2
                }},
                {"_source": {
                    "numeroProcesso": "00012341820248210001",
                    "dataHoraUltimaAtualizacao": "2024-03-05T10:00:00Z",
                    "tribunal": "TJRS", "nivelSigilo": 0
                }}
            ]}
        });
        let resultado = parse_datajud_search_response(&payload_restrito_antigo, None).unwrap();
        assert_eq!(resultado.hits.len(), 1, "o mais recente público prevalece");
        assert_eq!(resultado.restricted, 0);
    }

    #[test]
    fn i2_validar_api_base_datajud_exige_host_oficial_e_respeita_flag_loopback() {
        assert!(validar_api_base_datajud(DATAJUD_API_BASE, false).is_ok());
        assert!(validar_api_base_datajud(DATAJUD_API_BASE, true).is_ok());

        // Host arbitrário HTTPS deve ser rejeitado mesmo com allow_loopback_http = true.
        assert!(matches!(
            validar_api_base_datajud("https://evil.example.com/api_publica_tjrs/_search", false),
            Err(JudicialError::EndpointNotAllowed)
        ));
        assert!(matches!(
            validar_api_base_datajud("https://evil.example.com/api_publica_tjrs/_search", true),
            Err(JudicialError::EndpointNotAllowed)
        ));

        // Loopback HTTP deve ser rejeitado quando allow_loopback_http = false e aceito quando true.
        assert!(matches!(
            validar_api_base_datajud("http://127.0.0.1:8080", false),
            Err(JudicialError::EndpointNotAllowed)
        ));
        assert!(validar_api_base_datajud("http://127.0.0.1:8080", true).is_ok());

        // build_datajud_search_request_paged_at também rejeita host arbitrário.
        assert!(matches!(
            build_datajud_search_request_paged_at(
                "https://evil.example.com",
                "tjrs",
                &["00012341820248210001".to_string()],
                "chave-teste-1234567890",
                None,
                None,
            ),
            Err(JudicialError::EndpointNotAllowed)
        ));
    }
}
