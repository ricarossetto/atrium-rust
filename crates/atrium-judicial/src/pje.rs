//! PJe Nacional read-only — guarda de requisições, parsers e projeção de expedientes.
//!
//! Porta os contratos puros de `lib/judicial/pje/safety.mjs`,
//! `lib/judicial/pje/profiles/tjmt.mjs`, `lib/judicial/pje/collectors/*.mjs`
//! (partes puras: situações, células de expediente, linhas de acervo/expediente
//! do PJe-JT), `lib/judicial/pje/sync/judicial-communications.mjs` e
//! `lib/judicial/pje/sync/project-intimations.mjs`.
//!
//! Invariantes:
//! - somente leitura: nenhuma função de ciência, resposta, petição, assinatura,
//!   juntada, exclusão ou alteração de portal existe; o guard classifica
//!   requisições por ação/payload e cai em default-deny;
//! - nunca abrir expediente pendente de ciência (o parser lê apenas metadados de
//!   listagem; abrir conteúdo é ato fora deste crate);
//! - a projeção nunca calcula prazo, nunca cria `fatalDeadline` e nunca converte
//!   ciência/status da fonte em tratamento humano;
//! - `communication.status` jamais vira `treatmentStatus`;
//! - transporte read-only [`execute_pje_read_only_request`] e
//!   [`fetch_pje_confirmed_route`] aplicam o guard e só usam rotas confirmadas
//!   do registro; login A1/TOTP/navegador/JSF autenticado permanece pendente.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cnj::format_cnj;
use crate::error::{json_field, json_text, sanitize_error_message};
use crate::hash::sha1_hex_texto;
use crate::http::{
    current_unix_ms, encode_form_pairs, parse_retry_after_seconds, parse_url, resolve_url,
    HttpClient, HttpMethod, HttpRequest, UrlParts,
};
use crate::text::{collapse_whitespace, digits_only, normalize_identity_text, strip_accents_char};

static REGEX_CACHE: LazyLock<Mutex<HashMap<String, Option<Regex>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn regex_cached(padrao: &str) -> Option<Regex> {
    let mut guard = REGEX_CACHE.lock().ok()?;
    if let Some(existente) = guard.get(padrao) {
        return existente.clone();
    }
    let compilado = Regex::new(padrao).ok();
    guard.insert(padrao.to_string(), compilado.clone());
    compilado
}

// ---------------------------------------------------------------------
// Registro compacto de portais PJe confirmados (sem credenciais)
// ---------------------------------------------------------------------

/// Escopo de credencial compartilhado pelos portais PJe.
pub const PJE_CREDENTIAL_SCOPE: &str = "pdpj";
/// Origem de autenticação SSO padrão do PDPJ.
pub const PJE_DEFAULT_TRUSTED_AUTH_ORIGIN: &str = "https://sso.cloud.pje.jus.br";
/// Rota default de painel do PJe-TRT4 (usada em testes/URLs de exemplo).
pub const PJE_TJMT_1G_PANEL: &str =
    "https://pje.tjmt.jus.br/pje/Painel/painel_usuario/advogado.seam";

/// Portal PJe com rotas confirmadas e metadados públicos (extrato do registry
/// nacional; não inclui segredos nem credenciais).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PjePortal {
    pub id: &'static str,
    pub name: &'static str,
    pub court: &'static str,
    pub uf: Option<&'static str>,
    pub grau: &'static str,
    pub layout_family: &'static str,
    pub collector_key: Option<&'static str>,
    pub url: &'static str,
    pub route_status: &'static str,
    #[serde(serialize_with = "serializar_rotas_confirmadas")]
    pub confirmed_routes: &'static [(&'static str, &'static str)],
    pub trusted_auth_origins: &'static [&'static str],
    pub requires_headed: bool,
}

const DEFAULT_AUTH_ORIGINS: &[&str] = &[PJE_DEFAULT_TRUSTED_AUTH_ORIGIN];

const TJMT_1G_ROUTES: &[(&str, &str)] = &[(
    "panel",
    "https://pje.tjmt.jus.br/pje/Painel/painel_usuario/advogado.seam",
)];
const TJMT_2G_ROUTES: &[(&str, &str)] = &[(
    "panel",
    "https://pje2.tjmt.jus.br/pje2/Painel/painel_usuario/advogado.seam",
)];
const TRT4_1G_ROUTES: &[(&str, &str)] = &[
    (
        "panel",
        "https://pje.trt4.jus.br/primeirograu/Painel/painel_usuario/list.seam",
    ),
    (
        "acervo",
        "https://pje.trt4.jus.br/pjekz/painel/usuario-externo/acervo-geral",
    ),
    (
        "expedientes",
        "https://pje.trt4.jus.br/pjekz/painel/usuario-externo/pendentes-manifestacao",
    ),
];
const TRT4_2G_ROUTES: &[(&str, &str)] = &[(
    "panel",
    "https://pje.trt4.jus.br/segundograu/Painel/painel_usuario/list.seam",
)];
const TRF1_1G_ROUTES: &[(&str, &str)] = &[(
    "panel",
    "https://pje1g.trf1.jus.br/pje/Painel/painel_usuario/advogado.seam",
)];
const TRF1_2G_ROUTES: &[(&str, &str)] = &[(
    "panel",
    "https://pje2g.trf1.jus.br/pje/Painel/painel_usuario/advogado.seam",
)];
const TRF3_1G_ROUTES: &[(&str, &str)] = &[(
    "panel",
    "https://pje1g.trf3.jus.br/pje/Painel/painel_usuario/advogado.seam",
)];
const TRF3_2G_ROUTES: &[(&str, &str)] = &[(
    "panel",
    "https://pje2g.trf3.jus.br/pje/Painel/painel_usuario/advogado.seam",
)];
const TRF5_ROUTES: &[(&str, &str)] = &[(
    "panel",
    "https://pje.trf5.jus.br/pje/Painel/painel_usuario/advogado.seam",
)];

/// Portais PJe com rota confirmada no Senda (extrato suficiente para o guard e
/// para testes sintéticos; o registry nacional completo é dado do servidor).
pub const PJE_CONFIRMED_PORTALS: &[PjePortal] = &[
    PjePortal {
        id: "pje-tjmt-1g",
        name: "TJMT · PJe 1º grau",
        court: "TJMT 1º grau",
        uf: Some("MT"),
        grau: "1G",
        layout_family: "standard",
        collector_key: Some("standard"),
        url: "https://pje.tjmt.jus.br",
        route_status: "confirmed",
        confirmed_routes: TJMT_1G_ROUTES,
        trusted_auth_origins: DEFAULT_AUTH_ORIGINS,
        requires_headed: false,
    },
    PjePortal {
        id: "pje-tjmt-2g",
        name: "TJMT · PJe 2º grau",
        court: "TJMT 2º grau",
        uf: Some("MT"),
        grau: "2G",
        layout_family: "standard",
        collector_key: Some("standard"),
        url: "https://pje2.tjmt.jus.br",
        route_status: "confirmed",
        confirmed_routes: TJMT_2G_ROUTES,
        trusted_auth_origins: DEFAULT_AUTH_ORIGINS,
        requires_headed: false,
    },
    PjePortal {
        id: "pje-trt4-1g",
        name: "TRT4 · PJe 1º grau",
        court: "TRT4 · PJe 1º grau",
        uf: Some("RS"),
        grau: "1G",
        layout_family: "trabalhista",
        collector_key: Some("trabalhista"),
        url: "https://pje.trt4.jus.br",
        route_status: "confirmed",
        confirmed_routes: TRT4_1G_ROUTES,
        trusted_auth_origins: DEFAULT_AUTH_ORIGINS,
        requires_headed: true,
    },
    PjePortal {
        id: "pje-trt4-2g",
        name: "TRT4 · PJe 2º grau",
        court: "TRT4 · PJe 2º grau",
        uf: Some("RS"),
        grau: "2G",
        layout_family: "trabalhista",
        collector_key: Some("trabalhista"),
        url: "https://pje.trt4.jus.br",
        route_status: "confirmed",
        confirmed_routes: TRT4_2G_ROUTES,
        trusted_auth_origins: DEFAULT_AUTH_ORIGINS,
        requires_headed: true,
    },
    PjePortal {
        id: "pje-trf1-1g",
        name: "TRF1 · PJe 1º grau",
        court: "TRF1 1º grau",
        uf: None,
        grau: "1G",
        layout_family: "standard",
        collector_key: Some("standard"),
        url: "https://pje1g.trf1.jus.br",
        route_status: "confirmed",
        confirmed_routes: TRF1_1G_ROUTES,
        trusted_auth_origins: DEFAULT_AUTH_ORIGINS,
        requires_headed: false,
    },
    PjePortal {
        id: "pje-trf1-2g",
        name: "TRF1 · PJe 2º grau",
        court: "TRF1 2º grau",
        uf: None,
        grau: "2G",
        layout_family: "standard",
        collector_key: Some("standard"),
        url: "https://pje2g.trf1.jus.br",
        route_status: "confirmed",
        confirmed_routes: TRF1_2G_ROUTES,
        trusted_auth_origins: DEFAULT_AUTH_ORIGINS,
        requires_headed: false,
    },
    PjePortal {
        id: "pje-trf3-1g",
        name: "TRF3 · PJe 1º grau",
        court: "TRF3 1º grau · SP/MS",
        uf: None,
        grau: "1G",
        layout_family: "standard",
        collector_key: Some("standard"),
        url: "https://pje1g.trf3.jus.br",
        route_status: "confirmed",
        confirmed_routes: TRF3_1G_ROUTES,
        trusted_auth_origins: DEFAULT_AUTH_ORIGINS,
        requires_headed: false,
    },
    PjePortal {
        id: "pje-trf3-2g",
        name: "TRF3 · PJe 2º grau",
        court: "TRF3 2º grau",
        uf: None,
        grau: "2G",
        layout_family: "standard",
        collector_key: Some("standard"),
        url: "https://pje2g.trf3.jus.br",
        route_status: "confirmed",
        confirmed_routes: TRF3_2G_ROUTES,
        trusted_auth_origins: DEFAULT_AUTH_ORIGINS,
        requires_headed: false,
    },
    PjePortal {
        id: "pje-trf5",
        name: "TRF5 · PJe 1º e 2º graus",
        court: "TRF5 · AL/CE/PB/PE/RN/SE",
        uf: None,
        grau: "both",
        layout_family: "standard",
        collector_key: Some("standard"),
        url: "https://pje.trf5.jus.br",
        route_status: "confirmed",
        confirmed_routes: TRF5_ROUTES,
        trusted_auth_origins: DEFAULT_AUTH_ORIGINS,
        requires_headed: false,
    },
];

fn serializar_rotas_confirmadas<S>(
    rotas: &&'static [(&'static str, &'static str)],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mapa: BTreeMap<&str, &str> = rotas.iter().copied().collect();
    serde::Serialize::serialize(&mapa, serializer)
}

impl PjePortal {
    /// Origem do portal (esquema://host[:porta]).
    pub fn origin(&self) -> String {
        parse_url(self.url)
            .map(|url| url.origin())
            .unwrap_or_else(|| self.url.to_string())
    }
}

/// Normaliza um id de portal PJe confirmado.
pub fn normalize_pje_portal_id(portal_id: &str) -> Option<String> {
    let limpo = portal_id.trim().to_ascii_lowercase();
    PJE_CONFIRMED_PORTALS
        .iter()
        .find(|portal| portal.id == limpo)
        .map(|portal| portal.id.to_string())
}

/// Busca um portal PJe pelo id confirmado.
pub fn get_pje_portal_by_id(portal_id: &str) -> Option<&'static PjePortal> {
    let id_normalizado = normalize_pje_portal_id(portal_id)?;
    PJE_CONFIRMED_PORTALS
        .iter()
        .find(|portal| portal.id == id_normalizado)
}

/// `true` para qualquer id iniciado por `pje-`/`pje_` (inclusive não listados).
pub fn is_pje_credential_portal_id(portal_id: &str) -> bool {
    let limpo = portal_id.trim().to_ascii_lowercase();
    normalize_pje_portal_id(&limpo).is_some()
        || limpo.starts_with("pje-")
        || limpo.starts_with("pje_")
}

/// Escopo de credencial do portal PJe (`pdpj`), compartilhado pelos portais.
pub fn get_pje_credential_scope(portal_id: &str) -> Option<&'static str> {
    is_pje_credential_portal_id(portal_id).then_some(PJE_CREDENTIAL_SCOPE)
}

/// Origens permitidas para o portal: URL base, rotas confirmadas, origens de
/// autenticação confiáveis e a origem da sessão.
pub fn get_allowed_pje_origins(portal: &PjePortal) -> Vec<String> {
    let mut origens = BTreeSet::new();
    let mut adicionar = |valor: &str| {
        if let Some(url) = parse_url(valor) {
            origens.insert(url.origin());
        }
    };
    adicionar(portal.url);
    for (_, rota) in portal.confirmed_routes {
        adicionar(rota);
    }
    for origem in portal.trusted_auth_origins {
        adicionar(origem);
    }
    origens.into_iter().collect()
}

// ---------------------------------------------------------------------
// Guarda somente leitura (classificação por ação/payload, default-deny)
// ---------------------------------------------------------------------

/// Operações mutantes proibidas por desenho (default-deny nas requisições).
pub const PJE_MUTATION_TOKENS: [&str; 48] = [
    "ciencia",
    "ciencias",
    "dar ciencia",
    "tomar ciencia",
    "registrar ciencia",
    "manifestar",
    "manifestacao",
    "manifestacoes",
    "responder",
    "resposta",
    "recurso",
    "recorrer",
    "contestar",
    "contrarrazoes",
    "interpor",
    "impugnar",
    "peticionar",
    "peticao",
    "peticionamento",
    "protocolar",
    "protocolo",
    "assinar",
    "assinatura",
    "juntar",
    "juntada",
    "anexar",
    "excluir",
    "deletar",
    "remover",
    "apagar",
    "salvar",
    "gravar",
    "confirmar",
    "transmitir",
    "habilitar",
    "desabilitar",
    "cancelar",
    "alterar",
    "editar",
    "arquivar",
    "desistir",
    "cumprir",
    "upload",
    "solicitar",
    "ciência",
    "manifestação",
    "petição",
    "assinatura digital",
];

/// Tokens de navegação/consulta permitidos em POSTs JSF/Seam.
pub const PJE_READ_ONLY_TOKENS: [&str; 22] = [
    "listar",
    "pesquisar",
    "consultar",
    "filtrar",
    "paginar",
    "visualizar",
    "detalhar",
    "selecionar",
    "abrir",
    "carregar",
    "expandir",
    "ordenar",
    "atualizar",
    "datatable",
    "sort",
    "page",
    "first",
    "rows",
    "scroll",
    "ajax",
    "partial",
    "refresh",
];

/// Normaliza texto de ação para comparação (camelCase separado, sem acentos,
/// minúsculas, apenas alfanumérico com espaços simples).
pub fn normalize_pje_action_text(value: &str) -> String {
    let mut separado = String::with_capacity(value.len() + 8);
    let mut anterior: Option<char> = None;
    for c in value.chars() {
        if let Some(prev) = anterior {
            let prev_lower = prev.is_lowercase() || prev.is_ascii_digit();
            let curr_upper = c.is_uppercase();
            if prev_lower && curr_upper {
                separado.push(' ');
            }
        }
        separado.push(c);
        anterior = Some(c);
    }
    let mut resultado = String::with_capacity(separado.len());
    let mut ultimo_espaco = true;
    for bruto in separado.chars() {
        if ('\u{0300}'..='\u{036f}').contains(&bruto) {
            continue;
        }
        let base = strip_accents_char(bruto);
        for m in base.to_lowercase() {
            if m.is_alphanumeric() {
                resultado.push(m);
                ultimo_espaco = false;
            } else if !ultimo_espaco {
                resultado.push(' ');
                ultimo_espaco = true;
            }
        }
    }
    resultado.trim().to_string()
}

fn find_tokens(value: &str, tokens: &[&str]) -> Vec<&'static str> {
    let normalizado = format!(" {} ", normalize_pje_action_text(value));
    let mut encontrados = Vec::new();
    for token in tokens {
        let alvo = normalize_pje_action_text(token);
        if alvo.is_empty() {
            continue;
        }
        if normalizado.contains(&format!(" {alvo} ")) {
            // Tokens estáticos; o retorno preserva a lista original do Senda.
            if let Some(estatico) = PJE_MUTATION_TOKENS
                .iter()
                .chain(PJE_READ_ONLY_TOKENS.iter())
                .find(|candidato| **candidato == *token)
            {
                encontrados.push(*estatico);
            }
        }
    }
    encontrados
}

/// Tokens mutantes encontrados no texto (vazio quando nenhum).
pub fn find_pje_mutation_tokens(value: &str) -> Vec<&'static str> {
    let mut encontrados = find_tokens(value, &PJE_MUTATION_TOKENS);
    encontrados.sort();
    encontrados.dedup();
    encontrados
}

/// Tokens de leitura encontrados no texto.
pub fn find_pje_read_only_tokens(value: &str) -> Vec<&'static str> {
    let mut encontrados = find_tokens(value, &PJE_READ_ONLY_TOKENS);
    encontrados.sort();
    encontrados.dedup();
    encontrados
}

/// Sanitiza URL para telemetria: apenas origem + pathname (sem query/fragmento).
pub fn sanitize_pje_url_for_telemetry(value: &str) -> String {
    match parse_url(value) {
        Some(url) => {
            let path = if url.path.is_empty() { "/" } else { &url.path };
            format!("{}{}", url.origin(), path)
        }
        None => "invalid-url".to_string(),
    }
}

/// Requisição candidata a classificação (somente leitura).
#[derive(Debug, Clone, Copy)]
pub struct PjeRequestInput<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub body: &'a str,
    pub portal: Option<&'a PjePortal>,
    pub resource_type: &'a str,
    pub allow_local_helper: bool,
}

/// Veredito de classificação da requisição PJe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PjeRequestVerdict {
    pub allowed: bool,
    pub reason: &'static str,
    pub matched: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

fn veredito(
    allowed: bool,
    reason: &'static str,
    matched: Vec<&'static str>,
    origin: Option<String>,
    path: Option<String>,
) -> PjeRequestVerdict {
    PjeRequestVerdict {
        allowed,
        reason,
        matched,
        origin,
        path,
    }
}

fn eh_caminho_local_helper(path: &str) -> bool {
    let minusculo = path.to_ascii_lowercase();
    minusculo == "/pjeoffice" || minusculo.starts_with("/pjeoffice/")
}

fn eh_origem_local_helper(parsed: &UrlParts) -> bool {
    let origem = parsed.origin();
    [
        "http://localhost:8800",
        "http://127.0.0.1:8800",
        "ws://localhost:8800",
        "ws://127.0.0.1:8800",
        "wss://localhost:8800",
        "wss://127.0.0.1:8800",
    ]
    .contains(&origem.as_str())
        && eh_caminho_local_helper(&parsed.path)
}

fn caminho_login_sso_esperado(parsed: &UrlParts) -> bool {
    static PADROES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        [
            r"(?i)^/auth/realms/[^/]+/protocol/openid-connect/(?:auth|token)/?$",
            r"(?i)^/auth/realms/[^/]+/login-actions/authenticate/?$",
            r"(?i)^/auth/realms/[^/]+/broker/[^/]+/login/?$",
        ]
        .into_iter()
        .filter_map(|padrao| Regex::new(padrao).ok())
        .collect()
    });
    PADROES.iter().any(|re| re.is_match(&parsed.path))
}

fn origem_sso_confiavel(parsed: &UrlParts, portal: &PjePortal) -> bool {
    let origem = parsed.origin();
    portal.trusted_auth_origins.iter().any(|valor| {
        parse_url(valor)
            .map(|url| url.origin() == origem)
            .unwrap_or(false)
    })
}

fn eh_post_auth_pje(parsed: &UrlParts, portal: &PjePortal) -> bool {
    if let Some((_, login)) = portal
        .confirmed_routes
        .iter()
        .find(|(chave, _)| *chave == "login")
    {
        if let Some(rota) = parse_url(login) {
            if rota.origin() == parsed.origin() && rota.path == parsed.path {
                return true;
            }
        }
    }
    origem_sso_confiavel(parsed, portal) && caminho_login_sso_esperado(parsed)
}

fn eh_post_login_sso(parsed: &UrlParts, portal: &PjePortal) -> bool {
    origem_sso_confiavel(parsed, portal) && caminho_login_sso_esperado(parsed)
}

fn caminhos_leitura_confirmados(portal: &PjePortal) -> BTreeSet<String> {
    let mut caminhos = BTreeSet::new();
    for (_, rota) in portal.confirmed_routes {
        if let Some(url) = parse_url(rota) {
            if !url.path.is_empty() && url.path != "/" {
                caminhos.insert(url.path);
            }
        }
    }
    caminhos
}

static JSF_READ_ONLY_MARKERS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?i)javax\.faces\.partial\.ajax\s*=\s*true",
        r"(?i)javax\.faces\.source\s*=",
        r"(?i)javax\.faces\.behavior\.event\s*=",
        r"(?i)AJAX_SOURCE\s*=",
        r"(?i)jakarta\.faces\.",
    ]
    .into_iter()
    .filter_map(|padrao| Regex::new(padrao).ok())
    .collect()
});

fn passive_resource_type(resource_type: &str) -> bool {
    matches!(
        resource_type.to_ascii_lowercase().as_str(),
        "image" | "stylesheet" | "font" | "media" | "script" | "manifest"
    )
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut saida = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                saida.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                if let Some(byte) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    saida.push(byte);
                    i += 3;
                } else {
                    saida.push(bytes[i]);
                    i += 1;
                }
            }
            outro => {
                saida.push(outro);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&saida).into_owned()
}

/// Classifica uma requisição PJe por ação/payload (não pelo método apenas).
/// GET/HEAD de leitura são permitidos em origem confiável; POST só é permitido
/// com marcadores JSF de leitura, ação de leitura conhecida ou login SSO.
pub fn classify_pje_request(input: &PjeRequestInput<'_>) -> PjeRequestVerdict {
    let metodo = input.method.trim().to_ascii_uppercase();
    if !matches!(metodo.as_str(), "GET" | "HEAD" | "POST") {
        return veredito(false, "blocked_method", vec![], None, None);
    }
    let Some(parsed) = parse_url(input.url) else {
        return veredito(false, "blocked_invalid_url", vec![], None, None);
    };
    if eh_origem_local_helper(&parsed) {
        if !input.allow_local_helper {
            return veredito(
                false,
                "blocked_local_helper_identity",
                vec![],
                Some(parsed.origin()),
                Some(parsed.path.clone()),
            );
        }
        return veredito(
            true,
            "local_helper",
            vec![],
            Some(parsed.origin()),
            Some(parsed.path.clone()),
        );
    }

    let Some(portal) = input.portal else {
        return veredito(
            false,
            "blocked_untrusted_origin",
            vec![],
            Some(parsed.origin()),
            Some(parsed.path.clone()),
        );
    };
    let origens = get_allowed_pje_origins(portal);
    let confiavel = parsed.is_https_jus_br() && origens.contains(&parsed.origin());
    if !confiavel {
        if matches!(metodo.as_str(), "GET" | "HEAD") && passive_resource_type(input.resource_type) {
            return veredito(true, "passive_subresource", vec![], None, None);
        }
        return veredito(
            false,
            "blocked_untrusted_origin",
            vec![],
            Some(parsed.origin()),
            Some(parsed.path.clone()),
        );
    }

    let is_auth_post = metodo == "POST" && eh_post_auth_pje(&parsed, portal);
    let is_sso_login_post = metodo == "POST" && eh_post_login_sso(&parsed, portal);
    let is_confirmed_read_path = matches!(metodo.as_str(), "GET" | "HEAD")
        && caminhos_leitura_confirmados(portal).contains(&parsed.path);
    let query_com_interrogacao = parsed
        .query
        .as_ref()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let path_query = format!("{}{}", parsed.path, query_com_interrogacao);
    let raw_haystack = if is_sso_login_post {
        path_query.clone()
    } else if is_confirmed_read_path {
        format!("{} {}", query_com_interrogacao, input.body)
    } else {
        format!("{} {}", path_query, input.body)
    };
    let decoded = percent_decode(&raw_haystack.replace('+', " "));
    let haystack = if decoded == raw_haystack {
        raw_haystack
    } else {
        format!("{raw_haystack} {decoded}")
    };
    let mutation_matches = find_pje_mutation_tokens(&haystack);
    if !mutation_matches.is_empty() {
        return veredito(
            false,
            "blocked_mutation",
            mutation_matches,
            Some(parsed.origin()),
            Some(parsed.path.clone()),
        );
    }
    if matches!(metodo.as_str(), "GET" | "HEAD") {
        return veredito(true, "read_only", vec![], None, None);
    }
    if is_auth_post {
        return veredito(true, "authentication", vec![], None, None);
    }
    if JSF_READ_ONLY_MARKERS
        .iter()
        .any(|re| re.is_match(input.body))
    {
        return veredito(true, "jsf_read_only", vec![], None, None);
    }
    if !find_pje_read_only_tokens(&haystack).is_empty() {
        return veredito(true, "read_only_action", vec![], None, None);
    }
    veredito(
        false,
        "blocked_unknown_mutation_risk",
        vec![],
        Some(parsed.origin()),
        Some(parsed.path.clone()),
    )
}

/// Violação do modo somente leitura PJe (default-deny).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("{message}")]
pub struct PjeReadOnlyViolation {
    pub code: &'static str,
    pub message: String,
    pub matched: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

impl PjeReadOnlyViolation {
    fn new(message: impl Into<String>) -> Self {
        Self {
            code: "PJE-READ-ONLY-BLOCKED",
            message: message.into(),
            matched: Vec::new(),
            origin: None,
        }
    }

    fn with_matched(mut self, matched: Vec<&'static str>) -> Self {
        self.matched = matched.into_iter().map(str::to_string).collect();
        self
    }
}

/// Valida que o destino é HTTPS em `*.jus.br` e pertence às origens permitidas
/// do portal (default-deny).
pub fn assert_trusted_pje_target(
    url: &str,
    base_url: &str,
    portal: &PjePortal,
) -> Result<UrlParts, PjeReadOnlyViolation> {
    let resolvida = if base_url.trim().is_empty() {
        url.to_string()
    } else {
        resolve_url(base_url, url).unwrap_or_else(|| url.to_string())
    };
    let Some(parsed) = parse_url(&resolvida) else {
        return Err(PjeReadOnlyViolation::new(
            "Destino PJe bloqueado por default-deny: URL inválida.",
        ));
    };
    let permitidas = get_allowed_pje_origins(portal);
    if !parsed.is_https_jus_br() || !permitidas.contains(&parsed.origin()) {
        let origem = parsed.origin();
        return Err(PjeReadOnlyViolation::new(format!(
            "Destino PJe bloqueado por default-deny: origem {origem} não permitida."
        ))
        .with_origin(origem));
    }
    Ok(parsed)
}

impl PjeReadOnlyViolation {
    fn with_origin(mut self, origin: String) -> Self {
        self.origin = Some(origin);
        self
    }
}

/// Bloqueia controles de ação/texto/href com tokens mutantes e valida destino.
pub fn assert_safe_pje_control(
    text: &str,
    href: &str,
    action: &str,
    portal: &PjePortal,
) -> Result<(), PjeReadOnlyViolation> {
    let valor = format!("{text} {href} {action}");
    let matched = find_pje_mutation_tokens(&valor);
    if !matched.is_empty() {
        return Err(PjeReadOnlyViolation::new(format!(
            "Controle PJe bloqueado pelo modo somente leitura: {}.",
            matched.join(", ")
        ))
        .with_matched(matched));
    }
    if !href.trim().is_empty() {
        assert_trusted_pje_target(href, portal.url, portal)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Transporte PJe read-only sobre o guard (rotas confirmadas)
// ---------------------------------------------------------------------

/// Erro tipado do transporte PJe (bloqueio de guarda ou falha de transporte),
/// sempre sanitizado e sem credenciais/cookies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("{message}")]
pub struct PjeTransportError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched: Vec<String>,
}

impl PjeTransportError {
    fn da_violacao(violacao: PjeReadOnlyViolation) -> Self {
        Self {
            code: violacao.code.to_string(),
            message: sanitize_error_message(&violacao.message, &[]),
            blocked_reason: None,
            transport_code: None,
            origin: violacao.origin,
            status_code: None,
            retry_after_seconds: None,
            matched: violacao.matched,
        }
    }

    fn boxed(self) -> Box<Self> {
        Box::new(self)
    }
}

/// Devolve a URL de uma rota confirmada de leitura do portal (`panel`,
/// `acervo` ou `expedientes`). Rotas não registradas retornam `None`; nenhum
/// endpoint é inventado.
pub fn confirmed_pje_read_route(portal: &PjePortal, route_key: &str) -> Option<&'static str> {
    if !matches!(route_key, "panel" | "acervo" | "expedientes") {
        return None;
    }
    portal
        .confirmed_routes
        .iter()
        .find(|(chave, _)| *chave == route_key)
        .map(|(_, rota)| *rota)
}

fn corpo_classificacao_pje(request: &HttpRequest) -> String {
    if let Some(campos) = request.form.as_ref() {
        encode_form_pairs(campos)
    } else {
        request.body.clone().unwrap_or_default()
    }
}

fn erro_transporte_pje(
    erro: crate::http::TransportError,
    origem: Option<String>,
) -> Box<PjeTransportError> {
    PjeTransportError {
        code: "PJE-TRANSPORT-ERROR".to_string(),
        message: sanitize_error_message(&erro.mensagem, &[]),
        blocked_reason: None,
        transport_code: Some(erro.codigo.as_str().to_string()),
        origin: origem,
        status_code: None,
        retry_after_seconds: None,
        matched: Vec::new(),
    }
    .boxed()
}

fn erro_status_pje(
    status: u16,
    retry_after: Option<&str>,
    origem: Option<String>,
) -> Box<PjeTransportError> {
    let retry = retry_after
        .and_then(|valor| parse_retry_after_seconds(valor, current_unix_ms(), 3_600_000));
    let (code, message, blocked_reason) = match status {
        401 | 403 => (
            "PJE-AUTH-REQUIRED",
            format!("O portal PJe exigiu autenticação ou recusou a sessão (HTTP {status})."),
            Some("http_auth_required".to_string()),
        ),
        429 => (
            "PJE-RATE-LIMITED",
            "O portal PJe limitou requisições (HTTP 429). Tente novamente mais tarde.".to_string(),
            Some("http_rate_limited".to_string()),
        ),
        500..=599 => (
            "PJE-UNAVAILABLE",
            format!("O portal PJe respondeu com erro HTTP {status}."),
            Some("http_unavailable".to_string()),
        ),
        _ => (
            "PJE-HTTP-ERROR",
            format!("O portal PJe respondeu HTTP {status}."),
            None,
        ),
    };
    PjeTransportError {
        code: code.to_string(),
        message: sanitize_error_message(&message, &[]),
        blocked_reason,
        transport_code: None,
        origin: origem,
        status_code: Some(status),
        retry_after_seconds: retry,
        matched: Vec::new(),
    }
    .boxed()
}

fn executar_transporte_pje(
    client: &dyn HttpClient,
    request: &HttpRequest,
    origem: Option<String>,
) -> Result<crate::http::HttpResponse, Box<PjeTransportError>> {
    let resposta = client
        .execute(request)
        .map_err(|erro| erro_transporte_pje(erro, origem.clone()))?;
    if resposta.is_success() {
        Ok(resposta)
    } else {
        Err(erro_status_pje(
            resposta.status,
            resposta.header("retry-after"),
            origem,
        ))
    }
}

/// Executa uma requisição PJe somente leitura já coberta pelo guard
/// (`classify_pje_request`) e pela allowlist de origens do portal. Bloqueia
/// qualquer mutação, método fora de GET/POST, origem não confiável e POST de
/// autenticação (login A1/SSO/browser permanece fora do transporte HTTP
/// direto, pendente de navegador/A1). Não abre expediente nem altera estado.
pub fn execute_pje_read_only_request(
    client: &dyn HttpClient,
    portal: &PjePortal,
    request: &HttpRequest,
) -> Result<crate::http::HttpResponse, Box<PjeTransportError>> {
    let corpo = corpo_classificacao_pje(request);
    let veredito = classify_pje_request(&PjeRequestInput {
        method: request.method.as_str(),
        url: &request.url,
        body: &corpo,
        portal: Some(portal),
        resource_type: "xhr",
        allow_local_helper: false,
    });
    if !veredito.allowed {
        let mut erro = PjeTransportError::da_violacao(PjeReadOnlyViolation::new(format!(
            "Requisição PJe bloqueada pelo modo somente leitura ({}).",
            veredito.reason
        )));
        erro.blocked_reason = Some(veredito.reason.to_string());
        erro.origin = veredito.origin;
        erro.matched = veredito.matched.into_iter().map(str::to_string).collect();
        return Err(erro.boxed());
    }
    if request.method == HttpMethod::Post && veredito.reason == "authentication" {
        return Err(PjeTransportError {
            code: "PJE-AUTH-NOT-IMPLEMENTED".to_string(),
            message: "Autenticação PJe (A1/TOTP/navegador/SSO) não é executada pelo transporte HTTP direto; fluxo pendente de navegador/A1.".to_string(),
            blocked_reason: Some("authentication_requires_browser".to_string()),
            transport_code: None,
            origin: veredito.origin,
            status_code: None,
            retry_after_seconds: None,
            matched: Vec::new(),
        }
        .boxed());
    }
    let alvo = assert_trusted_pje_target(&request.url, portal.url, portal)
        .map_err(|violacao| PjeTransportError::da_violacao(violacao).boxed())?;
    let caminhos_confirmados = caminhos_leitura_confirmados(portal);
    if !caminhos_confirmados.contains(&alvo.path) {
        return Err(PjeTransportError {
            code: "PJE-READ-ONLY-BLOCKED".to_string(),
            message: "Requisição PJe bloqueada: o caminho não pertence às rotas confirmadas de leitura do portal.".to_string(),
            blocked_reason: Some("blocked_unconfirmed_route".to_string()),
            transport_code: None,
            origin: Some(alvo.origin()),
            status_code: None,
            retry_after_seconds: None,
            matched: Vec::new(),
        }
        .boxed());
    }
    if request.method == HttpMethod::Get && (request.form.is_some() || request.body.is_some()) {
        return Err(PjeTransportError {
            code: "PJE-READ-ONLY-BLOCKED".to_string(),
            message: "Requisição GET PJe não pode carregar corpo.".to_string(),
            blocked_reason: Some("blocked_body_on_get".to_string()),
            transport_code: None,
            origin: Some(alvo.origin()),
            status_code: None,
            retry_after_seconds: None,
            matched: Vec::new(),
        }
        .boxed());
    }
    executar_transporte_pje(client, request, Some(alvo.origin()))
}

/// Busca uma rota confirmada de leitura do portal (`panel`/`acervo`/
/// `expedientes`) via `GET`, passando pelo guard e pela allowlist. Rotas
/// autenticadas/navegação JSF, login A1/TOTP e PJeOffice permanecem pendentes
/// de navegador/A1; este helper não inventa URLs.
pub fn fetch_pje_confirmed_route(
    client: &dyn HttpClient,
    portal: &PjePortal,
    route_key: &str,
) -> Result<crate::http::HttpResponse, Box<PjeTransportError>> {
    fetch_pje_confirmed_route_with_target(client, portal, route_key, None, false)
}

/// Igual a [`fetch_pje_confirmed_route`], mas permite, somente em teste/config
/// local explícita (`allow_insecure_loopback_http = true`), trocar a origem
/// por `http://127.0.0.1[:porta]` mantendo o caminho confirmado do registro.
/// Em produção o override é `None` e vale o HTTPS `*.jus.br` do portal.
pub fn fetch_pje_confirmed_route_with_target(
    client: &dyn HttpClient,
    portal: &PjePortal,
    route_key: &str,
    base_url_override: Option<&str>,
    allow_insecure_loopback_http: bool,
) -> Result<crate::http::HttpResponse, Box<PjeTransportError>> {
    let Some(url) = confirmed_pje_read_route(portal, route_key) else {
        return Err(PjeTransportError {
            code: "PJE-ROUTE-NOT-CONFIRMED".to_string(),
            message: format!(
                "Rota PJe '{}' não possui URL confirmada no registro; nenhum endpoint foi inventado.",
                route_key
            ),
            blocked_reason: Some("route_not_confirmed".to_string()),
            transport_code: None,
            origin: None,
            status_code: None,
            retry_after_seconds: None,
            matched: Vec::new(),
        }
        .boxed());
    };
    if let Some(base) = base_url_override {
        if !allow_insecure_loopback_http {
            return Err(PjeTransportError {
                code: "PJE-READ-ONLY-BLOCKED".to_string(),
                message:
                    "Override local do PJe exige allow_insecure_loopback_http explícito de teste."
                        .to_string(),
                blocked_reason: Some("test_loopback_flag_required".to_string()),
                transport_code: None,
                origin: None,
                status_code: None,
                retry_after_seconds: None,
                matched: Vec::new(),
            }
            .boxed());
        }
        let Some(base_partes) = parse_url(base.trim()) else {
            return Err(PjeTransportError {
                code: "PJE-READ-ONLY-BLOCKED".to_string(),
                message: "Override local do PJe com URL inválida.".to_string(),
                blocked_reason: Some("loopback_override_invalid".to_string()),
                transport_code: None,
                origin: None,
                status_code: None,
                retry_after_seconds: None,
                matched: Vec::new(),
            }
            .boxed());
        };
        let loopback = base_partes.scheme.eq_ignore_ascii_case("http")
            && base_partes.host.eq_ignore_ascii_case("127.0.0.1")
            && (base_partes.path.is_empty() || base_partes.path == "/");
        if !loopback {
            return Err(PjeTransportError {
                code: "PJE-READ-ONLY-BLOCKED".to_string(),
                message: "Override local do PJe aceita somente http://127.0.0.1[:porta] em testes."
                    .to_string(),
                blocked_reason: Some("loopback_override_invalid".to_string()),
                transport_code: None,
                origin: Some(base_partes.origin()),
                status_code: None,
                retry_after_seconds: None,
                matched: Vec::new(),
            }
            .boxed());
        }
        let Some(rota_partes) = parse_url(url) else {
            return Err(PjeTransportError {
                code: "PJE-ROUTE-NOT-CONFIRMED".to_string(),
                message: "Rota PJe confirmada inválida.".to_string(),
                blocked_reason: Some("route_not_confirmed".to_string()),
                transport_code: None,
                origin: None,
                status_code: None,
                retry_after_seconds: None,
                matched: Vec::new(),
            }
            .boxed());
        };
        if !caminhos_leitura_confirmados(portal).contains(&rota_partes.path) {
            return Err(PjeTransportError {
                code: "PJE-READ-ONLY-BLOCKED".to_string(),
                message: "Rota PJe fora da lista confirmada de leitura.".to_string(),
                blocked_reason: Some("blocked_unconfirmed_route".to_string()),
                transport_code: None,
                origin: Some(base_partes.origin()),
                status_code: None,
                retry_after_seconds: None,
                matched: Vec::new(),
            }
            .boxed());
        }
        let query = rota_partes.query.as_deref().unwrap_or("");
        let mutantes = find_pje_mutation_tokens(query);
        if !mutantes.is_empty() {
            return Err(PjeTransportError {
                code: "PJE-READ-ONLY-BLOCKED".to_string(),
                message: "Requisição PJe bloqueada pelo modo somente leitura (blocked_mutation)."
                    .to_string(),
                blocked_reason: Some("blocked_mutation".to_string()),
                transport_code: None,
                origin: Some(base_partes.origin()),
                status_code: None,
                retry_after_seconds: None,
                matched: mutantes.into_iter().map(str::to_string).collect(),
            }
            .boxed());
        }
        let mut local_url = format!("{}{}", base_partes.origin(), rota_partes.path);
        if let Some(query) = rota_partes.query.as_deref() {
            local_url.push('?');
            local_url.push_str(query);
        }
        let request = HttpRequest::get(local_url)
            .with_header("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
            .with_header(
                "User-Agent",
                "ATRIUM/1.0 (+monitoramento-judicial-readonly)",
            );
        return executar_transporte_pje(client, &request, Some(base_partes.origin()));
    }
    let request = HttpRequest::get(url)
        .with_header("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
        .with_header(
            "User-Agent",
            "ATRIUM/1.0 (+monitoramento-judicial-readonly)",
        );
    execute_pje_read_only_request(client, portal, &request)
}

// ---------------------------------------------------------------------
// Perfil TJMT e parser de situações
// ---------------------------------------------------------------------

/// Rótulos oficiais das situações do painel TJMT (ordem do Senda).
pub const PJE_TJMT_SITUATION_LABELS: [&str; 8] = [
    "Pendentes de ciência ou de resposta",
    "Apenas pendentes de ciência",
    "Ciência dada pelo destinatário direto ou indireto - pendente de resposta",
    "Ciência dada pelo Judiciário - pendente de resposta",
    "Cujo prazo findou nos últimos 10 dias - sem resposta",
    "Sem prazo",
    "Respondidos nos últimos 10 dias",
    "Apenas pendentes de resposta",
];

/// Situação com contagem lida do painel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PjeSituation {
    pub label: String,
    pub count: u32,
}

fn contar_apos_rotulo(texto: &str, rotulo: &str, max_digitos: usize) -> Option<u32> {
    let indice = texto.find(rotulo)?;
    let resto = texto.get(indice + rotulo.len()..)?;
    let resto = resto.trim_start();
    let digitos: String = resto.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digitos.is_empty() || digitos.len() > max_digitos {
        return None;
    }
    let depois = resto.get(digitos.len()..).unwrap_or("");
    if let Some(proximo) = depois.chars().next() {
        if !proximo.is_whitespace() {
            return None;
        }
    }
    digitos.parse::<u32>().ok()
}

/// Extrai as situações e contagens do painel TJMT.
pub fn parse_tjmt_situations(text: &str) -> Vec<PjeSituation> {
    parse_pje_situation_list(text, Some(&PJE_TJMT_SITUATION_LABELS))
}

/// Palavras-chave para leitura genérica de situações em linhas de texto.
pub const PJE_SITUATION_KEYWORDS: [&str; 6] = [
    "ciência",
    "ciencia",
    "prazo",
    "resposta",
    "sem prazo",
    "respondido",
];

/// Interpreta a lista de situações: quando `labels` é fornecida usa os rótulos
/// oficiais (busca no texto), senão lê linhas `Rótulo N`.
pub fn parse_pje_situation_list(text: &str, labels: Option<&[&str]>) -> Vec<PjeSituation> {
    if let Some(rotulos) = labels.filter(|lista| !lista.is_empty()) {
        let normalizado = collapse_whitespace(text, usize::MAX / 2);
        let mut resultados = Vec::new();
        for rotulo in rotulos {
            if let Some(count) = contar_apos_rotulo(&normalizado, rotulo, 5) {
                resultados.push(PjeSituation {
                    label: (*rotulo).to_string(),
                    count,
                });
            }
        }
        return resultados;
    }
    let mut situacoes: Vec<PjeSituation> = Vec::new();
    let mut vistos = BTreeSet::new();
    for linha_bruta in text.split('\n') {
        let linha = collapse_whitespace(linha_bruta, 120);
        if linha.is_empty() || linha.chars().count() > 120 {
            continue;
        }
        let Some((rotulo, numero)) = linha.rsplit_once(char::is_whitespace) else {
            continue;
        };
        let numero = numero.trim();
        if numero.is_empty() || numero.len() > 4 || !numero.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let rotulo = rotulo.trim();
        let tamanho_rotulo = rotulo.chars().count();
        if !(5..=90).contains(&tamanho_rotulo) {
            continue;
        }
        let minusculo: String = rotulo
            .chars()
            .map(strip_accents_char)
            .flat_map(char::to_lowercase)
            .collect();
        if !PJE_SITUATION_KEYWORDS
            .iter()
            .any(|palavra| minusculo.contains(palavra))
        {
            continue;
        }
        let Ok(count) = numero.parse::<u32>() else {
            continue;
        };
        if vistos.insert(rotulo.to_string()) {
            situacoes.push(PjeSituation {
                label: rotulo.to_string(),
                count,
            });
        }
    }
    situacoes
}

// ---------------------------------------------------------------------
// Seleção de células, linhas de processo e reconciliação
// ---------------------------------------------------------------------

/// Estados de coleta por dimensão (gate de confiabilidade).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PjeCollectionState {
    Loaded,
    EmptyConfirmed,
    Partial,
    LoadTimeout,
    ParseError,
    SectionNotFound,
}

impl PjeCollectionState {
    /// Código estável do estado.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::EmptyConfirmed => "empty_confirmed",
            Self::Partial => "partial",
            Self::LoadTimeout => "load_timeout",
            Self::ParseError => "parse_error",
            Self::SectionNotFound => "section_not_found",
        }
    }
}

/// Candidato raspado do DOM do painel (texto e id do nó) para seleção pura.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeExpedienteCandidate {
    pub row_id: String,
    pub text: String,
    #[serde(default)]
    pub external_id: String,
}

/// Estatísticas de triagem das células candidatas.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeCellSelectionStats {
    pub scanned: usize,
    pub sem_texto: usize,
    pub sem_cnj: usize,
    pub agrupados: usize,
    pub cabecalhos: usize,
    pub fora_celula: usize,
    pub sem_vinculo: usize,
}

/// Linha real de expediente selecionada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeExpedienteRow {
    pub row_id: String,
    pub row_index: String,
    pub external_id: String,
    pub process_number: String,
    pub summary: String,
    pub prazo_final: String,
    pub ciencia_at: String,
    pub dates: Vec<String>,
    pub last_date: String,
}

/// Resultado da seleção de células de expediente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PjeCellSelection {
    pub rows: Vec<PjeExpedienteRow>,
    pub stats: PjeCellSelectionStats,
}

static EXPEDIENTE_CELL_ID_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r":tbExpedientes:(\d{4,}):").ok());
static RESULTS_HEADER_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)resultados?\s+encontrados?").ok());
static CNJ_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b\d{7}-\d{2}\.\d{4}\.\d\.\d{2}\.\d{4}\b").ok());
static BR_DATE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b\d{2}/\d{2}/\d{4}\b").ok());
static PRAZO_FINAL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\bData limite prevista para manifesta[çc][ãa]o\s*:\s*(\d{2}/\d{2}/\d{4})\b")
        .ok()
});
static CIENCIA_AT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\bO sistema registrou ci[êe]ncia em\s+(\d{2}/\d{2}/\d{4})\b").ok()
});
static ISO_DATE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(\d{2})/(\d{2})/(\d{4})$").ok());

/// Extrai o id do expediente de um id de célula JSF (`...:tbExpedientes:<id>:...`).
pub fn parse_expediente_cell_id(id: &str) -> String {
    EXPEDIENTE_CELL_ID_RE
        .as_ref()
        .and_then(|re| re.captures(id))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default()
}

/// `true` quando o texto é o cabeçalho de resultados (não é um expediente).
pub fn is_expediente_results_header(text: &str) -> bool {
    RESULTS_HEADER_RE
        .as_ref()
        .map(|re| re.is_match(text))
        .unwrap_or(false)
}

fn valid_listed_date(value: &str) -> String {
    let Some(re) = ISO_DATE_RE.as_ref() else {
        return String::new();
    };
    if !re.is_match(value) {
        return String::new();
    }
    match crate::dates::DateOnly::parse_br(value) {
        Some(_) => value.to_string(),
        None => String::new(),
    }
}

fn find_cnj(text: &str) -> Option<String> {
    CNJ_RE
        .as_ref()
        .and_then(|re| re.find(text))
        .map(|m| m.as_str().to_string())
}

/// Verifica em tempo linear O(N), sem compilar `Regex` dinâmico e sem
/// alocações, se `cell_id` aparece em `text` imediatamente cercado por `'('`
/// (+ whitespace opcional) e whitespace opcional + `')'`.
fn mentions_parenthesized_cell_id(text: &str, cell_id: &str) -> bool {
    if cell_id.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(rel_idx) = text[start..].find(cell_id) {
        let abs_idx = start + rel_idx;
        let before = &text[..abs_idx];
        let after = &text[abs_idx + cell_id.len()..];
        if before.trim_end().ends_with('(') && after.trim_start().starts_with(')') {
            return true;
        }
        start = abs_idx + cell_id.len();
    }
    false
}

/// Seleciona linhas reais de expediente a partir de candidatos raspados do DOM.
pub fn select_expediente_cells(candidates: &[PjeExpedienteCandidate]) -> PjeCellSelection {
    let mut stats = PjeCellSelectionStats::default();
    let mut rows = Vec::new();
    let mut vistos: BTreeSet<String> = BTreeSet::new();
    for candidato in candidates {
        let text = collapse_whitespace(&candidato.text, usize::MAX / 2);
        stats.scanned += 1;
        if text.is_empty() {
            stats.sem_texto += 1;
            continue;
        }
        let cell_id = parse_expediente_cell_id(&candidato.row_id);
        if cell_id.is_empty() {
            stats.fora_celula += 1;
            continue;
        }
        if is_expediente_results_header(&text) {
            stats.cabecalhos += 1;
            continue;
        }
        if find_cnj(&text).is_none() {
            stats.sem_cnj += 1;
            continue;
        }
        if !mentions_parenthesized_cell_id(&text, &cell_id) {
            stats.sem_vinculo += 1;
            continue;
        }
        if !vistos.insert(cell_id.clone()) {
            stats.agrupados += 1;
            continue;
        }
        let dates = extract_dates(&text);
        let prazo_final = PRAZO_FINAL_RE
            .as_ref()
            .and_then(|re| re.captures(&text))
            .and_then(|c| c.get(1))
            .map(|m| valid_listed_date(m.as_str()))
            .unwrap_or_default();
        let ciencia_at = CIENCIA_AT_RE
            .as_ref()
            .and_then(|re| re.captures(&text))
            .and_then(|c| c.get(1))
            .map(|m| valid_listed_date(m.as_str()))
            .unwrap_or_default();
        let last_date = dates.last().cloned().unwrap_or_default();
        let external_id = if candidato.external_id.trim().is_empty() {
            cell_id.clone()
        } else {
            candidato.external_id.trim().to_string()
        };
        let process_number = find_cnj(&text).unwrap_or_default();
        rows.push(PjeExpedienteRow {
            row_id: candidato.row_id.clone(),
            row_index: cell_id,
            external_id,
            process_number,
            summary: text.chars().take(500).collect(),
            prazo_final,
            ciencia_at,
            dates,
            last_date,
        });
        if rows.len() >= 400 {
            break;
        }
    }
    PjeCellSelection { rows, stats }
}

/// Entrada de linha do acervo (id do DOM + texto).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PjeProcessRowInput {
    pub id: String,
    pub text: String,
}

/// Processo sintetizado a partir de linhas do acervo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeProcessSummary {
    pub process_number: String,
    pub summary: String,
    pub dates: Vec<String>,
    pub last_date: String,
    pub row_id: String,
}

/// Extrai processos únicos (CNJ) de linhas de texto do acervo.
pub fn parse_pje_process_rows(rows: &[PjeProcessRowInput]) -> Vec<PjeProcessSummary> {
    let mut records = Vec::new();
    let mut vistos = BTreeSet::new();
    for row in rows {
        let text = collapse_whitespace(&row.text, usize::MAX / 2);
        let Some(process_number) = find_cnj(&text) else {
            continue;
        };
        if !vistos.insert(process_number.clone()) {
            continue;
        }
        let dates = extract_dates(&text);
        let last_date = dates.last().cloned().unwrap_or_default();
        records.push(PjeProcessSummary {
            process_number,
            summary: text.chars().take(500).collect(),
            dates,
            last_date,
            row_id: row.id.clone(),
        });
    }
    records
}

/// Reconciliação entre contagem esperada pelo painel e linhas coletadas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeReconciliation {
    pub state: PjeCollectionState,
    pub expected: i64,
    pub collected: i64,
    pub missing: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excess: Option<i64>,
}

/// Compara esperado × coletado e decide o estado honesto (`empty_confirmed`,
/// `loaded`, `partial`, `load_timeout`).
pub fn reconcile_pje_collection(
    expected: i64,
    collected: i64,
    tolerance: i64,
) -> PjeReconciliation {
    let esperado = expected.max(0);
    let coletado = collected.max(0);
    let tolerancia = tolerance.max(0);
    if coletado == 0 && esperado == 0 {
        return PjeReconciliation {
            state: PjeCollectionState::EmptyConfirmed,
            expected: 0,
            collected: 0,
            missing: 0,
            excess: None,
        };
    }
    if coletado == esperado {
        return PjeReconciliation {
            state: PjeCollectionState::Loaded,
            expected: esperado,
            collected: coletado,
            missing: 0,
            excess: None,
        };
    }
    if coletado < esperado && coletado > 0 {
        return PjeReconciliation {
            state: PjeCollectionState::Partial,
            expected: esperado,
            collected: coletado,
            missing: esperado - coletado,
            excess: None,
        };
    }
    if coletado == 0 && esperado > 0 {
        return PjeReconciliation {
            state: PjeCollectionState::LoadTimeout,
            expected: esperado,
            collected: 0,
            missing: esperado,
            excess: None,
        };
    }
    if coletado > esperado && coletado - esperado > tolerancia {
        return PjeReconciliation {
            state: PjeCollectionState::Partial,
            expected: esperado,
            collected: coletado,
            missing: 0,
            excess: Some(coletado - esperado),
        };
    }
    PjeReconciliation {
        state: PjeCollectionState::Partial,
        expected: esperado,
        collected: coletado,
        missing: (esperado - coletado).max(0),
        excess: None,
    }
}

/// Agrega estados de grupos de situações em um estado da seção de expedientes.
pub fn decisions_from_groups(
    groups: &[PjeCollectionState],
    situations_found: bool,
) -> PjeCollectionState {
    if groups.is_empty() {
        return if situations_found {
            PjeCollectionState::EmptyConfirmed
        } else {
            PjeCollectionState::SectionNotFound
        };
    }
    let mut parcial = false;
    for group in groups {
        match group {
            PjeCollectionState::LoadTimeout => parcial = true,
            PjeCollectionState::Partial | PjeCollectionState::ParseError => parcial = true,
            _ => {}
        }
    }
    if parcial {
        PjeCollectionState::Partial
    } else {
        PjeCollectionState::Loaded
    }
}

// ---------------------------------------------------------------------
// Identidade de expediente e normalização de datas
// ---------------------------------------------------------------------

/// Dados de entrada para a identidade estável de expediente.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PjeExpedienteIdentityInput {
    pub external_id: Option<String>,
    pub process_number: String,
    pub situation: Option<String>,
    pub orgao_julgador: Option<String>,
    pub court_unit: Option<String>,
    pub dates: Vec<String>,
    pub last_date: Option<String>,
    pub created_at: Option<String>,
    pub audiencia_at: Option<String>,
    pub ciencia_at: Option<String>,
    pub prazo_final: Option<String>,
    pub summary: Option<String>,
}

fn normalize_expediente_dates(input: &PjeExpedienteIdentityInput) -> Vec<String> {
    let mut valores: BTreeSet<String> = BTreeSet::new();
    let mut inserir = |valor: &str| {
        let limpo = valor.trim();
        if !limpo.is_empty() {
            valores.insert(limpo.to_string());
        }
    };
    for data in &input.dates {
        inserir(data);
    }
    for data in [
        input.last_date.as_deref(),
        input.created_at.as_deref(),
        input.audiencia_at.as_deref(),
        input.ciencia_at.as_deref(),
        input.prazo_final.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        inserir(data);
    }
    if let Some(summary) = &input.summary {
        if let Some(re) = BR_DATE_RE.as_ref() {
            for m in re.find_iter(summary) {
                inserir(m.as_str());
            }
        }
    }
    valores.into_iter().collect()
}

/// Identidade estável do expediente: id externo quando o portal o expõe
/// (`id:<n>`), senão fingerprint determinístico SHA-1 do conteúdo normalizado
/// (`fp:<20 hex>`), como no Senda. Índice de renderização JSF e texto mutável
/// nunca viram identidade.
pub fn expediente_identity_for(input: &PjeExpedienteIdentityInput) -> String {
    let external_id = input
        .external_id
        .as_deref()
        .map(str::trim)
        .filter(|valor| !valor.is_empty());
    if let Some(external_id) = external_id {
        return format!("id:{external_id}");
    }
    let normalized = [
        input.process_number.trim().to_string(),
        collapse_whitespace(input.situation.as_deref().unwrap_or(""), usize::MAX / 2),
        collapse_whitespace(
            input
                .orgao_julgador
                .as_deref()
                .or(input.court_unit.as_deref())
                .unwrap_or(""),
            usize::MAX / 2,
        ),
        normalize_expediente_dates(input).join(","),
    ]
    .join("|");
    let hash = sha1_hex_texto(&normalized);
    format!("fp:{}", hash.chars().take(20).collect::<String>())
}

// ---------------------------------------------------------------------
// PJe-JT (trabalhista) — parsers de linhas e rotas
// ---------------------------------------------------------------------

/// Rotas confirmadas do PJe-JT (TRT4).
pub const PJE_JT_ROUTES: PjeJtRoutes = PjeJtRoutes {
    home: "/pjekz/painel/usuario-externo?ocultarAvisos=true",
    acervo: "/pjekz/painel/usuario-externo/acervo-geral",
    expedientes: "/pjekz/painel/usuario-externo/pendentes-manifestacao",
};

/// Rotas relativas do PJe-JT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PjeJtRoutes {
    pub home: &'static str,
    pub acervo: &'static str,
    pub expedientes: &'static str,
}

/// Audiência lida da linha do Acervo Geral (nunca cria prazo ou tarefa).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeJtHearing {
    pub date: String,
    pub time: String,
    pub scheduled_at: String,
    pub parties: String,
    pub court: String,
}

/// Linha do Acervo Geral do PJe-JT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeJtAcervoRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hearing: Option<PjeJtHearing>,
    pub process_number: String,
    pub classe: String,
    pub orgao_julgador: String,
    pub data_audiencia: String,
    pub data_autuacao: String,
    pub segredo_ou_prioridade: bool,
    pub summary: String,
}

/// Linha de Meus Expedientes do PJe-JT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeJtExpedienteRecord {
    pub process_number: String,
    pub orgao_julgador: String,
    pub created_at: String,
    pub audiencia_at: String,
    pub ciencia_at: String,
    pub prazo_final: String,
    pub science_automatic: bool,
    pub summary: String,
    pub expediente_identity: String,
}

fn collapse_text(value: &str) -> String {
    collapse_whitespace(value, usize::MAX / 2)
}

fn strip_label(text: &str, label: &str) -> String {
    let normalizado = collapse_text(text);
    let padrao = format!("(?i){}", regex::escape(label));
    let Some(re) = regex_cached(&padrao) else {
        return normalizado;
    };
    match re.find(&normalizado) {
        Some(m) => normalizado.get(m.end()..).unwrap_or("").trim().to_string(),
        None => normalizado,
    }
}

fn extract_dates(text: &str) -> Vec<String> {
    BR_DATE_RE
        .as_ref()
        .map(|re| {
            re.find_iter(text)
                .filter(|m| crate::dates::DateOnly::parse_br(m.as_str()).is_some())
                .map(|m| m.as_str().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Rótulos de data das linhas do PJe-JT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JtLabel {
    Criacao,
    Ciencia,
    PrazoFinal,
    Audiencia,
    Autuacao,
}

impl JtLabel {
    fn pattern(self) -> &'static str {
        match self {
            Self::Criacao => r"(?i)Data\s+de\s+Cria[çc][ãa]o",
            Self::Ciencia => r"(?i)Data\s+da\s+Ci[êe]ncia",
            Self::PrazoFinal => r"(?i)Prazo\s+Final",
            Self::Audiencia => r"(?i)Data\s+da\s+Audi[êe]ncia",
            Self::Autuacao => r"(?i)Data\s+da\s+Autua[çc][ãa]o",
        }
    }
}

/// Qualquer rótulo conhecido das linhas do PJe-JT: delimita o campo anterior.
static JT_ANY_LABEL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)Data\s+de\s+Cria[çc][ãa]o|Data\s+da\s+(?:Ci[êe]ncia|Audi[êe]ncia|Autua[çc][ãa]o)|Prazo\s+Final|Audi[êe]ncia\s+em\b|[ÓO]rg[ãa]o\s+Julgador",
    )
    .ok()
});
/// Data bruta, inclusive malformada (`1/3/2026`, `31/02/26`).
static RAW_DATE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b\d{1,4}/\d{1,2}/\d{1,4}\b").ok());

/// Data associada a `label`: a primeira data bruta entre o rótulo e o próximo
/// rótulo conhecido. Rótulo ausente, campo sem data ou data inválida devolvem
/// vazio; a data de outro campo nunca é promovida.
fn labeled_date(normalized: &str, label: JtLabel) -> String {
    let campo = regex_cached(label.pattern())
        .and_then(|re| re.find(normalized))
        .and_then(|m| normalized.get(m.end()..))
        .unwrap_or("");
    let fim = JT_ANY_LABEL_RE
        .as_ref()
        .and_then(|re| re.find(campo))
        .map_or(campo.len(), |m| m.start());
    RAW_DATE_RE
        .as_ref()
        .and_then(|re| re.find(campo.get(..fim).unwrap_or("")))
        .map(|m| m.as_str())
        .filter(|data| data.len() == 10 && crate::dates::DateOnly::parse_br(data).is_some())
        .map(str::to_string)
        .unwrap_or_default()
}

fn extract_acervo_hearing(normalized: &str) -> Option<PjeJtHearing> {
    static RE_A: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"(?i)Audi[êe]ncia\s+em:?\s*(\d{2}/\d{2}/\d{4})(?:\s+(\d{2}:\d{2}))?").ok()
    });
    static RE_B: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"(?i)Data\s+da\s+Audi[êe]ncia\s+(\d{2}/\d{2}/\d{4})(?:\s+(\d{2}:\d{2}))?").ok()
    });
    let capturas = RE_A
        .as_ref()
        .and_then(|re| re.captures(normalized))
        .or_else(|| RE_B.as_ref().and_then(|re| re.captures(normalized)))?;
    let data = capturas.get(1)?.as_str().to_string();
    let parsed_date = crate::dates::DateOnly::parse_br(&data)?;
    let hora = capturas
        .get(2)
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();
    if !hora.is_empty() {
        let mut partes_hora = hora.split(':');
        let hh: u8 = partes_hora.next()?.parse().ok()?;
        let mm: u8 = partes_hora.next()?.parse().ok()?;
        if partes_hora.next().is_some() || hh > 23 || mm > 59 {
            return None;
        }
    }
    let scheduled_at = format!(
        "{}{}",
        parsed_date.to_iso_string(),
        if hora.is_empty() {
            String::new()
        } else {
            format!("T{hora}:00")
        }
    );
    Some(PjeJtHearing {
        date: data,
        time: hora,
        scheduled_at,
        parties: extract_acervo_parties(normalized).unwrap_or_default(),
        court: extract_acervo_court(normalized).unwrap_or_default(),
    })
}

fn extract_acervo_parties(normalized: &str) -> Option<String> {
    let marker = Regex::new(r"(?i)Audi[êe]ncia\s+em\b").ok()?;
    let pos = marker.find(normalized)?.start();
    let before = normalized.get(..pos)?;
    let cnj_re = CNJ_RE.as_ref()?;
    let ultimo = cnj_re.find_iter(before).last()?;
    let mut parties = before.get(ultimo.end()..)?.trim_start().to_string();
    let rotulo = Regex::new(r"(?i)^\s*partes:?\s*").ok()?;
    if let Some(m) = rotulo.find(&parties) {
        parties = parties.get(m.end()..).unwrap_or("").to_string();
    }
    let parties = parties.trim();
    if Regex::new(r"(?i)\sx\s")
        .ok()
        .map(|re| re.is_match(parties))
        .unwrap_or(false)
    {
        Some(parties.chars().take(300).collect())
    } else {
        None
    }
}

fn extract_acervo_court(normalized: &str) -> Option<String> {
    let re = Regex::new(r"(?i)(?:\d+ª\s+)?VARA\s+DO\s+TRABALHO\s+DE\s+").ok()?;
    let inicio = re.find(normalized)?;
    let resto = normalized.get(inicio.start()..)?;
    let mut fim = inicio.start();
    let mut parou_por_digito = false;
    let chars: Vec<char> = resto.chars().collect();
    let mut bytes = inicio.start();
    for (indice, c) in chars.iter().enumerate() {
        if c.is_uppercase() || c.is_ascii_digit() || *c == ' ' || *c == 'ª' {
            bytes += c.len_utf8();
            fim = bytes;
            let _ = indice;
        } else {
            parou_por_digito = c.is_ascii_digit();
            break;
        }
    }
    let _ = parou_por_digito;
    let capturado = normalized.get(inicio.start()..fim)?.trim().to_string();
    let mut palavras: Vec<&str> = capturado.split_whitespace().collect();
    if let Some(ultima) = palavras.last().copied() {
        let proximo = normalized.get(fim..).and_then(|r| r.chars().next());
        if (proximo.map(|c| c.is_ascii_digit()).unwrap_or(false)
            || proximo.map(|c| c.is_lowercase()).unwrap_or(false))
            && !ultima.contains("VARA")
        {
            palavras.pop();
        }
    }
    let resultado = palavras.join(" ");
    if resultado.is_empty() {
        None
    } else {
        Some(resultado)
    }
}

/// Interpreta uma linha do Acervo Geral do PJe-JT. Devolve `None` sem CNJ.
pub fn parse_pje_jt_acervo_row(text: &str) -> Option<PjeJtAcervoRecord> {
    let normalized = collapse_text(text);
    let process_number = find_cnj(&normalized)?;
    let classe = regex_cached(r"([A-Za-zÀ-ÿ]+)\s*\d{7}-\d{2}\.")
        .and_then(|re| re.captures(&normalized))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();
    let hearing = extract_acervo_hearing(&normalized);
    let orgao = strip_label(&normalized, "Órgão Julgador")
        .split("Data da Audiência")
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(200)
        .collect::<String>();
    let data_autuacao = labeled_date(&normalized, JtLabel::Autuacao);
    let segredo = normalized.to_lowercase().contains("segredo")
        || normalized.to_lowercase().contains("prioridade");
    Some(PjeJtAcervoRecord {
        data_audiencia: hearing.as_ref().map(|h| h.date.clone()).unwrap_or_default(),
        hearing,
        process_number,
        classe,
        orgao_julgador: orgao,
        data_autuacao,
        segredo_ou_prioridade: segredo,
        summary: normalized.chars().take(500).collect(),
    })
}

fn expediente_fingerprint_jt(record: &PjeJtExpedienteRecord) -> String {
    let partes = [
        record.process_number.as_str(),
        record.orgao_julgador.as_str(),
        record.created_at.as_str(),
        record.audiencia_at.as_str(),
        record.ciencia_at.as_str(),
        record.prazo_final.as_str(),
    ]
    .map(collapse_text)
    .join("|");
    let hash = sha1_hex_texto(&partes);
    format!("fp:{}", hash.chars().take(20).collect::<String>())
}

/// Interpreta uma linha de Meus Expedientes do PJe-JT. `external_id` é o id
/// estável exposto pelo portal (quando houver); sem ele há fingerprint.
pub fn parse_pje_jt_expediente_row(
    text: &str,
    external_id: Option<&str>,
) -> Option<PjeJtExpedienteRecord> {
    let normalized = collapse_text(text);
    let process_number = find_cnj(&normalized)?;
    let created_at = labeled_date(&normalized, JtLabel::Criacao);
    let ciencia_at = labeled_date(&normalized, JtLabel::Ciencia);
    let prazo_final = labeled_date(&normalized, JtLabel::PrazoFinal);
    let audiencia_at = labeled_date(&normalized, JtLabel::Audiencia);
    let orgao = strip_label(&normalized, "Órgão Julgador")
        .split("Data de Criação")
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(200)
        .collect::<String>();
    let science_automatic = regex_cached(r"(?i)ciência automática|ciencia automatica")
        .map(|re| re.is_match(&normalized))
        .unwrap_or(false);
    let mut record = PjeJtExpedienteRecord {
        process_number,
        orgao_julgador: orgao,
        created_at,
        audiencia_at,
        ciencia_at,
        prazo_final,
        science_automatic,
        summary: normalized.chars().take(500).collect(),
        expediente_identity: String::new(),
    };
    let estável = external_id.map(str::trim).unwrap_or("");
    record.expediente_identity = if estável.is_empty() {
        expediente_fingerprint_jt(&record)
    } else {
        format!("id:{estável}")
    };
    Some(record)
}

// ---------------------------------------------------------------------
// Comunicações PJe e projeção para Publicações
// ---------------------------------------------------------------------

/// Comunicação persistível derivada de um expediente coletado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeCommunication {
    pub id: String,
    pub workspace_id: String,
    pub portal_id: String,
    pub source_communication_id: String,
    pub process_number: String,
    pub source: String,
    pub portal_name: String,
    pub source_reported_at: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    pub situation_memberships: Vec<String>,
    pub source_reported_science_at: String,
    pub source_reported_deadline_at: String,
    pub deadline: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline_source: Option<String>,
    pub court_unit: String,
    pub summary: String,
    pub route: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
}

/// Aplica a preferência de prazo do workspace às comunicações PJe:
/// em `manual`, remove `deadline`/`deadline_source` operativos e preserva
/// apenas `source_reported_deadline_at` como referência da fonte. Em `auto`
/// (ou valor ausente), mantém o comportamento da fonte.
pub fn apply_pje_deadline_mode(communications: &mut [PjeCommunication], deadline_mode: &str) {
    if deadline_mode.trim().eq_ignore_ascii_case("manual") {
        for communication in communications {
            communication.deadline.clear();
            communication.deadline_source = None;
        }
    }
}

/// Id da comunicação PJe por workspace/portal/expediente.
pub fn communication_id_for(
    workspace_id: &str,
    portal_id: &str,
    source_communication_id: &str,
) -> String {
    format!(
        "pje:{}:{}:{}",
        if workspace_id.is_empty() {
            "workspace"
        } else {
            workspace_id
        },
        if portal_id.is_empty() {
            "portal"
        } else {
            portal_id
        },
        source_communication_id
    )
}

fn parse_brazilian_date(value: &str) -> String {
    let Some(re) = regex_cached(r"\b(\d{2}/\d{2}/\d{4})\b") else {
        return String::new();
    };
    re.find(value)
        .and_then(|m| crate::dates::DateOnly::parse_br(m.as_str()))
        .map(|date| date.to_iso_string())
        .unwrap_or_default()
}

fn membership_list(record: &Value) -> Vec<String> {
    let mut valores: Vec<String> = Vec::new();
    if let Some(lista) = record.get("situations").and_then(Value::as_array) {
        if !lista.is_empty() {
            valores.extend(lista.iter().map(json_text));
        } else if let Some(situation) = record.get("situation") {
            valores.push(json_text(situation));
        } else if let Some(lista) = record.get("situationMemberships").and_then(Value::as_array) {
            valores.extend(lista.iter().map(json_text));
        }
    } else if let Some(situation) = record.get("situation") {
        valores.push(json_text(situation));
    } else if let Some(lista) = record.get("situationMemberships").and_then(Value::as_array) {
        valores.extend(lista.iter().map(json_text));
    }
    let mut memberships: Vec<String> = Vec::new();
    for valor in valores {
        let label = collapse_text(&valor);
        if !label.is_empty() && !memberships.contains(&label) {
            memberships.push(label);
        }
    }
    memberships
}

fn campo_texto(record: &Value, chaves: &[&str]) -> String {
    json_field(record, chaves)
        .map(json_text)
        .unwrap_or_default()
}

/// Constrói as comunicações PJe a partir do inventário do coletor (JSON com
/// `portalId`, `portalName`, `expedientes.expedientes`, `routes`).
/// `communication.status` é fluxo da comunicação (`new`), nunca tratamento.
pub fn build_pje_communications(
    inventory: &Value,
    workspace_id: &str,
    now: &str,
) -> Vec<PjeCommunication> {
    let registros = inventory
        .get("expedientes")
        .and_then(|e| e.get("expedientes"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let portal_id = campo_texto(inventory, &["portalId"]);
    let portal_name_bruto = campo_texto(inventory, &["portalName"]);
    let portal_name = if portal_name_bruto.trim().is_empty() {
        portal_id.clone()
    } else {
        portal_name_bruto
    };
    let rota = campo_texto(
        inventory.get("routes").unwrap_or(&Value::Null),
        &["expedientes"],
    );
    let rota = if rota.is_empty() {
        campo_texto(
            inventory.get("expedientes").unwrap_or(&Value::Null),
            &["url"],
        )
    } else {
        rota
    };
    let mut communications = Vec::new();
    for record in registros {
        let source_id = campo_texto(&record, &["expedienteIdentity", "identity"])
            .trim()
            .to_string();
        if source_id.is_empty() {
            continue;
        }
        let source_reported_at = parse_brazilian_date(&campo_texto(&record, &["lastDate"]));
        let ciencia_bruta = campo_texto(&record, &["cienciaAt", "sourceReportedScienceAt"]);
        let source_reported_science_at = parse_brazilian_date(&ciencia_bruta);
        let prazo_bruto = campo_texto(&record, &["prazoFinal", "sourceReportedDeadlineAt"]);
        let source_reported_deadline_at = parse_brazilian_date(&prazo_bruto);
        let deadline = source_reported_deadline_at.clone();
        let deadline_source = if deadline.is_empty() {
            None
        } else {
            Some("pje".to_string())
        };
        let court_unit = [
            campo_texto(&record, &["orgaoJulgador"]),
            campo_texto(&record, &["courtUnit"]),
            campo_texto(&record, &["jurisdiction"]),
        ]
        .into_iter()
        .map(|v| collapse_text(&v))
        .find(|v| !v.is_empty())
        .unwrap_or_default();
        communications.push(PjeCommunication {
            id: communication_id_for(workspace_id, &portal_id, &source_id),
            workspace_id: workspace_id.to_string(),
            portal_id: portal_id.clone(),
            source_communication_id: source_id,
            process_number: campo_texto(&record, &["processNumber"]),
            source: portal_name.clone(),
            portal_name: portal_name.clone(),
            source_reported_at,
            kind: campo_texto(&record, &["tipo"]),
            status: "new".to_string(),
            situation_memberships: membership_list(&record),
            source_reported_science_at,
            source_reported_deadline_at,
            deadline,
            deadline_source,
            court_unit,
            summary: collapse_text(&campo_texto(&record, &["summary"]))
                .chars()
                .take(500)
                .collect(),
            route: rota.clone(),
            first_seen_at: now.to_string(),
            last_seen_at: now.to_string(),
            version: 1,
            deleted_at: None,
        });
    }
    communications
}

/// Proveniência da projeção PJe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeSourceProvenance {
    pub system: String,
    pub portal_id: String,
    pub item_type: String,
    pub source_communication_id: String,
}

/// Item projetado em `state.intimations` (nunca calcula prazo nem ciência).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeIntimationProjection {
    pub id: String,
    pub external_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source: String,
    pub portal_id: String,
    pub source_portal: String,
    pub process: String,
    pub process_number: String,
    pub court: String,
    pub court_unit: String,
    pub title: String,
    pub event: String,
    pub description: String,
    pub text: String,
    pub source_reported_at: String,
    pub source_reported_deadline_at: String,
    pub source_reported_deadline_source: String,
    pub source_collected_at: String,
    pub source_provenance: PjeSourceProvenance,
    pub treatment_status: String,
    pub unread: bool,
    pub status: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Projeta uma comunicação PJe para o acervo de intimações. Somente CNJ de 20
/// dígitos e identidade estável são projetados; `deletedAt` não projeta.
pub fn project_pje_communication_to_intimation(
    communication: &PjeCommunication,
    now: &str,
) -> Option<PjeIntimationProjection> {
    if communication.deleted_at.is_some() {
        return None;
    }
    let cnj = digits_only(&communication.process_number);
    if cnj.len() != 20 {
        return None;
    }
    let process_number = format_cnj(&cnj);
    let source_communication_id = communication.source_communication_id.trim();
    if source_communication_id.is_empty() {
        return None;
    }
    let portal_id = communication.portal_id.trim();
    let external_id = format!(
        "pje:{}:{}",
        if portal_id.is_empty() {
            "portal"
        } else {
            portal_id
        },
        source_communication_id
    );
    let situation = communication
        .situation_memberships
        .first()
        .cloned()
        .unwrap_or_default();
    let summary = communication.summary.trim().to_string();
    let observed_at = [
        communication.last_seen_at.as_str(),
        communication.first_seen_at.as_str(),
        now,
    ]
    .into_iter()
    .find(|v| !v.is_empty())
    .unwrap_or(now)
    .to_string();
    let first_seen = if communication.first_seen_at.is_empty() {
        now.to_string()
    } else {
        communication.first_seen_at.clone()
    };
    let deadline_source = if communication.source_reported_deadline_at.trim().is_empty() {
        String::new()
    } else {
        "pje".to_string()
    };
    let court = if !communication.portal_name.trim().is_empty() {
        communication.portal_name.clone()
    } else {
        communication.court_unit.clone()
    };
    Some(PjeIntimationProjection {
        id: external_id.clone(),
        external_id,
        kind: "pje".to_string(),
        source: "pje".to_string(),
        portal_id: portal_id.to_string(),
        source_portal: portal_id.to_string(),
        process: process_number.clone(),
        process_number,
        court,
        court_unit: communication.court_unit.clone(),
        title: if situation.is_empty() {
            "Intimação PJe".to_string()
        } else {
            situation.clone()
        },
        event: situation,
        description: summary.clone(),
        text: summary,
        source_reported_at: communication.source_reported_at.clone(),
        source_reported_deadline_at: communication.source_reported_deadline_at.clone(),
        source_reported_deadline_source: deadline_source,
        source_collected_at: first_seen.clone(),
        source_provenance: PjeSourceProvenance {
            system: "pje".to_string(),
            portal_id: portal_id.to_string(),
            item_type: "expediente".to_string(),
            source_communication_id: source_communication_id.to_string(),
        },
        treatment_status: "untreated".to_string(),
        unread: true,
        status: "active".to_string(),
        first_seen_at: first_seen.clone(),
        last_seen_at: observed_at,
        created_at: first_seen,
        updated_at: now.to_string(),
    })
}

/// Projeta uma lista de comunicações (mantém a ordem; o dedupe é do merge).
pub fn project_pje_communications_to_intimations(
    communications: &[PjeCommunication],
    now: &str,
) -> Vec<PjeIntimationProjection> {
    communications
        .iter()
        .filter_map(|c| project_pje_communication_to_intimation(c, now))
        .collect()
}

/// Contadores do merge de projeções.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeProjectionCounters {
    pub pje_intimations_created: usize,
    pub pje_intimations_updated: usize,
}

fn valor_significativo(valor: &Value) -> bool {
    match valor {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(lista) => !lista.is_empty(),
        Value::Object(mapa) => !mapa.is_empty(),
        Value::Bool(_) => true,
        Value::Number(_) => true,
    }
}

fn campo_protegido(chave: &str) -> bool {
    matches!(
        chave,
        "status"
            | "responsible"
            | "completedAt"
            | "treatmentStatus"
            | "unread"
            | "treatedAt"
            | "treatmentNote"
            | "linkedTaskIds"
            | "deadline"
            | "fatalDeadline"
            | "client"
            | "clientName"
            | "contactId"
    )
}

fn id_registro(record: &Value) -> String {
    campo_texto(record, &["externalId", "id"])
        .trim()
        .to_string()
}

fn merge_registro(existing: &Value, incoming: &Value) -> Value {
    let mut resultado = match existing {
        Value::Object(mapa) => mapa.clone(),
        _ => serde_json::Map::new(),
    };
    if let Value::Object(incoming_mapa) = incoming {
        for (chave, valor) in incoming_mapa {
            if !valor_significativo(valor) {
                continue;
            }
            let existente_presente = resultado
                .get(chave)
                .map(valor_significativo)
                .unwrap_or(false);
            if campo_protegido(chave) && existente_presente {
                continue;
            }
            resultado.insert(chave.clone(), valor.clone());
        }
    }
    Value::Object(resultado)
}

/// Faz o upsert idempotente das projeções em `state.intimations` (valores JSON),
/// preservando tratamento, leitura, tarefas, prazos humanos e demais campos
/// protegidos já existentes. Não remove outras fontes.
pub fn merge_projected_pje_intimations(
    current_intimations: &[Value],
    projected: &[Value],
) -> (Vec<Value>, PjeProjectionCounters) {
    let mut conhecidos: BTreeSet<String> = current_intimations
        .iter()
        .map(id_registro)
        .filter(|id| !id.is_empty())
        .collect();
    let conhecidos_iniciais = conhecidos.clone();
    let mut resultado: Vec<Value> = current_intimations.to_vec();
    let mut counters = PjeProjectionCounters::default();
    for item in projected {
        let id = id_registro(item);
        if !id.is_empty() {
            if conhecidos_iniciais.contains(&id) {
                counters.pje_intimations_updated += 1;
            } else {
                counters.pje_intimations_created += 1;
            }
            conhecidos.insert(id.clone());
        }
        if let Some(indice) = resultado.iter().position(|existente| {
            let existente_id = id_registro(existente);
            !id.is_empty() && existente_id == id
        }) {
            resultado[indice] = merge_registro(&resultado[indice], item);
        } else {
            resultado.push(item.clone());
        }
    }
    (resultado, counters)
}

/// Verifica se a identidade textual de uma projeção é elegível para dedupe
/// (teste de contrato com `crate::identities`).
pub fn projected_identity_record(projection: &PjeIntimationProjection) -> Value {
    serde_json::to_value(projection).unwrap_or_else(|_| json!({}))
}

/// Normalização de texto de identidade usada nos testes de projeção (reexporta
/// o helper oficial de `crate::text`).
pub fn pje_identity_text(value: &str) -> String {
    normalize_identity_text(value)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::identities::compute_intimation_identity;

    const CNJ: &str = "5000000-91.2026.8.12.0001";
    const CNJ_DIGITS: &str = "50000009120268120001";

    #[test]
    fn guarda_bloqueia_mutacoes_e_default_deny() {
        let portal = get_pje_portal_by_id("pje-tr4-inexistente");
        assert!(portal.is_none());
        let tjmt = get_pje_portal_by_id("pje-tjmt-1g").unwrap();
        assert_eq!(get_pje_credential_scope("pje-tjmt-1g"), Some("pdpj"));
        assert_eq!(get_pje_credential_scope("pje-custom-1g"), Some("pdpj"));
        assert_eq!(get_pje_credential_scope("eproc-tjrs-1g"), None);
        assert_eq!(
            sanitize_pje_url_for_telemetry("https://pje.tjmt.jus.br/pje/x?token=1#f"),
            "https://pje.tjmt.jus.br/pje/x"
        );
        assert_eq!(sanitize_pje_url_for_telemetry("sem url"), "invalid-url");

        let get_bom = classify_pje_request(&PjeRequestInput {
            method: "GET",
            url: PJE_TJMT_1G_PANEL,
            body: "",
            portal: Some(tjmt),
            resource_type: "document",
            allow_local_helper: true,
        });
        assert!(get_bom.allowed);
        assert_eq!(get_bom.reason, "read_only");

        let metodo_ruim = classify_pje_request(&PjeRequestInput {
            method: "DELETE",
            url: PJE_TJMT_1G_PANEL,
            body: "",
            portal: Some(tjmt),
            resource_type: "",
            allow_local_helper: true,
        });
        assert!(!metodo_ruim.allowed);
        assert_eq!(metodo_ruim.reason, "blocked_method");

        let origem_ruim = classify_pje_request(&PjeRequestInput {
            method: "GET",
            url: "https://pje.exemplo.test/painel",
            body: "",
            portal: Some(tjmt),
            resource_type: "document",
            allow_local_helper: true,
        });
        assert!(!origem_ruim.allowed);
        assert_eq!(origem_ruim.reason, "blocked_untrusted_origin");

        let post_ciencia = classify_pje_request(&PjeRequestInput {
            method: "POST",
            url: PJE_TJMT_1G_PANEL,
            body: "action=darCiencia&id=1",
            portal: Some(tjmt),
            resource_type: "xhr",
            allow_local_helper: true,
        });
        assert!(!post_ciencia.allowed);
        assert_eq!(post_ciencia.reason, "blocked_mutation");
        assert!(post_ciencia.matched.contains(&"ciencia"));

        let post_codificado = classify_pje_request(&PjeRequestInput {
            method: "POST",
            url: PJE_TJMT_1G_PANEL,
            body: "acao=manifesta%C3%A7%C3%A3o",
            portal: Some(tjmt),
            resource_type: "xhr",
            allow_local_helper: true,
        });
        assert!(!post_codificado.allowed);
        assert_eq!(post_codificado.reason, "blocked_mutation");

        let post_jsf = classify_pje_request(&PjeRequestInput {
            method: "POST",
            url: PJE_TJMT_1G_PANEL,
            body: "javax.faces.partial.ajax=true&javax.faces.source=form:table&javax.faces.partial.execute=form:table",
            portal: Some(tjmt),
            resource_type: "xhr",
            allow_local_helper: true,
        });
        assert!(post_jsf.allowed);
        assert_eq!(post_jsf.reason, "jsf_read_only");

        let post_leitura = classify_pje_request(&PjeRequestInput {
            method: "POST",
            url: PJE_TJMT_1G_PANEL,
            body: "acao=listarExpedientes&pagina=1",
            portal: Some(tjmt),
            resource_type: "xhr",
            allow_local_helper: true,
        });
        assert!(post_leitura.allowed);
        assert_eq!(post_leitura.reason, "read_only_action");

        let post_desconhecido = classify_pje_request(&PjeRequestInput {
            method: "POST",
            url: PJE_TJMT_1G_PANEL,
            body: "acao=executarOculto&id=1",
            portal: Some(tjmt),
            resource_type: "xhr",
            allow_local_helper: true,
        });
        assert!(!post_desconhecido.allowed);
        assert_eq!(post_desconhecido.reason, "blocked_unknown_mutation_risk");

        let sso_login = classify_pje_request(&PjeRequestInput {
            method: "POST",
            url: "https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth",
            body: "username=teste&password=segredo",
            portal: Some(tjmt),
            resource_type: "document",
            allow_local_helper: true,
        });
        assert!(sso_login.allowed);
        assert_eq!(sso_login.reason, "authentication");

        let helper = classify_pje_request(&PjeRequestInput {
            method: "GET",
            url: "http://127.0.0.1:8800/pjeOffice/status",
            body: "",
            portal: Some(tjmt),
            resource_type: "",
            allow_local_helper: true,
        });
        assert!(helper.allowed);
        assert_eq!(helper.reason, "local_helper");
        let helper_bloqueado = classify_pje_request(&PjeRequestInput {
            method: "GET",
            url: "http://127.0.0.1:8800/pjeOffice/status",
            body: "",
            portal: Some(tjmt),
            resource_type: "",
            allow_local_helper: false,
        });
        assert!(!helper_bloqueado.allowed);
        assert_eq!(helper_bloqueado.reason, "blocked_local_helper_identity");

        let passivo = classify_pje_request(&PjeRequestInput {
            method: "GET",
            url: "https://cdn.exemplo.test/logo.png",
            body: "",
            portal: Some(tjmt),
            resource_type: "image",
            allow_local_helper: true,
        });
        assert!(passivo.allowed);
        assert_eq!(passivo.reason, "passive_subresource");

        for corpo in [
            "acao=executarOculto&modulo=expedientes",
            "acao=executarOculto&aba=acervo",
            "acao=executarOculto&query=expedientes",
        ] {
            let desconhecido = classify_pje_request(&PjeRequestInput {
                method: "POST",
                url: PJE_TJMT_1G_PANEL,
                body: corpo,
                portal: Some(tjmt),
                resource_type: "xhr",
                allow_local_helper: true,
            });
            assert!(
                !desconhecido.allowed,
                "POST desconhecido com {corpo:?} deve cair em default-deny"
            );
            assert_eq!(desconhecido.reason, "blocked_unknown_mutation_risk");
        }

        let helper_quase = classify_pje_request(&PjeRequestInput {
            method: "GET",
            url: "http://127.0.0.1:8800/pjeOfficeevil/status",
            body: "",
            portal: Some(tjmt),
            resource_type: "",
            allow_local_helper: true,
        });
        assert!(!helper_quase.allowed);
        assert_eq!(helper_quase.reason, "blocked_untrusted_origin");
        let helper_maiusculo = classify_pje_request(&PjeRequestInput {
            method: "GET",
            url: "http://127.0.0.1:8800/pjeoffice/status",
            body: "",
            portal: Some(tjmt),
            resource_type: "",
            allow_local_helper: true,
        });
        assert!(helper_maiusculo.allowed);
        assert_eq!(helper_maiusculo.reason, "local_helper");
    }

    #[test]
    fn controle_e_destino_confiavel() {
        let portal = get_pje_portal_by_id("pje-trt4-1g").unwrap();
        assert!(assert_safe_pje_control(
            "Consultar",
            "https://pje.trt4.jus.br/pjekz/painel/usuario-externo/acervo-geral",
            "listar",
            portal
        )
        .is_ok());
        let erro = assert_safe_pje_control(
            "Dar ciência",
            "https://pje.trt4.jus.br/pjekz/painel",
            "",
            portal,
        )
        .unwrap_err();
        assert_eq!(erro.code, "PJE-READ-ONLY-BLOCKED");
        assert!(erro.message.contains("ciencia"));
        let externo =
            assert_safe_pje_control("", "https://exemplo.test/x", "", portal).unwrap_err();
        assert!(externo.message.contains("default-deny"));
        assert!(assert_trusted_pje_target(
            "https://pje.trt4.jus.br/pjekz/painel/usuario-externo/acervo-geral",
            "",
            portal
        )
        .is_ok());
    }

    #[test]
    fn situacoes_tjmt_e_genericas() {
        let texto =
            "Pendentes de ciência ou de resposta 12 Apenas pendentes de ciência 3 Sem prazo 0";
        let situacoes = parse_tjmt_situations(texto);
        assert_eq!(situacoes.len(), 3);
        assert_eq!(situacoes[0].label, "Pendentes de ciência ou de resposta");
        assert_eq!(situacoes[0].count, 12);
        assert_eq!(situacoes[2].label, "Sem prazo");
        assert_eq!(situacoes[2].count, 0);

        let generic = parse_pje_situation_list(
            "Pendentes de resposta 4\nRespondidos nos últimos 10 dias 2\nOutra linha sem contagem\n",
            None,
        );
        assert_eq!(generic.len(), 2);
        assert_eq!(generic[0].count, 4);
        assert_eq!(generic[1].label, "Respondidos nos últimos 10 dias");
    }

    #[test]
    fn celulas_de_expediente_e_linhas() {
        let candidates = vec![
            PjeExpedienteCandidate {
                row_id: "form:tbExpedientes:12345:cell".to_string(),
                text: format!(
                    "Expediente (12345) {CNJ} Intimação sintética Data limite prevista para manifestação: 23/10/2026 O sistema registrou ciência em 20/10/2026"
                ),
                external_id: "id-estavel-12345".to_string(),
            },
            PjeExpedienteCandidate {
                row_id: "form:tbExpedientes:12345:action".to_string(),
                text: format!("Expediente (12345) {CNJ} duplicado"),
                external_id: String::new(),
            },
            PjeExpedienteCandidate {
                row_id: "form:tbExpedientes:99999:cell".to_string(),
                text: "Expedientes 2 resultados encontrados".to_string(),
                external_id: String::new(),
            },
            PjeExpedienteCandidate {
                row_id: "form:tbExpedientes:88888:cell".to_string(),
                text: "Expediente (88888) sem processo".to_string(),
                external_id: String::new(),
            },
            PjeExpedienteCandidate {
                row_id: "form:tbExpedientes:77777:cell".to_string(),
                text: format!("Expediente (77777) {CNJ} Data limite prevista para manifestação: 31/02/2026"),
                external_id: String::new(),
            },
            PjeExpedienteCandidate {
                row_id: "header:sem-expediente".to_string(),
                text: format!("{CNJ} (12345) fora de célula"),
                external_id: String::new(),
            },
        ];
        let selection = select_expediente_cells(&candidates);
        assert_eq!(selection.rows.len(), 2);
        assert_eq!(selection.rows[0].row_index, "12345");
        assert_eq!(selection.rows[0].external_id, "id-estavel-12345");
        assert_eq!(selection.rows[0].process_number, CNJ);
        assert_eq!(selection.rows[0].prazo_final, "23/10/2026");
        assert_eq!(selection.rows[0].ciencia_at, "20/10/2026");
        assert_eq!(selection.rows[0].last_date, "20/10/2026");
        assert_eq!(selection.rows[1].row_index, "77777");
        assert_eq!(selection.rows[1].prazo_final, "");
        assert_eq!(selection.stats.scanned, 6);
        assert_eq!(selection.stats.agrupados, 1);
        assert_eq!(selection.stats.cabecalhos, 1);
        assert_eq!(selection.stats.sem_cnj, 1);
        assert_eq!(selection.stats.fora_celula, 1);

        let processos = parse_pje_process_rows(&[
            PjeProcessRowInput {
                id: "r1".to_string(),
                text: format!("{CNJ} resumo 01/10/2026"),
            },
            PjeProcessRowInput {
                id: "r2".to_string(),
                text: format!("{CNJ} repetido 02/10/2026"),
            },
            PjeProcessRowInput {
                id: "r3".to_string(),
                text: "sem número".to_string(),
            },
        ]);
        assert_eq!(processos.len(), 1);
        assert_eq!(processos[0].row_id, "r1");
        assert_eq!(processos[0].last_date, "01/10/2026");

        let reconciliado = reconcile_pje_collection(5, 5, 0);
        assert_eq!(reconciliado.state, PjeCollectionState::Loaded);
        assert_eq!(
            reconcile_pje_collection(0, 0, 0).state,
            PjeCollectionState::EmptyConfirmed
        );
        assert_eq!(
            reconcile_pje_collection(5, 3, 0).state,
            PjeCollectionState::Partial
        );
        assert_eq!(reconcile_pje_collection(5, 3, 0).missing, 2);
        assert_eq!(
            reconcile_pje_collection(5, 0, 0).state,
            PjeCollectionState::LoadTimeout
        );
        assert_eq!(
            reconcile_pje_collection(2, 3, 1).state,
            PjeCollectionState::Partial
        );
        assert_eq!(
            decisions_from_groups(&[], false),
            PjeCollectionState::SectionNotFound
        );
        assert_eq!(
            decisions_from_groups(&[], true),
            PjeCollectionState::EmptyConfirmed
        );
        assert_eq!(
            decisions_from_groups(
                &[PjeCollectionState::Loaded, PjeCollectionState::LoadTimeout],
                true
            ),
            PjeCollectionState::Partial
        );
    }

    #[test]
    fn identidade_de_expediente_e_fingerprint() {
        let com_id = PjeExpedienteIdentityInput {
            external_id: Some("999".to_string()),
            process_number: CNJ.to_string(),
            ..Default::default()
        };
        assert_eq!(expediente_identity_for(&com_id), "id:999");
        let base = PjeExpedienteIdentityInput {
            process_number: CNJ.to_string(),
            situation: Some("Pendentes de ciência ou de resposta".to_string()),
            orgao_julgador: Some("1ª Vara do Trabalho".to_string()),
            last_date: Some("20/10/2026".to_string()),
            summary: Some("Intimação sintética 21/10/2026".to_string()),
            ..Default::default()
        };
        let id1 = expediente_identity_for(&base);
        let id2 = expediente_identity_for(&base);
        assert_eq!(id1, id2);
        assert!(id1.starts_with("fp:"));
        assert_eq!(id1.len(), 3 + 20);
        let mut alterado = base.clone();
        alterado.situation = Some("Sem prazo".to_string());
        assert_ne!(id1, expediente_identity_for(&alterado));
    }

    #[test]
    fn pje_jt_acervo_e_expediente() {
        assert_eq!(
            PJE_JT_ROUTES.acervo,
            "/pjekz/painel/usuario-externo/acervo-geral"
        );
        let acervo = concat!(
            "Órgão Julgador 1ª VARA DO TRABALHO DE CIDADE TESTE ",
            "Data da Autuação 01/02/2026 Trabalhista ",
            "5000000-91.2026.8.12.0001 Cliente Teste x Empresa Teste ",
            "Audiência em: 15/03/2026 14:30 Data da Audiência 15/03/2026"
        );
        let registro = parse_pje_jt_acervo_row(acervo).unwrap();
        assert_eq!(registro.process_number, CNJ);
        assert_eq!(registro.classe, "Trabalhista");
        assert_eq!(registro.data_audiencia, "15/03/2026");
        assert_eq!(registro.data_autuacao, "01/02/2026");
        assert!(!registro.segredo_ou_prioridade);
        assert!(registro.orgao_julgador.contains("VARA DO TRABALHO"));
        let hearing = registro.hearing.unwrap();
        assert_eq!(hearing.date, "15/03/2026");
        assert_eq!(hearing.time, "14:30");
        assert_eq!(hearing.scheduled_at, "2026-03-15T14:30:00");
        assert_eq!(hearing.parties, "Cliente Teste x Empresa Teste");
        assert!(hearing.court.contains("VARA DO TRABALHO"));
        assert!(parse_pje_jt_acervo_row("sem cnj").is_none());

        let exp = concat!(
            "Órgão Julgador 1ª Vara do Trabalho de Cidade Teste ",
            "Data de Criação 10/03/2026 Data da Ciência 12/03/2026 ",
            "Prazo Final 20/03/2026 Data da Audiência 25/03/2026 ",
            "5000000-91.2026.8.12.0001 Ciência automática"
        );
        let com_id = parse_pje_jt_expediente_row(exp, Some("123456")).unwrap();
        assert_eq!(com_id.process_number, CNJ);
        assert_eq!(com_id.created_at, "10/03/2026");
        assert_eq!(com_id.ciencia_at, "12/03/2026");
        assert_eq!(com_id.prazo_final, "20/03/2026");
        assert_eq!(com_id.audiencia_at, "25/03/2026");
        assert!(com_id.science_automatic);
        assert_eq!(com_id.expediente_identity, "id:123456");
        let sem_id = parse_pje_jt_expediente_row(exp, None).unwrap();
        assert!(sem_id.expediente_identity.starts_with("fp:"));
        assert_eq!(
            sem_id.expediente_identity,
            parse_pje_jt_expediente_row(exp, None)
                .unwrap()
                .expediente_identity
        );
    }

    fn inventario_sintetico() -> Value {
        json!({
            "portalId": "pje-tjmt-2g",
            "portalName": "TJMT 2º Grau",
            "routes": {"expedientes": "https://pje2.tjmt.jus.br/pje2/painel"},
            "expedientes": {
                "url": "https://pje2.tjmt.jus.br/pje2/painel",
                "expedientes": [
                    {
                        "expedienteIdentity": "id:90000001",
                        "processNumber": CNJ,
                        "lastDate": "30/09/2026",
                        "cienciaAt": "29/09/2026",
                        "prazoFinal": "10/10/2026",
                        "situations": ["Pendentes de ciência ou de resposta"],
                        "tipo": "Intimação",
                        "orgaoJulgador": "2ª Vara Cível",
                        "summary": "Intimação sintética para conferência."
                    },
                    {
                        "identity": "fp:abc",
                        "processNumber": "5000000-91.2026.8.12.0001",
                        "lastDate": "01/10/2026",
                        "situation": "Sem prazo",
                        "summary": "Outro expediente."
                    }
                ]
            }
        })
    }

    #[test]
    fn comunicacoes_e_projecao_preservam_contratos() {
        let now = "2026-10-03T12:00:00.000Z";
        let comunicacoes = build_pje_communications(&inventario_sintetico(), "ws-teste", now);
        assert_eq!(comunicacoes.len(), 2);
        let primeira = &comunicacoes[0];
        assert_eq!(primeira.id, "pje:ws-teste:pje-tjmt-2g:id:90000001");
        assert_eq!(primeira.source_reported_at, "2026-09-30");
        assert_eq!(primeira.source_reported_deadline_at, "2026-10-10");
        assert_eq!(primeira.deadline, "2026-10-10");
        assert_eq!(primeira.deadline_source.as_deref(), Some("pje"));
        assert_eq!(primeira.source_reported_science_at, "2026-09-29");
        assert_eq!(primeira.status, "new");
        assert_eq!(
            primeira.situation_memberships,
            vec!["Pendentes de ciência ou de resposta"]
        );
        assert_eq!(primeira.court_unit, "2ª Vara Cível");
        assert!(comunicacoes[1].deadline.is_empty());
        assert!(comunicacoes[1].deadline_source.is_none());

        let projecoes = project_pje_communications_to_intimations(&comunicacoes, now);
        assert_eq!(projecoes.len(), 2);
        let item = &projecoes[0];
        assert_eq!(item.external_id, "pje:pje-tjmt-2g:id:90000001");
        assert_eq!(item.id, item.external_id);
        assert_eq!(item.process, CNJ);
        assert_eq!(item.process_number, CNJ);
        assert_eq!(item.source, "pje");
        assert_eq!(item.portal_id, "pje-tjmt-2g");
        assert_eq!(item.treatment_status, "untreated");
        assert!(item.unread);
        assert_eq!(item.status, "active");
        assert_eq!(item.source_reported_at, "2026-09-30");
        assert_eq!(item.source_reported_deadline_source, "pje");
        assert_eq!(item.title, "Pendentes de ciência ou de resposta");
        assert_eq!(item.event, "Pendentes de ciência ou de resposta");
        assert_eq!(item.text, "Intimação sintética para conferência.");
        let valor = serde_json::to_value(item).unwrap();
        assert!(valor.get("deadline").is_none());
        assert!(valor.get("fatalDeadline").is_none());
        assert_eq!(valor["treatmentStatus"], "untreated");
        assert_eq!(valor["type"], "pje");

        let segunda_proj = &projecoes[1];
        assert_eq!(segunda_proj.source_reported_deadline_source, "");
        assert_eq!(segunda_proj.title, "Sem prazo");

        let sem_cnj = PjeCommunication {
            process_number: "123".to_string(),
            ..primeira.clone()
        };
        assert!(project_pje_communication_to_intimation(&sem_cnj, now).is_none());
        let mut removida = primeira.clone();
        removida.deleted_at = Some("2026-10-01T00:00:00.000Z".to_string());
        assert!(project_pje_communication_to_intimation(&removida, now).is_none());

        // Formato oficial mascarado também é idempotente na projeção.
        let mut digitos_crus = primeira.clone();
        digitos_crus.process_number = CNJ_DIGITS.to_string();
        let projetado_cru = project_pje_communication_to_intimation(&digitos_crus, now).unwrap();
        assert_eq!(projetado_cru.process, CNJ);

        // Identidade oficial reconhece pje e a data da fonte.
        let identity = compute_intimation_identity(&projected_identity_record(item));
        assert!(identity.eligible);
        assert_eq!(identity.source, "pje");
        assert_eq!(identity.data_iso.as_deref(), Some("2026-09-30"));
        assert!(identity.matchable);
        assert_eq!(pje_identity_text("Intimação Nº 1"), "intimacao n 1");
    }

    #[test]
    fn merge_de_projecoes_preserva_protegidos_e_e_idempotente() {
        let now = "2026-10-03T12:00:00.000Z";
        let comunicacoes = build_pje_communications(&inventario_sintetico(), "ws-teste", now);
        let projecoes = project_pje_communications_to_intimations(&comunicacoes, now);
        let item = serde_json::to_value(&projecoes[0]).unwrap();
        let existente = json!({
            "id": item["id"],
            "externalId": item["externalId"],
            "treatmentStatus": "treated",
            "unread": false,
            "treatedAt": "2026-09-30T10:00:00.000Z",
            "treatmentNote": "Conferida pela equipe.",
            "linkedTaskIds": ["tarefa-1"],
            "deadline": "2026-10-08",
            "fatalDeadline": true,
            "client": "Cliente Sintético"
        });
        let (uniao, counters) =
            merge_projected_pje_intimations(&[existente], std::slice::from_ref(&item));
        assert_eq!(uniao.len(), 1);
        let merged = &uniao[0];
        assert_eq!(merged["treatmentStatus"], "treated");
        assert_eq!(merged["unread"], false);
        assert_eq!(merged["treatedAt"], "2026-09-30T10:00:00.000Z");
        assert_eq!(merged["treatmentNote"], "Conferida pela equipe.");
        assert_eq!(merged["linkedTaskIds"], json!(["tarefa-1"]));
        assert_eq!(merged["deadline"], "2026-10-08");
        assert_eq!(merged["fatalDeadline"], true);
        assert_eq!(merged["client"], "Cliente Sintético");
        assert_eq!(merged["source"], "pje");
        assert_eq!(merged["treatmentStatus"], "treated");
        assert_eq!(counters.pje_intimations_updated, 1);
        assert_eq!(counters.pje_intimations_created, 0);

        let (segunda, _) = merge_projected_pje_intimations(&uniao, &[item.clone(), item.clone()]);
        assert_eq!(segunda.len(), 1);
        let outra = json!({"id": "djen:123", "externalId": "djen:123", "treatmentStatus": "untreated", "text": "DJEN"});
        let (com_outra, counters) = merge_projected_pje_intimations(&[outra], &[item]);
        assert_eq!(com_outra.len(), 2);
        assert_eq!(counters.pje_intimations_created, 1);
        assert_eq!(com_outra[0]["externalId"], "djen:123");
    }

    #[test]
    fn serde_camel_case_e_deadline_mode_manual() {
        let portal = get_pje_portal_by_id("pje-trt4-1g").unwrap();
        let valor = serde_json::to_value(portal).unwrap();
        assert_eq!(valor["layoutFamily"], "trabalhista");
        assert_eq!(valor["collectorKey"], "trabalhista");
        assert_eq!(valor["routeStatus"], "confirmed");
        assert_eq!(valor["requiresHeaded"], true);
        assert_eq!(
            valor["trustedAuthOrigins"][0],
            "https://sso.cloud.pje.jus.br"
        );
        assert!(valor["confirmedRoutes"].is_object());
        assert!(valor["confirmedRoutes"].get("panel").is_some());
        assert!(valor["confirmedRoutes"].get("acervo").is_some());
        assert!(valor.get("layout_family").is_none());
        assert!(valor.get("confirmed_routes").is_none());
        assert!(valor.get("requires_headed").is_none());

        let inventory = inventario_sintetico();
        let comunicacoes =
            build_pje_communications(&inventory, "ws-teste", "2026-10-03T12:00:00.000Z");
        let mut manual = comunicacoes.clone();
        apply_pje_deadline_mode(&mut manual, "manual");
        assert_eq!(manual[0].deadline, "");
        assert!(manual[0].deadline_source.is_none());
        assert_eq!(manual[0].source_reported_deadline_at, "2026-10-10");
        let mut auto = comunicacoes.clone();
        apply_pje_deadline_mode(&mut auto, "auto");
        assert_eq!(auto[0].deadline, "2026-10-10");
        assert_eq!(auto[0].deadline_source.as_deref(), Some("pje"));

        let sem_portal_name = json!({
            "portalId": "pje-fallback-1g",
            "expedientes": {
                "expedientes": [{
                    "expedienteIdentity": "id:1",
                    "processNumber": CNJ,
                    "lastDate": "30/09/2026",
                    "situation": "Sem prazo",
                    "summary": "Expediente sem nome de portal."
                }]
            }
        });
        let comunicacoes =
            build_pje_communications(&sem_portal_name, "ws", "2026-10-03T12:00:00.000Z");
        assert_eq!(comunicacoes[0].portal_name, "pje-fallback-1g");
        assert_eq!(comunicacoes[0].source, "pje-fallback-1g");
        let projecao =
            project_pje_communications_to_intimations(&comunicacoes, "2026-10-03T12:00:00.000Z");
        assert_eq!(projecao[0].court, "pje-fallback-1g");
    }

    #[test]
    fn i3_mentions_parenthesized_cell_id_sem_regex_dinamico() {
        assert!(mentions_parenthesized_cell_id(
            "Expediente (12345) ok",
            "12345"
        ));
        assert!(mentions_parenthesized_cell_id(
            "Expediente ( 12345 ) ok",
            "12345"
        ));
        assert!(mentions_parenthesized_cell_id(
            "Expediente (\t12345\n) ok",
            "12345"
        ));
        assert!(mentions_parenthesized_cell_id(
            "(012345) e depois (12345)",
            "12345"
        ));

        // Falsos positivos devem retornar false.
        assert!(!mentions_parenthesized_cell_id(
            "Expediente 12345 ok",
            "12345"
        ));
        assert!(!mentions_parenthesized_cell_id(
            "Expediente (123456) ok",
            "12345"
        ));
        assert!(!mentions_parenthesized_cell_id(
            "Expediente (012345) ok",
            "12345"
        ));
        assert!(!mentions_parenthesized_cell_id(
            "Expediente (12345 ok",
            "12345"
        ));
        assert!(!mentions_parenthesized_cell_id(
            "Expediente 12345) ok",
            "12345"
        ));
        assert!(!mentions_parenthesized_cell_id("()", ""));

        // Grande volume de IDs distintos não cria Regex por cell_id no cache global.
        let candidatos: Vec<PjeExpedienteCandidate> = (10_000..10_500)
            .map(|id| PjeExpedienteCandidate {
                row_id: format!("formExpedientes:tbExpedientes:{id}:col"),
                external_id: String::new(),
                text: format!("Intimação ({id}) processo {CNJ} 01/10/2026"),
            })
            .collect();
        let selection = select_expediente_cells(&candidatos);
        assert_eq!(selection.rows.len(), 400);
        assert_eq!(selection.stats.sem_vinculo, 0);
        let guard = REGEX_CACHE.lock().expect("cache de regex");
        let ids: Vec<String> = (10_000..10_500).map(|id| id.to_string()).collect();
        let dinamicos: Vec<&String> = guard
            .keys()
            .filter(|padrao| ids.iter().any(|id| padrao.contains(id.as_str())))
            .collect();
        assert!(
            dinamicos.is_empty(),
            "cache global de regex não pode conter cell_id dinâmico: {dinamicos:?}"
        );
    }

    #[test]
    fn s2_loopback_permite_pendentes_manifestacao_confirmada_e_bloqueia_mutacao_em_query() {
        struct MockOkClient;
        impl HttpClient for MockOkClient {
            fn execute(
                &self,
                _request: &crate::http::HttpRequest,
            ) -> Result<crate::http::HttpResponse, crate::http::TransportError> {
                Ok(crate::http::HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: "<html><body>OK</body></html>".to_string(),
                    final_url: Some(
                        "http://127.0.0.1:9999/pjekz/pendentes-manifestacao".to_string(),
                    ),
                    hops: 0,
                })
            }
        }

        let portal = get_pje_portal_by_id("pje-trt4-1g").expect("portal TRT4");
        let client = MockOkClient;
        let ok = fetch_pje_confirmed_route_with_target(
            &client,
            portal,
            "expedientes",
            Some("http://127.0.0.1:9999"),
            true,
        );
        assert!(
            ok.is_ok(),
            "rota confirmada 'expedientes' (/pendentes-manifestacao) deve ser permitida em loopback: {ok:?}"
        );

        let unconfirmed = fetch_pje_confirmed_route_with_target(
            &client,
            portal,
            "assinar",
            Some("http://127.0.0.1:9999"),
            true,
        );
        assert!(
            unconfirmed.is_err(),
            "rota não confirmada deve continuar bloqueada em loopback"
        );

        const MUTATING_QUERY_ROUTES: &[(&str, &str)] = &[(
            "expedientes",
            "https://pje.trt4.jus.br/pjekz/painel/usuario-externo/pendentes-manifestacao?acao=assinar",
        )];
        let mut portal_com_query_mutante = *portal;
        portal_com_query_mutante.confirmed_routes = MUTATING_QUERY_ROUTES;
        let blocked_query = fetch_pje_confirmed_route_with_target(
            &client,
            &portal_com_query_mutante,
            "expedientes",
            Some("http://127.0.0.1:9999"),
            true,
        );
        let err =
            blocked_query.expect_err("token de mutação na query em loopback deve ser bloqueado");
        assert_eq!(err.code, "PJE-READ-ONLY-BLOCKED");
        assert_eq!(err.blocked_reason.as_deref(), Some("blocked_mutation"));
        assert!(
            err.matched.iter().any(|token| token == "assinar"),
            "deve registrar o token mutante 'assinar' em matched: {:?}",
            err.matched
        );
    }
}
