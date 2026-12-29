//! eproc — consulta pública por chave de acesso, parsers e classificação de erros.
//!
//! Porta `lib/judicial/eproc/portal-registry.mjs`,
//! `lib/judicial/eproc/public-search/*` e `lib/judicial/eproc/parsers/*`
//! (capa, partes, movimentos, documentos e sigilo do processo) do Senda.
//!
//! Somente leitura: o fluxo monta apenas `GET` da página do formulário de
//! consulta pública e `POST` do próprio formulário de consulta por chave
//! (navegação/consulta), jamais ações de ciência, peticionamento, assinatura ou
//! alteração. A chave de acesso vive apenas em memória, é redigida no `Debug`
//! das requisições e nunca aparece em resultado, erro ou metadado.
//! O fluxo concreto usa `ConcreteHttpClient` (TLS/allowlist) ou transporte
//! injetado; testes locais usam servidor sintético em `127.0.0.1`.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::a1::A1CertificateMetadata;
use crate::cnj::{clean_cnj, format_cnj, is_valid_cnj};
use crate::error::{redact_secrets, sanitize_error_message, JudicialError};
use crate::http::{
    current_unix_ms, encode_form_pairs, parse_retry_after_seconds, parse_url, redact_url_for_debug,
    resolve_redirect_url, resolve_url, validate_https_url_against_allowlist, ConcreteHttpClient,
    ConcreteHttpConfig, CookieJar, HttpClient, HttpMethod, HttpRequest, TransportErrorCode,
    UrlParts,
};
use crate::text::{collapse_whitespace, decode_html_entities, html_to_text};

const EPROC_USER_AGENT: &str = "ATRIUM/2.5 (consulta-publica-eproc; +https://atrium.adv.br)";

fn regex_cached(padrao: &str) -> Option<Regex> {
    static CACHE: LazyLock<Mutex<HashMap<String, Option<Regex>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut guard = CACHE.lock().ok()?;
    if let Some(existente) = guard.get(padrao) {
        return existente.clone();
    }
    let compilado = Regex::new(padrao).ok();
    guard.insert(padrao.to_string(), compilado.clone());
    compilado
}
const EPROC_ACCEPT: &str = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8";
pub const EPROC_MAX_ERROR_CHARS: usize = 300;

// ---------------------------------------------------------------------
// Registro de portais eproc
// ---------------------------------------------------------------------

/// Portal eproc conhecido, com os dados públicos de consulta (sem credenciais).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocPortal {
    pub id: &'static str,
    pub name: &'static str,
    pub court: &'static str,
    pub court_code: &'static str,
    pub branch: &'static str,
    pub state: &'static str,
    pub level: u8,
    pub status: &'static str,
    pub base_url: &'static str,
    pub controller_path: &'static str,
    pub login_path: &'static str,
    pub public_search_path: &'static str,
    pub credential_scope: &'static str,
    pub live_sync_verified: bool,
    /// Observação pública de CAPTCHA na consulta por chave
    /// (`turnstile`/`hcaptcha`/`image`/`unknown`).
    pub public_captcha: &'static str,
}

/// Alvo concreto da consulta pública por chave (portal oficial ou, em testes
/// sintéticos, endpoint local explicitamente habilitado).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EprocSearchTarget {
    pub id: String,
    pub court: String,
    pub level: u8,
    pub base_url: String,
    pub public_search_path: String,
    /// Somente para testes/configuração local explícita: aceita `http://127.0.0.1`.
    pub allow_insecure_loopback_http: bool,
}

impl From<&EprocPortal> for EprocSearchTarget {
    fn from(portal: &EprocPortal) -> Self {
        Self {
            id: portal.id.to_string(),
            court: portal.court.to_string(),
            level: portal.level,
            base_url: portal.base_url.to_string(),
            public_search_path: portal.public_search_path.to_string(),
            allow_insecure_loopback_http: false,
        }
    }
}

impl EprocSearchTarget {
    /// Allowlist derivada do host de `base_url` (fail-closed se vazio).
    pub fn allowlist(&self) -> BTreeSet<String> {
        let mut hosts = BTreeSet::new();
        if let Some(url) = parse_url(self.base_url.trim()) {
            hosts.insert(url.host);
        }
        hosts
    }

    fn validate_url(&self, url: &str) -> Result<UrlParts, JudicialError> {
        let partes = parse_url(url).ok_or(JudicialError::EndpointNotAllowed)?;
        if partes.username.is_some() || partes.password.is_some() {
            return Err(JudicialError::EndpointNotAllowed);
        }
        let loopback_http = partes.scheme.eq_ignore_ascii_case("http")
            && partes.host.eq_ignore_ascii_case("127.0.0.1")
            && self.allow_insecure_loopback_http;
        if !partes.is_https() && !loopback_http {
            return Err(JudicialError::EndpointNotAllowed);
        }
        if !self.allowlist().contains(&partes.host)
            && !self
                .allowlist()
                .iter()
                .any(|permitido| partes.host.ends_with(&format!(".{permitido}")))
        {
            return Err(JudicialError::EndpointNotAllowed);
        }
        Ok(partes)
    }
}

/// Política explícita de hosts SSO/IdP e mTLS para um portal eproc.
///
/// Todos os hosts declarados são verificados por igualdade exata (sem curingas
/// nem liberação automática de subdomínios).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EprocSsoPolicy {
    /// Hosts externos SSO/IdP autorizados em redirects e `form action` HTTPS.
    pub sso_hosts: &'static [&'static str],
    /// Hosts externos SSO/IdP autorizados a receber certificado cliente A1 (mTLS).
    pub mtls_sso_hosts: &'static [&'static str],
}

/// Hosts oficiais PDPJ/OIDC compartilhados pelos portais eproc com `acao=SSO/login`.
const PDPJ_SSO_HOSTS: &[&str] = &["sso.cloud.pje.jus.br", "certificado.sso.cloud.pje.jus.br"];

/// Hosts oficiais SSO/Keycloak/mTLS verificados no Senda para TJRS (1G/2G) + PDPJ.
const TJRS_SSO_HOSTS: &[&str] = &[
    "sso.cloud.pje.jus.br",
    "certificado.sso.cloud.pje.jus.br",
    "keycloak-httpd-mtls.tjrs.jus.br",
    "keycloak-eks.tjrs.jus.br",
];

/// Hosts oficiais SSO/Keycloak/mTLS verificados no Senda para a família TRF4 + PDPJ.
const TRF4_SSO_HOSTS: &[&str] = &[
    "sso.cloud.pje.jus.br",
    "certificado.sso.cloud.pje.jus.br",
    "eproc-sso.trf4.jus.br",
    "eproc-sso-certificado.trf4.jus.br",
];

const EMPTY_SSO_HOSTS: &[&str] = &[];

/// Subconjunto de hosts explicitamente dedicados à negociação mTLS/certificado.
const KNOWN_CERT_MTLS_HOSTS: &[&str] = &[
    "certificado.sso.cloud.pje.jus.br",
    "keycloak-httpd-mtls.tjrs.jus.br",
    "eproc-sso-certificado.trf4.jus.br",
];

impl EprocPortal {
    /// `true` quando o portal está ativo no registry (permite consulta por chave).
    pub fn public_key_supported(&self) -> bool {
        self.status == "active"
    }

    /// Host único derivado de `base_url` para allowlist de transporte.
    pub fn allowlist(&self) -> BTreeSet<String> {
        let mut hosts = BTreeSet::new();
        if let Some(url) = parse_url(self.base_url) {
            hosts.insert(url.host);
        }
        hosts
    }

    /// Política explícita de hosts SSO/IdP e mTLS associada a este portal.
    pub fn sso_policy(&self) -> EprocSsoPolicy {
        match self.id {
            "tjrs-eproc-1g" | "tjrs-eproc-2g" => EprocSsoPolicy {
                sso_hosts: TJRS_SSO_HOSTS,
                mtls_sso_hosts: TJRS_SSO_HOSTS,
            },
            "trf4-eproc-2g" | "jfrs-eproc-1g" | "jfsc-eproc-1g" | "jfpr-eproc-1g" => {
                EprocSsoPolicy {
                    sso_hosts: TRF4_SSO_HOSTS,
                    mtls_sso_hosts: TRF4_SSO_HOSTS,
                }
            }
            "tjsp-eproc-1g" | "tjsp-eproc-2g" | "tjrj-eproc-1g" => EprocSsoPolicy {
                sso_hosts: PDPJ_SSO_HOSTS,
                mtls_sso_hosts: PDPJ_SSO_HOSTS,
            },
            _ => EprocSsoPolicy {
                sso_hosts: EMPTY_SSO_HOSTS,
                mtls_sso_hosts: EMPTY_SSO_HOSTS,
            },
        }
    }

    /// Allowlist exata de hosts SSO/IdP externos autorizados para este portal.
    pub fn sso_allowlist(&self) -> BTreeSet<String> {
        self.sso_policy()
            .sso_hosts
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect()
    }

    /// Allowlist exata de hosts autorizados a receber mTLS (host principal do
    /// portal + hosts SSO/mTLS explícitos).
    pub fn mtls_allowlist(&self) -> BTreeSet<String> {
        let mut hosts = self.allowlist();
        for host in self.sso_policy().mtls_sso_hosts {
            hosts.insert(host.to_ascii_lowercase());
        }
        hosts
    }

    /// Allowlist exata de hosts permitidos durante o diagnóstico autenticado
    /// somente leitura (host principal do portal + hosts SSO/IdP explícitos).
    pub fn diagnostic_allowlist(&self) -> BTreeSet<String> {
        let mut hosts = self.allowlist();
        for host in self.sso_policy().sso_hosts {
            hosts.insert(host.to_ascii_lowercase());
        }
        hosts
    }

    /// `true` quando `host` corresponde exatamente a um host SSO/IdP autorizado.
    pub fn is_sso_host_allowed(&self, host: &str) -> bool {
        let norm = host.trim().to_ascii_lowercase();
        self.sso_policy()
            .sso_hosts
            .iter()
            .any(|allowed| norm == *allowed)
    }

    /// `true` quando `host` corresponde exatamente ao host principal do portal
    /// ou a um host SSO/mTLS autorizado a receber o certificado cliente A1.
    pub fn is_mtls_host_allowed(&self, host: &str) -> bool {
        let norm = host.trim().to_ascii_lowercase();
        if let Some(base) = parse_url(self.base_url) {
            if norm == base.host {
                return true;
            }
        }
        self.sso_policy()
            .mtls_sso_hosts
            .iter()
            .any(|allowed| norm == *allowed)
    }
}

/// Registro dos 21 portais eproc oficiais (copiado apenas o necessário para a
/// consulta pública; sem autenticação, certificados ou segredos).
pub const EPROC_PORTALS: &[EprocPortal] = &[
    EprocPortal {
        id: "trf4-eproc-2g",
        name: "TRF 4ª Região — 2º Grau",
        court: "TRF4",
        court_code: "4.04",
        branch: "federal",
        state: "RS/SC/PR",
        level: 2,
        status: "active",
        base_url: "https://eproc.trf4.jus.br/eproc2trf4/",
        controller_path: "controlador.php",
        login_path: "externo_controlador.php?acao=SSO/login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "trf4-eproc",
        live_sync_verified: false,
        public_captcha: "turnstile",
    },
    EprocPortal {
        id: "jfrs-eproc-1g",
        name: "Justiça Federal do Rio Grande do Sul — 1º Grau",
        court: "JFRS",
        court_code: "4.04",
        branch: "federal",
        state: "RS",
        level: 1,
        status: "active",
        base_url: "https://eproc.jfrs.jus.br/eprocV2/",
        controller_path: "controlador.php",
        login_path: "externo_controlador.php?acao=SSO/login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "trf4-eproc",
        live_sync_verified: false,
        public_captcha: "turnstile",
    },
    EprocPortal {
        id: "jfsc-eproc-1g",
        name: "Justiça Federal de Santa Catarina — 1º Grau",
        court: "JFSC",
        court_code: "4.04",
        branch: "federal",
        state: "SC",
        level: 1,
        status: "active",
        base_url: "https://eproc.jfsc.jus.br/eprocV2/",
        controller_path: "controlador.php",
        login_path: "externo_controlador.php?acao=SSO/login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "trf4-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "jfpr-eproc-1g",
        name: "Justiça Federal do Paraná — 1º Grau",
        court: "JFPR",
        court_code: "4.04",
        branch: "federal",
        state: "PR",
        level: 1,
        status: "active",
        base_url: "https://eproc.jfpr.jus.br/eprocV2/",
        controller_path: "controlador.php",
        login_path: "externo_controlador.php?acao=SSO/login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "trf4-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "trf2-eproc-2g",
        name: "TRF 2ª Região — 2º Grau",
        court: "TRF2",
        court_code: "4.02",
        branch: "federal",
        state: "RJ/ES",
        level: 2,
        status: "active",
        base_url: "https://eproc.trf2.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "trf2-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "jfrj-eproc-1g",
        name: "Justiça Federal do Rio de Janeiro — 1º Grau",
        court: "JFRJ",
        court_code: "4.02",
        branch: "federal",
        state: "RJ",
        level: 1,
        status: "active",
        base_url: "https://eproc.jfrj.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "trf2-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "jfes-eproc-1g",
        name: "Justiça Federal do Espírito Santo — 1º Grau",
        court: "JFES",
        court_code: "4.02",
        branch: "federal",
        state: "ES",
        level: 1,
        status: "active",
        base_url: "https://eproc.jfes.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "trf2-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "trf6-eproc-2g",
        name: "TRF 6ª Região — 2º Grau",
        court: "TRF6",
        court_code: "4.06",
        branch: "federal",
        state: "MG",
        level: 2,
        status: "active",
        base_url: "https://eproc2g.trf6.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "trf6-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "jfmg-eproc-1g",
        name: "Justiça Federal de Minas Gerais — 1º Grau (TRF6)",
        court: "JFMG",
        court_code: "4.06",
        branch: "federal",
        state: "MG",
        level: 1,
        status: "active",
        base_url: "https://eproc1g.trf6.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "trf6-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjrs-eproc-1g",
        name: "Tribunal de Justiça do Rio Grande do Sul — 1º Grau",
        court: "TJRS",
        court_code: "8.21",
        branch: "state",
        state: "RS",
        level: 1,
        status: "active",
        base_url: "https://eproc1g.tjrs.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "externo_controlador.php?acao=SSO/login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjrs-eproc",
        live_sync_verified: true,
        public_captcha: "image",
    },
    EprocPortal {
        id: "tjrs-eproc-2g",
        name: "Tribunal de Justiça do Rio Grande do Sul — 2º Grau",
        court: "TJRS",
        court_code: "8.21",
        branch: "state",
        state: "RS",
        level: 2,
        status: "active",
        base_url: "https://eproc2g.tjrs.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "externo_controlador.php?acao=SSO/login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjrs-eproc",
        live_sync_verified: false,
        public_captcha: "hcaptcha",
    },
    EprocPortal {
        id: "tjsc-eproc-1g",
        name: "Tribunal de Justiça de Santa Catarina — 1º Grau",
        court: "TJSC",
        court_code: "8.24",
        branch: "state",
        state: "SC",
        level: 1,
        status: "active",
        base_url: "https://eproc1g.tjsc.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjsc-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjsc-eproc-2g",
        name: "Tribunal de Justiça de Santa Catarina — 2º Grau",
        court: "TJSC",
        court_code: "8.24",
        branch: "state",
        state: "SC",
        level: 2,
        status: "active",
        base_url: "https://eproc2g.tjsc.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjsc-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjto-eproc-1g",
        name: "Tribunal de Justiça do Tocantins — 1º Grau",
        court: "TJTO",
        court_code: "8.27",
        branch: "state",
        state: "TO",
        level: 1,
        status: "active",
        base_url: "https://eproc1.tjto.jus.br/eprocV2_prod_1grau/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjto-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjto-eproc-2g",
        name: "Tribunal de Justiça do Tocantins — 2º Grau",
        court: "TJTO",
        court_code: "8.27",
        branch: "state",
        state: "TO",
        level: 2,
        status: "active",
        base_url: "https://eproc2.tjto.jus.br/eprocV2_prod_2grau/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjto-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjsp-eproc-1g",
        name: "Tribunal de Justiça de São Paulo — 1º Grau (eproc)",
        court: "TJSP",
        court_code: "8.26",
        branch: "state",
        state: "SP",
        level: 1,
        status: "partial",
        base_url: "https://eproc1g.tjsp.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "externo_controlador.php?acao=SSO/login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjsp-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjsp-eproc-2g",
        name: "Tribunal de Justiça de São Paulo — 2º Grau (eproc)",
        court: "TJSP",
        court_code: "8.26",
        branch: "state",
        state: "SP",
        level: 2,
        status: "partial",
        base_url: "https://eproc2g.tjsp.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "externo_controlador.php?acao=SSO/login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjsp-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjrj-eproc-1g",
        name: "Tribunal de Justiça do Rio de Janeiro — 1º Grau (eproc)",
        court: "TJRJ",
        court_code: "8.19",
        branch: "state",
        state: "RJ",
        level: 1,
        status: "pilot",
        base_url: "https://eproc1g.tjrj.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "externo_controlador.php?acao=SSO/login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjrj-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjmg-eproc-1g",
        name: "Tribunal de Justiça de Minas Gerais — 1º Grau (eproc)",
        court: "TJMG",
        court_code: "8.13",
        branch: "state",
        state: "MG",
        level: 1,
        status: "pilot",
        base_url: "https://eproc1g.tjmg.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjmg-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjba-eproc-1g",
        name: "Tribunal de Justiça da Bahia — 1º Grau (eproc)",
        court: "TJBA",
        court_code: "8.05",
        branch: "state",
        state: "BA",
        level: 1,
        status: "pilot",
        base_url: "https://eproc1g.tjba.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjba-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
    EprocPortal {
        id: "tjmrs-eproc-1g",
        name: "Tribunal de Justiça Militar do Rio Grande do Sul — 1º Grau",
        court: "TJMRS",
        court_code: "9.21",
        branch: "military",
        state: "RS",
        level: 1,
        status: "active",
        base_url: "https://eproc1g.tjmrs.jus.br/eproc/",
        controller_path: "controlador.php",
        login_path: "controlador.php?acao=login",
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica",
        credential_scope: "tjmrs-eproc",
        live_sync_verified: false,
        public_captcha: "unknown",
    },
];

/// Aliases legados aceitos para portais eproc.
pub const EPROC_LEGACY_PORTAL_ALIASES: [(&str, &str); 15] = [
    ("eproc-tjrs-1g", "tjrs-eproc-1g"),
    ("eproc-tjrs-2g", "tjrs-eproc-2g"),
    ("eproc-jfrs-1g", "jfrs-eproc-1g"),
    ("eproc-jfsc-1g", "jfsc-eproc-1g"),
    ("eproc-jfpr-1g", "jfpr-eproc-1g"),
    ("eproc-jfrs", "jfrs-eproc-1g"),
    ("eproc-jfsc", "jfsc-eproc-1g"),
    ("eproc-jfpr", "jfpr-eproc-1g"),
    ("eproc-trf4-2g", "trf4-eproc-2g"),
    ("trf4-eproc", "trf4-eproc-2g"),
    ("jfrs-eproc", "jfrs-eproc-1g"),
    ("jfsc-eproc", "jfsc-eproc-1g"),
    ("jfpr-eproc", "jfpr-eproc-1g"),
    ("tjrs-eproc", "tjrs-eproc-1g"),
    ("tjsc-eproc", "tjsc-eproc-1g"),
];

/// Normaliza um id de portal eproc (oficial ou alias legado).
pub fn normalize_eproc_portal_id(portal_id: &str) -> Option<String> {
    let limpo = portal_id.trim().to_ascii_lowercase();
    if EPROC_PORTALS.iter().any(|p| p.id == limpo) {
        return Some(limpo);
    }
    EPROC_LEGACY_PORTAL_ALIASES
        .iter()
        .find(|(alias, _)| *alias == limpo)
        .map(|(_, destino)| (*destino).to_string())
}

/// Busca um portal pelo id (aceita aliases legados).
pub fn get_eproc_portal(portal_id: &str) -> Option<&'static EprocPortal> {
    let id_normalizado = normalize_eproc_portal_id(portal_id)?;
    EPROC_PORTALS.iter().find(|p| p.id == id_normalizado)
}

/// Portais candidatos para um CNJ (casa `J.TR` com o `courtCode` do registry).
pub fn portals_for_cnj(cnj: &str) -> Vec<&'static EprocPortal> {
    let digitos = clean_cnj(cnj);
    if digitos.len() != 20 {
        return Vec::new();
    }
    let codigo = format!("{}.{}", &digitos[13..14], &digitos[14..16]);
    EPROC_PORTALS
        .iter()
        .filter(|p| p.court_code == codigo)
        .collect()
}

// ---------------------------------------------------------------------
// Consulta pública por chave: formulário, captcha e requisições
// ---------------------------------------------------------------------

/// Nomes e ações do formulário de consulta pública por chave (centralizados).
pub const EPROC_PUBLIC_KEY_SEARCH: EprocPublicKeySearchFields = EprocPublicKeySearchFields {
    action_field: "acao",
    action_value: "processo_consulta_publica",
    key_search_action: "processo_consulta_publica_chave/consultar",
    process_number_field: "txtNumProcesso",
    access_key_field: "txtNumChaveDocumento",
    legacy_access_key_field: "txtChaveAcesso",
};

/// Campos do contrato de busca pública do eproc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocPublicKeySearchFields {
    pub action_field: &'static str,
    pub action_value: &'static str,
    pub key_search_action: &'static str,
    pub process_number_field: &'static str,
    pub access_key_field: &'static str,
    pub legacy_access_key_field: &'static str,
}

static CAPTCHA_TURNSTILE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)cf-turnstile|challenges\.cloudflare\.com/turnstile").ok());
static CAPTCHA_HCAPTCHA_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)h-captcha|hcaptcha\.com").ok());
static CAPTCHA_RECAPTCHA_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)g-recaptcha|recaptcha/api\.js|www\.google\.com/recaptcha").ok()
});
static CAPTCHA_IMAGE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)divInfraCaptcha").ok());
static CAPTCHA_IMAGE_FIELD_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)txtInfraCaptcha").ok());
static CAPTCHA_IMAGE_SRC_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)<img[^>]*src=["']data:image"#).ok());

/// Tipo de CAPTCHA detectado na página do formulário; o cliente nunca tenta
/// resolver nem contornar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptchaType {
    Turnstile,
    Hcaptcha,
    Recaptcha,
    Image,
}

impl CaptchaType {
    /// Nome estável do tipo (`turnstile`/`hcaptcha`/`recaptcha`/`image`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Turnstile => "turnstile",
            Self::Hcaptcha => "hcaptcha",
            Self::Recaptcha => "recaptcha",
            Self::Image => "image",
        }
    }
}

/// Detecta o CAPTCHA da página do formulário, sem resolver.
pub fn detect_eproc_captcha(html: &str) -> Option<CaptchaType> {
    if html.is_empty() {
        return None;
    }
    if CAPTCHA_TURNSTILE_RE
        .as_ref()
        .map(|re| re.is_match(html))
        .unwrap_or(false)
    {
        return Some(CaptchaType::Turnstile);
    }
    if CAPTCHA_HCAPTCHA_RE
        .as_ref()
        .map(|re| re.is_match(html))
        .unwrap_or(false)
    {
        return Some(CaptchaType::Hcaptcha);
    }
    if CAPTCHA_RECAPTCHA_RE
        .as_ref()
        .map(|re| re.is_match(html))
        .unwrap_or(false)
    {
        return Some(CaptchaType::Recaptcha);
    }
    let div = CAPTCHA_IMAGE_RE
        .as_ref()
        .map(|re| re.is_match(html))
        .unwrap_or(false);
    let campo = CAPTCHA_IMAGE_FIELD_RE
        .as_ref()
        .map(|re| re.is_match(html))
        .unwrap_or(false);
    let img = CAPTCHA_IMAGE_SRC_RE
        .as_ref()
        .map(|re| re.is_match(html))
        .unwrap_or(false);
    if div && (campo || img) {
        return Some(CaptchaType::Image);
    }
    None
}

/// Monta o `GET` da página do formulário de consulta por chave
/// (`...acao=processo_consulta_publica_chave/consultar`), derivado do portal.
pub fn build_eproc_public_key_form_request(
    portal: &EprocPortal,
) -> Result<HttpRequest, JudicialError> {
    build_eproc_public_key_form_request_for(&EprocSearchTarget::from(portal))
}

/// Igual a [`build_eproc_public_key_form_request`], para um alvo explícito
/// (usado em testes sintéticos com endpoint local). Mantém HTTPS/allowlist.
pub fn build_eproc_public_key_form_request_for(
    portal: &EprocSearchTarget,
) -> Result<HttpRequest, JudicialError> {
    if portal.base_url.trim().is_empty() {
        return Err(JudicialError::EndpointNotAllowed);
    }
    let mut path = if portal.public_search_path.trim().is_empty() {
        format!(
            "externo_controlador.php?acao={}",
            EPROC_PUBLIC_KEY_SEARCH.key_search_action
        )
    } else {
        portal.public_search_path.to_string()
    };
    if path.contains("acao=processo_consulta_publica") && !path.contains("_chave") {
        path = path.replace(
            "acao=processo_consulta_publica",
            &format!("acao={}", EPROC_PUBLIC_KEY_SEARCH.key_search_action),
        );
    }
    let url =
        resolve_url(portal.base_url.trim(), &path).ok_or(JudicialError::EndpointNotAllowed)?;
    portal.validate_url(&url)?;
    Ok(HttpRequest::get(url)
        .with_header("Accept", EPROC_ACCEPT)
        .with_header("User-Agent", EPROC_USER_AGENT))
}

/// Formulário de consulta por chave reconhecido na página HTML.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocPublicKeyForm {
    pub action: String,
    pub method: String,
    pub fields: Vec<(String, String)>,
    pub process_field: String,
    pub key_field: String,
}

fn campo_form_sensivel(nome: &str) -> bool {
    let minusculo = nome.to_ascii_lowercase();
    minusculo.starts_with('_')
        || [
            "csrf",
            "token",
            "segredo",
            "secret",
            "senha",
            "password",
            "viewstate",
            "cookie",
            "jsessionid",
            "chave",
            "accesskey",
            "totp",
        ]
        .iter()
        .any(|marca| minusculo.contains(marca))
}

impl fmt::Debug for EprocPublicKeyForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let campos: Vec<(&str, &str)> = self
            .fields
            .iter()
            .map(|(nome, valor)| {
                if campo_form_sensivel(nome) {
                    (nome.as_str(), "***")
                } else {
                    (nome.as_str(), valor.as_str())
                }
            })
            .collect();
        f.debug_struct("EprocPublicKeyForm")
            .field("action", &redact_url_for_debug(&self.action))
            .field("method", &self.method)
            .field("fields", &campos)
            .field("process_field", &self.process_field)
            .field("key_field", &self.key_field)
            .finish()
    }
}

impl EprocPublicKeyForm {
    /// Lê um campo do formulário pelo nome.
    pub fn field(&self, nome: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(chave, _)| chave == nome)
            .map(|(_, valor)| valor.as_str())
    }
}

static FORM_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?is)<form\b[^>]*action=["']([^"']*)["'][^>]*>(.*?)</form>"#).ok()
});
static INPUT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<input\b[^>]*>").ok());
static ATTR_NAME_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?is)\bname=["']([^"']*)["']"#).ok());
static ATTR_TYPE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?is)\btype=["']([^"']*)["']"#).ok());
static ATTR_VALUE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?is)\bvalue=["']([^"']*)["']"#).ok());

fn first_capture(re: &Option<Regex>, texto: &str) -> String {
    re.as_ref()
        .and_then(|regex| regex.captures(texto))
        .and_then(|capturas| capturas.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default()
}

/// Lê o formulário real de consulta por chave: `action`, método e campos
/// (incluindo hiddens da infraestrutura). Fail-closed: sem `action` ou sem os
/// campos de processo/chave retorna `None` e nenhum POST é montado.
pub fn parse_eproc_public_key_form(html: &str, base_url: &str) -> Option<EprocPublicKeyForm> {
    let re = FORM_RE.as_ref()?;
    let capturas = re.captures(html)?;
    let action_raw = decode_html_entities(capturas.get(1)?.as_str());
    let body = capturas.get(2)?.as_str();
    let action_url = if base_url.trim().is_empty() {
        parse_url(&action_raw).map(|u| u.to_url_string())?
    } else {
        resolve_url(base_url, &action_raw)?
    };
    const MAX_FORM_FIELDS: usize = 1024;
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut field_indices: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let input_re = INPUT_RE.as_ref()?;
    for input in input_re.find_iter(body).map(|m| m.as_str()) {
        let name = decode_html_entities(&first_capture(&ATTR_NAME_RE, input));
        let tipo = first_capture(&ATTR_TYPE_RE, input)
            .trim()
            .to_ascii_lowercase();
        if name.is_empty() || matches!(tipo.as_str(), "submit" | "button" | "file" | "image") {
            continue;
        }
        let valor = decode_html_entities(&first_capture(&ATTR_VALUE_RE, input));
        if let Some(&idx) = field_indices.get(&name) {
            if let Some(item) = fields.get_mut(idx) {
                item.1 = valor;
            }
        } else if fields.len() < MAX_FORM_FIELDS {
            let idx = fields.len();
            field_indices.insert(name.clone(), idx);
            fields.push((name, valor));
        }
    }
    let process_field = EPROC_PUBLIC_KEY_SEARCH.process_number_field;
    if !field_indices.contains_key(process_field) {
        return None;
    }
    let key_field = if field_indices.contains_key(EPROC_PUBLIC_KEY_SEARCH.access_key_field) {
        EPROC_PUBLIC_KEY_SEARCH.access_key_field
    } else if field_indices.contains_key(EPROC_PUBLIC_KEY_SEARCH.legacy_access_key_field) {
        EPROC_PUBLIC_KEY_SEARCH.legacy_access_key_field
    } else {
        return None;
    };
    Some(EprocPublicKeyForm {
        action: action_url,
        method: "POST".to_string(),
        fields,
        process_field: process_field.to_string(),
        key_field: key_field.to_string(),
    })
}

/// Monta o `POST` da consulta por chave. Preferência pelo formulário real
/// (com hiddens e `action` lidos da página); sem formulário, usa o caminho
/// público declarado do portal. A chave fica apenas no corpo em memória e é
/// registrada como segredo para redação no `Debug`.
pub fn build_eproc_public_key_search_request(
    portal: &EprocPortal,
    cnj: &str,
    access_key: &str,
    form: Option<&EprocPublicKeyForm>,
) -> Result<HttpRequest, JudicialError> {
    build_eproc_public_key_search_request_for(
        &EprocSearchTarget::from(portal),
        cnj,
        access_key,
        form,
    )
}

/// Igual a [`build_eproc_public_key_search_request`], para um alvo explícito.
pub fn build_eproc_public_key_search_request_for(
    portal: &EprocSearchTarget,
    cnj: &str,
    access_key: &str,
    form: Option<&EprocPublicKeyForm>,
) -> Result<HttpRequest, JudicialError> {
    let digitos = clean_cnj(cnj);
    if digitos.len() != 20 {
        return Err(JudicialError::InvalidCnj);
    }
    let cnj_formatado = format_cnj(&digitos);
    if let Some(form) = form {
        let mut corpo = form.fields.clone();
        if let Some(item) = corpo
            .iter_mut()
            .find(|(chave, _)| chave == &form.process_field)
        {
            item.1 = cnj_formatado;
        } else {
            corpo.push((form.process_field.clone(), cnj_formatado));
        }
        if let Some(item) = corpo.iter_mut().find(|(chave, _)| chave == &form.key_field) {
            item.1 = access_key.to_string();
        } else {
            corpo.push((form.key_field.clone(), access_key.to_string()));
        }
        portal.validate_url(&form.action)?;
        return Ok(HttpRequest::post_form(form.action.clone(), corpo)
            .with_header("Accept", EPROC_ACCEPT)
            .with_header("User-Agent", EPROC_USER_AGENT)
            .with_secret(access_key));
    }
    let base = portal.base_url.trim();
    let public_path = portal.public_search_path.trim();
    if base.is_empty() || public_path.is_empty() {
        return Err(JudicialError::UnknownSource);
    }
    let url = resolve_url(base, public_path).ok_or(JudicialError::EndpointNotAllowed)?;
    portal.validate_url(&url)?;
    let corpo = vec![
        (
            EPROC_PUBLIC_KEY_SEARCH.action_field.to_string(),
            EPROC_PUBLIC_KEY_SEARCH.action_value.to_string(),
        ),
        (
            EPROC_PUBLIC_KEY_SEARCH.process_number_field.to_string(),
            cnj_formatado,
        ),
        (
            EPROC_PUBLIC_KEY_SEARCH.access_key_field.to_string(),
            access_key.to_string(),
        ),
    ];
    Ok(HttpRequest::post_form(url, corpo)
        .with_header("Accept", EPROC_ACCEPT)
        .with_header("User-Agent", EPROC_USER_AGENT)
        .with_secret(access_key))
}

// ---------------------------------------------------------------------
// Classificação de falhas da consulta pública
// ---------------------------------------------------------------------

/// Motivos públicos de falha da consulta por chave (contrato do Senda).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EprocSearchFailureReason {
    KeyInvalid,
    KeyExpired,
    NotFound,
    PortalUnavailable,
    RateLimited,
    ParseError,
    HumanRequired,
    CaptchaRequired,
    AuthRequired,
    Unsupported,
    DocumentRestricted,
}

impl EprocSearchFailureReason {
    /// Código estável em maiúsculas.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KeyInvalid => "KEY_INVALID",
            Self::KeyExpired => "KEY_EXPIRED",
            Self::NotFound => "NOT_FOUND",
            Self::PortalUnavailable => "PORTAL_UNAVAILABLE",
            Self::RateLimited => "RATE_LIMITED",
            Self::ParseError => "PARSE_ERROR",
            Self::HumanRequired => "HUMAN_REQUIRED",
            Self::CaptchaRequired => "CAPTCHA_REQUIRED",
            Self::AuthRequired => "AUTH_REQUIRED",
            Self::Unsupported => "UNSUPPORTED",
            Self::DocumentRestricted => "DOCUMENT_RESTRICTED",
        }
    }
}

/// Falha tipada e sanitizada da consulta pública (nunca contém a chave).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("{error}")]
pub struct EprocSearchFailure {
    pub reason: EprocSearchFailureReason,
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnj: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub captcha_type: Option<CaptchaType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
}

impl EprocSearchFailure {
    fn new(reason: EprocSearchFailureReason, error: impl Into<String>) -> Self {
        let mensagem = sanitize_error_message(&error.into(), &[]);
        Self {
            reason,
            error: mensagem,
            portal_id: None,
            cnj: None,
            error_code: None,
            captcha_type: None,
            retry_after_seconds: None,
        }
    }

    fn with_context(mut self, portal_id: Option<&str>, cnj: Option<&str>) -> Self {
        self.portal_id = portal_id.map(str::to_string);
        self.cnj = cnj.map(str::to_string);
        self
    }

    fn with_error_code(mut self, codigo: impl Into<String>) -> Self {
        self.error_code = Some(codigo.into());
        self
    }

    fn with_captcha(mut self, captcha: CaptchaType) -> Self {
        self.captcha_type = Some(captcha);
        self
    }

    fn with_retry_after(mut self, segundos: Option<u64>) -> Self {
        self.retry_after_seconds = segundos;
        self
    }

    fn with_redaction(mut self, segredos: &[&str]) -> Self {
        self.error = sanitize_error_message(&self.error, segredos);
        self
    }

    fn boxed(self) -> Box<Self> {
        Box::new(self)
    }
}

struct FailureMarker {
    reason: EprocSearchFailureReason,
    regex: Regex,
    error: &'static str,
}

static FAILURE_MARKERS: LazyLock<Vec<FailureMarker>> = LazyLock::new(|| {
    const ESPECIFICACOES: [(EprocSearchFailureReason, &str, &str); 7] = [
        (
            EprocSearchFailureReason::CaptchaRequired,
            r"(?i)(?:captcha|recaptcha|hcaptcha|txtcodigoseguranca|c[óo]digo de seguran[çc]a|informe os caracteres|caracteres da imagem|prove que voc[êe] n[ãa]o [ée] um rob[ôo])",
            "O portal exige verificação por CAPTCHA; a consulta por chave não prossegue sem intervenção humana.",
        ),
        (
            EprocSearchFailureReason::HumanRequired,
            r"(?i)(?:verifica[çc][ãa]o (?:de )?(?:seguran[çc]a|humana|manual)|confirme que voc[êe] [ée] humano|acesso sujeito a an[áa]lise|valida[çc][ãa]o manual|atendimento humano)",
            "O portal exige verificação humana; nenhuma tentativa automática de contorno é permitida.",
        ),
        (
            EprocSearchFailureReason::AuthRequired,
            r"(?i)(?:efetue o login|realize o login|fa[çc]a login|entre com (?:seu )?(?:certificado|usu[áa]rio)|identifique-se|sess[ãa]o expirada|sua sess[ãa]o foi encerrada|inicie uma nova sess[ãa]o|acesso mediante (?:senha|autentica[çc][ãa]o)|informe (?:a )?senha)",
            "O portal encerrou a sessão da consulta pública; uma nova sessão é necessária.",
        ),
        (
            EprocSearchFailureReason::RateLimited,
            r"(?i)(?:muitas (?:consultas|requisi[çc][õo]es)|limite de consultas|excesso de tentativas|aguarde (?:alguns|antes de)|tente novamente mais tarde)",
            "O portal indicou limite de consultas; tente novamente mais tarde.",
        ),
        (
            EprocSearchFailureReason::KeyExpired,
            r"(?i)(?:chave (?:de acesso )?(?:expirada|expirado|vencida|vencido|revogada|revogado|fora da validade)|validade da chave (?:expirou|expirada))",
            "A chave de acesso foi recusada como expirada ou revogada.",
        ),
        (
            EprocSearchFailureReason::KeyInvalid,
            r"(?i)(?:chave (?:de acesso )?(?:inv[áa]lida|inv[áa]lido|incorreta|incorreto|desconhecida|desconhecido|n[ãa]o confere|n[ãa]o corresponde))",
            "A chave de acesso foi recusada pelo portal como inválida.",
        ),
        (
            EprocSearchFailureReason::NotFound,
            r"(?i)(?:processo n[ãa]o (?:foi )?(?:encontrado|localizado)|n[ãa]o foi poss[íi]vel localizar|nenhum processo (?:encontrado|localizado)|processo inexistente|n[ãa]o existe processo)",
            "O processo não foi localizado na consulta pública.",
        ),
    ];
    ESPECIFICACOES
        .into_iter()
        .filter_map(|(reason, padrao, erro)| {
            Regex::new(padrao).ok().map(|regex| FailureMarker {
                reason,
                regex,
                error: erro,
            })
        })
        .collect()
});

static RESTRICTION_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)segredo de justi[çc]a|documentos? restritos?|acesso restrito|conte[úu]do restrito|restrito a partes").ok()
});
static STRUCTURE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)id=["']tblPartesERepresentantes["']|id=["']tblEventos["']|id=["']txtClasse["']|class=["'][^"']*infraTable"#).ok()
});

/// Classifica marcadores textuais de bloqueio/recusa na resposta HTML.
pub fn classify_eproc_key_search_failure(
    html: &str,
) -> Option<(EprocSearchFailureReason, &'static str)> {
    if html.trim().is_empty() {
        return None;
    }
    FAILURE_MARKERS
        .iter()
        .find(|marcador| marcador.regex.is_match(html))
        .map(|marcador| (marcador.reason, marcador.error))
}

// ---------------------------------------------------------------------
// Parsers de capa, sigilo, partes, movimentos e documentos
// ---------------------------------------------------------------------

fn clean_text_eproc(valor: &str) -> String {
    let texto = html_to_text(valor);
    collapse_whitespace(&texto, usize::MAX / 2)
}

static CNJ_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(\d{7}-\d{2}\.\d{4}\.\d\.\d{2}\.\d{4})\b").ok());

fn find_cnj(html: &str) -> String {
    CNJ_RE
        .as_ref()
        .and_then(|re| re.captures(html))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default()
}

fn get_by_id(html: &str, id: &str) -> String {
    let padrao = format!(r#"(?is)id=["']{}["'][^>]*>([\s\S]*?)<"#, regex::escape(id));
    let Some(re) = regex_cached(&padrao) else {
        return String::new();
    };
    re.captures(html)
        .and_then(|c| c.get(1))
        .map(|m| clean_text_eproc(m.as_str()))
        .unwrap_or_default()
}

fn find_field(html: &str, label_pattern: &str) -> String {
    let container =
        format!(r"(?is)(?:{label_pattern})[:\s]+([a-zA-Z0-9À-ÿªº°][^<\r\n]+?)(?:<|\r|\n|$)");
    if let Some(re) = regex_cached(&container) {
        if let Some(valor) = re
            .captures(html)
            .and_then(|c| c.get(1))
            .map(|m| clean_text_eproc(m.as_str()))
        {
            if !valor.is_empty() {
                return valor;
            }
        }
    }
    let next_tag =
        format!(r"(?is)(?:{label_pattern})[:\s]*</[a-z0-9]+>\s*<[a-z0-9]+[^>]*>([\s\S]*?)</");
    if let Some(re) = regex_cached(&next_tag) {
        if let Some(valor) = re
            .captures(html)
            .and_then(|c| c.get(1))
            .map(|m| clean_text_eproc(m.as_str()))
        {
            return valor;
        }
    }
    String::new()
}

/// Nível de sigilo declarado do processo (nunca rótulos de documentos/anexos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSecrecy {
    pub level: u8,
    pub explicit: bool,
}

static SECRECY_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"(?i)id=["'](?:txtNivelSigilo|nivelSigilo)["'][^>]*value=["']?(\d{1,2})"#,
        r#"(?i)value=["']?(\d{1,2})["']?[^>]*id=["'](?:txtNivelSigilo|nivelSigilo)["']"#,
        r"(?i)n[ií]vel de sigilo deste processo\s*\(?\s*(\d{1,2})",
        r"(?i)n[ií]vel de sigilo\s*:?\s*(\d{1,2})\b",
    ]
    .into_iter()
    .filter_map(|padrao| Regex::new(padrao).ok())
    .collect()
});

/// Extrai o nível de sigilo do PROCESSO e se a página o declarou explicitamente.
/// Ausência de evidência devolve `{level: 0, explicit: false}`.
pub fn extract_process_secrecy(html: &str) -> ProcessSecrecy {
    if html.trim().is_empty() {
        return ProcessSecrecy {
            level: 0,
            explicit: false,
        };
    }
    for re in SECRECY_PATTERNS.iter() {
        if let Some(captura) = re.captures(html).and_then(|c| c.get(1)) {
            let level = captura.as_str().parse::<u8>().unwrap_or(0);
            if level <= 9 {
                return ProcessSecrecy {
                    level,
                    explicit: true,
                };
            }
        }
    }
    ProcessSecrecy {
        level: 0,
        explicit: false,
    }
}

/// Apenas o nível de sigilo (0 quando público ou não informado).
pub fn extract_process_secrecy_level(html: &str) -> u8 {
    extract_process_secrecy(html).level
}

/// Descrição pública do nível de sigilo (vazia quando 0).
pub fn describe_process_secrecy(level: u8) -> String {
    if level > 0 {
        format!("Segredo de Justiça (Nível {level})")
    } else {
        String::new()
    }
}

/// Extrai a Chave do Processo (segredo operacional) de uma página autenticada.
/// O valor retornado nunca deve ser persistido no estado oficial nem logado;
/// `parse_eproc_case_details` não inclui este campo.
pub fn extract_eproc_access_key(html: &str) -> Option<String> {
    if html.is_empty() {
        return None;
    }
    const PADROES: [&str; 6] = [
        r#"(?is)<input[^>]+(?:id|name)=["'][^"']*(?:ChaveProcesso|ChaveDocumento|ChaveAcesso|Chave)[^"']*["'][^>]+value=["']([a-zA-Z0-9]{6,32})["']"#,
        r#"(?is)<input[^>]+value=["']([a-zA-Z0-9]{6,32})["'][^>]+(?:id|name)=["'][^"']*(?:ChaveProcesso|ChaveDocumento|ChaveAcesso|Chave)[^"']*["']"#,
        r#"(?is)<(?:span|div)[^>]+(?:id|name|class)=["'][^"']*(?:ChaveProcesso|ChaveDocumento|ChaveAcesso)[^"']*["'][^>]*>([a-zA-Z0-9]{6,32})</"#,
        r#"(?is)data-(?:chave|key)=["']([a-zA-Z0-9]{6,32})["']"#,
        r#"(?is)(?:buscar|consultar)?ChaveProcesso\s*\(\s*["']([a-zA-Z0-9]{6,32})["']\s*\)"#,
        r#"(?i)(?:chave\s*(?:do\s+processo|de\s+acesso|de\s+consulta)?|chave)[\s:eé=]+([a-zA-Z0-9]{6,32})"#,
    ];
    for (indice, padrao) in PADROES.iter().enumerate() {
        let Ok(re) = Regex::new(padrao) else {
            continue;
        };
        if let Some(valor) = re
            .captures(html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string())
        {
            if !valor.is_empty() {
                if indice == PADROES.len() - 1
                    && ["processo", "acesso", "chave"]
                        .iter()
                        .any(|inv| valor.eq_ignore_ascii_case(inv))
                {
                    continue;
                }
                return Some(valor);
            }
        }
    }
    None
}

/// Capa/metadados do processo eproc (sem chave de acesso).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocCaseDetails {
    pub number: String,
    pub cnj: String,
    pub action_class: String,
    pub competence: String,
    pub distribution_date: String,
    pub judicial_unit: String,
    pub judge: String,
    pub status: String,
    pub case_value: String,
    pub secrecy_level: u8,
    pub secrecy_explicit: bool,
}

/// Interpreta a capa do processo. Nunca inclui a Chave do Processo: para
/// extração autenticada use `extract_eproc_access_key` e trate como segredo.
pub fn parse_eproc_case_details(html: &str) -> EprocCaseDetails {
    if html.trim().is_empty() {
        return EprocCaseDetails::default();
    }
    let number = find_cnj(html);
    let cnj = number.replace(|c: char| !c.is_ascii_digit(), "");
    let action_class = {
        let por_id = get_by_id(html, "txtClasse");
        if !por_id.is_empty() {
            por_id
        } else {
            let por_aria =
                regex_cached(r#"(?is)aria-description=["']Classe da ação:["'][^>]*>([\s\S]*?)</"#)
                    .and_then(|re| {
                        re.captures(html)
                            .and_then(|c| c.get(1))
                            .map(|m| clean_text_eproc(m.as_str()))
                    })
                    .unwrap_or_default();
            if !por_aria.is_empty() {
                por_aria
            } else {
                find_field(html, "Classe da ação|Classe")
            }
        }
    };
    let competence = {
        let por_id = get_by_id(html, "txtCompetencia");
        if !por_id.is_empty() {
            por_id
        } else {
            find_field(html, "Competência")
        }
    };
    let distribution_date = {
        let por_id = get_by_id(html, "txtAutuacao");
        if !por_id.is_empty() {
            por_id
        } else {
            find_field(
                html,
                "Data de autuação|Data da autuação|Data autuação|Data de distribuição|Distribuição:",
            )
        }
    };
    let judicial_unit = {
        let por_id = get_by_id(html, "txtOrgaoJulgador");
        if !por_id.is_empty() {
            por_id
        } else {
            find_field(html, "Órgão Julgador|Juízo|Unidade Judiciária|Vara:")
        }
    };
    let judge = {
        let por_id = get_by_id(html, "txtMagistrado");
        if !por_id.is_empty() {
            por_id
        } else {
            find_field(html, r"Juiz\(a\)|Magistrado")
        }
    };
    let status = {
        let por_id = get_by_id(html, "txtSituacao");
        if !por_id.is_empty() {
            por_id
        } else {
            let campo = find_field(html, "Situação|Fase");
            if campo.is_empty() {
                "ATIVO".to_string()
            } else {
                campo
            }
        }
    };
    let case_value = {
        let re = regex_cached(
            r"(?is)Valor\s*(?:da)?\s*Causa[:\s]*[\r\n\s]*(?:<[^>]*>)?(R\$\s*[\d.,]+|[\d.,]+)",
        );
        let valor = re
            .as_ref()
            .and_then(|re| {
                re.captures(html)
                    .and_then(|c| c.get(1))
                    .map(|m| clean_text_eproc(m.as_str()))
            })
            .unwrap_or_default();
        if valor.is_empty() {
            find_field(html, "Valor da Causa")
        } else {
            valor
        }
    };
    let secrecy = extract_process_secrecy(html);
    EprocCaseDetails {
        number,
        cnj,
        action_class,
        competence,
        distribution_date,
        judicial_unit,
        judge,
        status,
        case_value,
        secrecy_level: secrecy.level,
        secrecy_explicit: secrecy.explicit,
    }
}

/// Parte/representante extraído da tabela eproc.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocParty {
    pub role: String,
    pub name: String,
    pub pole: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab: Option<String>,
}

static DOC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\b(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2})\b").ok()
});
static LAWYER_DOC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)([A-ZÀ-ÿ\s]+)\s+([A-Z]{2}\d{1,8})\s+Tipo de Usu[aá]rio:\s*ADVOGADO").ok()
});
static OAB_GENERIC_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)OAB[/:\s]+([A-Z]{2})[\s./-]*(\d{1,8})").ok());
static PRINCIPAL_SEP_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\(\s*[\d.\-/]+\s*\)|Tipo de Usu[aá]rio").ok());
static STYLE_BLOCK_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<style[\s\S]*?</style>").ok());

fn extrair_documento(texto: &str) -> Option<String> {
    DOC_RE
        .as_ref()
        .and_then(|re| re.find(texto))
        .map(|m| m.as_str().to_string())
}

/// Extrai partes e advogados da tabela `tblPartesERepresentantes`, com
/// fallback genérico para tabelas `infraTable` equivalentes.
pub fn parse_eproc_parties(html: &str) -> Vec<EprocParty> {
    if html.trim().is_empty() {
        return Vec::new();
    }
    let mut parties: Vec<EprocParty> = Vec::new();

    let tabela_re = regex_cached(
        r#"(?is)<table[^>]+id=["']tblPartesERepresentantes["'][^>]*>([\s\S]*?)</table>"#,
    );
    if let Some(tabela) = tabela_re
        .as_ref()
        .and_then(|re| re.captures(html))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
    {
        let tr_re = regex_cached(r"(?is)<tr[^>]*>([\s\S]*?)</tr>");
        let td_re = regex_cached(r"(?is)<td[^>]*>([\s\S]*?)</td>");
        if let (Some(tr_re), Some(td_re)) = (tr_re, td_re) {
            for tr in tr_re.captures_iter(tabela) {
                let row_html = tr.get(1).map(|m| m.as_str()).unwrap_or("");
                if row_html.contains("<th") {
                    continue;
                }
                let cells: Vec<&str> = td_re
                    .captures_iter(row_html)
                    .filter_map(|c| c.get(1).map(|m| m.as_str()))
                    .collect();
                if cells.len() < 2 {
                    continue;
                }
                for (indice, default_pole) in [(0usize, "ACTIVE"), (1usize, "PASSIVE")] {
                    let sem_style = STYLE_BLOCK_RE
                        .as_ref()
                        .map(|re| re.replace_all(cells[indice], " ").into_owned())
                        .unwrap_or_else(|| cells[indice].to_string());
                    let lado = clean_text_eproc(&sem_style);
                    if lado.is_empty() {
                        continue;
                    }
                    let documento = extrair_documento(&lado);
                    let lawyers: Vec<(String, String)> = LAWYER_DOC_RE
                        .as_ref()
                        .map(|re| {
                            re.captures_iter(&lado)
                                .filter_map(|c| {
                                    let nome = c.get(1)?.as_str().trim().to_string();
                                    let oab = c
                                        .get(2)?
                                        .as_str()
                                        .chars()
                                        .filter(|ch| !ch.is_whitespace())
                                        .collect::<String>();
                                    Some((nome, oab))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let principal = PRINCIPAL_SEP_RE
                        .as_ref()
                        .and_then(|re| re.find(&lado))
                        .map(|m| &lado[..m.start()])
                        .unwrap_or(&lado)
                        .trim();
                    let principal = principal.trim_start_matches(|c: char| {
                        !(c.is_alphanumeric() || c == '_' || ('\u{00C0}'..='\u{00FF}').contains(&c))
                    });
                    parties.push(EprocParty {
                        role: if default_pole == "ACTIVE" {
                            "AUTOR".to_string()
                        } else {
                            "RÉU".to_string()
                        },
                        name: principal.trim().to_string(),
                        pole: default_pole.to_string(),
                        document_number: documento,
                        oab: None,
                    });
                    for (nome, oab) in lawyers {
                        parties.push(EprocParty {
                            role: "ADVOGADO".to_string(),
                            name: nome,
                            pole: "ATTORNEY".to_string(),
                            document_number: None,
                            oab: Some(oab),
                        });
                    }
                }
            }
        }
        if !parties.is_empty() {
            return parties;
        }
    }

    // Fallback genérico para variações de tabela eproc.
    let tabelas: Vec<String> = {
        let infra: Vec<String> = regex_cached(
            r#"(?is)<table[^>]*class=["'][^"']*infraTable[^"']*["'][^>]*>[\s\S]*?</table>"#,
        )
        .map(|re| re.find_iter(html).map(|m| m.as_str().to_string()).collect())
        .unwrap_or_default();
        if !infra.is_empty() {
            infra
        } else {
            regex_cached(r"(?is)<table[^>]*>[\s\S]*?</table>")
                .map(|re| re.find_iter(html).map(|m| m.as_str().to_string()).collect())
                .unwrap_or_default()
        }
    };
    let marcador_tabela = regex_cached(r"(?i)Partes|Polo|Autor|Réu|Exequente|Executado");
    let tr_re = regex_cached(r"(?is)<tr[^>]*>[\s\S]*?</tr>");
    let td_re = regex_cached(r"(?is)<td[^>]*>[\s\S]*?</td>");
    let (Some(marcador_tabela), Some(tr_re), Some(td_re)) = (marcador_tabela, tr_re, td_re) else {
        return parties;
    };
    for tabela in tabelas {
        if !marcador_tabela.is_match(&tabela) {
            continue;
        }
        for tr in tr_re.find_iter(&tabela).map(|m| m.as_str()) {
            if tr.contains("<th") && !tr.contains("<td") {
                continue;
            }
            let cells: Vec<String> = td_re
                .find_iter(tr)
                .map(|m| clean_text_eproc(m.as_str()))
                .collect();
            if cells.len() < 2 {
                continue;
            }
            let role_raw = cells[0].clone();
            let name_raw = cells[1].clone();
            if name_raw.is_empty()
                || name_raw.to_lowercase().contains("nenhum")
                || name_raw.to_lowercase().contains("não informado")
                || name_raw.to_lowercase().contains("nao informado")
            {
                continue;
            }
            let pole = {
                let minusculo = role_raw.to_lowercase();
                if minusculo.contains("autor")
                    || minusculo.contains("exequente")
                    || minusculo.contains("requerente")
                    || minusculo.contains("embargante")
                    || minusculo.contains("impetrante")
                    || minusculo.contains("apelante")
                {
                    "ACTIVE".to_string()
                } else if minusculo.contains("réu")
                    || minusculo.contains("reu")
                    || minusculo.contains("executado")
                    || minusculo.contains("requerido")
                    || minusculo.contains("embargado")
                    || minusculo.contains("impetrado")
                    || minusculo.contains("apelado")
                {
                    "PASSIVE".to_string()
                } else if minusculo.contains("advogado") || minusculo.contains("procurador") {
                    "ATTORNEY".to_string()
                } else {
                    "OTHER".to_string()
                }
            };
            let documento = extrair_documento(&name_raw);
            let oab_matches = OAB_GENERIC_RE
                .as_ref()
                .and_then(|re| re.captures(&name_raw))
                .or_else(|| {
                    OAB_GENERIC_RE
                        .as_ref()
                        .and_then(|re| cells.get(2).and_then(|c| re.captures(c)))
                });
            let oab = oab_matches.and_then(|c| {
                let uf = c.get(1)?.as_str().to_uppercase();
                let numero = c.get(2)?.as_str();
                Some(format!("{uf}{numero}"))
            });
            let nome_limpo = documento
                .as_deref()
                .map(|doc| name_raw.replace(doc, ""))
                .unwrap_or(name_raw);
            parties.push(EprocParty {
                role: role_raw,
                name: clean_text_eproc(&nome_limpo),
                pole,
                document_number: documento,
                oab,
            });
        }
    }
    parties
}

/// Documento anexado a um movimento ou listado na página.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocMovementDocument {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub title: String,
}

/// Movimento processual eproc normalizado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocMovement {
    pub sequence: u32,
    pub raw_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<String>,
    pub description: String,
    pub user: String,
    pub documents: Vec<EprocMovementDocument>,
}

fn parse_br_date_to_iso_eproc(date_str: &str) -> Option<String> {
    // A data pode vir com texto ao redor; procura o primeiro DD/MM/AAAA.
    let re = regex_cached(r"(\d{2})/(\d{2})/(\d{4})(?:\s+(\d{2}):(\d{2})(?::(\d{2}))?)?")?;
    let c = re.captures(date_str)?;
    let dia = c.get(1)?.as_str();
    let mes = c.get(2)?.as_str();
    let ano = c.get(3)?.as_str();
    let hora = c.get(4).map(|m| m.as_str()).unwrap_or("12");
    let minuto = c.get(5).map(|m| m.as_str()).unwrap_or("00");
    let segundo = c.get(6).map(|m| m.as_str()).unwrap_or("00");
    let hora_num: u8 = hora.parse().ok()?;
    let minuto_num: u8 = minuto.parse().ok()?;
    let segundo_num: u8 = segundo.parse().ok()?;
    if hora_num > 23 || minuto_num > 59 || segundo_num > 59 {
        return None;
    }
    let data =
        crate::dates::DateOnly::new(ano.parse().ok()?, mes.parse().ok()?, dia.parse().ok()?)?;
    Some(format!(
        "{}T{hora}:{minuto}:{segundo}.000Z",
        data.to_iso_string()
    ))
}

static TOOLTIP_SCRIPT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)if\s*\(window\.carregarTooltip[\s\S]*?\}\s*\}\s*\}").ok());
static TITLE_TAG_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r">([^<]+)<").ok());
static STYLE_OR_SCRIPT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<script[\s\S]*?</script>").ok());

/// Extrai a linha do tempo de movimentos da tabela `tblEventos` (ou de todas
/// as linhas da página quando a tabela não é identificada). Ordena por
/// sequência decrescente.
pub fn parse_eproc_movements(html: &str) -> Vec<EprocMovement> {
    if html.trim().is_empty() {
        return Vec::new();
    }
    let tabela_re =
        regex_cached(r#"(?is)<table[^>]+id=["']tblEventos["'][^>]*>([\s\S]*?)</table>"#);
    let alvo = tabela_re
        .as_ref()
        .and_then(|re| re.captures(html))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .unwrap_or(html);
    let tr_re = regex_cached(r"(?is)<tr[^>]*>[\s\S]*?</tr>");
    let td_raw_re = regex_cached(r"(?is)<td[^>]*>([\s\S]*?)</td>");
    let th_re = regex_cached(r"(?is)<th[^>]*>([\s\S]*?)</th>");
    let (Some(tr_re), Some(td_raw_re), Some(th_re)) = (tr_re, td_raw_re, th_re) else {
        return Vec::new();
    };

    let mut col_docs: Option<usize> = None;
    let mut col_user: Option<usize> = None;
    let header_re = regex_cached(r"(?is)<tr[^>]*>[\s\S]*?<th[\s\S]*?</tr>");
    if let Some(header) = header_re
        .as_ref()
        .and_then(|re| re.find(alvo))
        .map(|m| m.as_str())
    {
        let headers: Vec<String> = th_re
            .captures_iter(header)
            .filter_map(|c| c.get(1).map(|m| clean_text_eproc(m.as_str())))
            .collect();
        for (indice, header_texto) in headers.iter().enumerate() {
            if header_texto.to_lowercase().contains("documento") {
                col_docs = Some(indice);
            } else if header_texto.to_lowercase().contains("usuário")
                || header_texto.to_lowercase().contains("usuario")
            {
                col_user = Some(indice);
            }
        }
    }

    let link_re = regex_cached(
        r#"(?is)<a[^>]+href=["']([^"']*(?:documento|anexo|download|processo_documento|acessar_documento)[^"']*)["'][^>]*>([\s\S]*?)</a>"#,
    );
    let href_re = regex_cached(r#"(?is)href=["']([^"']+)["']"#);
    let seq_re = regex_cached(r"^\d+");

    let mut movements: Vec<EprocMovement> = Vec::new();
    for tr in tr_re.find_iter(alvo).map(|m| m.as_str()) {
        if tr.contains("<th") && !tr.contains("<td") {
            continue;
        }
        let raw_cells: Vec<&str> = td_raw_re
            .captures_iter(tr)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
            .collect();
        if raw_cells.len() < 3 {
            continue;
        }
        let cells: Vec<String> = raw_cells
            .iter()
            .map(|cell| clean_text_eproc(cell))
            .collect();
        let Some(seq_casamento) = seq_re.as_ref().and_then(|re| re.find(&cells[0])) else {
            continue;
        };
        let Ok(sequence) = seq_casamento.as_str().parse::<u32>() else {
            continue;
        };
        let raw_date = cells[1].clone();
        let occurred_at = parse_br_date_to_iso_eproc(&raw_date);

        let mut desc_raw = raw_cells[2].to_string();
        if let Some(re) = STYLE_OR_SCRIPT_RE.as_ref() {
            desc_raw = re.replace_all(&desc_raw, " ").into_owned();
        }
        if let Some(re) = TOOLTIP_SCRIPT_RE.as_ref() {
            desc_raw = re.replace_all(&desc_raw, " ").into_owned();
        }
        let description = clean_text_eproc(&desc_raw);
        let user = if let Some(indice) = col_user {
            cells.get(indice).cloned().unwrap_or_default()
        } else if cells.len() > 4 {
            cells.get(3).cloned().unwrap_or_default()
        } else {
            String::new()
        };

        let mut documents: Vec<EprocMovementDocument> = Vec::new();
        if let (Some(link_re), Some(href_re)) = (link_re.as_ref(), href_re.as_ref()) {
            for a in link_re.find_iter(tr).map(|m| m.as_str()) {
                let Some(href) = href_re
                    .captures(a)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().replace("&amp;", "&"))
                else {
                    continue;
                };
                let titulo = TITLE_TAG_RE
                    .as_ref()
                    .and_then(|re| re.captures(a))
                    .and_then(|c| c.get(1))
                    .map(|m| clean_text_eproc(m.as_str()))
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "Documento".to_string());
                documents.push(EprocMovementDocument {
                    url: Some(href),
                    title: titulo,
                });
            }
        }
        if documents.is_empty() {
            if let Some(indice) = col_docs {
                if let Some(codigo) = cells.get(indice) {
                    let codigo = codigo.trim();
                    if !codigo.is_empty()
                        && codigo.chars().count() <= 30
                        && !codigo.to_lowercase().contains("nenhum")
                    {
                        documents.push(EprocMovementDocument {
                            url: None,
                            title: codigo.to_string(),
                        });
                    }
                }
            }
        }
        movements.push(EprocMovement {
            sequence,
            raw_date,
            occurred_at,
            description,
            user,
            documents,
        });
    }
    movements.sort_by_key(|m| std::cmp::Reverse(m.sequence));
    movements
}

/// Disponibilidade de um documento listado publicamente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EprocDocumentAvailability {
    Available,
    Restricted,
}

impl EprocDocumentAvailability {
    /// Código estável (`available`/`restricted`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Restricted => "restricted",
        }
    }
}

/// Documento/metadado da página eproc.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocDocument {
    pub id: String,
    pub title: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_url: Option<String>,
    pub availability: EprocDocumentAvailability,
}

/// Extrai os metadados de documentos (links `acessar_documento` etc. ou
/// códigos em células como `INIC1`).
pub fn parse_eproc_documents(html: &str) -> Vec<EprocDocument> {
    if html.trim().is_empty() {
        return Vec::new();
    }
    let link_re = regex_cached(
        r#"(?is)<a[^>]+href=["']([^"']*(?:acao=acessar_documento|acao=processo_documento|acao=arvore_documento|id_documento=|num_documento=|download)[^"']*)["'][^>]*>([\s\S]*?)</a>"#,
    );
    let href_re = regex_cached(r#"(?is)href=["']([^"']+)["']"#);
    let id_re = regex_cached(r"(?i)[?&](?:id_documento|num_documento|doc|id)=([a-zA-Z0-9_-]+)");
    let pdf_re = regex_cached(r"(?i)\.pdf\b|tipo=pdf");
    let restricted_re = regex_cached(r"(?i)sigilo|restrito|bloqueado");
    let tree_re = regex_cached(r"(?i)arvore_documento_listar");
    let doc_param_re = regex_cached(r"(?i)[?&]doc=");

    let mut documents: Vec<EprocDocument> = Vec::new();
    let mut vistos: BTreeSet<String> = BTreeSet::new();
    if let (Some(link_re), Some(href_re)) = (link_re.as_ref(), href_re.as_ref()) {
        for a_tag in link_re.find_iter(html).map(|m| m.as_str()) {
            let Some(href) = href_re
                .captures(a_tag)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().replace("&amp;", "&"))
            else {
                continue;
            };
            if tree_re
                .as_ref()
                .map(|re| re.is_match(&href))
                .unwrap_or(false)
                && !doc_param_re
                    .as_ref()
                    .map(|re| re.is_match(&href))
                    .unwrap_or(false)
            {
                continue;
            }
            let titulo = clean_text_eproc(a_tag);
            let title = if titulo.is_empty() {
                "Documento".to_string()
            } else {
                titulo
            };
            let doc_id = id_re
                .as_ref()
                .and_then(|re| re.captures(&href))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            if let Some(id) = &doc_id {
                if !vistos.insert(id.clone()) {
                    continue;
                }
            }
            let is_pdf = pdf_re
                .as_ref()
                .map(|re| re.is_match(&href))
                .unwrap_or(false)
                || pdf_re
                    .as_ref()
                    .map(|re| re.is_match(&title))
                    .unwrap_or(false);
            let restrito = restricted_re
                .as_ref()
                .map(|re| re.is_match(a_tag))
                .unwrap_or(false);
            documents.push(EprocDocument {
                id: doc_id.unwrap_or_else(|| format!("doc_{}", documents.len() + 1)),
                title,
                kind: if is_pdf {
                    "PDF".to_string()
                } else {
                    "ANEXO".to_string()
                },
                access_url: Some(href),
                availability: if restrito {
                    EprocDocumentAvailability::Restricted
                } else {
                    EprocDocumentAvailability::Available
                },
            });
        }
    }

    if documents.is_empty() {
        if let Some(badges_re) = regex_cached(r"(?is)<td>\s*([A-Z]{3,8}\d{1,4})\s*</td>") {
            let code_re = regex_cached(r">\s*([A-Z0-9_-]{3,20})\s*<");
            for badge in badges_re.find_iter(html).map(|m| m.as_str()) {
                let Some(codigo) = code_re
                    .as_ref()
                    .and_then(|re| re.captures(badge))
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_string())
                else {
                    continue;
                };
                if ["CPF", "CNPJ", "OAB", "SIM", "NAO", "NÃO"]
                    .iter()
                    .any(|inv| codigo.eq_ignore_ascii_case(inv))
                {
                    continue;
                }
                if vistos.insert(codigo.clone()) {
                    documents.push(EprocDocument {
                        id: codigo.clone(),
                        title: codigo,
                        kind: "ANEXO".to_string(),
                        access_url: None,
                        availability: EprocDocumentAvailability::Available,
                    });
                }
            }
        }
    }
    documents
}

// ---------------------------------------------------------------------
// Interpretação da resposta e cliente abstrato
// ---------------------------------------------------------------------

/// Redação estrutural de segredos eproc em JSON (remove campos equivalentes a
/// `accessKey`/`chaveAcesso` em qualquer profundidade, até 40 níveis).
pub fn redact_eproc_secrets(value: &Value) -> Value {
    fn limpar(valor: &Value, profundidade: usize) -> Value {
        if profundidade > 40 {
            return valor.clone();
        }
        match valor {
            Value::Array(itens) => Value::Array(
                itens
                    .iter()
                    .map(|item| limpar(item, profundidade + 1))
                    .collect(),
            ),
            Value::Object(mapa) => {
                let mut limpo = serde_json::Map::new();
                for (chave, valor) in mapa {
                    if chave.eq_ignore_ascii_case("accessKey")
                        || chave.eq_ignore_ascii_case("chaveAcesso")
                        || chave.eq_ignore_ascii_case("chaveAcessoProcesso")
                        || chave.eq_ignore_ascii_case("processAccessKey")
                    {
                        continue;
                    }
                    limpo.insert(chave.clone(), limpar(valor, profundidade + 1));
                }
                Value::Object(limpo)
            }
            outro => outro.clone(),
        }
    }
    limpar(value, 0)
}

/// Resposta de consulta pública confirmada (sem chave de acesso).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocKeySearchResponse {
    pub cnj: String,
    pub metadata: EprocCaseDetails,
    pub parties: Vec<EprocParty>,
    pub movements: Vec<EprocMovement>,
    pub documents: Vec<EprocDocument>,
    pub structure: EprocSearchStructure,
}

/// Contadores de reconhecimento semântico da resposta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocSearchStructure {
    pub cover_recognized: bool,
    pub events_recognized: bool,
    pub party_count: usize,
    pub movement_count: usize,
    pub document_count: usize,
}

/// Interpreta a resposta bruta do portal. HTTP 200 não é sucesso por si: só
/// confirma quando a estrutura é reconhecida, o CNJ retornado é idêntico ao
/// solicitado e não há marcador de bloqueio/restrição.
pub fn interpret_eproc_key_search_response(
    html: &str,
    requested_cnj: &str,
    status: u16,
) -> Result<EprocKeySearchResponse, EprocSearchFailure> {
    let solicitado = clean_cnj(requested_cnj);
    if html.trim().is_empty() {
        return Err(match status {
            429 => EprocSearchFailure::new(
                EprocSearchFailureReason::RateLimited,
                "O portal indicou limite de consultas (HTTP 429).",
            ),
            401 | 403 | 407 => EprocSearchFailure::new(
                EprocSearchFailureReason::AuthRequired,
                format!("O portal exigiu autenticação (HTTP {status})."),
            ),
            500.. => EprocSearchFailure::new(
                EprocSearchFailureReason::PortalUnavailable,
                format!("O portal respondeu com erro HTTP {status}."),
            ),
            _ => EprocSearchFailure::new(
                EprocSearchFailureReason::ParseError,
                "Resposta vazia ou ilegível da consulta pública.",
            ),
        });
    }
    if let Some((reason, error)) = classify_eproc_key_search_failure(html) {
        return Err(EprocSearchFailure::new(reason, error));
    }
    match status {
        429 => {
            return Err(EprocSearchFailure::new(
                EprocSearchFailureReason::RateLimited,
                "O portal indicou limite de consultas (HTTP 429).",
            ))
        }
        401 | 403 | 407 => {
            return Err(EprocSearchFailure::new(
                EprocSearchFailureReason::AuthRequired,
                format!("O portal exigiu autenticação (HTTP {status})."),
            ))
        }
        404 => {
            return Err(EprocSearchFailure::new(
                EprocSearchFailureReason::PortalUnavailable,
                "Endpoint de consulta pública indisponível (HTTP 404).",
            ))
        }
        500.. => {
            return Err(EprocSearchFailure::new(
                EprocSearchFailureReason::PortalUnavailable,
                format!("O portal respondeu com erro HTTP {status}."),
            ))
        }
        _ => {}
    }

    let metadata = parse_eproc_case_details(html);
    let parties = parse_eproc_parties(html);
    let movements = parse_eproc_movements(html);
    let documents = parse_eproc_documents(html);
    let returned_cnj = clean_cnj(&metadata.cnj);
    let structure_recognized = !parties.is_empty()
        || !movements.is_empty()
        || STRUCTURE_RE
            .as_ref()
            .map(|re| re.is_match(html))
            .unwrap_or(false);

    let restrito = RESTRICTION_RE
        .as_ref()
        .map(|re| re.is_match(html))
        .unwrap_or(false)
        || metadata.secrecy_level > 0;
    if restrito {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::DocumentRestricted,
            "Processo ou documentos restritos na consulta pública.",
        ));
    }

    if !structure_recognized {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::ParseError,
            "Estrutura da consulta pública não reconhecida.",
        ));
    }
    if returned_cnj.is_empty() {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::ParseError,
            "A resposta não identifica o número do processo (CNJ).",
        ));
    }
    if returned_cnj != solicitado {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::ParseError,
            format!(
                "CNJ divergente: a resposta pertence a {}, não ao processo solicitado.",
                format_cnj(&returned_cnj)
            ),
        ));
    }

    let structure = EprocSearchStructure {
        cover_recognized: structure_recognized,
        events_recognized: !movements.is_empty(),
        party_count: parties.len(),
        movement_count: movements.len(),
        document_count: documents.len(),
    };
    Ok(EprocKeySearchResponse {
        cnj: returned_cnj,
        metadata,
        parties,
        movements,
        documents,
        structure,
    })
}

/// Validação semântica da resposta de sucesso (contadores/proveniência).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocSearchProvenance {
    pub portal_id: String,
    pub court: String,
    pub level: u8,
    pub base_url: String,
    pub public_search_path: String,
    pub transport: String,
    pub assisted: bool,
    pub final_url: String,
    pub redirects: u32,
    pub validation: EprocSearchValidation,
}

/// Validação registrada na proveniência (sem segredo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocSearchValidation {
    pub cnj_matched: bool,
    pub cover_recognized: bool,
    pub events_recognized: bool,
    pub party_count: usize,
    pub movement_count: usize,
    pub document_count: usize,
}

/// Resultado de sucesso da consulta pública por chave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocPublicSearchResult {
    pub portal_id: String,
    pub cnj: String,
    pub source: String,
    pub collected_at: String,
    pub metadata: EprocCaseDetails,
    pub parties: Vec<EprocParty>,
    pub movements: Vec<EprocMovement>,
    pub documents: Vec<EprocDocument>,
    pub provenance: EprocSearchProvenance,
}

/// Fonte declarada no resultado de consulta pública.
pub const EPROC_PUBLIC_SEARCH_SOURCE: &str = "EPROC_PUBLIC_KEY";

fn redigir_texto_eproc(campo: &mut String, segredos: &[&str]) {
    if !segredos.is_empty() {
        *campo = redact_secrets(campo, segredos);
    }
}

fn redigir_opcao_eproc(campo: &mut Option<String>, segredos: &[&str]) {
    if let Some(valor) = campo {
        redigir_texto_eproc(valor, segredos);
    }
}

/// Redige por valor exato a chave de acesso (e formas codificadas) em todos os
/// campos textuais do resultado público do eproc, mesmo que o portal ecoe o
/// segredo em capa, partes, movimentos, documentos ou proveniência.
fn redigir_resultado_eproc(resultado: &mut EprocPublicSearchResult, segredos: &[&str]) {
    if segredos.is_empty() {
        return;
    }
    redigir_texto_eproc(&mut resultado.portal_id, segredos);
    redigir_texto_eproc(&mut resultado.cnj, segredos);
    redigir_texto_eproc(&mut resultado.source, segredos);
    redigir_texto_eproc(&mut resultado.collected_at, segredos);
    let meta = &mut resultado.metadata;
    redigir_texto_eproc(&mut meta.number, segredos);
    redigir_texto_eproc(&mut meta.cnj, segredos);
    redigir_texto_eproc(&mut meta.action_class, segredos);
    redigir_texto_eproc(&mut meta.competence, segredos);
    redigir_texto_eproc(&mut meta.distribution_date, segredos);
    redigir_texto_eproc(&mut meta.judicial_unit, segredos);
    redigir_texto_eproc(&mut meta.judge, segredos);
    redigir_texto_eproc(&mut meta.status, segredos);
    redigir_texto_eproc(&mut meta.case_value, segredos);
    for parte in &mut resultado.parties {
        redigir_texto_eproc(&mut parte.role, segredos);
        redigir_texto_eproc(&mut parte.name, segredos);
        redigir_texto_eproc(&mut parte.pole, segredos);
        redigir_opcao_eproc(&mut parte.document_number, segredos);
        redigir_opcao_eproc(&mut parte.oab, segredos);
    }
    for movimento in &mut resultado.movements {
        redigir_texto_eproc(&mut movimento.raw_date, segredos);
        redigir_opcao_eproc(&mut movimento.occurred_at, segredos);
        redigir_texto_eproc(&mut movimento.description, segredos);
        redigir_texto_eproc(&mut movimento.user, segredos);
        for documento in &mut movimento.documents {
            redigir_opcao_eproc(&mut documento.url, segredos);
            redigir_texto_eproc(&mut documento.title, segredos);
        }
    }
    for documento in &mut resultado.documents {
        redigir_texto_eproc(&mut documento.id, segredos);
        redigir_texto_eproc(&mut documento.title, segredos);
        redigir_texto_eproc(&mut documento.kind, segredos);
        redigir_opcao_eproc(&mut documento.access_url, segredos);
    }
    let prov = &mut resultado.provenance;
    redigir_texto_eproc(&mut prov.portal_id, segredos);
    redigir_texto_eproc(&mut prov.court, segredos);
    redigir_texto_eproc(&mut prov.base_url, segredos);
    redigir_texto_eproc(&mut prov.public_search_path, segredos);
    redigir_texto_eproc(&mut prov.transport, segredos);
    redigir_texto_eproc(&mut prov.final_url, segredos);
}

fn falha_status_formulario_eproc(
    status: u16,
    retry_after: Option<&str>,
    portal_id: &str,
    cnj: &str,
    segredos: &[&str],
) -> Option<Box<EprocSearchFailure>> {
    if (200..300).contains(&status) {
        return None;
    }
    let (reason, mensagem) = match status {
        401 | 403 | 407 => (
            EprocSearchFailureReason::AuthRequired,
            format!("O portal exigiu autenticação (HTTP {status})."),
        ),
        429 => (
            EprocSearchFailureReason::RateLimited,
            "O portal indicou limite de consultas (HTTP 429).".to_string(),
        ),
        404 => (
            EprocSearchFailureReason::PortalUnavailable,
            "Endpoint de consulta pública indisponível (HTTP 404).".to_string(),
        ),
        500..=599 => (
            EprocSearchFailureReason::PortalUnavailable,
            format!("O portal respondeu com erro HTTP {status}."),
        ),
        _ => (
            EprocSearchFailureReason::ParseError,
            format!("A página do formulário respondeu HTTP {status}."),
        ),
    };
    let retry = retry_after
        .and_then(|valor| parse_retry_after_seconds(valor, current_unix_ms(), 3_600_000));
    Some(
        EprocSearchFailure::new(reason, mensagem)
            .with_context(Some(portal_id), Some(cnj))
            .with_error_code(format!("HTTP_{status}"))
            .with_retry_after(retry)
            .with_redaction(segredos)
            .boxed(),
    )
}

fn transport_failure_reason(code: TransportErrorCode) -> EprocSearchFailureReason {
    match code {
        TransportErrorCode::Timeout
        | TransportErrorCode::NetworkError
        | TransportErrorCode::ResponseTooLarge
        | TransportErrorCode::TlsError
        | TransportErrorCode::TransportError => EprocSearchFailureReason::PortalUnavailable,
        TransportErrorCode::InvalidUrl
        | TransportErrorCode::InsecureTransport
        | TransportErrorCode::HostNotAllowed
        | TransportErrorCode::RedirectBlocked
        | TransportErrorCode::RedirectInvalid
        | TransportErrorCode::TooManyRedirects => EprocSearchFailureReason::Unsupported,
    }
}

fn fail_sanitized(
    reason: EprocSearchFailureReason,
    mensagem: impl Into<String>,
    portal_id: Option<&str>,
    cnj: Option<&str>,
    segredos: &[&str],
) -> EprocSearchFailure {
    EprocSearchFailure::new(reason, mensagem)
        .with_context(portal_id, cnj)
        .with_redaction(segredos)
}

fn armazenar_cookies_da_resposta(
    jar: &mut CookieJar,
    request_url: &str,
    response: &crate::http::HttpResponse,
) {
    let host = parse_url(request_url)
        .map(|url| url.host)
        .unwrap_or_default();
    let cookies = response.set_cookie_headers();
    if !cookies.is_empty() {
        jar.store_from_set_cookie(&host, &cookies);
    }
}

/// Executa a consulta pública por chave em dois passos sobre o [`HttpClient`]
/// injetado: `GET` da página do formulário, detecção de CAPTCHA (encerra sem
/// POST) e `POST` do formulário com `Referer` e cookies da sessão de consulta
/// propagados em memória (`CookieJar`). Formulário irreconhecível falha com
/// `PARSE_ERROR` sem POST; página HTTP 200 com apenas CNJ não é sucesso.
///
/// O `HttpClient` injetado aplica HTTPS/allowlist do portal, limites de
/// timeout/tamanho de resposta, redirecionamentos controlados e nunca registra
/// segredos; a chave de acesso entra apenas em memória e o resultado e qualquer
/// falha passam por redação por valor exato. O cliente concreto padrão é
/// [`ConcreteHttpClient`]; nenhum teste acessa portal real.
pub fn search_eproc_public_key(
    client: &dyn HttpClient,
    portal_id: &str,
    cnj: &str,
    access_key: &str,
    collected_at: &str,
) -> Result<EprocPublicSearchResult, Box<EprocSearchFailure>> {
    let digitos = clean_cnj(cnj);
    if digitos.len() != 20 || !is_valid_cnj(&digitos) {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::Unsupported,
            "Número de processo (CNJ) inválido para consulta pública.",
        )
        .with_error_code("INVALID_CNJ")
        .boxed());
    }
    let Some(portal) = get_eproc_portal(portal_id) else {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::Unsupported,
            "Portal eproc desconhecido ou não registrado para consulta pública.",
        )
        .with_context(None, Some(&digitos))
        .with_error_code("UNKNOWN_PORTAL")
        .boxed());
    };
    let target = EprocSearchTarget::from(portal);
    search_eproc_public_key_for_target(client, &target, &digitos, access_key, collected_at)
}

/// Consulta pública por chave usando o cliente concreto padrão
/// ([`ConcreteHttpClient`] com TLS verificado e allowlist exclusiva do portal).
pub fn search_eproc_public_key_direct(
    portal_id: &str,
    cnj: &str,
    access_key: &str,
    collected_at: &str,
) -> Result<EprocPublicSearchResult, Box<EprocSearchFailure>> {
    let allowlist = get_eproc_portal(portal_id)
        .map(EprocPortal::allowlist)
        .unwrap_or_default();
    let client = ConcreteHttpClient::new(ConcreteHttpConfig::default().with_allowlist(allowlist));
    search_eproc_public_key(&client, portal_id, cnj, access_key, collected_at)
}

/// Fluxo completo de dois passos contra um alvo explícito (portal oficial ou
/// endpoint sintético local em testes com `allow_insecure_loopback_http`).
pub fn search_eproc_public_key_for_target(
    client: &dyn HttpClient,
    portal: &EprocSearchTarget,
    cnj: &str,
    access_key: &str,
    collected_at: &str,
) -> Result<EprocPublicSearchResult, Box<EprocSearchFailure>> {
    let digitos = clean_cnj(cnj);
    if digitos.len() != 20 || !is_valid_cnj(&digitos) {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::Unsupported,
            "Número de processo (CNJ) inválido para consulta pública.",
        )
        .with_error_code("INVALID_CNJ")
        .boxed());
    }
    if portal.id.trim().is_empty() {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::Unsupported,
            "Portal eproc desconhecido ou não registrado para consulta pública.",
        )
        .with_context(None, Some(&digitos))
        .with_error_code("UNKNOWN_PORTAL")
        .boxed());
    }
    if portal.public_search_path.trim().is_empty() {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::Unsupported,
            "Portal eproc sem caminho de consulta pública declarado.",
        )
        .with_context(Some(portal.id.as_str()), Some(&digitos))
        .with_error_code("NO_PUBLIC_SEARCH_PATH")
        .boxed());
    }
    let secret = access_key.trim();
    if secret.is_empty() {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::AuthRequired,
            "Chave de acesso não informada para a consulta pública.",
        )
        .with_context(Some(portal.id.as_str()), Some(&digitos))
        .with_error_code("MISSING_ACCESS_KEY")
        .boxed());
    }
    let segredos = [secret];
    let form_request = match build_eproc_public_key_form_request_for(portal) {
        Ok(req) => req.with_secret(secret),
        Err(_) => {
            return Err(fail_sanitized(
                EprocSearchFailureReason::Unsupported,
                "Não foi possível montar a consulta pública por chave para este portal.",
                Some(portal.id.as_str()),
                Some(&digitos),
                &segredos,
            )
            .with_error_code("INVALID_FORM_REQUEST")
            .boxed())
        }
    };

    let mut cookie_jar = CookieJar::new();
    let form_response = match client.execute(&form_request) {
        Ok(resp) => resp,
        Err(erro) => {
            let reason = transport_failure_reason(erro.codigo);
            return Err(
                EprocSearchFailure::new(reason, erro.mensagem.replace(secret, "***"))
                    .with_context(Some(portal.id.as_str()), Some(&digitos))
                    .with_error_code(erro.codigo.as_str())
                    .with_redaction(&segredos)
                    .boxed(),
            );
        }
    };
    armazenar_cookies_da_resposta(&mut cookie_jar, &form_request.url, &form_response);

    if let Some(falha) = falha_status_formulario_eproc(
        form_response.status,
        form_response.header("retry-after"),
        portal.id.as_str(),
        &digitos,
        &segredos,
    ) {
        return Err(falha);
    }

    if let Some(captcha) = detect_eproc_captcha(&form_response.body) {
        return Err(EprocSearchFailure::new(
            EprocSearchFailureReason::CaptchaRequired,
            "O portal exige verificação por CAPTCHA; a consulta automática não prossegue sem intervenção humana.",
        )
        .with_context(Some(portal.id.as_str()), Some(&digitos))
        .with_error_code("CAPTCHA_REQUIRED")
        .with_captcha(captcha)
        .boxed());
    }

    let form = parse_eproc_public_key_form(&form_response.body, &portal.base_url);
    let Some(form) = form else {
        if let Some((reason, error)) = classify_eproc_key_search_failure(&form_response.body) {
            let codigo = match reason {
                EprocSearchFailureReason::CaptchaRequired => "CAPTCHA_REQUIRED",
                EprocSearchFailureReason::HumanRequired => "HUMAN_REQUIRED",
                EprocSearchFailureReason::AuthRequired => "AUTH_REQUIRED",
                EprocSearchFailureReason::RateLimited => "RATE_LIMITED",
                EprocSearchFailureReason::KeyExpired => "KEY_EXPIRED",
                EprocSearchFailureReason::KeyInvalid => "KEY_INVALID",
                EprocSearchFailureReason::NotFound => "NOT_FOUND",
                EprocSearchFailureReason::PortalUnavailable => "PORTAL_UNAVAILABLE",
                EprocSearchFailureReason::ParseError => "PARSE_ERROR",
                EprocSearchFailureReason::Unsupported => "UNSUPPORTED",
                EprocSearchFailureReason::DocumentRestricted => "DOCUMENT_RESTRICTED",
            };
            return Err(fail_sanitized(
                reason,
                error,
                Some(portal.id.as_str()),
                Some(&digitos),
                &segredos,
            )
            .with_error_code(codigo)
            .boxed());
        }
        return Err(fail_sanitized(
            EprocSearchFailureReason::ParseError,
            "Formulário de consulta pública não reconhecido na resposta do portal.",
            Some(portal.id.as_str()),
            Some(&digitos),
            &segredos,
        )
        .with_error_code("FORM_NOT_RECOGNIZED")
        .boxed());
    };
    let mut search_request =
        match build_eproc_public_key_search_request_for(portal, &digitos, secret, Some(&form)) {
            Ok(req) => req.with_header("Referer", form_request.url.clone()),
            Err(_) => {
                return Err(fail_sanitized(
                    EprocSearchFailureReason::Unsupported,
                    "Não foi possível montar a requisição de consulta pública para este portal.",
                    Some(portal.id.as_str()),
                    Some(&digitos),
                    &segredos,
                )
                .with_error_code("INVALID_SEARCH_REQUEST")
                .boxed())
            }
        };
    let host_post = parse_url(&search_request.url)
        .map(|url| url.host)
        .unwrap_or_default();
    if let Some(cookie) = cookie_jar.cookie_header(&host_post) {
        search_request = search_request.with_header("Cookie", cookie);
    }
    let source_response = match client.execute(&search_request) {
        Ok(resp) => resp,
        Err(erro) => {
            let reason = transport_failure_reason(erro.codigo);
            return Err(
                EprocSearchFailure::new(reason, erro.mensagem.replace(secret, "***"))
                    .with_context(Some(portal.id.as_str()), Some(&digitos))
                    .with_error_code(erro.codigo.as_str())
                    .with_redaction(&segredos)
                    .boxed(),
            );
        }
    };

    let interpretacao = match interpret_eproc_key_search_response(
        &source_response.body,
        &digitos,
        source_response.status,
    ) {
        Ok(resp) => resp,
        Err(mut falha) => {
            falha.portal_id = Some(portal.id.clone());
            falha.cnj = Some(digitos.clone());
            falha.retry_after_seconds = source_response
                .header("retry-after")
                .and_then(|valor| parse_retry_after_seconds(valor, current_unix_ms(), 3_600_000));
            return Err(falha.with_redaction(&segredos).boxed());
        }
    };

    let final_url = redact_secrets(
        source_response
            .final_url
            .as_deref()
            .unwrap_or(&form_request.url),
        &segredos,
    );
    let provenance = EprocSearchProvenance {
        portal_id: portal.id.clone(),
        court: portal.court.clone(),
        level: portal.level,
        base_url: portal.base_url.clone(),
        public_search_path: portal.public_search_path.clone(),
        transport: client.transport_id().to_string(),
        assisted: false,
        final_url,
        redirects: source_response.hops,
        validation: EprocSearchValidation {
            cnj_matched: true,
            cover_recognized: interpretacao.structure.cover_recognized,
            events_recognized: interpretacao.structure.events_recognized,
            party_count: interpretacao.structure.party_count,
            movement_count: interpretacao.structure.movement_count,
            document_count: interpretacao.structure.document_count,
        },
    };
    let mut resultado = EprocPublicSearchResult {
        portal_id: portal.id.clone(),
        cnj: interpretacao.cnj,
        source: EPROC_PUBLIC_SEARCH_SOURCE.to_string(),
        collected_at: collected_at.to_string(),
        metadata: interpretacao.metadata,
        parties: interpretacao.parties,
        movements: interpretacao.movements,
        documents: interpretacao.documents,
        provenance,
    };
    redigir_resultado_eproc(&mut resultado, &segredos);
    Ok(resultado)
}

/// Verifica se a requisição usa método `GET`/`POST` e destino HTTPS na
/// allowlist do portal informado. A allowlist vem do portal, nunca do próprio
/// host da URL.
pub fn is_read_only_eproc_request(request: &HttpRequest, portal: &EprocPortal) -> bool {
    matches!(request.method, HttpMethod::Get | HttpMethod::Post)
        && validate_https_url_against_allowlist(&request.url, &portal.allowlist()).is_ok()
}

// ---------------------------------------------------------------------
// Diagnóstico autenticado/TOTP somente leitura do eproc TJRS
// ---------------------------------------------------------------------

/// Ações e caminhos mutantes bloqueados por construção no diagnóstico eproc.
const EPROC_MUTATING_TOKENS: &[&str] = &[
    "ciencia",
    "intimacao",
    "intimar",
    "citacao",
    "citar",
    "peticao",
    "peticionar",
    "peticionamento",
    "petic",
    "protocolo",
    "protocolar",
    "movimentacao",
    "movimentar",
    "lancar_movimento",
    "assinar",
    "assinatura",
    "juntar",
    "juntada",
    "anexar",
    "upload",
    "incluir",
    "gravar",
    "enviar",
    "transmitir",
    "manifestacao",
    "manifestar",
    "prazo",
    "abrir_prazo",
    "cumprir",
    "desistir",
    "renunciar",
    "recurso",
    "recorrer",
    "interpor",
    "impugnar",
    "contestar",
    "contrarrazoes",
    "responder",
    "resposta",
    "habilitar",
    "desabilitar",
    "substabelecer",
    "solicitar",
    "registrar_leitura",
    "leitura",
    "excluir",
    "deletar",
    "remover",
    "apagar",
    "alterar",
    "editar",
    "salvar",
    "cancelar",
    "confirmar",
    "arquivar",
];

/// Marcadores explícitos permitidos (default-deny) para o `POST` de código TOTP.
const EPROC_ALLOWED_TOTP_AUTH_MARKERS: &[&str] = &[
    "autenticacao",
    "totp",
    "2fa",
    "otp",
    "mfa",
    "login",
    "sso",
    "authenticate",
    "login-actions",
    "openid-connect",
    "openid-connect/auth",
    "validar_codigo",
    "verificacao_2fa",
    "verificar_codigo",
    "segundo_fator",
];

/// Marcadores explícitos permitidos (default-deny) para submissão `POST` de
/// seleção de certificado digital / mTLS em fluxo SSO Keycloak/eproc.
const EPROC_ALLOWED_CERT_AUTH_MARKERS: &[&str] = &[
    "autenticacao",
    "login",
    "sso",
    "authenticate",
    "login-actions",
    "openid-connect",
    "openid-connect/auth",
    "certificado",
    "certificate",
    "x509",
    "mtls",
    "login_cert",
    "entrar_cert",
    "kc-pje-certificado",
    "broker",
];

const EPROC_MAX_DIAG_REDIRECTS_PER_STEP: u32 = 12;
const EPROC_MAX_DIAG_REDIRECTS_TOTAL: u32 = 24;

/// Erro tipado emitido sempre que um caminho ou ação mutante tenta atravessar o
/// executor somente leitura do eproc.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("Operação mutante bloqueada no eproc (somente leitura): {reason}")]
pub struct ReadOnlyViolation {
    pub reason: String,
    pub blocked_target: String,
}

impl ReadOnlyViolation {
    fn new(reason: impl Into<String>, target: &str, secrets: &[&str]) -> Self {
        let redacted_target = redact_secrets(&redact_url_for_debug(target), secrets);
        Self {
            reason: sanitize_error_message(&reason.into(), secrets),
            blocked_target: collapse_whitespace(&redacted_target, 160),
        }
    }
}

fn decode_percent_once_latin1(valor: &str) -> String {
    let bytes = valor.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'+' {
            out.push(b' ');
            i += 1;
        } else if b == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
            } else {
                out.push(b);
                i += 1;
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
    let mut decoded = String::with_capacity(out.len());
    for chunk in out.utf8_chunks() {
        decoded.push_str(chunk.valid());
        // Fallback ISO-8859-1/Latin-1 apenas para bytes inválidos isolados,
        // preservando trechos UTF-8 válidos (ex.: `?x=%FF&acao=ci%C3%AAncia`).
        for &byte in chunk.invalid() {
            decoded.push(char::from(byte));
        }
    }
    decoded
}

pub(crate) fn decode_percent_repeated(valor: &str) -> String {
    let mut current = valor.to_string();
    for _ in 0..3 {
        let next = decode_percent_once_latin1(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn is_combining_mark(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036f}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe20}'..='\u{fe2f}'
    )
}

fn normalize_plain_text(valor: &str) -> String {
    valor
        .chars()
        .filter(|c| !is_combining_mark(*c))
        .map(crate::text::strip_accents_char)
        .collect::<String>()
        .to_ascii_lowercase()
}

pub(crate) fn normalize_action_text(valor: &str) -> String {
    normalize_plain_text(&decode_percent_repeated(valor))
}

fn find_mutating_token(valor: &str) -> Option<&'static str> {
    let raw_norm = normalize_plain_text(valor);
    let decoded_norm = normalize_action_text(valor);
    let collapsed: String = decoded_norm
        .chars()
        .map(|c| {
            if c.is_whitespace() || matches!(c, '-' | '/' | '.' | '+') {
                '_'
            } else {
                c
            }
        })
        .collect();
    for candidate in [raw_norm.as_str(), decoded_norm.as_str(), collapsed.as_str()] {
        if let Some(token) = EPROC_MUTATING_TOKENS
            .iter()
            .copied()
            .find(|token| candidate.contains(token))
        {
            return Some(token);
        }
    }
    None
}

/// Bloqueia URLs/caminhos mutantes (ciência, intimação, citação, peticionamento,
/// movimentação, inclusão, manifestação, assinatura, exclusão etc.) antes de
/// qualquer requisição, incluindo formas percent-encoded (UTF-8 e Latin-1).
pub fn ensure_eproc_read_only_url(url_or_path: &str) -> Result<(), ReadOnlyViolation> {
    ensure_eproc_read_only_form(url_or_path, &[])
}

/// Bloqueia caminhos ou quaisquer nomes/valores de campos de formulário
/// mutantes antes de qualquer requisição `GET`/`POST` no eproc TJRS.
pub fn ensure_eproc_read_only_form(
    url_or_path: &str,
    form_fields: &[(String, String)],
) -> Result<(), ReadOnlyViolation> {
    ensure_eproc_read_only_form_with_secrets(url_or_path, form_fields, None, &[])
}

fn ensure_eproc_read_only_form_with_secrets(
    url_or_path: &str,
    form_fields: &[(String, String)],
    exempt_numeric_totp_field: Option<&str>,
    secrets: &[&str],
) -> Result<(), ReadOnlyViolation> {
    if let Some(token) = find_mutating_token(url_or_path) {
        return Err(ReadOnlyViolation::new(
            format!("Destino contém ação mutante bloqueada ({token})."),
            url_or_path,
            secrets,
        ));
    }
    for (nome, valor) in form_fields {
        if let Some(token) = find_mutating_token(nome) {
            return Err(ReadOnlyViolation::new(
                format!("Campo de formulário sugere ação mutante bloqueada ({token})."),
                nome,
                secrets,
            ));
        }
        let skip_numeric_totp = exempt_numeric_totp_field
            .is_some_and(|totp_name| nome == totp_name)
            && is_valid_totp_code(valor);
        if !skip_numeric_totp {
            if let Some(token) = find_mutating_token(valor) {
                return Err(ReadOnlyViolation::new(
                    format!("Valor de campo de formulário mutante bloqueado ({token})."),
                    nome,
                    secrets,
                ));
            }
        }
    }
    Ok(())
}

/// Verifica correspondência de marcador com fronteira de token/segmento
/// (evita falsos positivos por substring como `"sso"` em `"processo"` ou `"acesso"`).
fn contains_marker_with_token_boundary(haystack: &str, marker: &str) -> bool {
    if marker.is_empty() {
        return false;
    }
    haystack.match_indices(marker).any(|(idx, _)| {
        let before_ok = haystack[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = haystack[idx + marker.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        before_ok && after_ok
    })
}

fn has_allowed_totp_auth_marker(valor: &str) -> bool {
    let norm = normalize_action_text(valor);
    EPROC_ALLOWED_TOTP_AUTH_MARKERS
        .iter()
        .any(|marker| contains_marker_with_token_boundary(&norm, marker))
}

fn has_allowed_cert_auth_marker(valor: &str) -> bool {
    let norm = normalize_action_text(valor);
    EPROC_ALLOWED_CERT_AUTH_MARKERS
        .iter()
        .any(|marker| contains_marker_with_token_boundary(&norm, marker))
}

fn ensure_eproc_cert_post_allowed(
    action_url: &str,
    form_fields: &[(String, String)],
    secrets: &[&str],
) -> Result<(), ReadOnlyViolation> {
    ensure_eproc_read_only_form_with_secrets(action_url, form_fields, None, secrets)?;
    let mut action_values = Vec::new();
    let mut path_value = action_url.to_string();
    if let Some(parsed) = parse_url(action_url) {
        path_value = parsed.path;
        if let Some(query) = parsed.query {
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    let k_norm = normalize_action_text(k);
                    if k_norm == "acao" || k_norm == "action" {
                        action_values.push(v.to_string());
                    }
                }
            }
        }
    }
    for (nome, valor) in form_fields {
        let nome_norm = normalize_action_text(nome);
        if matches!(nome_norm.as_str(), "acao" | "hdnacao" | "action") && !valor.trim().is_empty() {
            action_values.push(valor.clone());
        }
    }
    let allowed = if !action_values.is_empty() {
        action_values
            .iter()
            .all(|val| has_allowed_cert_auth_marker(val))
    } else {
        has_allowed_cert_auth_marker(&path_value)
    };
    if !allowed {
        return Err(ReadOnlyViolation::new(
            "Destino de POST de certificado fora da allowlist de autenticação somente leitura.",
            action_url,
            secrets,
        ));
    }
    Ok(())
}

fn ensure_eproc_totp_post_allowed(
    action_url: &str,
    form_fields: &[(String, String)],
    totp_field: &str,
    secrets: &[&str],
) -> Result<(), ReadOnlyViolation> {
    ensure_eproc_read_only_form_with_secrets(action_url, form_fields, Some(totp_field), secrets)?;
    let mut action_values = Vec::new();
    let mut path_value = action_url.to_string();
    if let Some(parsed) = parse_url(action_url) {
        path_value = parsed.path;
        if let Some(query) = parsed.query {
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    let k_norm = normalize_action_text(k);
                    if k_norm == "acao" || k_norm == "action" {
                        action_values.push(v.to_string());
                    }
                }
            }
        }
    }
    for (nome, valor) in form_fields {
        let nome_norm = normalize_action_text(nome);
        if matches!(nome_norm.as_str(), "acao" | "hdnacao" | "action") && !valor.trim().is_empty() {
            action_values.push(valor.clone());
        }
    }
    let allowed = if !action_values.is_empty() {
        action_values
            .iter()
            .all(|val| has_allowed_totp_auth_marker(val))
    } else {
        has_allowed_totp_auth_marker(&path_value)
    };
    if !allowed {
        return Err(ReadOnlyViolation::new(
            "Destino de POST TOTP fora da allowlist de autenticação somente leitura.",
            action_url,
            secrets,
        ));
    }
    Ok(())
}

/// Classificação honesta do diagnóstico autenticado somente leitura no eproc TJRS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EprocDiagnosticStatus {
    SessionValid,
    CaptchaRequired,
    TotpRequired,
    AuthRequired,
    RateLimited,
    PortalUnavailable,
}

impl EprocDiagnosticStatus {
    /// Código textual estável em maiúsculas.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SessionValid => "SESSION_VALID",
            Self::CaptchaRequired => "CAPTCHA_REQUIRED",
            Self::TotpRequired => "TOTP_REQUIRED",
            Self::AuthRequired => "AUTH_REQUIRED",
            Self::RateLimited => "RATE_LIMITED",
            Self::PortalUnavailable => "PORTAL_UNAVAILABLE",
        }
    }
}

/// Resumo somente leitura extraído de um painel eproc reconhecido (sem PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocPanelSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub panel_title: Option<String>,
    pub recognized_processes: usize,
    pub process_numbers: Vec<String>,
    pub has_logout_marker: bool,
    pub detected_sections: Vec<String>,
}

/// Opções do diagnóstico autenticado/TOTP somente leitura do eproc TJRS.
///
/// Não implementa `Serialize` nem `Deserialize` para evitar serialização
/// acidental do código TOTP; seu `Debug` sempre redige `totp_code`.
pub struct EprocTjrsDiagnosticOptions {
    pub portal_id: String,
    pub start_url: Option<String>,
    pub totp_code: Option<Zeroizing<String>>,
    pub totp_field_name: Option<String>,
    pub max_steps: u32,
    /// Somente testes locais: libera `http://127.0.0.1` / `https://127.0.0.1`.
    pub allow_loopback_http_test: bool,
    /// Metadados mascarados do certificado A1 usado no cliente mTLS, quando houver.
    pub client_cert_metadata: Option<A1CertificateMetadata>,
}

impl Default for EprocTjrsDiagnosticOptions {
    fn default() -> Self {
        Self {
            portal_id: "tjrs-eproc-1g".to_string(),
            start_url: None,
            totp_code: None,
            totp_field_name: None,
            max_steps: 6,
            allow_loopback_http_test: false,
            client_cert_metadata: None,
        }
    }
}

impl fmt::Debug for EprocTjrsDiagnosticOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EprocTjrsDiagnosticOptions")
            .field("portal_id", &self.portal_id)
            .field(
                "start_url",
                &self.start_url.as_deref().map(redact_url_for_debug),
            )
            .field("totp_code", &self.totp_code.as_ref().map(|_| "<redacted>"))
            .field("totp_field_name", &self.totp_field_name)
            .field("max_steps", &self.max_steps)
            .field("allow_loopback_http_test", &self.allow_loopback_http_test)
            .field("client_cert_metadata", &self.client_cert_metadata)
            .finish()
    }
}

/// Resultado sanitizado do diagnóstico somente leitura do eproc TJRS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EprocDiagnosticOutcome {
    pub portal_id: String,
    pub status: EprocDiagnosticStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub captcha_type: Option<CaptchaType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub steps_executed: u32,
    pub totp_submitted: bool,
    pub transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<A1CertificateMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub panel_summary: Option<EprocPanelSummary>,
    pub read_only_enforced: bool,
}

fn secret_refs(secrets: &[Zeroizing<String>]) -> Vec<&str> {
    secrets
        .iter()
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_sensitive_param_name(nome: &str) -> bool {
    let norm = normalize_action_text(nome);
    if matches!(
        norm.as_str(),
        "code"
            | "state"
            | "execution"
            | "tab_id"
            | "otp"
            | "nonce"
            | "session_state"
            | "session_code"
            | "id_token"
            | "access_token"
            | "refresh_token"
            | "code_verifier"
            | "code_challenge"
            | "credentialid"
            | "selectedcredentialid"
    ) {
        return true;
    }
    [
        "session",
        "token",
        "totp",
        "otp",
        "2fa",
        "mfa",
        "password",
        "senha",
        "secret",
        "csrf",
        "cookie",
        "authorization",
        "auth",
        "chave",
        "key",
        "sid",
    ]
    .iter()
    .any(|marca| norm.contains(marca))
}

fn record_secret_value(raw: &str, secrets: &mut Vec<Zeroizing<String>>) {
    let trimmed = raw.trim();
    if trimmed.len() >= 4 && !secrets.iter().any(|existing| existing.as_str() == trimmed) {
        secrets.push(Zeroizing::new(trimmed.to_string()));
    }
    let decoded = decode_percent_repeated(trimmed);
    let decoded_trimmed = decoded.trim();
    if decoded_trimmed != trimmed
        && decoded_trimmed.len() >= 4
        && !secrets
            .iter()
            .any(|existing| existing.as_str() == decoded_trimmed)
    {
        secrets.push(Zeroizing::new(decoded_trimmed.to_string()));
    }
}

fn record_url_secrets_depth(url: &str, secrets: &mut Vec<Zeroizing<String>>, depth: u8) {
    if depth > 2 {
        return;
    }
    let Some(parts) = parse_url(url) else {
        return;
    };
    if let Some(user) = parts.username.as_deref() {
        record_secret_value(user, secrets);
    }
    if let Some(pass) = parts.password.as_deref() {
        record_secret_value(pass, secrets);
    }
    if let Some(query) = parts.query.as_deref() {
        for pair in query.split('&') {
            let Some((raw_name, raw_val)) = pair.split_once('=') else {
                continue;
            };
            let decoded_name = decode_percent_repeated(raw_name);
            let name_norm = decoded_name.trim().to_ascii_lowercase();
            if is_sensitive_param_name(&decoded_name) {
                record_secret_value(raw_val, secrets);
            }
            if matches!(
                name_norm.as_str(),
                "redirect_uri" | "return_url" | "callback"
            ) {
                let nested = decode_percent_repeated(raw_val);
                record_url_secrets_depth(&nested, secrets, depth.saturating_add(1));
            }
        }
    }
    if let Some(fragment) = parts.fragment.as_deref() {
        record_secret_value(fragment, secrets);
    }
}

fn record_url_secrets(url: &str, secrets: &mut Vec<Zeroizing<String>>) {
    record_url_secrets_depth(url, secrets, 0);
}

fn record_hidden_field_secrets(fields: &[(String, String)], secrets: &mut Vec<Zeroizing<String>>) {
    for (nome, valor) in fields {
        if is_sensitive_param_name(nome) {
            record_secret_value(valor, secrets);
        }
    }
}

fn record_cookie_secrets(set_cookies: &[String], secrets: &mut Vec<Zeroizing<String>>) {
    for raw in set_cookies {
        let pair = raw.split(';').next().unwrap_or("").trim();
        if let Some((_, val)) = pair.split_once('=') {
            record_secret_value(val, secrets);
        }
    }
}

fn reject_scheme_downgrade(from_url: &str, to_url: &str) -> Result<(), String> {
    let from_https = parse_url(from_url).is_some_and(|p| p.is_https());
    let to_https = parse_url(to_url).is_some_and(|p| p.is_https());
    if from_https && !to_https {
        return Err("Downgrade de HTTPS para HTTP bloqueado no diagnóstico eproc.".to_string());
    }
    Ok(())
}

fn validate_diagnostic_url(
    url: &str,
    portal: &EprocPortal,
    allow_loopback_http_test: bool,
) -> Result<UrlParts, String> {
    let parts = parse_url(url).ok_or_else(|| "URL de diagnóstico eproc inválida.".to_string())?;
    if parts.username.is_some() || parts.password.is_some() {
        return Err(
            "URL de diagnóstico eproc com credenciais embutidas foi bloqueada.".to_string(),
        );
    }
    let loopback_host = parts.host.eq_ignore_ascii_case("127.0.0.1");
    if allow_loopback_http_test
        && loopback_host
        && (parts.is_https() || parts.scheme.eq_ignore_ascii_case("http"))
    {
        return Ok(parts);
    }
    if !parts.is_https() {
        return Err(
            "Destino de diagnóstico eproc exige HTTPS; transporte inseguro bloqueado.".to_string(),
        );
    }
    if !matches!(parts.port, None | Some(443)) {
        return Err(
            "Destino de diagnóstico eproc com porta não padrão bloqueado fora de loopback."
                .to_string(),
        );
    }
    let host_lower = parts.host.to_ascii_lowercase();
    if !portal.diagnostic_allowlist().contains(&host_lower) {
        return Err(format!(
            "Destino de diagnóstico eproc fora da allowlist HTTPS de {}.",
            portal.court
        ));
    }
    Ok(parts)
}

fn is_mtls_destination_allowed(
    url: &str,
    portal: &EprocPortal,
    start_origin: &str,
    allow_loopback_http_test: bool,
    client: &dyn HttpClient,
) -> bool {
    let Some(parts) = parse_url(url) else {
        return false;
    };
    if !parts.is_https() || parts.username.is_some() || parts.password.is_some() {
        return false;
    }
    let origin = parts.origin();
    if allow_loopback_http_test && parts.host.eq_ignore_ascii_case("127.0.0.1") {
        if origin == start_origin {
            return client.allows_mtls_origin(&origin) != Some(false);
        }
        return client.allows_mtls_origin(&origin) == Some(true);
    }
    if !matches!(parts.port, None | Some(443)) {
        return false;
    }
    portal.is_mtls_host_allowed(&parts.host) && client.allows_mtls_origin(&origin) != Some(false)
}

fn is_portal_origin(
    effective_origin: &str,
    start_origin: &str,
    portal: &EprocPortal,
    allow_loopback_http_test: bool,
) -> bool {
    if allow_loopback_http_test
        && parse_url(effective_origin).is_some_and(|p| p.host.eq_ignore_ascii_case("127.0.0.1"))
    {
        return effective_origin == start_origin;
    }
    parse_url(portal.base_url).is_some_and(|base| base.origin() == effective_origin)
}

fn is_valid_totp_code(code: &str) -> bool {
    let trimmed = code.trim();
    (6..=8).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_digit())
}

static DIAG_FORM_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").ok());
static DIAG_ANCHOR_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<a\b([^>]*)>(.*?)</a>").ok());
static DIAG_BUTTON_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<button\b([^>]*)>(.*?)</button>").ok());
static ATTR_ACTION_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?is)\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).ok());
static ATTR_METHOD_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?is)\bmethod\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).ok());
static ATTR_HREF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).ok());
static ATTR_ID_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?is)\bid\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).ok());
static ATTR_CLASS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?is)\bclass\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).ok());
static ATTR_ONCLICK_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?is)\bonclick\s*=\s*(?:"([^"]*)"|'([^']*)')"#).ok());
static ONCLICK_LOCATION_HOST_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?is)(?:\b(?:document|window)\.)?\blocation\.host\s*=\s*(?:'([^']+)'|"([^"]+)")"#)
        .ok()
});
static ONCLICK_LOCATION_HREF_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)(?:\b(?:document|window)\.)?\blocation(?:\.href)?\s*=\s*(?:'([^']+)'|"([^"]+)")"#,
    )
    .ok()
});

/// Resolve `action`/`href` conforme RFC 3986 §5.2.2:
/// - destino relativo não-vazio sem `?` NÃO herda `base.query` e descarta `#fragment`;
/// - `action=""` vazio mantém `base.path` e `base.query` sem `#fragment`.
fn resolve_form_or_link_url(base_url: &str, raw_target: &str) -> Option<String> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return match parse_url(base_url) {
            Some(mut parts) => {
                parts.fragment = None;
                Some(parts.to_url_string())
            }
            None => Some(
                base_url
                    .split_once('#')
                    .map(|(a, _)| a)
                    .unwrap_or(base_url)
                    .to_string(),
            ),
        };
    }
    resolve_redirect_url(base_url, trimmed)
}

fn append_query_fields(action_url: &str, fields: &[(String, String)]) -> String {
    if fields.is_empty() {
        return action_url.to_string();
    }
    let encoded = encode_form_pairs(fields);
    if encoded.is_empty() {
        return action_url.to_string();
    }
    if action_url.contains('?') {
        format!("{action_url}&{encoded}")
    } else {
        format!("{action_url}?{encoded}")
    }
}

fn extract_onclick_cert_url(onclick: &str, base_url: &str) -> Option<String> {
    if is_pjeoffice_marker(onclick) {
        return None;
    }
    if let Some(caps) = ONCLICK_LOCATION_HOST_RE
        .as_ref()
        .and_then(|re| re.captures(onclick))
    {
        let raw_host = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map(|m| m.as_str().trim())
            .unwrap_or_default();
        if raw_host.is_empty()
            || raw_host.contains("://")
            || raw_host.contains('/')
            || raw_host.contains('?')
            || raw_host.contains('#')
            || raw_host.contains('@')
            || raw_host.chars().any(char::is_whitespace)
        {
            return None;
        }
        let mut base = parse_url(base_url)?;
        if let Some((host_part, port_str)) = raw_host.rsplit_once(':') {
            let port: u16 = port_str.parse().ok()?;
            if host_part.is_empty() {
                return None;
            }
            base.host = host_part.to_ascii_lowercase();
            base.port = Some(port);
        } else {
            base.host = raw_host.to_ascii_lowercase();
            base.port = None;
        }
        base.fragment = None;
        let rebuilt = base.to_url_string();
        return parse_url(&rebuilt).map(|p| p.to_url_string());
    }
    if let Some(caps) = ONCLICK_LOCATION_HREF_RE
        .as_ref()
        .and_then(|re| re.captures(onclick))
    {
        let raw_href = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map(|m| m.as_str().trim())
            .unwrap_or_default();
        if raw_href.is_empty()
            || raw_href.starts_with('#')
            || raw_href.to_ascii_lowercase().starts_with("javascript:")
        {
            return None;
        }
        return resolve_redirect_url(base_url, raw_href);
    }
    None
}

fn attr_value_any(re: &Option<Regex>, attrs: &str) -> String {
    re.as_ref()
        .and_then(|regex| regex.captures(attrs))
        .and_then(|caps| caps.get(1).or_else(|| caps.get(2)).or_else(|| caps.get(3)))
        .map(|m| decode_html_entities(m.as_str()).trim().to_string())
        .unwrap_or_default()
}

struct TotpForm {
    action: String,
    hidden_fields: Vec<(String, String)>,
    totp_field: String,
}

fn parse_totp_form(html: &str, base_url: &str, explicit_field: Option<&str>) -> Option<TotpForm> {
    let form_re = DIAG_FORM_RE.as_ref()?;
    let input_re = INPUT_RE.as_ref()?;

    for caps in form_re.captures_iter(html) {
        let form_attrs = caps.get(1)?.as_str();
        let raw_action = attr_value_any(&ATTR_ACTION_RE, form_attrs);
        let form_id_class = format!(
            "{} {}",
            attr_value_any(&ATTR_ID_RE, form_attrs),
            attr_value_any(&ATTR_CLASS_RE, form_attrs)
        );
        let form_id_norm = normalize_action_text(&form_id_class);
        let inner = caps.get(2)?.as_str();
        let form_is_otp = form_id_norm.contains("otp")
            || form_id_norm.contains("totp")
            || form_id_norm.contains("2fa");
        let action = resolve_form_or_link_url(base_url, &raw_action)?;
        let mut hidden_fields = Vec::new();
        let mut detected_totp_field: Option<String> = None;

        for input_match in input_re.find_iter(inner) {
            let tag = input_match.as_str();
            let name = decode_html_entities(&first_capture(&ATTR_NAME_RE, tag))
                .trim()
                .to_string();
            if name.is_empty() {
                continue;
            }
            let input_type = first_capture(&ATTR_TYPE_RE, tag)
                .trim()
                .to_ascii_lowercase();
            let value = decode_html_entities(&first_capture(&ATTR_VALUE_RE, tag));
            if input_type == "hidden" {
                hidden_fields.push((name, value));
                continue;
            }
            if let Some(expected) = explicit_field {
                if name.eq_ignore_ascii_case(expected) {
                    detected_totp_field = Some(name);
                    continue;
                }
            }
            let name_norm = normalize_action_text(&name);
            let allowed_input_type = matches!(
                input_type.as_str(),
                "" | "text" | "number" | "tel" | "password"
            );
            if allowed_input_type
                && (name_norm.contains("totp")
                    || name_norm.contains("otp")
                    || name_norm.contains("2fa")
                    || name_norm.contains("codigo")
                    || name_norm.contains("verificacao")
                    || name_norm.contains("token")
                    || (form_is_otp && name_norm == "code"))
            {
                detected_totp_field = Some(name);
            }
        }

        if let Some(totp_field) = detected_totp_field {
            return Some(TotpForm {
                action,
                hidden_fields,
                totp_field,
            });
        }
    }
    None
}

enum CertAuthAction {
    GetLink(String),
    Form {
        method: HttpMethod,
        action: String,
        fields: Vec<(String, String)>,
    },
}

fn is_pjeoffice_marker(text: &str) -> bool {
    let norm = normalize_action_text(text);
    norm.contains("pjeoffice")
        || norm.contains("kc-pje-office")
        || norm.contains("login-pje-office")
        || norm.contains("127.0.0.1:8800")
}

fn html_requires_pjeoffice(html: &str) -> bool {
    let norm = normalize_action_text(html);
    norm.contains("kc-pje-office")
        || norm.contains("login-pje-office")
        || norm.contains("pjeoffice-code")
        || norm.contains("pjeoffice-rest")
        || norm.contains("127.0.0.1:8800/pjeoffice")
        || norm.contains("entrar com pjeoffice")
        || norm.contains("assinador pjeoffice")
        || norm.contains("pjeoffice pro")
}

fn html_is_waf_challenge(html: &str) -> bool {
    let norm = normalize_action_text(html);
    if norm.contains("cf-chl-bypass")
        || norm.contains("cf-browser-verification")
        || norm.contains("cf-challenge")
        || norm.contains("__cf_chl_")
        || norm.contains("just a moment...")
        || norm.contains("attention required! | cloudflare")
        || norm.contains("checking your browser before accessing")
        || norm.contains("_incapsula_resource")
        || norm.contains("incapsula incident id")
    {
        return true;
    }
    let has_waf_vendor = norm.contains("cloudflare")
        || norm.contains("akamai")
        || norm.contains("imperva")
        || norm.contains("incapsula");
    has_waf_vendor
        && (norm.contains("access denied")
            || norm.contains("request blocked")
            || norm.contains("enable javascript and cookies"))
}

fn url_targets_cert_endpoint(url: &str) -> bool {
    if let Some(parts) = parse_url(url) {
        if KNOWN_CERT_MTLS_HOSTS.contains(&parts.host.as_str()) {
            return true;
        }
        let path_query = format!("{} {}", parts.path, parts.query.unwrap_or_default());
        let norm = normalize_action_text(&path_query);
        if is_pjeoffice_marker(&norm) {
            return false;
        }
        return norm.contains("kc-pje-certificado")
            || norm.contains("kc-login-certificate")
            || norm.contains("login_cert")
            || norm.contains("entrar_cert")
            || norm.contains("x509")
            || norm.contains("certificado")
            || norm.contains("mtls");
    }
    false
}

fn control_mentions_certificate(id_class_name: &str, visible_text: &str) -> bool {
    let meta = normalize_action_text(id_class_name);
    let text = normalize_action_text(visible_text);
    if is_pjeoffice_marker(&meta) || is_pjeoffice_marker(&text) {
        return false;
    }
    meta.contains("kc-login-certificate")
        || meta.contains("kc-pje-certificado")
        || meta.contains("logincertificate")
        || meta.contains("btncertificado")
        || meta.contains("btn-certificado")
        || meta.contains("x509")
        || meta.contains("certificado")
        || text.contains("certificado digital")
        || text.contains("entrar com certificado")
        || text.contains("acessar com certificado")
        || text.contains("login com certificado")
        || text.contains("autenticar com certificado")
        || text.contains("x.509")
        || text.contains("x509")
        || text.contains("mtls")
}

fn looks_like_help_or_faq_link(meta: &str, visible: &str, url: &str) -> bool {
    let combined = format!(
        "{} {} {}",
        normalize_action_text(meta),
        normalize_action_text(visible),
        normalize_action_text(url)
    );
    [
        "duvida",
        "ajuda",
        "faq",
        "manual",
        "suporte",
        "como instalar",
        "saiba mais",
        "orientacoes",
    ]
    .iter()
    .any(|hint| combined.contains(hint))
}

fn cert_candidate_priority(
    target_url: &str,
    portal: &EprocPortal,
    start_origin: &str,
    allow_loopback_http_test: bool,
    client: &dyn HttpClient,
) -> u8 {
    let is_mtls_allowed = is_mtls_destination_allowed(
        target_url,
        portal,
        start_origin,
        allow_loopback_http_test,
        client,
    );
    let is_diag_allowed =
        validate_diagnostic_url(target_url, portal, allow_loopback_http_test).is_ok();
    let is_known_mtls_host =
        parse_url(target_url).is_some_and(|p| KNOWN_CERT_MTLS_HOSTS.contains(&p.host.as_str()));
    let is_cert_endpoint = url_targets_cert_endpoint(target_url);

    if is_mtls_allowed && (is_known_mtls_host || is_cert_endpoint) {
        4
    } else if is_mtls_allowed {
        3
    } else if is_diag_allowed && is_cert_endpoint {
        2
    } else if is_diag_allowed {
        1
    } else {
        0
    }
}

fn parse_cert_auth_action(
    html: &str,
    base_url: &str,
    portal: &EprocPortal,
    start_origin: &str,
    allow_loopback_http_test: bool,
    client: &dyn HttpClient,
) -> Option<CertAuthAction> {
    let mut best: Option<(u8, CertAuthAction)> = None;
    let mut consider = |target_url: &str, action: CertAuthAction| {
        let prio = cert_candidate_priority(
            target_url,
            portal,
            start_origin,
            allow_loopback_http_test,
            client,
        );
        let replace = match best {
            Some((best_prio, _)) => prio > best_prio,
            None => true,
        };
        if replace {
            best = Some((prio, action));
        }
    };

    // 1. Links `<a href="...">` (ou `<a>` com `onclick` seguro) para mTLS/certificado/X.509.
    if let Some(anchor_re) = DIAG_ANCHOR_RE.as_ref() {
        for caps in anchor_re.captures_iter(html) {
            let (Some(attrs_m), Some(inner_m)) = (caps.get(1), caps.get(2)) else {
                continue;
            };
            let attrs = attrs_m.as_str();
            let raw_href = attr_value_any(&ATTR_HREF_RE, attrs);
            let onclick = attr_value_any(&ATTR_ONCLICK_RE, attrs);
            let id_val = attr_value_any(&ATTR_ID_RE, attrs);
            let class_val = attr_value_any(&ATTR_CLASS_RE, attrs);
            let meta = format!("{id_val} {class_val} {onclick}");
            let visible = html_to_text(inner_m.as_str());
            if is_pjeoffice_marker(&meta)
                || is_pjeoffice_marker(&raw_href)
                || is_pjeoffice_marker(&visible)
            {
                continue;
            }
            let href_lower = raw_href.to_ascii_lowercase();
            let resolved = if !raw_href.is_empty()
                && !raw_href.starts_with('#')
                && !href_lower.starts_with("javascript:")
                && !href_lower.starts_with("mailto:")
                && !href_lower.starts_with("data:")
            {
                resolve_redirect_url(base_url, &raw_href)
            } else if !onclick.is_empty() && control_mentions_certificate(&meta, &visible) {
                extract_onclick_cert_url(&onclick, base_url)
            } else {
                None
            };
            let Some(resolved) = resolved else {
                continue;
            };
            let targets_cert = url_targets_cert_endpoint(&resolved);
            let mentions_cert = control_mentions_certificate(&meta, &visible);
            if !targets_cert && !mentions_cert {
                continue;
            }
            if !targets_cert && looks_like_help_or_faq_link(&meta, &visible, &resolved) {
                continue;
            }
            consider(&resolved, CertAuthAction::GetLink(resolved.clone()));
        }
    }

    // 2. Controles `type="button"` (dentro ou fora de `<form>`) com `onclick` seguro
    //    (ex.: `#kc-login-certificate` com `document.location.host = '...'`).
    //    Nunca submetem `<form>`; só geram navegação GET quando `onclick` produz URL válida.
    if let Some(input_re) = INPUT_RE.as_ref() {
        for m in input_re.find_iter(html) {
            let tag = m.as_str();
            let input_type = first_capture(&ATTR_TYPE_RE, tag)
                .trim()
                .to_ascii_lowercase();
            if input_type != "button" {
                continue;
            }
            let onclick = attr_value_any(&ATTR_ONCLICK_RE, tag);
            if onclick.is_empty() {
                continue;
            }
            let name = decode_html_entities(&first_capture(&ATTR_NAME_RE, tag))
                .trim()
                .to_string();
            let value = decode_html_entities(&first_capture(&ATTR_VALUE_RE, tag));
            let meta = format!(
                "{} {} {} {}",
                attr_value_any(&ATTR_ID_RE, tag),
                attr_value_any(&ATTR_CLASS_RE, tag),
                name,
                onclick
            );
            if !control_mentions_certificate(&meta, &value) {
                continue;
            }
            if let Some(resolved) = extract_onclick_cert_url(&onclick, base_url) {
                consider(&resolved, CertAuthAction::GetLink(resolved.clone()));
            }
        }
    }
    if let Some(btn_re) = DIAG_BUTTON_RE.as_ref() {
        for b_caps in btn_re.captures_iter(html) {
            let (Some(b_attrs_m), Some(b_inner_m)) = (b_caps.get(1), b_caps.get(2)) else {
                continue;
            };
            let b_attrs = b_attrs_m.as_str();
            let b_type = first_capture(&ATTR_TYPE_RE, b_attrs)
                .trim()
                .to_ascii_lowercase();
            let onclick = attr_value_any(&ATTR_ONCLICK_RE, b_attrs);
            if b_type != "button" || onclick.is_empty() {
                continue;
            }
            let b_name = decode_html_entities(&first_capture(&ATTR_NAME_RE, b_attrs))
                .trim()
                .to_string();
            let meta = format!(
                "{} {} {} {}",
                attr_value_any(&ATTR_ID_RE, b_attrs),
                attr_value_any(&ATTR_CLASS_RE, b_attrs),
                b_name,
                onclick
            );
            let visible = html_to_text(b_inner_m.as_str());
            if !control_mentions_certificate(&meta, &visible) {
                continue;
            }
            if let Some(resolved) = extract_onclick_cert_url(&onclick, base_url) {
                consider(&resolved, CertAuthAction::GetLink(resolved.clone()));
            }
        }
    }

    // 3. Formulários `<form>` com controle real de submit (`type="submit"` ou `<button>` submit)
    //    para certificado/mTLS (ignora `type="button"` / `type="reset"` e PJeOffice).
    if let Some(form_re) = DIAG_FORM_RE.as_ref() {
        for caps in form_re.captures_iter(html) {
            let (Some(attrs_m), Some(inner_m)) = (caps.get(1), caps.get(2)) else {
                continue;
            };
            let form_attrs = attrs_m.as_str();
            let inner = inner_m.as_str();
            let raw_action = attr_value_any(&ATTR_ACTION_RE, form_attrs);
            if raw_action.to_ascii_lowercase().starts_with("javascript:")
                || is_pjeoffice_marker(&raw_action)
            {
                continue;
            }
            let Some(action) = resolve_form_or_link_url(base_url, &raw_action) else {
                continue;
            };
            let method = if attr_value_any(&ATTR_METHOD_RE, form_attrs).eq_ignore_ascii_case("post")
            {
                HttpMethod::Post
            } else {
                HttpMethod::Get
            };

            let form_meta = format!(
                "{} {}",
                attr_value_any(&ATTR_ID_RE, form_attrs),
                attr_value_any(&ATTR_CLASS_RE, form_attrs)
            );
            let mut matched =
                url_targets_cert_endpoint(&action) || control_mentions_certificate(&form_meta, "");
            let mut button_field: Option<(String, String)> = None;
            let mut hidden_fields = Vec::new();

            if let Some(input_re) = INPUT_RE.as_ref() {
                for m in input_re.find_iter(inner) {
                    let tag = m.as_str();
                    let name = decode_html_entities(&first_capture(&ATTR_NAME_RE, tag))
                        .trim()
                        .to_string();
                    let input_type = first_capture(&ATTR_TYPE_RE, tag)
                        .trim()
                        .to_ascii_lowercase();
                    let value = decode_html_entities(&first_capture(&ATTR_VALUE_RE, tag));
                    if input_type == "hidden" && !name.is_empty() {
                        hidden_fields.push((name, value));
                        continue;
                    }
                    if matches!(input_type.as_str(), "submit" | "image") {
                        let meta = format!(
                            "{} {} {} {}",
                            attr_value_any(&ATTR_ID_RE, tag),
                            attr_value_any(&ATTR_CLASS_RE, tag),
                            name,
                            attr_value_any(&ATTR_ONCLICK_RE, tag)
                        );
                        if !matched && control_mentions_certificate(&meta, &value) {
                            matched = true;
                            if !name.is_empty() {
                                button_field = Some((name, value));
                            }
                        }
                    }
                }
            }

            if !matched {
                if let Some(btn_re) = DIAG_BUTTON_RE.as_ref() {
                    for b_caps in btn_re.captures_iter(inner) {
                        let (Some(b_attrs_m), Some(b_inner_m)) = (b_caps.get(1), b_caps.get(2))
                        else {
                            continue;
                        };
                        let b_attrs = b_attrs_m.as_str();
                        let b_type = first_capture(&ATTR_TYPE_RE, b_attrs)
                            .trim()
                            .to_ascii_lowercase();
                        if !matches!(b_type.as_str(), "" | "submit") {
                            continue;
                        }
                        let b_name = decode_html_entities(&first_capture(&ATTR_NAME_RE, b_attrs))
                            .trim()
                            .to_string();
                        let b_value = decode_html_entities(&first_capture(&ATTR_VALUE_RE, b_attrs));
                        let meta = format!(
                            "{} {} {} {}",
                            attr_value_any(&ATTR_ID_RE, b_attrs),
                            attr_value_any(&ATTR_CLASS_RE, b_attrs),
                            b_name,
                            attr_value_any(&ATTR_ONCLICK_RE, b_attrs)
                        );
                        let visible = html_to_text(b_inner_m.as_str());
                        if control_mentions_certificate(&meta, &visible) {
                            matched = true;
                            if !b_name.is_empty() {
                                button_field = Some((b_name, b_value));
                            }
                            break;
                        }
                    }
                }
            }

            if matched && !is_pjeoffice_marker(&form_meta) {
                if let Some(pair) = button_field {
                    hidden_fields.push(pair);
                }
                consider(
                    &action,
                    CertAuthAction::Form {
                        method,
                        action: action.clone(),
                        fields: hidden_fields,
                    },
                );
            }
        }
    }

    best.map(|(_, action)| action)
}

fn html_requests_totp(html: &str, base_url: &str, explicit_field: Option<&str>) -> bool {
    let norm = normalize_action_text(html);
    let has_text_hint = norm.contains("totp")
        || norm.contains("segundo fator")
        || norm.contains("2fa")
        || norm.contains("autenticador")
        || norm.contains("codigo de verificacao")
        || norm.contains("token de seguranca")
        || norm.contains("one-time password");
    let has_form = parse_totp_form(html, base_url, explicit_field).is_some();
    has_form || (has_text_hint && norm.contains("<form"))
}

fn html_looks_like_login(html: &str) -> bool {
    let norm = normalize_action_text(html);
    norm.contains("type=\"password\"")
        || norm.contains("type='password'")
        || norm.contains("txtsenha")
        || norm.contains("sso/login")
        || norm.contains("efetuar login")
        || norm.contains("entrar com certificado")
        || norm.contains("acessar o sistema")
        || norm.contains("kc-form-login")
        || norm.contains("kc-header-wrapper")
        || norm.contains("openid-connect/auth")
        || norm.contains("login-actions/authenticate")
        || norm.contains("sso.cloud.pje")
}

fn extract_html_title(html: &str) -> Option<String> {
    let re = regex_cached(r"(?is)<title[^>]*>(.*?)</title>")?;
    let raw = re.captures(html)?.get(1)?.as_str();
    let cleaned = collapse_whitespace(&html_to_text(raw), 120);
    (!cleaned.is_empty()).then_some(cleaned)
}

fn record_existing_jar_cookies(
    cookie_jar: &CookieJar,
    origin: &str,
    secrets: &mut Vec<Zeroizing<String>>,
) {
    for val in cookie_jar.cookie_values(origin) {
        let trimmed = val.trim();
        if trimmed.len() >= 4 && !secrets.iter().any(|existing| existing.as_str() == trimmed) {
            secrets.push(Zeroizing::new(trimmed.to_string()));
        }
    }
}

fn extract_eproc_panel_summary(html: &str, secrets: &[&str]) -> Option<EprocPanelSummary> {
    let norm = normalize_action_text(html);
    let has_panel_marker = norm.contains("painel do advogado")
        || norm.contains("painel_advogado")
        || norm.contains("meus processos")
        || norm.contains("processos ativos")
        || norm.contains("tblprocessos");
    let has_logout_marker = norm.contains("sair do sistema")
        || norm.contains("acao=sair")
        || norm.contains("encerrar sessao")
        || norm.contains(">sair<");
    if !has_panel_marker && !has_logout_marker {
        return None;
    }

    let mut process_numbers = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(cnj_re) = regex_cached(r"\b\d{7}-\d{2}\.\d{4}\.\d\.\d{2}\.\d{4}\b") {
        let plain = html_to_text(html);
        for m in cnj_re.find_iter(&plain) {
            let digits = clean_cnj(m.as_str());
            if is_valid_cnj(&digits) && seen.insert(digits.clone()) {
                process_numbers.push(format_cnj(&digits));
                if process_numbers.len() >= 50 {
                    break;
                }
            }
        }
    }

    let mut detected_sections = Vec::new();
    if has_panel_marker {
        detected_sections.push("painel".to_string());
    }
    if !process_numbers.is_empty() || norm.contains("tblprocessos") || norm.contains("processos") {
        detected_sections.push("processos".to_string());
    }
    if has_logout_marker {
        detected_sections.push("usuario_autenticado".to_string());
    }

    let panel_title = extract_html_title(html).map(|t| sanitize_error_message(&t, secrets));

    Some(EprocPanelSummary {
        panel_title,
        recognized_processes: process_numbers.len(),
        process_numbers,
        has_logout_marker,
        detected_sections,
    })
}

fn finalize_diagnostic_outcome(
    mut outcome: EprocDiagnosticOutcome,
    secrets: &[Zeroizing<String>],
) -> EprocDiagnosticOutcome {
    let refs = secret_refs(secrets);
    outcome.detail = sanitize_error_message(&outcome.detail, &refs);
    outcome.final_url = outcome.final_url.map(|u| {
        let safe = redact_url_for_debug(&u);
        redact_secrets(&safe, &refs)
    });
    if let Some(summary) = outcome.panel_summary.as_mut() {
        summary.panel_title = summary
            .panel_title
            .take()
            .map(|t| sanitize_error_message(&t, &refs));
        summary.detected_sections = summary
            .detected_sections
            .iter()
            .map(|s| sanitize_error_message(s, &refs))
            .collect();
    }
    outcome
}

/// Opções do diagnóstico autenticado/TOTP somente leitura para qualquer portal
/// eproc registrado em [`EPROC_PORTALS`].
pub type EprocPortalDiagnosticOptions = EprocTjrsDiagnosticOptions;

/// Executa diagnóstico autenticado **estritamente somente leitura** para o
/// eproc TJRS usando `client` (tipicamente com mTLS A1), `cookie_jar` por origem
/// e etapa opcional de envio de código TOTP (`Zeroizing`, sempre redigido).
///
/// Wrapper 100% retrocompatível sobre [`diagnose_eproc_portal_read_only`]:
/// mantém a restrição ao tribunal `TJRS` quando chamado diretamente.
pub fn diagnose_eproc_tjrs_read_only(
    client: &dyn HttpClient,
    cookie_jar: &mut CookieJar,
    options: &EprocTjrsDiagnosticOptions,
) -> Result<EprocDiagnosticOutcome, ReadOnlyViolation> {
    let Some(portal) = get_eproc_portal(&options.portal_id).filter(|p| p.court == "TJRS") else {
        let mut secrets: Vec<Zeroizing<String>> = Vec::new();
        if let Some(code) = options.totp_code.as_ref() {
            let trimmed = code.trim();
            if !trimmed.is_empty() {
                secrets.push(Zeroizing::new(trimmed.to_string()));
            }
        }
        let refs = secret_refs(&secrets);
        return Ok(finalize_diagnostic_outcome(
            EprocDiagnosticOutcome {
                portal_id: sanitize_error_message(&options.portal_id, &refs),
                status: EprocDiagnosticStatus::PortalUnavailable,
                detail: "Portal informado não pertence ao conjunto eproc/TJRS.".to_string(),
                captcha_type: None,
                retry_after_seconds: None,
                status_code: None,
                steps_executed: 0,
                totp_submitted: false,
                transport: client.transport_id().to_string(),
                final_url: None,
                client_cert: options.client_cert_metadata.clone(),
                panel_summary: None,
                read_only_enforced: true,
            },
            &secrets,
        ));
    };
    diagnose_eproc_portal_read_only(portal.id, client, cookie_jar, options)
}

/// Executa diagnóstico autenticado **estritamente somente leitura** para
/// qualquer portal eproc já registrado em [`EPROC_PORTALS`] (ou aliases
/// legados de [`EPROC_LEGACY_PORTAL_ALIASES`]), sem inventar URLs novas.
///
/// - Rejeita portais desconhecidos fora do registry com `PORTAL_UNAVAILABLE`;
/// - Bloqueia por construção qualquer destino ou ação mutante com
///   [`ReadOnlyViolation`] (`execute_no_redirect` hop-a-hop, decodificação
///   percentual via `utf8_chunks`, remoção de marcas NFD e normalização
///   espaço/`+`→`_`);
/// - Permite saltos cross-origin com mTLS A1 apenas entre o host do portal e os
///   hosts SSO/IdP explícitos autorizados em [`EprocPortal::mtls_allowlist`]
///   (ou origens HTTPS loopback explicitamente autorizadas pelo cliente), com
///   cookies isolados por origem exata e sem propagar `Authorization`;
/// - Encerra imediatamente em `CAPTCHA_REQUIRED` sem tentar contorno e
///   classifica desafios PJeOffice-only como `AUTH_REQUIRED` (`pjeoffice_required`);
/// - Mantém código TOTP, parâmetros OIDC sensíveis e valores de cookie em
///   `Zeroizing`, sempre redigidos.
pub fn diagnose_eproc_portal_read_only(
    portal_id: &str,
    client: &dyn HttpClient,
    cookie_jar: &mut CookieJar,
    options: &EprocPortalDiagnosticOptions,
) -> Result<EprocDiagnosticOutcome, ReadOnlyViolation> {
    let mut secrets: Vec<Zeroizing<String>> = Vec::new();
    if let Some(code) = options.totp_code.as_ref() {
        let trimmed = code.trim();
        if !trimmed.is_empty() {
            secrets.push(Zeroizing::new(trimmed.to_string()));
        }
    }

    let Some(portal) = get_eproc_portal(portal_id) else {
        let refs = secret_refs(&secrets);
        return Ok(finalize_diagnostic_outcome(
            EprocDiagnosticOutcome {
                portal_id: sanitize_error_message(portal_id, &refs),
                status: EprocDiagnosticStatus::PortalUnavailable,
                detail: "Portal informado não pertence ao registro oficial eproc.".to_string(),
                captcha_type: None,
                retry_after_seconds: None,
                status_code: None,
                steps_executed: 0,
                totp_submitted: false,
                transport: client.transport_id().to_string(),
                final_url: None,
                client_cert: options.client_cert_metadata.clone(),
                panel_summary: None,
                read_only_enforced: true,
            },
            &secrets,
        ));
    };
    let court_label = portal.court;

    let start_url = options.start_url.clone().unwrap_or_else(|| {
        resolve_url(portal.base_url, portal.login_path)
            .unwrap_or_else(|| format!("{}{}", portal.base_url, portal.login_path))
    });
    record_url_secrets(&start_url, &mut secrets);
    {
        let refs = secret_refs(&secrets);
        ensure_eproc_read_only_form_with_secrets(&start_url, &[], None, &refs)?;
    }

    if let Err(reason) =
        validate_diagnostic_url(&start_url, portal, options.allow_loopback_http_test)
    {
        return Ok(finalize_diagnostic_outcome(
            EprocDiagnosticOutcome {
                portal_id: portal.id.to_string(),
                status: EprocDiagnosticStatus::PortalUnavailable,
                detail: reason,
                captcha_type: None,
                retry_after_seconds: None,
                status_code: None,
                steps_executed: 0,
                totp_submitted: false,
                transport: client.transport_id().to_string(),
                final_url: Some(start_url),
                client_cert: options.client_cert_metadata.clone(),
                panel_summary: None,
                read_only_enforced: true,
            },
            &secrets,
        ));
    }

    let start_origin = parse_url(&start_url)
        .map(|p| p.origin())
        .unwrap_or_default();
    if client.has_client_identity()
        && !is_mtls_destination_allowed(
            &start_url,
            portal,
            &start_origin,
            options.allow_loopback_http_test,
            client,
        )
    {
        return Ok(finalize_diagnostic_outcome(
            EprocDiagnosticOutcome {
                portal_id: portal.id.to_string(),
                status: EprocDiagnosticStatus::PortalUnavailable,
                detail: format!(
                    "Origem inicial fora da allowlist mTLS autorizada para eproc/{court_label}."
                ),
                captcha_type: None,
                retry_after_seconds: None,
                status_code: None,
                steps_executed: 0,
                totp_submitted: false,
                transport: client.transport_id().to_string(),
                final_url: Some(start_url),
                client_cert: options.client_cert_metadata.clone(),
                panel_summary: None,
                read_only_enforced: true,
            },
            &secrets,
        ));
    }

    record_existing_jar_cookies(cookie_jar, &start_origin, &mut secrets);

    enum PendingFormKind {
        Totp(String),
        CertPost,
    }

    struct PendingDiagForm {
        fields: Vec<(String, String)>,
        kind: PendingFormKind,
    }

    let max_steps = options.max_steps.clamp(1, 8);
    let mut current_url = start_url;
    let mut next_form: Option<PendingDiagForm> = None;
    let mut pending_totp_post = false;
    let mut totp_submitted = false;
    let mut steps_executed = 0u32;
    let mut step_redirect_hops = 0u32;
    let mut total_redirect_hops = 0u32;
    let mut hop_is_redirect = false;
    let mut redirect_chain_visited: BTreeSet<String> = BTreeSet::new();
    let mut visited_cert_targets: BTreeSet<String> = BTreeSet::new();

    loop {
        if !hop_is_redirect && steps_executed >= max_steps {
            return Ok(finalize_diagnostic_outcome(
                EprocDiagnosticOutcome {
                    portal_id: portal.id.to_string(),
                    status: if totp_submitted {
                        EprocDiagnosticStatus::TotpRequired
                    } else {
                        EprocDiagnosticStatus::AuthRequired
                    },
                    detail: format!(
                        "Limite máximo de etapas do diagnóstico eproc/{court_label} atingido."
                    ),
                    captcha_type: None,
                    retry_after_seconds: None,
                    status_code: None,
                    steps_executed,
                    totp_submitted,
                    transport: client.transport_id().to_string(),
                    final_url: Some(current_url),
                    client_cert: options.client_cert_metadata.clone(),
                    panel_summary: None,
                    read_only_enforced: true,
                },
                &secrets,
            ));
        }

        let origin = parse_url(&current_url)
            .map(|p| p.origin())
            .unwrap_or_default();
        record_url_secrets(&current_url, &mut secrets);
        record_existing_jar_cookies(cookie_jar, &origin, &mut secrets);
        let sent_form = next_form.take();
        let current_is_post = sent_form.is_some();
        let mut request = if let Some(ref pending) = sent_form {
            let refs = secret_refs(&secrets);
            match &pending.kind {
                PendingFormKind::Totp(totp_field) => {
                    ensure_eproc_totp_post_allowed(
                        &current_url,
                        &pending.fields,
                        totp_field,
                        &refs,
                    )?;
                }
                PendingFormKind::CertPost => {
                    ensure_eproc_cert_post_allowed(&current_url, &pending.fields, &refs)?;
                }
            }
            let mut req = HttpRequest::post_form(current_url.clone(), pending.fields.clone())
                .with_header("Accept", EPROC_ACCEPT)
                .with_header("User-Agent", EPROC_USER_AGENT);
            for s in &secrets {
                req = req.with_secret(s.as_str());
            }
            req
        } else {
            let refs = secret_refs(&secrets);
            ensure_eproc_read_only_form_with_secrets(&current_url, &[], None, &refs)?;
            let mut req = HttpRequest::get(current_url.clone())
                .with_header("Accept", EPROC_ACCEPT)
                .with_header("User-Agent", EPROC_USER_AGENT);
            for s in &secrets {
                req = req.with_secret(s.as_str());
            }
            req
        };
        if let Some(cookie) = cookie_jar.cookie_header(&origin) {
            request = request.with_header("Cookie", cookie);
        }

        if !hop_is_redirect {
            steps_executed += 1;
        }
        hop_is_redirect = false;
        if pending_totp_post && current_is_post {
            totp_submitted = true;
            pending_totp_post = false;
        }

        // Executa exatamente 1 salto sem auto-redirect: qualquer `Location` 3xx é
        // validada contra `ensure_eproc_read_only_url`, downgrade, loop, allowlist
        // explícita de SSO e escopo mTLS antes de abrir conexão.
        let response = match client.execute_no_redirect(&request) {
            Ok(resp) => resp,
            Err(err) => {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: format!(
                            "Portal eproc/{court_label} indisponível durante diagnóstico ({}): {}",
                            err.codigo.as_str(),
                            err.mensagem
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: None,
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(current_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
        };

        let effective_url = response
            .final_url
            .clone()
            .unwrap_or_else(|| current_url.clone());
        record_url_secrets(&effective_url, &mut secrets);
        let effective_origin = parse_url(&effective_url)
            .map(|p| p.origin())
            .unwrap_or_else(|| origin.clone());
        let set_cookies = response.set_cookie_headers();
        if !set_cookies.is_empty() {
            record_cookie_secrets(&set_cookies, &mut secrets);
            cookie_jar.store_from_set_cookie(&effective_origin, &set_cookies);
        }
        {
            let refs = secret_refs(&secrets);
            ensure_eproc_read_only_form_with_secrets(&effective_url, &[], None, &refs)?;
        }

        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let Some(location) = response.header("location") else {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: format!(
                            "Portal eproc/{court_label} retornou redirecionamento sem destino válido."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            };
            record_url_secrets(location, &mut secrets);
            step_redirect_hops = step_redirect_hops.saturating_add(1);
            total_redirect_hops = total_redirect_hops.saturating_add(1);
            if step_redirect_hops > EPROC_MAX_DIAG_REDIRECTS_PER_STEP
                || total_redirect_hops > EPROC_MAX_DIAG_REDIRECTS_TOTAL
            {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: format!(
                            "Redirecionamentos excessivos durante diagnóstico eproc/{court_label}."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            let Some(next_url) = resolve_redirect_url(&effective_url, location) else {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: format!(
                            "Redirecionamento inválido retornado pelo eproc/{court_label}."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            };
            record_url_secrets(&next_url, &mut secrets);
            redirect_chain_visited.insert(effective_url.clone());
            if redirect_chain_visited.contains(&next_url) {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: format!(
                            "Loop de redirecionamento detectado durante diagnóstico eproc/{court_label}."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            {
                let refs = secret_refs(&secrets);
                ensure_eproc_read_only_form_with_secrets(&next_url, &[], None, &refs)?;
            }
            if let Err(reason) = reject_scheme_downgrade(&effective_url, &next_url) {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: reason,
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            if let Err(reason) =
                validate_diagnostic_url(&next_url, portal, options.allow_loopback_http_test)
            {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: reason,
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            let next_origin = parse_url(&next_url).map(|p| p.origin()).unwrap_or_default();
            let cross_origin = next_origin != effective_origin;
            if cross_origin
                && client.has_client_identity()
                && !is_mtls_destination_allowed(
                    &next_url,
                    portal,
                    &start_origin,
                    options.allow_loopback_http_test,
                    client,
                )
            {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: "Redirecionamento cross-origin bloqueado com certificado cliente A1 (mTLS) ativo."
                            .to_string(),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            if cross_origin && current_is_post && matches!(response.status, 307 | 308) {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: format!(
                            "Redirecionamento cross-origin de POST (307/308) bloqueado no diagnóstico eproc/{court_label}."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            let degradar =
                response.status == 303 || (matches!(response.status, 301 | 302) && current_is_post);
            next_form = if degradar { None } else { sent_form };
            record_existing_jar_cookies(cookie_jar, &next_origin, &mut secrets);
            current_url = next_url;
            hop_is_redirect = true;
            continue;
        }

        if response.status == 429 {
            let retry_after_seconds = response
                .header("retry-after")
                .and_then(|v| parse_retry_after_seconds(v, current_unix_ms(), 3_600_000));
            return Ok(finalize_diagnostic_outcome(
                EprocDiagnosticOutcome {
                    portal_id: portal.id.to_string(),
                    status: EprocDiagnosticStatus::RateLimited,
                    detail: format!("Portal eproc/{court_label} limitou requisições (HTTP 429)."),
                    captcha_type: None,
                    retry_after_seconds,
                    status_code: Some(response.status),
                    steps_executed,
                    totp_submitted,
                    transport: client.transport_id().to_string(),
                    final_url: Some(effective_url),
                    client_cert: options.client_cert_metadata.clone(),
                    panel_summary: None,
                    read_only_enforced: true,
                },
                &secrets,
            ));
        }
        if response.status == 401 || response.status == 403 {
            return Ok(finalize_diagnostic_outcome(
                EprocDiagnosticOutcome {
                    portal_id: portal.id.to_string(),
                    status: EprocDiagnosticStatus::AuthRequired,
                    detail: format!(
                        "Portal eproc/{court_label} exigiu autenticação válida (HTTP {}).",
                        response.status
                    ),
                    captcha_type: None,
                    retry_after_seconds: None,
                    status_code: Some(response.status),
                    steps_executed,
                    totp_submitted,
                    transport: client.transport_id().to_string(),
                    final_url: Some(effective_url),
                    client_cert: options.client_cert_metadata.clone(),
                    panel_summary: None,
                    read_only_enforced: true,
                },
                &secrets,
            ));
        }
        if response.status >= 500 {
            return Ok(finalize_diagnostic_outcome(
                EprocDiagnosticOutcome {
                    portal_id: portal.id.to_string(),
                    status: EprocDiagnosticStatus::PortalUnavailable,
                    detail: format!(
                        "Portal eproc/{court_label} respondeu com indisponibilidade (HTTP {}).",
                        response.status
                    ),
                    captcha_type: None,
                    retry_after_seconds: None,
                    status_code: Some(response.status),
                    steps_executed,
                    totp_submitted,
                    transport: client.transport_id().to_string(),
                    final_url: Some(effective_url),
                    client_cert: options.client_cert_metadata.clone(),
                    panel_summary: None,
                    read_only_enforced: true,
                },
                &secrets,
            ));
        }
        if !(200..300).contains(&response.status) {
            return Ok(finalize_diagnostic_outcome(
                EprocDiagnosticOutcome {
                    portal_id: portal.id.to_string(),
                    status: EprocDiagnosticStatus::PortalUnavailable,
                    detail: format!(
                        "Portal eproc/{court_label} respondeu HTTP {} inesperado para diagnóstico.",
                        response.status
                    ),
                    captcha_type: None,
                    retry_after_seconds: None,
                    status_code: Some(response.status),
                    steps_executed,
                    totp_submitted,
                    transport: client.transport_id().to_string(),
                    final_url: Some(effective_url),
                    client_cert: options.client_cert_metadata.clone(),
                    panel_summary: None,
                    read_only_enforced: true,
                },
                &secrets,
            ));
        }

        let html = &response.body;
        if let Some(captcha) = detect_eproc_captcha(html) {
            return Ok(finalize_diagnostic_outcome(
                EprocDiagnosticOutcome {
                    portal_id: portal.id.to_string(),
                    status: EprocDiagnosticStatus::CaptchaRequired,
                    detail: format!(
                        "CAPTCHA ({}) detectado no eproc/{court_label}; diagnóstico encerrado sem tentativa de contorno.",
                        captcha.as_str()
                    ),
                    captcha_type: Some(captcha),
                    retry_after_seconds: None,
                    status_code: Some(response.status),
                    steps_executed,
                    totp_submitted,
                    transport: client.transport_id().to_string(),
                    final_url: Some(effective_url),
                    client_cert: options.client_cert_metadata.clone(),
                    panel_summary: None,
                    read_only_enforced: true,
                },
                &secrets,
            ));
        }

        if html_is_waf_challenge(html) {
            return Ok(finalize_diagnostic_outcome(
                EprocDiagnosticOutcome {
                    portal_id: portal.id.to_string(),
                    status: EprocDiagnosticStatus::CaptchaRequired,
                    detail: format!(
                        "Desafio WAF/verificação humana detectado durante acesso ao eproc/{court_label}; diagnóstico encerrado sem tentativa de contorno."
                    ),
                    captcha_type: None,
                    retry_after_seconds: None,
                    status_code: Some(response.status),
                    steps_executed,
                    totp_submitted,
                    transport: client.transport_id().to_string(),
                    final_url: Some(effective_url),
                    client_cert: options.client_cert_metadata.clone(),
                    panel_summary: None,
                    read_only_enforced: true,
                },
                &secrets,
            ));
        }

        if html_requests_totp(html, &effective_url, options.totp_field_name.as_deref()) {
            let Some(code_raw) = options.totp_code.as_ref() else {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::TotpRequired,
                        detail: format!(
                            "Portal eproc/{court_label} solicitou código TOTP (segundo fator)."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            };
            if totp_submitted {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::TotpRequired,
                        detail: format!(
                            "Código TOTP enviado não foi aceito pelo portal eproc/{court_label}."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            let code_trimmed = code_raw.trim();
            if !is_valid_totp_code(code_trimmed) {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::TotpRequired,
                        detail: "Código TOTP informado possui formato inválido (esperados 6 a 8 dígitos)."
                            .to_string(),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted: false,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }

            let Some(form_spec) =
                parse_totp_form(html, &effective_url, options.totp_field_name.as_deref())
            else {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::TotpRequired,
                        detail: format!(
                            "Formulário TOTP do eproc/{court_label} não pôde ser reconhecido."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted: false,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            };

            record_url_secrets(&form_spec.action, &mut secrets);
            record_hidden_field_secrets(&form_spec.hidden_fields, &mut secrets);
            let totp_field_name = form_spec.totp_field.clone();
            let mut fields = form_spec.hidden_fields;
            fields.push((totp_field_name.clone(), code_trimmed.to_string()));
            {
                let refs = secret_refs(&secrets);
                ensure_eproc_totp_post_allowed(
                    &form_spec.action,
                    &fields,
                    &totp_field_name,
                    &refs,
                )?;
            }
            if let Err(reason) = reject_scheme_downgrade(&effective_url, &form_spec.action) {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: reason,
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted: false,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            if let Err(reason) =
                validate_diagnostic_url(&form_spec.action, portal, options.allow_loopback_http_test)
            {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: reason,
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted: false,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            let action_origin = parse_url(&form_spec.action)
                .map(|p| p.origin())
                .unwrap_or_default();
            if action_origin != effective_origin
                && client.has_client_identity()
                && !is_mtls_destination_allowed(
                    &form_spec.action,
                    portal,
                    &start_origin,
                    options.allow_loopback_http_test,
                    client,
                )
            {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::PortalUnavailable,
                        detail: "Destino de formulário TOTP cross-origin bloqueado com certificado cliente A1 (mTLS) ativo."
                            .to_string(),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted: false,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            if steps_executed >= max_steps {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::TotpRequired,
                        detail: format!(
                            "Portal eproc/{court_label} solicitou TOTP, mas o limite de etapas impediu o envio."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted: false,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: None,
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
            redirect_chain_visited.clear();
            step_redirect_hops = 0;
            current_url = form_spec.action;
            next_form = Some(PendingDiagForm {
                fields,
                kind: PendingFormKind::Totp(totp_field_name),
            });
            pending_totp_post = true;
            continue;
        }

        // Avaliar painel autenticado na origem do portal ANTES de procurar
        // controles de certificado, evitando que links/menus de "certificado"
        // dentro do painel já autenticado desviem o diagnóstico.
        if !html_looks_like_login(html)
            && is_portal_origin(
                &effective_origin,
                &start_origin,
                portal,
                options.allow_loopback_http_test,
            )
        {
            if let Some(summary) = extract_eproc_panel_summary(html, &secret_refs(&secrets)) {
                return Ok(finalize_diagnostic_outcome(
                    EprocDiagnosticOutcome {
                        portal_id: portal.id.to_string(),
                        status: EprocDiagnosticStatus::SessionValid,
                        detail: format!(
                            "Sessão autenticada e painel do eproc/{court_label} reconhecidos em modo somente leitura."
                        ),
                        captcha_type: None,
                        retry_after_seconds: None,
                        status_code: Some(response.status),
                        steps_executed,
                        totp_submitted,
                        transport: client.transport_id().to_string(),
                        final_url: Some(effective_url),
                        client_cert: options.client_cert_metadata.clone(),
                        panel_summary: Some(summary),
                        read_only_enforced: true,
                    },
                    &secrets,
                ));
            }
        }

        if client.has_client_identity() {
            if let Some(cert_action) = parse_cert_auth_action(
                html,
                &effective_url,
                portal,
                &start_origin,
                options.allow_loopback_http_test,
                client,
            ) {
                let (target_url, maybe_form, get_fields) = match cert_action {
                    CertAuthAction::GetLink(url) => (url, None, Vec::new()),
                    CertAuthAction::Form {
                        method: HttpMethod::Get,
                        action,
                        fields,
                    } => (append_query_fields(&action, &fields), None, fields),
                    CertAuthAction::Form {
                        method: HttpMethod::Post,
                        action,
                        fields,
                    } => (action, Some(fields), Vec::new()),
                };
                record_url_secrets(&target_url, &mut secrets);
                if let Some(ref fields) = maybe_form {
                    record_hidden_field_secrets(fields, &mut secrets);
                }
                if !get_fields.is_empty() {
                    record_hidden_field_secrets(&get_fields, &mut secrets);
                }
                {
                    let refs = secret_refs(&secrets);
                    if let Some(ref fields) = maybe_form {
                        ensure_eproc_cert_post_allowed(&target_url, fields, &refs)?;
                    } else {
                        ensure_eproc_read_only_form_with_secrets(
                            &target_url,
                            &get_fields,
                            None,
                            &refs,
                        )?;
                    }
                }
                if let Err(reason) = reject_scheme_downgrade(&effective_url, &target_url) {
                    return Ok(finalize_diagnostic_outcome(
                        EprocDiagnosticOutcome {
                            portal_id: portal.id.to_string(),
                            status: EprocDiagnosticStatus::PortalUnavailable,
                            detail: reason,
                            captcha_type: None,
                            retry_after_seconds: None,
                            status_code: Some(response.status),
                            steps_executed,
                            totp_submitted,
                            transport: client.transport_id().to_string(),
                            final_url: Some(effective_url),
                            client_cert: options.client_cert_metadata.clone(),
                            panel_summary: None,
                            read_only_enforced: true,
                        },
                        &secrets,
                    ));
                }
                if let Err(reason) =
                    validate_diagnostic_url(&target_url, portal, options.allow_loopback_http_test)
                {
                    return Ok(finalize_diagnostic_outcome(
                        EprocDiagnosticOutcome {
                            portal_id: portal.id.to_string(),
                            status: EprocDiagnosticStatus::PortalUnavailable,
                            detail: reason,
                            captcha_type: None,
                            retry_after_seconds: None,
                            status_code: Some(response.status),
                            steps_executed,
                            totp_submitted,
                            transport: client.transport_id().to_string(),
                            final_url: Some(effective_url),
                            client_cert: options.client_cert_metadata.clone(),
                            panel_summary: None,
                            read_only_enforced: true,
                        },
                        &secrets,
                    ));
                }
                let target_origin = parse_url(&target_url)
                    .map(|p| p.origin())
                    .unwrap_or_default();
                if !is_mtls_destination_allowed(
                    &target_url,
                    portal,
                    &start_origin,
                    options.allow_loopback_http_test,
                    client,
                ) {
                    return Ok(finalize_diagnostic_outcome(
                        EprocDiagnosticOutcome {
                            portal_id: portal.id.to_string(),
                            status: EprocDiagnosticStatus::PortalUnavailable,
                            detail: if target_origin != effective_origin {
                                "Destino de autenticação por certificado cross-origin bloqueado com certificado cliente A1 (mTLS) ativo."
                                    .to_string()
                            } else {
                                "Destino de autenticação por certificado fora da allowlist mTLS."
                                    .to_string()
                            },
                            captcha_type: None,
                            retry_after_seconds: None,
                            status_code: Some(response.status),
                            steps_executed,
                            totp_submitted,
                            transport: client.transport_id().to_string(),
                            final_url: Some(effective_url),
                            client_cert: options.client_cert_metadata.clone(),
                            panel_summary: None,
                            read_only_enforced: true,
                        },
                        &secrets,
                    ));
                }
                if !visited_cert_targets.contains(&target_url) && steps_executed < max_steps {
                    visited_cert_targets.insert(target_url.clone());
                    redirect_chain_visited.clear();
                    step_redirect_hops = 0;
                    current_url = target_url;
                    next_form = maybe_form.map(|fields| PendingDiagForm {
                        fields,
                        kind: PendingFormKind::CertPost,
                    });
                    continue;
                }
            }
        }

        if html_requires_pjeoffice(html) {
            return Ok(finalize_diagnostic_outcome(
                EprocDiagnosticOutcome {
                    portal_id: portal.id.to_string(),
                    status: EprocDiagnosticStatus::AuthRequired,
                    detail: format!(
                        "SSO do eproc/{court_label} exigiu assinatura local via PJeOffice (pjeoffice_required); mTLS TLS direto indisponível nesta etapa."
                    ),
                    captcha_type: None,
                    retry_after_seconds: None,
                    status_code: Some(response.status),
                    steps_executed,
                    totp_submitted,
                    transport: client.transport_id().to_string(),
                    final_url: Some(effective_url),
                    client_cert: options.client_cert_metadata.clone(),
                    panel_summary: None,
                    read_only_enforced: true,
                },
                &secrets,
            ));
        }

        if html_looks_like_login(html) {
            return Ok(finalize_diagnostic_outcome(
                EprocDiagnosticOutcome {
                    portal_id: portal.id.to_string(),
                    status: EprocDiagnosticStatus::AuthRequired,
                    detail: format!(
                        "Portal eproc/{court_label} apresentou tela de login; autenticação necessária."
                    ),
                    captcha_type: None,
                    retry_after_seconds: None,
                    status_code: Some(response.status),
                    steps_executed,
                    totp_submitted,
                    transport: client.transport_id().to_string(),
                    final_url: Some(effective_url),
                    client_cert: options.client_cert_metadata.clone(),
                    panel_summary: None,
                    read_only_enforced: true,
                },
                &secrets,
            ));
        }

        return Ok(finalize_diagnostic_outcome(
            EprocDiagnosticOutcome {
                portal_id: portal.id.to_string(),
                status: EprocDiagnosticStatus::PortalUnavailable,
                detail: format!(
                    "Resposta do portal eproc/{court_label} não correspondeu a painel, login, TOTP ou CAPTCHA reconhecido."
                ),
                captcha_type: None,
                retry_after_seconds: None,
                status_code: Some(response.status),
                steps_executed,
                totp_submitted,
                transport: client.transport_id().to_string(),
                final_url: Some(effective_url),
                client_cert: options.client_cert_metadata.clone(),
                panel_summary: None,
                read_only_enforced: true,
            },
            &secrets,
        ));
    }
}

// ---------------------------------------------------------------------
// Testes (fixtures sintéticas inline; integração lê tests/fixtures)
// ---------------------------------------------------------------------

#[cfg(test)]
mod test {
    use super::*;
    use crate::http::{HttpClient, HttpResponse, TransportError, TransportErrorCode};
    use std::cell::RefCell;

    const CNJ: &str = "5000001-79.2026.8.21.0016";
    const CNJ_DIGITS: &str = "50000017920268210016";
    const RAW_KEY: &str = "CHAVE-SINTETICA-TESTE-0001";
    const PORTAL_ID: &str = "tjrs-eproc-1g";

    const FORM_PLAIN: &str = r#"<!DOCTYPE html>
<html><body>
<form id="frmConsultaPublica" method="post" action="controlador.php?acao=processo_consulta_publica_chave%2Fconsultar&amp;acao_origem=processo_consulta_publica_chave%2Fconsultar&amp;acao_retorno=">
<input type="hidden" id="hdnInfraCaptcha" name="hdnInfraCaptcha" value="0" />
<input type="hidden" id="hdnInfraPrefixoCookie" name="hdnInfraPrefixoCookie" value="TRF4_Eproc_" />
<input type="text" id="txtNumProcesso" name="txtNumProcesso" value="" />
<input type="number" id="txtNumChaveDocumento" name="txtNumChaveDocumento" value="" />
<button type="submit" id="btnConsultar" name="btnConsultar" value="Consultar">Consultar</button>
</form></body></html>"#;

    const FORM_CAPTCHA_IMAGE: &str = r#"<form method="post" action="controlador.php?acao=x">
<div id="divInfraCaptcha"><img src="data:image/png;base64,AAAA" /><input type="text" id="txtInfraCaptcha" name="txtInfraCaptcha" /></div>
<input type="text" name="txtNumProcesso" value="" />
<input type="text" name="txtNumChaveDocumento" value="" />
</form>"#;

    const RESP_OK: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Consulta Pública de Processos — eproc</title></head>
<body>
<h1>Consulta Pública de Processos</h1>
<table class="infraTable">
<tr><th>Classe</th><td id="txtClasse">PROCEDIMENTO COMUM CÍVEL</td></tr>
<tr><th>Competência</th><td id="txtCompetencia">CÍVEL</td></tr>
<tr><th>Data de autuação</th><td id="txtAutuacao">10/02/2026</td></tr>
<tr><th>Órgão Julgador</th><td id="txtOrgaoJulgador">1ª Vara Cível da Comarca Teste</td></tr>
<tr><th>Juiz(a)</th><td id="txtMagistrado">Magistrado Teste</td></tr>
<tr><th>Situação</th><td id="txtSituacao">ATIVO</td></tr>
<tr><th>Valor da Causa</th><td>R$ 75.000,00</td></tr>
</table>
<p>Número do processo: 5000001-79.2026.8.21.0016</p>
<table id="tblPartesERepresentantes">
<tr><th>Polo Ativo</th><th>Polo Passivo</th></tr>
<tr>
<td>CLIENTE TESTE (000.000.000-00) ADVOGADA TESTE RS000000 Tipo de Usuário: ADVOGADO</td>
<td>EMPRESA TESTE S/A (00.000.000/0001-00) ADVOGADO TESTE RS000001 Tipo de Usuário: ADVOGADO</td>
</tr>
</table>
<table id="tblEventos">
<tr><th>Seq.</th><th>Data</th><th>Evento</th><th>Usuário</th><th>Documento</th></tr>
<tr><td>3</td><td>15/09/2026 14:30</td><td>Juntada de petição</td><td>Servidor Teste</td><td><a href="externo_controlador.php?acao=acessar_documento&amp;id_documento=1002">PET2</a></td></tr>
<tr><td>2</td><td>01/03/2026 09:15</td><td>Despacho inicial</td><td>Magistrado Teste</td><td><a href="externo_controlador.php?acao=acessar_documento&amp;id_documento=1001">DEC1</a></td></tr>
<tr><td>1</td><td>10/02/2026 16:00</td><td>Distribuição</td><td>Sistema</td><td><a href="externo_controlador.php?acao=acessar_documento&amp;id_documento=1000">INIC1</a></td></tr>
</table>
</body></html>"#;

    struct FakeTransport {
        responses: Vec<HttpResponse>,
        calls: RefCell<Vec<HttpRequest>>,
    }

    impl FakeTransport {
        fn new(responses: Vec<HttpResponse>) -> Self {
            Self {
                responses,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl HttpClient for FakeTransport {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            self.calls.borrow_mut().push(request.clone());
            let indice = self.calls.borrow().len() - 1;
            Ok(self.responses.get(indice).cloned().unwrap_or_else(|| {
                self.responses
                    .last()
                    .cloned()
                    .unwrap_or_else(|| HttpResponse::new(200, ""))
            }))
        }
    }

    fn resposta_ok() -> HttpResponse {
        let mut resp = HttpResponse::new(200, RESP_OK);
        resp.final_url = Some(
            "https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=processo_consulta_publica"
                .to_string(),
        );
        resp
    }

    #[test]
    fn registro_de_portais_e_aliases() {
        assert_eq!(EPROC_PORTALS.len(), 21);
        assert_eq!(
            normalize_eproc_portal_id("eproc-tjrs-1g").as_deref(),
            Some("tjrs-eproc-1g")
        );
        assert_eq!(normalize_eproc_portal_id(" inexistente "), None);
        let tjrs = get_eproc_portal("tjrs-eproc-1g").unwrap();
        assert_eq!(tjrs.court, "TJRS");
        assert_eq!(tjrs.public_captcha, "image");
        assert!(tjrs.live_sync_verified);
        assert!(tjrs.public_key_supported());
        assert_eq!(get_eproc_portal("tjsp-eproc-1g").unwrap().status, "partial");
        assert!(!get_eproc_portal("tjsp-eproc-1g")
            .unwrap()
            .public_key_supported());
        let candidatos = portals_for_cnj(CNJ);
        assert_eq!(
            candidatos.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec!["tjrs-eproc-1g", "tjrs-eproc-2g"]
        );
        assert!(portals_for_cnj("123").is_empty());
    }

    #[test]
    fn formulario_captcha_e_requisicoes() {
        let portal = get_eproc_portal(PORTAL_ID).unwrap();
        let form_req = build_eproc_public_key_form_request(portal).unwrap();
        assert_eq!(form_req.method, HttpMethod::Get);
        assert_eq!(
            form_req.url,
            "https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=processo_consulta_publica_chave/consultar"
        );
        let form = parse_eproc_public_key_form(FORM_PLAIN, portal.base_url).unwrap();
        assert_eq!(
            form.action,
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=processo_consulta_publica_chave%2Fconsultar&acao_origem=processo_consulta_publica_chave%2Fconsultar&acao_retorno="
        );
        assert_eq!(form.field("hdnInfraCaptcha"), Some("0"));
        assert_eq!(form.process_field, "txtNumProcesso");
        assert_eq!(form.key_field, "txtNumChaveDocumento");

        let search =
            build_eproc_public_key_search_request(portal, CNJ, RAW_KEY, Some(&form)).unwrap();
        assert_eq!(search.method, HttpMethod::Post);
        assert_eq!(search.url, form.action);
        assert_eq!(search.form_field("txtNumProcesso"), Some(CNJ));
        assert_eq!(search.form_field("txtNumChaveDocumento"), Some(RAW_KEY));
        assert_eq!(search.form_field("hdnInfraCaptcha"), Some("0"));
        let debug = format!("{search:?}");
        assert!(!debug.contains(RAW_KEY));
        assert!(debug.contains("***"));

        let fallback = build_eproc_public_key_search_request(portal, CNJ, RAW_KEY, None).unwrap();
        assert_eq!(
            fallback.url,
            "https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=processo_consulta_publica"
        );
        assert_eq!(
            fallback.form_field("acao"),
            Some("processo_consulta_publica")
        );
        assert_eq!(fallback.form_field("txtNumChaveDocumento"), Some(RAW_KEY));

        let legacy_form =
            "<form action='/x'><input name='txtNumProcesso'><input name='txtChaveAcesso'></form>";
        let form_legado =
            parse_eproc_public_key_form(legacy_form, "https://eproc1g.tjrs.jus.br/eproc/").unwrap();
        assert_eq!(form_legado.key_field, "txtChaveAcesso");
        assert!(parse_eproc_public_key_form(
            "<form action='/x'><input name='outro'></form>",
            "https://x.test/"
        )
        .is_none());
        assert!(parse_eproc_public_key_form("sem form", "https://x.test/").is_none());

        let turnstile = r#"<div class="cf-turnstile"></div>"#;
        assert_eq!(
            detect_eproc_captcha(turnstile),
            Some(CaptchaType::Turnstile)
        );
        let hcaptcha = r#"<div class="h-captcha" data-sitekey="x"></div>"#;
        assert_eq!(detect_eproc_captcha(hcaptcha), Some(CaptchaType::Hcaptcha));
        assert_eq!(
            detect_eproc_captcha(FORM_CAPTCHA_IMAGE),
            Some(CaptchaType::Image)
        );
        assert_eq!(detect_eproc_captcha(FORM_PLAIN), None);
        assert_eq!(detect_eproc_captcha(""), None);
    }

    #[test]
    fn capa_sigilo_partes_movimentos_documentos() {
        let detalhes = parse_eproc_case_details(RESP_OK);
        assert_eq!(detalhes.number, CNJ);
        assert_eq!(detalhes.cnj, CNJ_DIGITS);
        assert_eq!(detalhes.action_class, "PROCEDIMENTO COMUM CÍVEL");
        assert_eq!(detalhes.competence, "CÍVEL");
        assert_eq!(detalhes.distribution_date, "10/02/2026");
        assert_eq!(detalhes.judicial_unit, "1ª Vara Cível da Comarca Teste");
        assert_eq!(detalhes.judge, "Magistrado Teste");
        assert_eq!(detalhes.status, "ATIVO");
        assert_eq!(detalhes.case_value, "R$ 75.000,00");
        assert_eq!(detalhes.secrecy_level, 0);
        assert!(!detalhes.secrecy_explicit);

        let sigilo = r#"<input id="txtNivelSigilo" value="2"><p>Nível de Sigilo: 2</p>"#;
        let s = extract_process_secrecy(sigilo);
        assert_eq!(s.level, 2);
        assert!(s.explicit);
        assert_eq!(describe_process_secrecy(2), "Segredo de Justiça (Nível 2)");
        assert_eq!(describe_process_secrecy(0), "");
        let rotulo_doc = "<p>Sem Sigilo (Nível 0)</p>";
        assert_eq!(
            extract_process_secrecy(rotulo_doc),
            ProcessSecrecy {
                level: 0,
                explicit: false
            }
        );
        let gaia = "<p>O Gaia Assistente está indisponível devido ao nível de sigilo deste processo (3)</p>";
        assert_eq!(extract_process_secrecy(gaia).level, 3);

        assert_eq!(
            extract_eproc_access_key(r#"<input id="txtChaveProcesso" value="ABC123XYZ" />"#)
                .as_deref(),
            Some("ABC123XYZ")
        );
        assert_eq!(
            extract_eproc_access_key(r#"<span id="spnChaveProcesso">987654321012</span>"#)
                .as_deref(),
            Some("987654321012")
        );
        assert_eq!(
            extract_eproc_access_key(r#"<div data-chave="chave123456"></div>"#).as_deref(),
            Some("chave123456")
        );
        assert_eq!(
            extract_eproc_access_key("buscarChaveProcesso('123456789')").as_deref(),
            Some("123456789")
        );
        assert_eq!(
            extract_eproc_access_key("<p>Chave do Processo: 123456789</p>").as_deref(),
            Some("123456789")
        );
        assert!(extract_eproc_access_key("<p>Chave: processo</p>").is_none());

        let partes = parse_eproc_parties(RESP_OK);
        assert_eq!(partes.len(), 4);
        assert_eq!(partes[0].role, "AUTOR");
        assert_eq!(partes[0].name, "CLIENTE TESTE");
        assert_eq!(partes[0].document_number.as_deref(), Some("000.000.000-00"));
        assert_eq!(partes[1].role, "ADVOGADO");
        assert_eq!(partes[1].name, "ADVOGADA TESTE");
        assert_eq!(partes[1].oab.as_deref(), Some("RS000000"));
        assert_eq!(partes[2].role, "RÉU");
        assert_eq!(partes[2].name, "EMPRESA TESTE S/A");
        assert_eq!(partes[3].oab.as_deref(), Some("RS000001"));

        let fallback_html = r#"<table class="infraTable"><tr><th>Polo</th><th>Nome</th></tr>
<tr><td>Autor</td><td>Cliente Teste (000.000.000-00) OAB/RS 000000</td><td>x</td></tr>
<tr><td>Réu</td><td>Empresa Teste</td><td>y</td></tr></table>"#;
        let fallback = parse_eproc_parties(fallback_html);
        assert_eq!(fallback.len(), 2);
        assert_eq!(fallback[0].pole, "ACTIVE");
        assert_eq!(fallback[0].oab.as_deref(), Some("RS000000"));
        assert_eq!(fallback[1].pole, "PASSIVE");
        assert_eq!(fallback[1].name, "Empresa Teste");

        let movimentos = parse_eproc_movements(RESP_OK);
        assert_eq!(
            movimentos.iter().map(|m| m.sequence).collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
        assert_eq!(
            movimentos[0].occurred_at.as_deref(),
            Some("2026-09-15T14:30:00.000Z")
        );
        assert_eq!(movimentos[0].description, "Juntada de petição");
        assert_eq!(movimentos[0].user, "Servidor Teste");
        assert_eq!(movimentos[0].documents.len(), 1);
        assert_eq!(movimentos[0].documents[0].title, "PET2");
        assert_eq!(
            movimentos[0].documents[0].url.as_deref(),
            Some("externo_controlador.php?acao=acessar_documento&id_documento=1002")
        );

        let documentos = parse_eproc_documents(RESP_OK);
        assert_eq!(documentos.len(), 3);
        assert_eq!(documentos[0].id, "1002");
        assert_eq!(documentos[0].title, "PET2");
        assert_eq!(documentos[0].kind, "ANEXO");
        assert_eq!(
            documentos[0].availability,
            EprocDocumentAvailability::Available
        );
        let badges = parse_eproc_documents(
            "<table><tr><td>INIC1</td><td>DEC2</td><td>CPF</td></tr></table>",
        );
        assert_eq!(badges.len(), 2);
        assert_eq!(badges[0].id, "INIC1");
        assert!(badges[0].access_url.is_none());
        let pdf =
            parse_eproc_documents(r#"<a href="download?arquivo=x.pdf&sigilo=1">Petição PDF</a>"#);
        assert_eq!(pdf.len(), 1);
        assert_eq!(pdf[0].kind, "PDF");
        assert_eq!(pdf[0].availability, EprocDocumentAvailability::Restricted);
    }

    #[test]
    fn interpretacao_classifica_falhas_e_confirma_sucesso() {
        let ok = interpret_eproc_key_search_response(RESP_OK, CNJ, 200).unwrap();
        assert_eq!(ok.cnj, CNJ_DIGITS);
        assert_eq!(ok.metadata.action_class, "PROCEDIMENTO COMUM CÍVEL");
        assert_eq!(ok.parties.len(), 4);
        assert_eq!(ok.movements.len(), 3);
        assert_eq!(ok.documents.len(), 3);
        assert!(ok.structure.cover_recognized);
        assert!(ok.structure.events_recognized);

        let casos: [(&str, EprocSearchFailureReason); 11] = [
            (
                "<p>Chave de acesso inválida. Confira a chave informada e tente novamente.</p>",
                EprocSearchFailureReason::KeyInvalid,
            ),
            (
                "<p>Chave de acesso expirada ou revogada.</p>",
                EprocSearchFailureReason::KeyExpired,
            ),
            (
                "<p>Processo não encontrado para os dados informados.</p>",
                EprocSearchFailureReason::NotFound,
            ),
            (
                "<p>Informe os caracteres da imagem.</p>",
                EprocSearchFailureReason::CaptchaRequired,
            ),
            (
                "<p>Verificação humana necessária.</p>",
                EprocSearchFailureReason::HumanRequired,
            ),
            (
                "<p>Sua sessão foi encerrada. Por favor, inicie uma nova sessão.</p>",
                EprocSearchFailureReason::AuthRequired,
            ),
            (
                "<p>Muitas consultas; tente novamente mais tarde.</p>",
                EprocSearchFailureReason::RateLimited,
            ),
            (
                "<html><body><p>qualquer</p></body></html>",
                EprocSearchFailureReason::ParseError,
            ),
            (
                "<table class='infraTable'><tr><th>Classe</th><td id='txtClasse'>X</td></tr></table><p>Número do processo: 5000002-64.2026.8.21.0016</p>",
                EprocSearchFailureReason::ParseError,
            ),
            (
                "<table class='infraTable'><tr><th>Classe</th><td id='txtClasse'>X</td></tr></table><p>Número do processo: 5000001-79.2026.8.21.0016</p><p>Processo em segredo de justiça. Acesso restrito às partes.</p>",
                EprocSearchFailureReason::DocumentRestricted,
            ),
            (
                "<html><body><p>Número do processo: 5000001-79.2026.8.21.0016</p></body></html>",
                EprocSearchFailureReason::ParseError,
            ),
        ];
        for (html, esperado) in casos {
            let falha = interpret_eproc_key_search_response(html, CNJ, 200).unwrap_err();
            assert_eq!(falha.reason, esperado, "html: {html}");
            assert!(!falha.error.is_empty());
        }
        let divergente = interpret_eproc_key_search_response(
            "<table class='infraTable'><tr><td id='txtClasse'>X</td></tr></table><p>5000002-64.2026.8.21.0016</p>",
            CNJ,
            200,
        )
        .unwrap_err();
        assert_eq!(divergente.reason, EprocSearchFailureReason::ParseError);
        assert!(divergente.error.contains("divergente"));
        assert!(!divergente.error.contains(RAW_KEY));

        assert_eq!(
            interpret_eproc_key_search_response("", CNJ, 429)
                .unwrap_err()
                .reason,
            EprocSearchFailureReason::RateLimited
        );
        assert_eq!(
            interpret_eproc_key_search_response("", CNJ, 401)
                .unwrap_err()
                .reason,
            EprocSearchFailureReason::AuthRequired
        );
        assert_eq!(
            interpret_eproc_key_search_response("", CNJ, 503)
                .unwrap_err()
                .reason,
            EprocSearchFailureReason::PortalUnavailable
        );
        assert_eq!(
            interpret_eproc_key_search_response(RESP_OK, CNJ, 429)
                .unwrap_err()
                .reason,
            EprocSearchFailureReason::RateLimited
        );
        assert_eq!(
            interpret_eproc_key_search_response(RESP_OK, CNJ, 404)
                .unwrap_err()
                .reason,
            EprocSearchFailureReason::PortalUnavailable
        );
    }

    #[test]
    fn pagina_restrita_bloqueia_mesmo_com_tabela_e_nivel_sigilo() {
        let com_tabela = RESP_OK.replace(
            "<body>",
            "<body><p>Processo em segredo de justiça. Acesso restrito às partes.</p>",
        );
        let falha = interpret_eproc_key_search_response(&com_tabela, CNJ, 200).unwrap_err();
        assert_eq!(falha.reason, EprocSearchFailureReason::DocumentRestricted);

        let com_nivel = RESP_OK.replace("<body>", r#"<body><input id="txtNivelSigilo" value="2">"#);
        let falha = interpret_eproc_key_search_response(&com_nivel, CNJ, 200).unwrap_err();
        assert_eq!(falha.reason, EprocSearchFailureReason::DocumentRestricted);
    }

    #[test]
    fn redacao_de_segredo_em_json() {
        let original = serde_json::json!({
            "cnj": CNJ_DIGITS,
            "accessKey": RAW_KEY,
            "nested": {"chaveAcesso": RAW_KEY, "lista": [{"processAccessKey": RAW_KEY, "ok": true}]}
        });
        let limpo = redact_eproc_secrets(&original);
        let texto = limpo.to_string();
        assert!(!texto.contains(RAW_KEY));
        assert!(!texto.contains("accessKey"));
        assert!(!texto.contains("chaveAcesso"));
        assert!(texto.contains(CNJ_DIGITS));
    }

    #[test]
    fn fluxo_completo_com_transporte_sintetico_e_sem_chave_no_resultado() {
        let mut form_com_cookie = HttpResponse::new(200, FORM_PLAIN);
        form_com_cookie.headers.push((
            "Set-Cookie".to_string(),
            "JSESSIONID=sessao-sintetica; Path=/".to_string(),
        ));
        let transport = FakeTransport::new(vec![form_com_cookie, resposta_ok()]);
        let resultado = search_eproc_public_key(
            &transport,
            PORTAL_ID,
            CNJ,
            RAW_KEY,
            "2026-09-18T12:00:00.000Z",
        )
        .unwrap();
        assert_eq!(resultado.portal_id, PORTAL_ID);
        assert_eq!(resultado.cnj, CNJ_DIGITS);
        assert_eq!(resultado.source, EPROC_PUBLIC_SEARCH_SOURCE);
        assert_eq!(resultado.collected_at, "2026-09-18T12:00:00.000Z");
        assert_eq!(resultado.metadata.action_class, "PROCEDIMENTO COMUM CÍVEL");
        assert_eq!(resultado.parties.len(), 4);
        assert_eq!(resultado.documents.len(), 3);
        assert_eq!(resultado.provenance.transport, "injected");
        assert!(resultado.provenance.validation.cnj_matched);
        assert!(resultado.provenance.validation.events_recognized);
        assert_eq!(resultado.provenance.redirects, 0);

        let chamadas = transport.calls.borrow();
        assert_eq!(chamadas.len(), 2);
        assert_eq!(chamadas[0].method, HttpMethod::Get);
        assert!(chamadas[0]
            .url
            .ends_with("acao=processo_consulta_publica_chave/consultar"));
        assert_eq!(chamadas[1].method, HttpMethod::Post);
        assert_eq!(
            chamadas[1].url,
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=processo_consulta_publica_chave%2Fconsultar&acao_origem=processo_consulta_publica_chave%2Fconsultar&acao_retorno="
        );
        assert_eq!(chamadas[1].form_field("txtNumProcesso"), Some(CNJ));
        assert_eq!(
            chamadas[1].form_field("txtNumChaveDocumento"),
            Some(RAW_KEY)
        );
        assert_eq!(
            chamadas[1].header("Referer"),
            Some(chamadas[0].url.as_str())
        );
        assert_eq!(
            chamadas[1].header("Cookie"),
            Some("JSESSIONID=sessao-sintetica"),
            "cookies do GET do formulário devem seguir no POST da consulta"
        );
        assert_eq!(resultado.metadata.secrecy_level, 0);
        let json = serde_json::to_string(&resultado).unwrap();
        assert!(!json.contains(RAW_KEY));
        assert!(!json.contains("sessao-sintetica"));
    }

    #[test]
    fn captcha_encerra_sem_post_e_falha_redige_chave() {
        let captcha_transport =
            FakeTransport::new(vec![HttpResponse::new(200, FORM_CAPTCHA_IMAGE)]);
        let falha = search_eproc_public_key(
            &captcha_transport,
            PORTAL_ID,
            CNJ,
            RAW_KEY,
            "2026-09-18T12:00:00.000Z",
        )
        .unwrap_err();
        assert_eq!(falha.reason, EprocSearchFailureReason::CaptchaRequired);
        assert_eq!(falha.captcha_type, Some(CaptchaType::Image));
        assert_eq!(falha.error_code.as_deref(), Some("CAPTCHA_REQUIRED"));
        assert_eq!(captcha_transport.calls.borrow().len(), 1);

        let erro_transporte = search_eproc_public_key(
            &FalhaTransporte,
            PORTAL_ID,
            CNJ,
            RAW_KEY,
            "2026-09-18T12:00:00.000Z",
        )
        .unwrap_err();
        assert_eq!(
            erro_transporte.reason,
            EprocSearchFailureReason::PortalUnavailable
        );
        assert_eq!(erro_transporte.error_code.as_deref(), Some("TIMEOUT"));
        assert!(!erro_transporte.error.contains(RAW_KEY));

        assert_eq!(
            search_eproc_public_key(&FakeTransport::new(vec![]), PORTAL_ID, "123", RAW_KEY, "x")
                .unwrap_err()
                .error_code
                .as_deref(),
            Some("INVALID_CNJ")
        );
        assert_eq!(
            search_eproc_public_key(
                &FakeTransport::new(vec![]),
                "portal-inexistente",
                CNJ,
                RAW_KEY,
                "x"
            )
            .unwrap_err()
            .error_code
            .as_deref(),
            Some("UNKNOWN_PORTAL")
        );
        assert_eq!(
            search_eproc_public_key(&FakeTransport::new(vec![]), PORTAL_ID, CNJ, "", "x")
                .unwrap_err()
                .error_code
                .as_deref(),
            Some("MISSING_ACCESS_KEY")
        );
        // CNJ com DV errado é recusado antes de qualquer transporte.
        assert_eq!(
            search_eproc_public_key(
                &FakeTransport::new(vec![]),
                PORTAL_ID,
                "50000010020268210016",
                RAW_KEY,
                "x"
            )
            .unwrap_err()
            .error_code
            .as_deref(),
            Some("INVALID_CNJ")
        );
    }

    struct FalhaTransporte;
    impl HttpClient for FalhaTransporte {
        fn execute(&self, _request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            Err(TransportError::new(
                TransportErrorCode::Timeout,
                format!("tempo esgotado ao transmitir {RAW_KEY}"),
            ))
        }
    }

    #[test]
    fn requisicao_somente_leitura_e_allowlist() {
        let portal = get_eproc_portal(PORTAL_ID).unwrap();
        let req = build_eproc_public_key_form_request(portal).unwrap();
        assert!(is_read_only_eproc_request(&req, portal));
        let post = build_eproc_public_key_search_request(portal, CNJ, RAW_KEY, None).unwrap();
        assert!(is_read_only_eproc_request(&post, portal));
        let outro_host = HttpRequest::get("https://eproc2g.tjrs.jus.br/eproc/");
        assert!(!is_read_only_eproc_request(&outro_host, portal));
        let exemplo = HttpRequest::get("https://exemplo.test/");
        assert!(!is_read_only_eproc_request(&exemplo, portal));

        let hostil = EprocPortal {
            base_url: "http://eproc1g.tjrs.jus.br/eproc/",
            ..*portal
        };
        assert!(matches!(
            build_eproc_public_key_form_request(&hostil),
            Err(JudicialError::EndpointNotAllowed)
        ));
        let sem_path = EprocPortal {
            public_search_path: "",
            ..*portal
        };
        assert!(build_eproc_public_key_form_request(&sem_path).is_ok());
    }

    #[test]
    fn regressao_formulario_irreconhecido_e_cnj_sozinho_nao_sao_sucesso() {
        let so_cnj =
            "<html><body><p>Número do processo: 5000001-79.2026.8.21.0016</p></body></html>";
        let falha = interpret_eproc_key_search_response(so_cnj, CNJ, 200)
            .expect_err("HTML só com CNJ não pode ser sucesso");
        assert_eq!(falha.reason, EprocSearchFailureReason::ParseError);
        assert_eq!(
            falha.error,
            "Estrutura da consulta pública não reconhecida."
        );

        let transport = FakeTransport::new(vec![HttpResponse::new(200, so_cnj)]);
        let falha_fluxo = search_eproc_public_key(
            &transport,
            PORTAL_ID,
            CNJ,
            RAW_KEY,
            "2026-09-18T12:00:00.000Z",
        )
        .expect_err("GET sem formulário reconhecido deve falhar");
        assert_eq!(falha_fluxo.reason, EprocSearchFailureReason::ParseError);
        assert_eq!(
            falha_fluxo.error_code.as_deref(),
            Some("FORM_NOT_RECOGNIZED")
        );
        assert_eq!(
            transport.calls.borrow().len(),
            1,
            "não pode haver POST cego"
        );
        assert!(!falha_fluxo.error.contains(RAW_KEY));
        assert!(!format!("{falha_fluxo:?}").contains(RAW_KEY));
    }

    #[test]
    fn debug_de_formulario_redige_hidden_e_chave() {
        let html = r#"<form action="controlador.php?acao=x">
<input type="hidden" name="javax.faces.ViewState" value="ESTADO-OCULTO-123" />
<input type="hidden" name="_csrf" value="CSRF-OCULTO-456" />
<input type="hidden" name="hdnInfraPrefixoCookie" value="COOKIE-PREFIXO-789" />
<input type="text" name="txtNumProcesso" value="" />
<input type="text" name="txtNumChaveDocumento" value="" />
</form>"#;
        let form = parse_eproc_public_key_form(html, "https://eproc1g.tjrs.jus.br/eproc/").unwrap();
        let debug = format!("{form:?}");
        assert!(!debug.contains("ESTADO-OCULTO-123"));
        assert!(!debug.contains("CSRF-OCULTO-456"));
        assert!(!debug.contains("COOKIE-PREFIXO-789"));
        assert!(debug.contains("txtNumChaveDocumento"));
        let req = build_eproc_public_key_search_request(
            get_eproc_portal(PORTAL_ID).unwrap(),
            CNJ,
            "CHAVE-OCULTA-999",
            Some(&form),
        )
        .unwrap();
        let debug_req = format!("{req:?}");
        assert!(!debug_req.contains("CHAVE-OCULTA-999"));
    }

    #[test]
    fn serde_camel_case_dos_contratos_eproc() {
        let falha = EprocSearchFailure::new(
            EprocSearchFailureReason::PortalUnavailable,
            "falha sintética",
        )
        .with_context(Some("tjrs-eproc-1g"), Some(CNJ_DIGITS))
        .with_error_code("TIMEOUT")
        .with_captcha(CaptchaType::Image);
        let valor = serde_json::to_value(&falha).unwrap();
        assert_eq!(valor["reason"], "PORTAL_UNAVAILABLE");
        assert_eq!(valor["portalId"], "tjrs-eproc-1g");
        assert_eq!(valor["errorCode"], "TIMEOUT");
        assert_eq!(valor["captchaType"], "image");
        assert!(valor.get("portal_id").is_none());
        assert!(valor.get("error_code").is_none());
        assert!(valor.get("captcha_type").is_none());

        let documento = EprocDocument {
            id: "1".to_string(),
            title: "PET1".to_string(),
            kind: "PDF".to_string(),
            access_url: Some("https://eproc1g.tjrs.jus.br/eproc/doc.pdf".to_string()),
            availability: EprocDocumentAvailability::Available,
        };
        let valor_doc = serde_json::to_value(&documento).unwrap();
        assert_eq!(valor_doc["type"], "PDF");
        assert!(valor_doc.get("kind").is_none());
        assert_eq!(
            valor_doc["accessUrl"],
            "https://eproc1g.tjrs.jus.br/eproc/doc.pdf"
        );

        let portal = get_eproc_portal("tjrs-eproc-1g").unwrap();
        let valor_portal = serde_json::to_value(portal).unwrap();
        assert_eq!(
            valor_portal["baseUrl"],
            "https://eproc1g.tjrs.jus.br/eproc/"
        );
        assert_eq!(
            valor_portal["publicSearchPath"],
            "externo_controlador.php?acao=processo_consulta_publica"
        );
        assert_eq!(valor_portal["liveSyncVerified"], true);
        assert_eq!(valor_portal["publicCaptcha"], "image");
        assert!(valor_portal.get("base_url").is_none());
        assert!(valor_portal.get("public_search_path").is_none());
        assert!(valor_portal.get("live_sync_verified").is_none());
    }

    #[test]
    fn parsers_eproc_bordas_e_html_vazio() {
        let vazio = parse_eproc_case_details("");
        assert_eq!(vazio, EprocCaseDetails::default());
        assert_eq!(vazio.status, "");
        let pagina =
            parse_eproc_case_details("<p>Número do processo: 5000001-79.2026.8.21.0016</p>");
        assert_eq!(pagina.status, "ATIVO");

        let quatro_celulas = "<table id='tblEventos'><tr><th>Seq.</th><th>Data</th><th>Evento</th><th>Documento</th></tr><tr><td>1</td><td>10/02/2026 12:00</td><td>Distribuição</td><td>Sistema</td></tr></table>";
        let mov = parse_eproc_movements(quatro_celulas);
        assert_eq!(mov.len(), 1);
        assert_eq!(
            mov[0].user, "",
            "sem coluna de usuário e sem 5 células não inventa usuário"
        );
        let cinco_celulas = "<table id='tblEventos'><tr><td>2</td><td>10/02/2026 12:00</td><td>Despacho</td><td>Servidor Teste</td><td>DEC1</td></tr></table>";
        let mov5 = parse_eproc_movements(cinco_celulas);
        assert_eq!(mov5.len(), 1);
        assert_eq!(mov5[0].user, "Servidor Teste");
    }

    #[test]
    fn b1_guarda_somente_leitura_rejeita_processo_e_acesso_sem_falso_positivo_sso() {
        let blocked_actions = [
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=processo_distribuir",
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=processo_baixar",
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=processo_concluir",
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=processo_vincular",
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=acesso_conceder",
        ];
        for url in blocked_actions {
            let totp_fields = vec![("otp".to_string(), "123456".to_string())];
            assert!(
                ensure_eproc_totp_post_allowed(url, &totp_fields, "otp", &[]).is_err(),
                "POST TOTP deveria falhar fechado para {url}"
            );
            assert!(
                ensure_eproc_cert_post_allowed(url, &[], &[]).is_err(),
                "POST cert deveria falhar fechado para {url}"
            );
        }

        let allowed_totp = [
            "https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=SSO/login",
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=entrar_sso",
            "https://sso.cloud.pje.jus.br/auth/realms/pje/login-actions/authenticate",
            "https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth",
            "https://eproc1g.tjrs.jus.br/eproc/autenticacao_2fa.php",
        ];
        for url in allowed_totp {
            let totp_fields = vec![("otp".to_string(), "123456".to_string())];
            assert!(
                ensure_eproc_totp_post_allowed(url, &totp_fields, "otp", &[]).is_ok(),
                "POST TOTP legítimo deveria ser permitido para {url}"
            );
        }
    }

    #[test]
    fn i2_parse_totp_e_cert_nao_herdam_base_query_nem_fragmento() {
        let base_oidc = "https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth?kc_idp_hint=tjrs&state=SECRET_STATE&code=SECRET_CODE#secfrag";
        let html_rel = r#"<form id="kc-otp-login-form" method="post" action="/auth/realms/pje/login-actions/authenticate#frag"><input name="otp" type="text"></form>"#;
        let form = parse_totp_form(html_rel, base_oidc, None).expect("form totp");
        assert_eq!(
            form.action,
            "https://sso.cloud.pje.jus.br/auth/realms/pje/login-actions/authenticate"
        );
        assert!(!form.action.contains("SECRET_STATE"));
        assert!(!form.action.contains("SECRET_CODE"));
        assert!(!form.action.contains('#'));

        let html_empty = r#"<form id="kc-otp-login-form" method="post" action=""><input name="otp" type="text"></form>"#;
        let form_empty = parse_totp_form(html_empty, base_oidc, None).expect("form empty action");
        assert!(!form_empty.action.contains("#secfrag"));
        assert!(form_empty.action.contains("kc_idp_hint=tjrs"));

        struct DummyMtlsClient;
        impl HttpClient for DummyMtlsClient {
            fn execute(&self, _: &HttpRequest) -> Result<HttpResponse, TransportError> {
                unreachable!()
            }
            fn has_client_identity(&self) -> bool {
                true
            }
            fn allows_mtls_origin(&self, _: &str) -> Option<bool> {
                Some(true)
            }
        }
        let portal = get_eproc_portal("tjrs-eproc-1g").unwrap();
        let base_cb = "https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=SSO/callback&code=SECRET_CODE&state=SECRET_STATE#frag";
        let html_link =
            r#"<a href="/realms/tjrs/certificado#f">Entrar com Certificado Digital</a>"#;
        let cert_action = parse_cert_auth_action(
            html_link,
            base_cb,
            portal,
            "https://eproc1g.tjrs.jus.br",
            false,
            &DummyMtlsClient,
        )
        .expect("cert action");
        match cert_action {
            CertAuthAction::GetLink(url) => {
                assert_eq!(url, "https://eproc1g.tjrs.jus.br/realms/tjrs/certificado");
                assert!(!url.contains("SECRET_CODE"));
                assert!(!url.contains("SECRET_STATE"));
                assert!(!url.contains('#'));
            }
            CertAuthAction::Form { .. } => panic!("esperava GetLink"),
        }
    }

    #[test]
    fn i3_parse_cert_auth_action_button_onclick_faq_e_get_form() {
        struct DummyMtlsClient;
        impl HttpClient for DummyMtlsClient {
            fn execute(&self, _: &HttpRequest) -> Result<HttpResponse, TransportError> {
                unreachable!()
            }
            fn has_client_identity(&self) -> bool {
                true
            }
            fn allows_mtls_origin(&self, origin: &str) -> Option<bool> {
                Some(
                    origin.contains("keycloak-httpd-mtls.tjrs.jus.br")
                        || origin.contains("sso.cloud.pje.jus.br"),
                )
            }
        }
        let portal = get_eproc_portal("tjrs-eproc-1g").unwrap();
        let base_kc = "https://keycloak-eks.tjrs.jus.br/auth/realms/tjrs/protocol/openid-connect/auth?client_id=pdpj";

        // 1. type="button" sem onclick dentro de #kc-form-login NÃO submete o formulário.
        let html_btn_no_onclick = r#"
            <form id="kc-form-login" method="post" action="/auth/realms/tjrs/login-actions/authenticate">
                <input name="username" type="text">
                <input name="password" type="password">
                <button id="kc-login-certificate" type="button">Entrar com Certificado Digital</button>
            </form>
        "#;
        assert!(
            parse_cert_auth_action(
                html_btn_no_onclick,
                base_kc,
                portal,
                "https://eproc1g.tjrs.jus.br",
                false,
                &DummyMtlsClient,
            )
            .is_none(),
            "type=button sem onclick não pode submeter form de usuário/senha"
        );

        // 2. Link FAQ de certificado antes do botão onclick de mTLS: botão mTLS vence!
        let html_faq_and_onclick = r#"
            <a href="https://www.tjrs.jus.br/ajuda/certificado-digital">Dúvidas sobre Certificado Digital</a>
            <form id="kc-form-login" method="post" action="/auth/realms/tjrs/login-actions/authenticate">
                <input name="username" type="text">
                <button id="kc-login-certificate" type="button" onclick="document.location.host = 'keycloak-httpd-mtls.tjrs.jus.br'">Certificado Digital</button>
            </form>
        "#;
        match parse_cert_auth_action(
            html_faq_and_onclick,
            base_kc,
            portal,
            "https://eproc1g.tjrs.jus.br",
            false,
            &DummyMtlsClient,
        ) {
            Some(CertAuthAction::GetLink(url)) => {
                assert_eq!(
                    url,
                    "https://keycloak-httpd-mtls.tjrs.jus.br/auth/realms/tjrs/protocol/openid-connect/auth?client_id=pdpj"
                );
            }
            _ => panic!("deveria selecionar GetLink via onclick do host mTLS"),
        }

        // 3. <form method="get"> preserva hidden_fields para serialização na query.
        let html_get_form = r#"
            <form method="get" action="/auth/realms/tjrs/certificado">
                <input type="hidden" name="session_code" value="SC123">
                <button type="submit">Entrar com Certificado</button>
            </form>
        "#;
        match parse_cert_auth_action(
            html_get_form,
            base_kc,
            portal,
            "https://eproc1g.tjrs.jus.br",
            false,
            &DummyMtlsClient,
        ) {
            Some(CertAuthAction::Form {
                method: HttpMethod::Get,
                action,
                fields,
            }) => {
                assert_eq!(
                    action,
                    "https://keycloak-eks.tjrs.jus.br/auth/realms/tjrs/certificado"
                );
                assert_eq!(
                    fields,
                    vec![("session_code".to_string(), "SC123".to_string())]
                );
                assert_eq!(
                    append_query_fields(&action, &fields),
                    "https://keycloak-eks.tjrs.jus.br/auth/realms/tjrs/certificado?session_code=SC123"
                );
            }
            _ => panic!("esperava Form GET com hidden_fields"),
        }
    }

    #[test]
    fn s1_is_sensitive_param_name_cobre_variantes_otp_e_2fa() {
        for param in [
            "otp_code",
            "txtOtp",
            "codigo_2fa",
            "verificacao_2fa",
            "mfa_code",
        ] {
            assert!(
                is_sensitive_param_name(param),
                "{param} deve ser tratado como sensível"
            );
        }
    }
}
