//! Diagnóstico estritamente somente leitura dos coletores judiciais.
//!
//! Executa pré-validações do cofre (OAB, validação criptográfica pure-Rust do
//! certificado A1/PFX contra senha e vigência, verificação TOTP sem consumir o
//! passo quando já não foi utilizado) e, fora do modo `dryRun`, consultas
//! estritamente somente leitura via [`atrium_judicial`]:
//! - `tjrs`/`eproc` autenticado: mTLS A1 + TOTP via `diagnose_eproc_tjrs_read_only`;
//! - `eproc` público: consulta por CNJ + chave de acesso;
//! - `djen`: `collect_djen_workspace_terms` (janela 60/2 dias, deduplicação e orçamento);
//! - `datajud`: `run_datajud_batch_collection` (teto 250 + refresh opcional de chave em 401/403);
//! - `pje` e `domicilio`: diagnóstico somente leitura com classificação honesta.
//!
//! Jamais peticiona, registra ciência ou altera estado em portais.
//!
//! Fluxos ainda sem runtime autenticado ativo (ex.: PJe SSO/PJeOffice,
//! Domicílio sem sessão em memória ou eproc fora do TJRS) retornam status
//! honesto (`not_implemented_live` ou `auth_required`).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atrium_judicial::a1::{load_a1_identity, A1Identity};
use atrium_judicial::cnj::{clean_cnj, is_valid_cnj};
use atrium_judicial::datajud::{
    alias_for_process, fetch_datajud_public_key_at, normalize_api_key,
    run_datajud_batch_collection, run_datajud_batch_collection_at, DataJudBatchOptions,
    DataJudFlowErrorKind, DataJudSearchOptions, DATAJUD_API_BASE, DATAJUD_API_HOST,
    DATAJUD_API_KEY_ENV, DATAJUD_KEY_PAGE_HOST, DATAJUD_MAX_BATCH_SIZE,
    DATAJUD_MAX_PROCESSES_PER_RUN,
};
use atrium_judicial::djen::{
    collect_djen_workspace_terms, djen_query_window, resolve_djen_capture_window,
    sao_paulo_date_from_unix, DjenFetchOptions, DjenWorkspaceCollectionOptions, DjenWorkspaceTerm,
    DJEN_DEFAULT_ENDPOINT, DJEN_OFFICIAL_HOST,
};
use atrium_judicial::domicilio::{
    capture_window_from_unix, list_domicilio_communications_with_policy, DomicilioListingParams,
    DomicilioSession, DOMICILIO_ALLOWED_API_ORIGINS, DOMICILIO_BASE_URL,
};
use atrium_judicial::eproc::{
    diagnose_eproc_tjrs_read_only, get_eproc_portal, search_eproc_public_key_for_target,
    EprocDiagnosticStatus, EprocPortal, EprocSearchFailureReason, EprocSearchTarget,
    EprocTjrsDiagnosticOptions,
};
use atrium_judicial::http::{
    ConcreteHttpClient, ConcreteHttpConfig, CookieJar, HttpClient, EGRESS_PROXY_ENV,
};
use atrium_judicial::pje::{
    fetch_pje_confirmed_route_with_target, get_pje_portal_by_id, parse_pje_process_rows,
    PjeProcessRowInput,
};
use atrium_judicial::redact_secrets;
use atrium_judicial::sidecar::{LoopbackSidecarClient, SidecarConfig};
use atrium_judicial::text::html_to_text;
use atrium_security::{
    CertificateMetadata, JudicialCredential, SecretString, BRAZILIAN_UFS, MAX_PFX_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::judicial_vault::{
    a1_metadata_to_certificate_metadata, mask_oab, JudicialVaultService, VaultError,
};
use crate::ports::Clock;
use crate::timefmt::format_iso8601_utc;

/// Portais aceitos pela rota `POST /api/judicial/collectors/diagnose`.
pub const DIAGNOSE_PORTALS: &[&str] = &["tjrs", "eproc", "pje", "djen", "datajud", "domicilio"];
/// Portal eproc padrão quando o pedido não especifica `portalId`.
pub const DEFAULT_EPROC_PORTAL_ID: &str = "tjrs-eproc-1g";
/// Portal PJe padrão quando o pedido não especifica `portalId`.
pub const DEFAULT_PJE_PORTAL_ID: &str = "pje-trt4-1g";
/// Limite do corpo JSON da rota de diagnóstico (64 KiB).
pub const DIAGNOSE_BODY_LIMIT: usize = 64 * 1024;

/// Status honesto devolvido pelo diagnóstico somente leitura.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnoseStatus {
    Ok,
    AuthRequired,
    CaptchaRequired,
    RateLimited,
    GeoBlocked,
    Unavailable,
    ConfigMissing,
    NotImplementedLive,
}

impl DiagnoseStatus {
    /// Nome estável em `snake_case`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::AuthRequired => "auth_required",
            Self::CaptchaRequired => "captcha_required",
            Self::RateLimited => "rate_limited",
            Self::GeoBlocked => "geo_blocked",
            Self::Unavailable => "unavailable",
            Self::ConfigMissing => "config_missing",
            Self::NotImplementedLive => "not_implemented_live",
        }
    }
}

/// Estado individual de uma etapa do diagnóstico.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Ok,
    Warn,
    Error,
    Skipped,
}

/// Etapa detalhada e sanitizada do diagnóstico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticStep {
    pub step: String,
    pub status: StepStatus,
    pub detail: String,
}

impl DiagnosticStep {
    fn new(step: impl Into<String>, status: StepStatus, detail: impl Into<String>) -> Self {
        Self {
            step: step.into(),
            status,
            detail: detail.into(),
        }
    }
}

/// Resumo público e redigido da credencial resolvida do cofre.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnoseCredentialSummary {
    pub id: String,
    pub portal: String,
    pub label: String,
    pub has_certificate: bool,
    pub has_totp: bool,
    pub oab_masked: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub certificate: Option<CertificateMetadata>,
}

impl DiagnoseCredentialSummary {
    fn from_credential(cred: &JudicialCredential) -> Self {
        let certificate = (!cred.metadata.is_empty()).then(|| cred.metadata.clone());
        Self {
            id: cred.id.clone(),
            portal: cred.portal.clone(),
            label: cred.label.clone(),
            has_certificate: cred.certificate.is_some(),
            has_totp: cred.totp.is_some(),
            oab_masked: mask_oab(&cred.oab_number, &cred.oab_uf),
            certificate,
        }
    }
}

/// Entrada de `POST /api/judicial/collectors/diagnose`.
///
/// `access_key` e `totp_code` são redigidos no `Debug` e limpos no `Drop`.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnoseRequest {
    #[serde(default)]
    pub portal: String,
    #[serde(default, alias = "portal_id")]
    pub portal_id: Option<String>,
    #[serde(default, alias = "credential_id")]
    pub credential_id: Option<String>,
    #[serde(default, alias = "oab_number", alias = "oab")]
    pub oab_number: Option<String>,
    #[serde(default, alias = "oab_uf")]
    pub oab_uf: Option<String>,
    #[serde(default)]
    pub cnj: Option<String>,
    #[serde(default, alias = "access_key")]
    pub access_key: Option<String>,
    #[serde(default, alias = "totp_code")]
    pub totp_code: Option<String>,
    #[serde(default, alias = "dry_run")]
    pub dry_run: bool,
}

impl std::fmt::Debug for DiagnoseRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagnoseRequest")
            .field("portal", &self.portal)
            .field("portal_id", &self.portal_id)
            .field("credential_id", &self.credential_id)
            .field("oab_present", &self.oab_number.is_some())
            .field("oab_uf", &self.oab_uf)
            .field("cnj_present", &self.cnj.is_some())
            .field(
                "access_key",
                &self.access_key.as_ref().map(|_| "<redigido>"),
            )
            .field("totp_code", &self.totp_code.as_ref().map(|_| "<redigido>"))
            .field("dry_run", &self.dry_run)
            .finish()
    }
}

impl Drop for DiagnoseRequest {
    fn drop(&mut self) {
        if let Some(value) = self.access_key.as_mut() {
            value.clear();
        }
        if let Some(value) = self.totp_code.as_mut() {
            value.clear();
        }
    }
}

/// Resposta JSON de `POST /api/judicial/collectors/diagnose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnoseResponse {
    pub ok: bool,
    pub read_only: bool,
    pub portal: String,
    pub status: DiagnoseStatus,
    pub summary: String,
    pub checked_at: String,
    pub items_found: usize,
    pub credential_summary: Option<DiagnoseCredentialSummary>,
    pub diagnostics: Vec<DiagnosticStep>,
}

/// Fábrica de cliente HTTP síncrono (recebe a allowlist de hosts do alvo).
pub type HttpClientFactory = Arc<dyn Fn(&[String]) -> Box<dyn HttpClient> + Send + Sync>;

/// TTL do cache em memória da chave pública do DataJud obtida na wiki oficial (6h).
const DATAJUD_WIKI_KEY_TTL: Duration = Duration::from_secs(6 * 60 * 60);
/// Variável de ambiente opcional para URL loopback do sidecar do Domicílio.
pub const DOMICILIO_SIDECAR_URL_ENV: &str = "ATRIUM_DOMICILIO_SIDECAR_URL";
/// Variável de ambiente opcional para token efêmero do sidecar do Domicílio.
pub const DOMICILIO_SIDECAR_TOKEN_ENV: &str = "ATRIUM_DOMICILIO_SIDECAR_TOKEN";

/// Configuração de transporte e segredos de runtime para os diagnósticos.
///
/// Em produção, usa [`ConcreteHttpClient`] com TLS verificado, allowlist
/// oficial dos portais e `allow_loopback_http_test = false`. Testes injetam
/// alvos locais em `127.0.0.1` sem jamais acessar a internet.
#[derive(Clone, Default)]
pub struct CollectorRuntime {
    http_factory: Option<HttpClientFactory>,
    datajud_api_key: Option<SecretString>,
    wiki_key_cache: Arc<Mutex<Option<(String, Instant)>>>,
    egress_proxy_url: Option<SecretString>,
    djen_endpoint_override: Option<String>,
    datajud_api_base_override: Option<String>,
    datajud_key_page_override: Option<String>,
    eproc_target_override: Option<EprocSearchTarget>,
    eproc_diag_start_url_override: Option<String>,
    eproc_diag_sso_origins_override: Vec<String>,
    pje_base_url_override: Option<String>,
    domicilio_session: Option<Arc<DomicilioSession>>,
    domicilio_base_url_override: Option<String>,
    domicilio_sidecar_url: Option<String>,
    domicilio_sidecar_token: Option<SecretString>,
    test_root_certs_der: Vec<Vec<u8>>,
    allow_loopback_http_test: bool,
}

impl std::fmt::Debug for CollectorRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CollectorRuntime")
            .field("custom_http_factory", &self.http_factory.is_some())
            .field("datajud_api_key_present", &self.datajud_api_key.is_some())
            .field("egress_proxy_present", &self.egress_proxy_url.is_some())
            .field(
                "domicilio_sidecar_present",
                &self.domicilio_sidecar_url.is_some(),
            )
            .field(
                "djen_override_present",
                &self.djen_endpoint_override.is_some(),
            )
            .field(
                "datajud_override_present",
                &self.datajud_api_base_override.is_some(),
            )
            .field(
                "datajud_key_page_override_present",
                &self.datajud_key_page_override.is_some(),
            )
            .field(
                "eproc_override_present",
                &self.eproc_target_override.is_some(),
            )
            .field(
                "eproc_diag_start_url_override_present",
                &self.eproc_diag_start_url_override.is_some(),
            )
            .field(
                "eproc_diag_sso_origins_override_count",
                &self.eproc_diag_sso_origins_override.len(),
            )
            .field(
                "pje_override_present",
                &self.pje_base_url_override.is_some(),
            )
            .field(
                "domicilio_session_present",
                &self.domicilio_session.is_some(),
            )
            .field("test_root_certs_count", &self.test_root_certs_der.len())
            .field("allow_loopback_http_test", &self.allow_loopback_http_test)
            .finish()
    }
}

impl CollectorRuntime {
    /// Cria o runtime de produção lendo `DATAJUD_API_KEY`,
    /// `ATRIUM_JUDICIAL_EGRESS_PROXY` (opt-in explícito) e
    /// `ATRIUM_DOMICILIO_SIDECAR_URL` (loopback opcional) do ambiente.
    /// TLS estrito, allowlist oficial e loopback desligado.
    pub fn from_env() -> Self {
        let key = std::env::var(DATAJUD_API_KEY_ENV)
            .ok()
            .map(|raw| normalize_api_key(&raw))
            .filter(|value| !value.is_empty())
            .map(SecretString::new);
        let egress_proxy = std::env::var(EGRESS_PROXY_ENV)
            .ok()
            .map(|raw| raw.trim().to_string())
            .filter(|value| !value.is_empty())
            .map(SecretString::new);
        let sidecar_url = std::env::var(DOMICILIO_SIDECAR_URL_ENV)
            .ok()
            .map(|raw| raw.trim().to_string())
            .filter(|value| !value.is_empty());
        let sidecar_token = std::env::var(DOMICILIO_SIDECAR_TOKEN_ENV)
            .ok()
            .map(|raw| raw.trim().to_string())
            .filter(|value| !value.is_empty())
            .map(SecretString::new);
        Self {
            datajud_api_key: key,
            egress_proxy_url: egress_proxy,
            domicilio_sidecar_url: sidecar_url,
            domicilio_sidecar_token: sidecar_token,
            ..Self::default()
        }
    }

    /// Define explicitamente o proxy HTTP(S) de egresso judicial (opt-in).
    pub fn with_egress_proxy(mut self, proxy_url: impl Into<String>) -> Self {
        let trimmed = proxy_url.into().trim().to_string();
        self.egress_proxy_url = (!trimmed.is_empty()).then(|| SecretString::new(trimmed));
        self
    }

    /// Define a URL loopback e o token efêmero do sidecar do Domicílio Eletrônico.
    pub fn with_domicilio_sidecar(
        mut self,
        sidecar_url: impl Into<String>,
        token: impl Into<String>,
    ) -> Self {
        let url_trimmed = sidecar_url.into().trim().to_string();
        let token_trimmed = token.into().trim().to_string();
        self.domicilio_sidecar_url = (!url_trimmed.is_empty()).then_some(url_trimmed);
        self.domicilio_sidecar_token =
            (!token_trimmed.is_empty()).then(|| SecretString::new(token_trimmed));
        self
    }

    /// Define a chave pública do DataJud em memória (sobrescreve o ambiente).
    pub fn with_datajud_api_key(mut self, api_key: impl Into<String>) -> Self {
        let normalized = normalize_api_key(&api_key.into());
        self.datajud_api_key = (!normalized.is_empty()).then(|| SecretString::new(normalized));
        self
    }

    /// Injeta uma fábrica customizada de `HttpClient` (útil em testes).
    pub fn with_http_factory(mut self, factory: HttpClientFactory) -> Self {
        self.http_factory = Some(factory);
        self
    }

    /// Override explícito de endpoint DJEN (somente testes locais).
    pub fn with_djen_endpoint_override(mut self, endpoint: impl Into<String>) -> Self {
        self.djen_endpoint_override = Some(endpoint.into());
        self
    }

    /// Override explícito da base DataJud (somente testes locais).
    pub fn with_datajud_api_base_override(mut self, api_base: impl Into<String>) -> Self {
        self.datajud_api_base_override = Some(api_base.into());
        self
    }

    /// Override explícito da página de chave pública DataJud (somente testes locais).
    pub fn with_datajud_key_page_override(mut self, key_page_url: impl Into<String>) -> Self {
        self.datajud_key_page_override = Some(key_page_url.into());
        self
    }

    /// Override explícito do alvo eproc (somente testes locais).
    pub fn with_eproc_target_override(mut self, target: EprocSearchTarget) -> Self {
        self.eproc_target_override = Some(target);
        self
    }

    /// Override explícito da URL inicial de diagnóstico autenticado/mTLS do
    /// eproc TJRS (exclusivamente para testes locais em `127.0.0.1`).
    pub fn with_eproc_diag_start_url_override(mut self, start_url: impl Into<String>) -> Self {
        self.eproc_diag_start_url_override = Some(start_url.into());
        self
    }

    /// Override explícito de origens SSO/mTLS locais (`https://127.0.0.1[:porta]`)
    /// para testes de integração multi-origem com `allow_loopback_http_test = true`.
    /// Entradas não-HTTPS ou fora de `127.0.0.1` são ignoradas em modo fail-closed.
    pub fn with_eproc_diag_sso_origins_override<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.eproc_diag_sso_origins_override = origins.into_iter().map(Into::into).collect();
        self
    }

    /// Override explícito de origem do PJe (somente testes locais).
    pub fn with_pje_base_url_override(mut self, base_url: impl Into<String>) -> Self {
        self.pje_base_url_override = Some(base_url.into());
        self
    }

    /// Define uma sessão em memória do Domicílio Eletrônico.
    pub fn with_domicilio_session(
        mut self,
        session: DomicilioSession,
        base_url_override: Option<String>,
    ) -> Self {
        self.domicilio_session = Some(Arc::new(session));
        self.domicilio_base_url_override = base_url_override;
        self
    }

    /// Define âncoras CA raiz (DER) exclusivamente para testes TLS/mTLS locais
    /// em `127.0.0.1`, preservando a verificação estrita do servidor.
    pub fn with_custom_root_certs_for_tests(mut self, roots_der: Vec<Vec<u8>>) -> Self {
        self.test_root_certs_der = roots_der;
        self
    }

    /// Habilita HTTP loopback (`127.0.0.1`) exclusivamente para testes
    /// sintéticos locais.
    pub fn with_allow_loopback_http_test(mut self, allow: bool) -> Self {
        self.allow_loopback_http_test = allow;
        self
    }

    fn build_client(&self, allowlist: &[String]) -> Box<dyn HttpClient> {
        self.build_client_with_identity_and_mtls(allowlist, None, &[])
    }

    fn build_client_with_identity_and_mtls(
        &self,
        allowlist: &[String],
        a1_identity: Option<Arc<A1Identity>>,
        mtls_allowed_origins: &[String],
    ) -> Box<dyn HttpClient> {
        if let Some(factory) = &self.http_factory {
            return factory(allowlist);
        }
        let mut config = ConcreteHttpConfig::default().with_allowlist(allowlist.iter().cloned());
        config.connect_timeout = Duration::from_secs(10);
        config.read_timeout = Duration::from_secs(30);
        config.write_timeout = Duration::from_secs(10);
        config.total_timeout = Duration::from_secs(45);
        config.max_retries = 0;
        if let Some(identity) = a1_identity {
            config = config.with_a1_identity(identity);
        }
        if !mtls_allowed_origins.is_empty() {
            config = config.with_mtls_allowed_origins(mtls_allowed_origins.iter().cloned());
        }
        if !self.test_root_certs_der.is_empty() {
            config = config.with_custom_root_certs_for_tests(self.test_root_certs_der.clone());
        }
        if self.allow_loopback_http_test {
            config = config.allow_loopback_http_for_tests();
        } else if let Some(proxy) = &self.egress_proxy_url {
            config = config.with_egress_proxy(proxy.expose_secret());
        }
        Box::new(ConcreteHttpClient::new(config))
    }

    pub(crate) fn build_http_client(&self, allowlist: &[String]) -> Box<dyn HttpClient> {
        self.build_client(allowlist)
    }

    pub(crate) fn djen_endpoint(&self) -> String {
        self.djen_endpoint_override
            .clone()
            .unwrap_or_else(|| DJEN_DEFAULT_ENDPOINT.to_string())
    }

    pub(crate) fn datajud_api_base(&self) -> String {
        self.datajud_api_base_override
            .clone()
            .unwrap_or_else(|| DATAJUD_API_BASE.to_string())
    }

    pub(crate) fn datajud_key_page(&self) -> Option<String> {
        self.datajud_key_page_override.clone()
    }

    pub(crate) fn datajud_api_key(&self) -> Option<String> {
        self.datajud_api_key
            .as_ref()
            .map(|secret| secret.expose_secret().to_string())
    }

    /// Resolve a chave pública do DataJud: usa `DATAJUD_API_KEY` quando
    /// configurada, ou busca automaticamente na wiki oficial do CNJ com cache
    /// em memória de 6 horas. Retorna `(chave, obtida_da_wiki)`.
    pub(crate) fn resolve_datajud_api_key(&self) -> Result<(String, bool), String> {
        if let Some(key) = self.datajud_api_key() {
            return Ok((key, false));
        }
        if let Ok(guard) = self.wiki_key_cache.lock() {
            if let Some((cached, fetched_at)) = guard.as_ref() {
                if fetched_at.elapsed() < DATAJUD_WIKI_KEY_TTL {
                    return Ok((cached.clone(), true));
                }
            }
        }
        let key_page = self.datajud_key_page_override.as_deref();
        let mut allowlist = vec![DATAJUD_KEY_PAGE_HOST.to_string()];
        if let Some(custom_host) = key_page.and_then(host_from_url) {
            if !allowlist
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&custom_host))
            {
                allowlist.push(custom_host);
            }
        }
        let client = self.build_client(&allowlist);
        match fetch_datajud_public_key_at(client.as_ref(), key_page, self.allow_loopback_http_test)
        {
            Ok(key) => {
                if let Ok(mut guard) = self.wiki_key_cache.lock() {
                    *guard = Some((key.clone(), Instant::now()));
                }
                Ok((key, true))
            }
            Err(error) => Err(format!(
                "{DATAJUD_API_KEY_ENV} ausente e falha ao obter chave pública automaticamente na wiki do CNJ: {}",
                error.message
            )),
        }
    }

    pub(crate) fn domicilio_session(&self) -> Option<Arc<DomicilioSession>> {
        self.domicilio_session.clone()
    }

    pub(crate) fn domicilio_base_url(&self) -> String {
        self.domicilio_base_url_override
            .clone()
            .unwrap_or_else(|| DOMICILIO_BASE_URL.to_string())
    }

    pub(crate) fn domicilio_allowed_origins(&self) -> Vec<String> {
        match &self.domicilio_base_url_override {
            Some(custom) => atrium_judicial::http::parse_url(custom)
                .map(|parts| vec![parts.origin()])
                .unwrap_or_default(),
            None => DOMICILIO_ALLOWED_API_ORIGINS
                .iter()
                .map(|origin| (*origin).to_string())
                .collect(),
        }
    }

    pub(crate) fn domicilio_sidecar_client(&self) -> Option<LoopbackSidecarClient> {
        let base_url = self.domicilio_sidecar_url.as_deref()?;
        let token = self.domicilio_sidecar_token.as_ref()?.expose_secret();
        let config = SidecarConfig::new(base_url, token).ok()?;
        LoopbackSidecarClient::new(config).ok()
    }

    pub(crate) fn allow_loopback_http_test(&self) -> bool {
        self.allow_loopback_http_test
    }

    pub(crate) fn host_from_url_checked(url: &str) -> Option<String> {
        host_from_url(url)
    }
}

fn trimmed_opt(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn digits_only(value: &str) -> String {
    value.chars().filter(char::is_ascii_digit).collect()
}

fn normalize_oab_pair_opt(
    number: Option<&str>,
    uf: Option<&str>,
) -> Result<Option<(String, String)>, String> {
    let digits = number.map(digits_only).unwrap_or_default();
    let uf_clean = uf
        .map(|value| value.trim().to_ascii_uppercase())
        .unwrap_or_default();
    if digits.is_empty() && uf_clean.is_empty() {
        return Ok(None);
    }
    if digits.is_empty() || uf_clean.is_empty() {
        return Err("Informe número e UF da OAB em conjunto.".to_string());
    }
    if digits.len() < 3 || digits.len() > 12 {
        return Err("Número da OAB inválido.".to_string());
    }
    if !BRAZILIAN_UFS.contains(&uf_clean.as_str()) {
        return Err("UF da OAB inválida.".to_string());
    }
    Ok(Some((digits, uf_clean)))
}

fn collect_known_secrets(
    request: &DiagnoseRequest,
    credential: Option<&JudicialCredential>,
    runtime: &CollectorRuntime,
) -> Vec<String> {
    let mut secrets = Vec::new();
    let mut push = |value: &str| {
        let trimmed = value.trim();
        if !trimmed.is_empty() && !secrets.iter().any(|existing| existing == trimmed) {
            secrets.push(trimmed.to_string());
        }
    };
    if let Some(key) = request.access_key.as_deref() {
        push(key);
    }
    if let Some(code) = request.totp_code.as_deref() {
        push(code);
    }
    if let Some(cred) = credential {
        if let Some(cert) = &cred.certificate {
            if cert.password().chars().count() >= 4 {
                push(cert.password());
            }
        }
        if let Some(totp) = &cred.totp {
            push(totp.secret_base32());
            if let Some(uri) = totp.otpauth_uri() {
                push(uri.expose_secret());
            }
        }
    }
    if let Some(api_key) = &runtime.datajud_api_key {
        push(api_key.expose_secret());
    }
    if let Some(session) = &runtime.domicilio_session {
        push(&session.access_token);
        push(&session.tenant_id);
    }
    secrets
}

fn finalize_response(mut response: DiagnoseResponse, secrets: &[String]) -> DiagnoseResponse {
    response.read_only = true;
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    if !refs.is_empty() {
        response.summary = redact_secrets(&response.summary, &refs);
        for step in &mut response.diagnostics {
            step.detail = redact_secrets(&step.detail, &refs);
        }
    }
    response
}

fn make_response(
    portal: &str,
    checked_at: &str,
    status: DiagnoseStatus,
    summary: impl Into<String>,
    items_found: usize,
    credential_summary: Option<DiagnoseCredentialSummary>,
    diagnostics: Vec<DiagnosticStep>,
) -> DiagnoseResponse {
    DiagnoseResponse {
        ok: status == DiagnoseStatus::Ok,
        read_only: true,
        portal: portal.to_string(),
        status,
        summary: summary.into(),
        checked_at: checked_at.to_string(),
        items_found,
        credential_summary,
        diagnostics,
    }
}

fn host_from_url(url: &str) -> Option<String> {
    atrium_judicial::http::parse_url(url).map(|parts| parts.host)
}

fn eproc_authenticated_transport_scope(
    runtime: &CollectorRuntime,
    portal_entry: Option<&EprocPortal>,
    target: &EprocSearchTarget,
) -> (Vec<String>, Vec<String>) {
    use std::collections::BTreeSet;

    if runtime.allow_loopback_http_test {
        if let Some(start_url) = runtime.eproc_diag_start_url_override.as_deref() {
            let mut allow_hosts = BTreeSet::new();
            let mut mtls_origins = BTreeSet::new();
            if let Some(parts) = atrium_judicial::http::parse_url(start_url) {
                if parts.host.eq_ignore_ascii_case("127.0.0.1")
                    && parts.username.is_none()
                    && parts.password.is_none()
                {
                    allow_hosts.insert(parts.host.clone());
                    if parts.is_https() {
                        mtls_origins.insert(parts.origin());
                    }
                }
            }
            for raw in &runtime.eproc_diag_sso_origins_override {
                let Some(parts) = atrium_judicial::http::parse_url(raw.trim()) else {
                    continue;
                };
                if parts.is_https()
                    && parts.host.eq_ignore_ascii_case("127.0.0.1")
                    && parts.username.is_none()
                    && parts.password.is_none()
                    && (parts.path == "/" || parts.path.is_empty())
                    && parts.query.is_none()
                    && parts.fragment.is_none()
                {
                    allow_hosts.insert(parts.host.clone());
                    mtls_origins.insert(parts.origin());
                }
            }
            return (
                allow_hosts.into_iter().collect(),
                mtls_origins.into_iter().collect(),
            );
        }
    }

    let allow_hosts = portal_entry
        .map(EprocPortal::diagnostic_allowlist)
        .unwrap_or_else(|| target.allowlist());
    let mtls_origins: BTreeSet<String> = portal_entry
        .map(EprocPortal::mtls_allowlist)
        .unwrap_or_else(|| target.allowlist())
        .into_iter()
        .map(|host| format!("https://{host}"))
        .collect();
    (
        allow_hosts.into_iter().collect(),
        mtls_origins.into_iter().collect(),
    )
}

fn detect_pje_captcha(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("cf-turnstile")
        || lower.contains("challenges.cloudflare.com/turnstile")
        || lower.contains("h-captcha")
        || lower.contains("hcaptcha.com")
        || lower.contains("recaptcha")
        || lower.contains("divinfracaptcha")
}

fn detect_pje_login_page(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("sso.cloud.pje.jus.br")
        || lower.contains("type=\"password\"")
        || lower.contains("type='password'")
        || lower.contains("name=\"password\"")
        || lower.contains("kc-form-login")
        || lower.contains("fazer login")
        || lower.contains("iniciar sessão")
        || lower.contains("autenticação necessária")
}

/// Executa o diagnóstico estritamente somente leitura para o portal pedido.
pub fn run_collector_diagnose(
    vault: Option<&JudicialVaultService>,
    workspace_id: &str,
    request: &DiagnoseRequest,
    runtime: &CollectorRuntime,
    clock: &dyn Clock,
) -> DiagnoseResponse {
    let now_unix = clock.now_unix();
    let checked_at = format_iso8601_utc(now_unix);
    let portal = request.portal.trim().to_ascii_lowercase();
    let mut diagnostics = Vec::new();

    if !DIAGNOSE_PORTALS.contains(&portal.as_str()) {
        let secrets = collect_known_secrets(request, None, runtime);
        diagnostics.push(DiagnosticStep::new(
            "portal",
            StepStatus::Error,
            "Portal não suportado. Use tjrs, eproc, pje, djen, datajud ou domicilio.",
        ));
        return finalize_response(
            make_response(
                if portal.is_empty() {
                    "desconhecido"
                } else {
                    &portal
                },
                &checked_at,
                DiagnoseStatus::ConfigMissing,
                "Portal judicial não suportado para diagnóstico.",
                0,
                None,
                diagnostics,
            ),
            &secrets,
        );
    }

    diagnostics.push(DiagnosticStep::new(
        "mode",
        StepStatus::Ok,
        if request.dry_run {
            "Execução somente leitura em modo dry-run (sem requisições HTTP externas)."
        } else {
            "Execução estritamente somente leitura (sem escrita, ciência ou peticionamento)."
        },
    ));

    // 1. Resolução opcional da credencial no cofre (exclusivamente em memória).
    let mut resolved_credential: Option<JudicialCredential> = None;
    let mut credential_summary: Option<DiagnoseCredentialSummary> = None;
    let mut loaded_a1_identity: Option<Arc<A1Identity>> = None;
    let mut a1_validation_failed = false;
    let mut totp_check_failed = false;
    let mut extra_generated_totp: Option<SecretString> = None;

    if let Some(credential_id) = trimmed_opt(&request.credential_id) {
        let Some(vault_svc) = vault else {
            let secrets = collect_known_secrets(request, None, runtime);
            diagnostics.push(DiagnosticStep::new(
                "credential_lookup",
                StepStatus::Error,
                "Cofre de credenciais indisponível (chave de criptografia ausente).",
            ));
            return finalize_response(
                make_response(
                    &portal,
                    &checked_at,
                    DiagnoseStatus::ConfigMissing,
                    "Cofre judicial indisponível para carregar a credencial solicitada.",
                    0,
                    None,
                    diagnostics,
                ),
                &secrets,
            );
        };
        let cred = match vault_svc.get_credential(workspace_id, &credential_id) {
            Ok(Some(cred)) => cred,
            Ok(None) => {
                let secrets = collect_known_secrets(request, None, runtime);
                diagnostics.push(DiagnosticStep::new(
                    "credential_lookup",
                    StepStatus::Error,
                    "Credencial informada não foi encontrada no cofre do workspace.",
                ));
                return finalize_response(
                    make_response(
                        &portal,
                        &checked_at,
                        DiagnoseStatus::ConfigMissing,
                        "Credencial não encontrada no cofre judicial.",
                        0,
                        None,
                        diagnostics,
                    ),
                    &secrets,
                );
            }
            Err(VaultError::DecryptionFailed) => {
                let secrets = collect_known_secrets(request, None, runtime);
                diagnostics.push(DiagnosticStep::new(
                    "credential_lookup",
                    StepStatus::Error,
                    "Não foi possível descriptografar o cofre com a chave vigente.",
                ));
                return finalize_response(
                    make_response(
                        &portal,
                        &checked_at,
                        DiagnoseStatus::Unavailable,
                        "Falha ao abrir o cofre de credenciais.",
                        0,
                        None,
                        diagnostics,
                    ),
                    &secrets,
                );
            }
            Err(_) => {
                let secrets = collect_known_secrets(request, None, runtime);
                diagnostics.push(DiagnosticStep::new(
                    "credential_lookup",
                    StepStatus::Error,
                    "Falha ao acessar o cofre de credenciais.",
                ));
                return finalize_response(
                    make_response(
                        &portal,
                        &checked_at,
                        DiagnoseStatus::Unavailable,
                        "Não foi possível carregar a credencial do cofre.",
                        0,
                        None,
                        diagnostics,
                    ),
                    &secrets,
                );
            }
        };

        let mut summary = DiagnoseCredentialSummary::from_credential(&cred);
        diagnostics.push(DiagnosticStep::new(
            "credential_loaded",
            StepStatus::Ok,
            format!(
                "Credencial '{}' ({}) carregada do cofre em memória.",
                cred.label, cred.portal
            ),
        ));
        if !summary.oab_masked.is_empty() {
            diagnostics.push(DiagnosticStep::new(
                "oab",
                StepStatus::Ok,
                format!("OAB presente na credencial: {}.", summary.oab_masked),
            ));
        } else {
            diagnostics.push(DiagnosticStep::new(
                "oab",
                StepStatus::Warn,
                "Credencial sem OAB/UF cadastrada.",
            ));
        }
        if let Some(cert) = &cred.certificate {
            if cert.pfx().is_empty() || cert.pfx().len() > MAX_PFX_BYTES {
                a1_validation_failed = true;
                diagnostics.push(DiagnosticStep::new(
                    "certificate_a1",
                    StepStatus::Error,
                    "Certificado A1/PFX fora do limite válido.",
                ));
            } else {
                match load_a1_identity(cert.pfx(), cert.password(), now_unix) {
                    Ok(identity) => {
                        let a1_meta = identity.metadata();
                        summary.certificate = Some(a1_metadata_to_certificate_metadata(a1_meta));
                        diagnostics.push(DiagnosticStep::new(
                            "certificate_a1",
                            StepStatus::Ok,
                            format!(
                                "Certificado A1/PFX validado ({}, válido até {}, emissor: {}, fingerprint: {}).",
                                a1_meta.key_algorithm,
                                a1_meta.not_after,
                                a1_meta.issuer,
                                a1_meta.sha256_fingerprint_masked
                            ),
                        ));
                        loaded_a1_identity = Some(Arc::new(identity));
                    }
                    Err(error) => {
                        a1_validation_failed = true;
                        let detail = if cert.password().chars().count() >= 4 {
                            redact_secrets(&error.message, &[cert.password()])
                        } else {
                            error.message
                        };
                        diagnostics.push(DiagnosticStep::new(
                            "certificate_a1",
                            StepStatus::Error,
                            detail,
                        ));
                    }
                }
            }
        } else {
            diagnostics.push(DiagnosticStep::new(
                "certificate_a1",
                StepStatus::Warn,
                "Credencial sem certificado A1/PFX cadastrado.",
            ));
        }
        if let Some(totp) = &cred.totp {
            if let Some(code) = trimmed_opt(&request.totp_code) {
                match vault_svc.check_totp_readonly(workspace_id, &cred.id, &code) {
                    Ok(true) => diagnostics.push(DiagnosticStep::new(
                        "totp",
                        StepStatus::Ok,
                        "Código TOTP válido para a janela atual (verificado sem consumir o passo).",
                    )),
                    Ok(false) => {
                        totp_check_failed = true;
                        diagnostics.push(DiagnosticStep::new(
                            "totp",
                            StepStatus::Error,
                            "Código TOTP inválido ou já utilizado.",
                        ));
                    }
                    Err(_) => {
                        totp_check_failed = true;
                        diagnostics.push(DiagnosticStep::new(
                            "totp",
                            StepStatus::Error,
                            "Não foi possível validar o código TOTP.",
                        ));
                    }
                }
            } else {
                if !request.dry_run && matches!(portal.as_str(), "eproc" | "tjrs") {
                    if let Ok(generated) = totp.generate_code(clock.now_unix_ms()) {
                        extra_generated_totp = Some(SecretString::new(generated));
                    }
                }
                diagnostics.push(DiagnosticStep::new(
                    "totp",
                    StepStatus::Ok,
                    "Segredo TOTP presente no cofre (geração em memória habilitada sem exposição).",
                ));
            }
        } else {
            diagnostics.push(DiagnosticStep::new(
                "totp",
                StepStatus::Warn,
                "Credencial sem segredo TOTP cadastrado.",
            ));
        }

        credential_summary = Some(summary);
        resolved_credential = Some(cred);
    }

    let mut secrets = collect_known_secrets(request, resolved_credential.as_ref(), runtime);
    if let Some(generated) = &extra_generated_totp {
        let value = generated.expose_secret().trim();
        if !value.is_empty() && !secrets.iter().any(|existing| existing == value) {
            secrets.push(value.to_string());
        }
    }

    if totp_check_failed {
        return finalize_response(
            make_response(
                &portal,
                &checked_at,
                DiagnoseStatus::AuthRequired,
                "Código TOTP inválido ou já utilizado; nenhuma consulta autenticada foi enviada.",
                0,
                credential_summary,
                diagnostics,
            ),
            &secrets,
        );
    }

    let effective_oab_number = trimmed_opt(&request.oab_number).or_else(|| {
        resolved_credential
            .as_ref()
            .filter(|cred| !cred.oab_number.is_empty())
            .map(|cred| cred.oab_number.clone())
    });
    let effective_oab_uf = trimmed_opt(&request.oab_uf).or_else(|| {
        resolved_credential
            .as_ref()
            .filter(|cred| !cred.oab_uf.is_empty())
            .map(|cred| cred.oab_uf.clone())
    });
    let cnj_raw = trimmed_opt(&request.cnj);
    let access_key = trimmed_opt(&request.access_key);
    let effective_totp_code = trimmed_opt(&request.totp_code).or_else(|| {
        extra_generated_totp
            .as_ref()
            .map(|secret| secret.expose_secret().to_string())
    });

    let response = match portal.as_str() {
        "djen" => diagnose_djen(
            now_unix,
            &checked_at,
            effective_oab_number.as_deref(),
            effective_oab_uf.as_deref(),
            cnj_raw.as_deref(),
            request.dry_run,
            runtime,
            credential_summary,
            diagnostics,
        ),
        "datajud" => diagnose_datajud(
            &checked_at,
            cnj_raw.as_deref(),
            request.dry_run,
            runtime,
            credential_summary,
            diagnostics,
        ),
        "eproc" | "tjrs" => diagnose_eproc_or_tjrs(
            &portal,
            &checked_at,
            request.portal_id.as_deref(),
            cnj_raw.as_deref(),
            access_key.as_deref(),
            resolved_credential.as_ref(),
            loaded_a1_identity,
            a1_validation_failed,
            effective_totp_code,
            request.dry_run,
            runtime,
            credential_summary,
            diagnostics,
        ),
        "pje" => diagnose_pje(
            &checked_at,
            request.portal_id.as_deref(),
            resolved_credential.as_ref(),
            request.dry_run,
            runtime,
            credential_summary,
            diagnostics,
        ),
        "domicilio" => diagnose_domicilio(
            now_unix,
            &checked_at,
            resolved_credential.as_ref(),
            request.dry_run,
            runtime,
            credential_summary,
            diagnostics,
        ),
        _ => make_response(
            &portal,
            &checked_at,
            DiagnoseStatus::ConfigMissing,
            "Portal não suportado.",
            0,
            credential_summary,
            diagnostics,
        ),
    };

    finalize_response(response, &secrets)
}

#[allow(clippy::too_many_arguments)]
fn diagnose_djen(
    now_unix: i64,
    checked_at: &str,
    oab_number: Option<&str>,
    oab_uf: Option<&str>,
    cnj_raw: Option<&str>,
    dry_run: bool,
    runtime: &CollectorRuntime,
    credential_summary: Option<DiagnoseCredentialSummary>,
    mut diagnostics: Vec<DiagnosticStep>,
) -> DiagnoseResponse {
    let today = sao_paulo_date_from_unix(now_unix);
    let capture_window = resolve_djen_capture_window(None, None);
    let window = djen_query_window(
        today,
        Some(i64::from(capture_window.lookback_days)),
        capture_window.intimation_tracking_since.as_deref(),
    );

    let term = if let Some(cnj) = cnj_raw {
        let digits = clean_cnj(cnj);
        if digits.len() != 20 || !is_valid_cnj(&digits) {
            diagnostics.push(DiagnosticStep::new(
                "parameters",
                StepStatus::Error,
                "Número de processo (CNJ) inválido para consulta no DJEN.",
            ));
            return make_response(
                "djen",
                checked_at,
                DiagnoseStatus::ConfigMissing,
                "Informe um CNJ válido (20 dígitos) ou par OAB/UF para diagnosticar o DJEN.",
                0,
                credential_summary,
                diagnostics,
            );
        }
        diagnostics.push(DiagnosticStep::new(
            "parameters",
            StepStatus::Ok,
            format!(
                "Consulta multi-página por CNJ preparada (janela {} a {}, {}d sem marca d'água global).",
                window.start, window.end, capture_window.lookback_days
            ),
        ));
        DjenWorkspaceTerm::process("diag-cnj", digits)
    } else {
        match normalize_oab_pair_opt(oab_number, oab_uf) {
            Ok(Some((num, uf))) => {
                let masked = mask_oab(&num, &uf);
                diagnostics.push(DiagnosticStep::new(
                    "parameters",
                    StepStatus::Ok,
                    format!(
                        "Consulta multi-página por {masked} preparada (janela {} a {}, {}d sem marca d'água global).",
                        window.start, window.end, capture_window.lookback_days
                    ),
                ));
                DjenWorkspaceTerm::oab("diag-oab", num, uf)
            }
            Ok(None) => {
                diagnostics.push(DiagnosticStep::new(
                    "parameters",
                    StepStatus::Error,
                    "Informe OAB/UF, credentialId com OAB ou CNJ para consultar o DJEN.",
                ));
                return make_response(
                    "djen",
                    checked_at,
                    DiagnoseStatus::ConfigMissing,
                    "Parâmetros insuficientes para consultar o DJEN.",
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
            Err(message) => {
                diagnostics.push(DiagnosticStep::new(
                    "parameters",
                    StepStatus::Error,
                    message,
                ));
                return make_response(
                    "djen",
                    checked_at,
                    DiagnoseStatus::ConfigMissing,
                    "OAB/UF inválida para consulta no DJEN.",
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
        }
    };

    if dry_run {
        diagnostics.push(DiagnosticStep::new(
            "network",
            StepStatus::Skipped,
            "Modo dry-run: nenhuma requisição HTTP enviada ao DJEN.",
        ));
        return make_response(
            "djen",
            checked_at,
            DiagnoseStatus::Ok,
            "Pré-validação local do DJEN concluída (dry-run).",
            0,
            credential_summary,
            diagnostics,
        );
    }

    let endpoint = runtime
        .djen_endpoint_override
        .as_deref()
        .unwrap_or(DJEN_DEFAULT_ENDPOINT);
    let allowlist = match host_from_url(endpoint) {
        Some(host) => vec![host],
        None => vec![DJEN_OFFICIAL_HOST.to_string()],
    };
    let client = runtime.build_client(&allowlist);
    let mut collection_options = DjenWorkspaceCollectionOptions::new(today, checked_at);
    collection_options.term_budget = Some(1);
    collection_options.page_size = 20;
    collection_options.max_pages = 3;
    collection_options.max_items_per_term = 100;
    collection_options.fetch_options = DjenFetchOptions {
        max_attempts: 1,
        retry_base_delay_ms: 0,
        retry_max_delay_ms: 0,
        min_retry_after_ms: 0,
        allow_loopback_http_test: runtime.allow_loopback_http_test,
    };

    let outcome = collect_djen_workspace_terms(
        client.as_ref(),
        runtime.djen_endpoint_override.as_deref(),
        &[term],
        None,
        &collection_options,
    );
    if outcome.communications.is_empty() && !outcome.failed_terms.is_empty() {
        let message = outcome.failed_terms[0].message.clone();
        let lower = message.to_ascii_lowercase();
        let (status, summary) = if lower.contains("bloqueado geograficamente")
            || lower.contains("cloudfront")
            || lower.contains("atrium_judicial_egress_proxy")
        {
            (
                DiagnoseStatus::GeoBlocked,
                "Acesso ao DJEN bloqueado geograficamente (CloudFront/WAF HTTP 403). Execute a partir de um IP brasileiro ou configure ATRIUM_JUDICIAL_EGRESS_PROXY.",
            )
        } else if lower.contains("429")
            || lower.contains("limite de requisi")
            || lower.contains("rate limit")
        {
            (
                DiagnoseStatus::RateLimited,
                "Consulta somente leitura ao DJEN não pôde ser concluída.",
            )
        } else if lower.contains("inválid") || lower.contains("invalida") {
            (
                DiagnoseStatus::ConfigMissing,
                "Consulta somente leitura ao DJEN não pôde ser concluída.",
            )
        } else {
            (
                DiagnoseStatus::Unavailable,
                "Consulta somente leitura ao DJEN não pôde ser concluída.",
            )
        };
        diagnostics.push(DiagnosticStep::new(
            "djen_collect",
            StepStatus::Error,
            message,
        ));
        return make_response(
            "djen",
            checked_at,
            status,
            summary,
            0,
            credential_summary,
            diagnostics,
        );
    }

    let count = outcome.communications.len();
    diagnostics.push(DiagnosticStep::new(
        "djen_collect",
        if outcome.partial {
            StepStatus::Warn
        } else {
            StepStatus::Ok
        },
        format!(
            "DJEN multi-lote coletou {count} comunicação(ões) única(s) em {} página(s) (janela {} a {}, {}d, {} duplicata(s) ignorada(s){}).",
            outcome.total_pages_fetched,
            outcome.date_window.start,
            outcome.date_window.end,
            outcome.window.lookback_days,
            outcome.duplicates_skipped,
            if outcome.partial { ", parcial" } else { "" }
        ),
    ));
    make_response(
        "djen",
        checked_at,
        DiagnoseStatus::Ok,
        format!("Diagnóstico DJEN concluído: {count} comunicação(ões) encontrada(s)."),
        count,
        credential_summary,
        diagnostics,
    )
}

fn diagnose_datajud(
    checked_at: &str,
    cnj_raw: Option<&str>,
    dry_run: bool,
    runtime: &CollectorRuntime,
    credential_summary: Option<DiagnoseCredentialSummary>,
    mut diagnostics: Vec<DiagnosticStep>,
) -> DiagnoseResponse {
    let env_api_key = runtime
        .datajud_api_key
        .as_ref()
        .map(SecretString::expose_secret)
        .filter(|value| !value.is_empty())
        .map(str::to_string);

    if env_api_key.is_some() {
        diagnostics.push(DiagnosticStep::new(
            "api_key",
            StepStatus::Ok,
            format!("{DATAJUD_API_KEY_ENV} configurada no ambiente (valor oculto)."),
        ));
    } else if dry_run {
        diagnostics.push(DiagnosticStep::new(
            "api_key",
            StepStatus::Error,
            format!("{DATAJUD_API_KEY_ENV} ausente no ambiente do servidor."),
        ));
    }

    let Some(cnj) = cnj_raw else {
        diagnostics.push(DiagnosticStep::new(
            "parameters",
            StepStatus::Error,
            "Informe um número de processo (CNJ) para diagnosticar o DataJud.",
        ));
        return make_response(
            "datajud",
            checked_at,
            DiagnoseStatus::ConfigMissing,
            "CNJ ausente para consulta ao DataJud.",
            0,
            credential_summary,
            diagnostics,
        );
    };
    let digits = clean_cnj(cnj);
    if digits.len() != 20 || !is_valid_cnj(&digits) {
        diagnostics.push(DiagnosticStep::new(
            "parameters",
            StepStatus::Error,
            "Número de processo (CNJ) inválido.",
        ));
        return make_response(
            "datajud",
            checked_at,
            DiagnoseStatus::ConfigMissing,
            "CNJ inválido para consulta ao DataJud.",
            0,
            credential_summary,
            diagnostics,
        );
    }
    let Some(alias) = alias_for_process(&digits) else {
        diagnostics.push(DiagnosticStep::new(
            "parameters",
            StepStatus::Error,
            "Segmento/tribunal do CNJ não possui índice público no DataJud.",
        ));
        return make_response(
            "datajud",
            checked_at,
            DiagnoseStatus::ConfigMissing,
            "Tribunal sem índice público suportado no DataJud.",
            0,
            credential_summary,
            diagnostics,
        );
    };
    diagnostics.push(DiagnosticStep::new(
        "parameters",
        StepStatus::Ok,
        format!("Alias público resolvido para o CNJ: {alias}."),
    ));

    if dry_run {
        if env_api_key.is_none() {
            return make_response(
                "datajud",
                checked_at,
                DiagnoseStatus::ConfigMissing,
                format!("Configure {DATAJUD_API_KEY_ENV} para executar consultas no DataJud."),
                0,
                credential_summary,
                diagnostics,
            );
        }
        diagnostics.push(DiagnosticStep::new(
            "network",
            StepStatus::Skipped,
            "Modo dry-run: nenhuma requisição HTTP enviada ao DataJud.",
        ));
        return make_response(
            "datajud",
            checked_at,
            DiagnoseStatus::Ok,
            "Pré-validação local do DataJud concluída (dry-run).",
            0,
            credential_summary,
            diagnostics,
        );
    }

    let api_key = match env_api_key {
        Some(key) => key,
        None => match runtime.resolve_datajud_api_key() {
            Ok((key, _)) => {
                diagnostics.push(DiagnosticStep::new(
                    "api_key",
                    StepStatus::Ok,
                    "Chave pública do DataJud obtida automaticamente da wiki oficial do CNJ (cache 6h; valor oculto).",
                ));
                key
            }
            Err(message) => {
                diagnostics.push(DiagnosticStep::new("api_key", StepStatus::Error, message));
                return make_response(
                    "datajud",
                    checked_at,
                    DiagnoseStatus::ConfigMissing,
                    format!(
                        "Configure {DATAJUD_API_KEY_ENV} ou verifique o acesso à wiki oficial do CNJ para consultar o DataJud."
                    ),
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
        },
    };

    let api_base = runtime
        .datajud_api_base_override
        .as_deref()
        .unwrap_or(DATAJUD_API_BASE);
    let refresh_key_on_auth_error =
        runtime.datajud_api_base_override.is_none() || runtime.datajud_key_page_override.is_some();
    let mut allowlist =
        vec![host_from_url(api_base).unwrap_or_else(|| DATAJUD_API_HOST.to_string())];
    if refresh_key_on_auth_error {
        let key_host = runtime
            .datajud_key_page_override
            .as_deref()
            .and_then(host_from_url)
            .unwrap_or_else(|| DATAJUD_KEY_PAGE_HOST.to_string());
        if !allowlist.iter().any(|existing| existing == &key_host) {
            allowlist.push(key_host);
        }
    }
    let client = runtime.build_client(&allowlist);
    let batch_options = DataJudBatchOptions {
        batch_size: DATAJUD_MAX_BATCH_SIZE,
        max_processes: DATAJUD_MAX_PROCESSES_PER_RUN,
        search_options: DataJudSearchOptions {
            max_attempts: 1,
            retry_base_delay_ms: 0,
            retry_max_delay_ms: 0,
            min_retry_after_ms: 0,
            size: Some(5),
            from: None,
        },
        max_run_duration: Duration::from_secs(90),
        inter_batch_delay: Duration::ZERO,
        refresh_key_on_auth_error,
    };
    let numbers = [digits];
    let outcome = if let Some(api_base_override) = runtime.datajud_api_base_override.as_deref() {
        run_datajud_batch_collection_at(
            client.as_ref(),
            api_base_override,
            runtime.datajud_key_page_override.as_deref(),
            runtime.allow_loopback_http_test,
            &numbers,
            &api_key,
            &batch_options,
        )
    } else {
        run_datajud_batch_collection(client.as_ref(), &numbers, &api_key, &batch_options)
    };

    if outcome.batches_succeeded == 0 && !outcome.failed_batches.is_empty() {
        let error = &outcome.failed_batches[0].error;
        let status = match error.kind {
            DataJudFlowErrorKind::Forbidden => DiagnoseStatus::AuthRequired,
            DataJudFlowErrorKind::RateLimited => DiagnoseStatus::RateLimited,
            DataJudFlowErrorKind::InvalidRequest | DataJudFlowErrorKind::NotAuthenticated => {
                DiagnoseStatus::ConfigMissing
            }
            _ => DiagnoseStatus::Unavailable,
        };
        diagnostics.push(DiagnosticStep::new(
            "datajud_batch",
            StepStatus::Error,
            error.message.clone(),
        ));
        return make_response(
            "datajud",
            checked_at,
            status,
            "Consulta somente leitura ao DataJud não pôde ser concluída.",
            0,
            credential_summary,
            diagnostics,
        );
    }

    let count = outcome.hits.len();
    diagnostics.push(DiagnosticStep::new(
        "datajud_batch",
        StepStatus::Ok,
        format!(
            "DataJud multi-lote (teto {DATAJUD_MAX_PROCESSES_PER_RUN}): {} lote(s) ok, {count} processo(s) público(s), {} restrito(s) omitido(s){}{}.",
            outcome.batches_succeeded,
            outcome.restricted_count,
            if outcome.key_refreshed {
                ", chave atualizada em memória"
            } else {
                ""
            },
            if outcome.partial { ", parcial" } else { "" }
        ),
    ));
    make_response(
        "datajud",
        checked_at,
        DiagnoseStatus::Ok,
        format!("Diagnóstico DataJud concluído: {count} resultado(s) público(s)."),
        count,
        credential_summary,
        diagnostics,
    )
}

#[allow(clippy::too_many_arguments)]
fn diagnose_eproc_or_tjrs(
    portal: &str,
    checked_at: &str,
    portal_id_opt: Option<&str>,
    cnj_raw: Option<&str>,
    access_key: Option<&str>,
    credential: Option<&JudicialCredential>,
    loaded_a1_identity: Option<Arc<A1Identity>>,
    a1_validation_failed: bool,
    effective_totp_code: Option<String>,
    dry_run: bool,
    runtime: &CollectorRuntime,
    credential_summary: Option<DiagnoseCredentialSummary>,
    mut diagnostics: Vec<DiagnosticStep>,
) -> DiagnoseResponse {
    let (portal_entry, target) = if let Some(override_target) = &runtime.eproc_target_override {
        diagnostics.push(DiagnosticStep::new(
            "portal_registry",
            StepStatus::Ok,
            format!(
                "Alvo local configurado para diagnóstico: {}.",
                override_target.id
            ),
        ));
        (None, override_target.clone())
    } else {
        let requested_id = portal_id_opt
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or(DEFAULT_EPROC_PORTAL_ID);
        let Some(entry) = get_eproc_portal(requested_id) else {
            diagnostics.push(DiagnosticStep::new(
                "portal_registry",
                StepStatus::Error,
                "Identificador de portal eproc desconhecido no registro.",
            ));
            return make_response(
                portal,
                checked_at,
                DiagnoseStatus::ConfigMissing,
                "Portal eproc desconhecido.",
                0,
                credential_summary,
                diagnostics,
            );
        };
        diagnostics.push(DiagnosticStep::new(
            "portal_registry",
            StepStatus::Ok,
            format!(
                "Portal {} ({}) registrado; captcha público: {}; verificação ao vivo prévia: {}.",
                entry.id,
                entry.court,
                entry.public_captcha,
                if entry.live_sync_verified {
                    "sim"
                } else {
                    "não"
                }
            ),
        ));
        (Some(entry), EprocSearchTarget::from(entry))
    };

    match (cnj_raw, access_key) {
        (Some(cnj), Some(key)) => {
            let digits = clean_cnj(cnj);
            if digits.len() != 20 || !is_valid_cnj(&digits) {
                diagnostics.push(DiagnosticStep::new(
                    "parameters",
                    StepStatus::Error,
                    "Número de processo (CNJ) inválido para consulta pública no eproc.",
                ));
                return make_response(
                    portal,
                    checked_at,
                    DiagnoseStatus::ConfigMissing,
                    "CNJ inválido para consulta pública por chave.",
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
            diagnostics.push(DiagnosticStep::new(
                "parameters",
                StepStatus::Ok,
                "CNJ válido e chave de acesso recebida apenas em memória (valor oculto).",
            ));
            if dry_run {
                diagnostics.push(DiagnosticStep::new(
                    "network",
                    StepStatus::Skipped,
                    "Modo dry-run: nenhuma requisição HTTP enviada ao eproc.",
                ));
                return make_response(
                    portal,
                    checked_at,
                    DiagnoseStatus::Ok,
                    "Pré-validação local da consulta pública por chave concluída (dry-run).",
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
            let allowlist: Vec<String> = target.allowlist().into_iter().collect();
            let client = runtime.build_client(&allowlist);
            match search_eproc_public_key_for_target(
                client.as_ref(),
                &target,
                &digits,
                key,
                checked_at,
            ) {
                Ok(result) => {
                    diagnostics.push(DiagnosticStep::new(
                        "eproc_public_search",
                        StepStatus::Ok,
                        format!(
                            "Consulta pública concluída em {} ({} movimento(s), {} parte(s), {} documento(s)).",
                            result.portal_id,
                            result.movements.len(),
                            result.parties.len(),
                            result.documents.len()
                        ),
                    ));
                    make_response(
                        portal,
                        checked_at,
                        DiagnoseStatus::Ok,
                        "Consulta pública somente leitura por chave concluída.",
                        1,
                        credential_summary,
                        diagnostics,
                    )
                }
                Err(failure) => {
                    let status = match failure.reason {
                        EprocSearchFailureReason::CaptchaRequired
                        | EprocSearchFailureReason::HumanRequired => {
                            DiagnoseStatus::CaptchaRequired
                        }
                        EprocSearchFailureReason::AuthRequired
                        | EprocSearchFailureReason::KeyInvalid
                        | EprocSearchFailureReason::KeyExpired => DiagnoseStatus::AuthRequired,
                        EprocSearchFailureReason::RateLimited => DiagnoseStatus::RateLimited,
                        _ => DiagnoseStatus::Unavailable,
                    };
                    diagnostics.push(DiagnosticStep::new(
                        "eproc_public_search",
                        StepStatus::Error,
                        failure.error,
                    ));
                    make_response(
                        portal,
                        checked_at,
                        status,
                        "Consulta pública por chave não pôde ser concluída.",
                        0,
                        credential_summary,
                        diagnostics,
                    )
                }
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            diagnostics.push(DiagnosticStep::new(
                "parameters",
                StepStatus::Warn,
                "Para consulta pública no eproc informe CNJ e accessKey em conjunto.",
            ));
            make_response(
                portal,
                checked_at,
                DiagnoseStatus::ConfigMissing,
                "Informe CNJ e chave de acesso juntos para consulta pública, ou use credentialId para validar pré-requisitos A1/TOTP.",
                0,
                credential_summary,
                diagnostics,
            )
        }
        (None, None) => {
            if credential.is_some() {
                if a1_validation_failed {
                    return make_response(
                        portal,
                        checked_at,
                        DiagnoseStatus::AuthRequired,
                        "Certificado A1/PFX inválido, expirado ou incompatível com a senha; nenhuma requisição mTLS foi enviada.",
                        0,
                        credential_summary,
                        diagnostics,
                    );
                }
                let Some(identity) = loaded_a1_identity else {
                    diagnostics.push(DiagnosticStep::new(
                        "authenticated_a1",
                        StepStatus::Warn,
                        "Cadastre um certificado A1/PFX válido na credencial antes de executar o diagnóstico mTLS.",
                    ));
                    return make_response(
                        portal,
                        checked_at,
                        DiagnoseStatus::ConfigMissing,
                        "Credencial sem certificado A1/PFX para diagnóstico mTLS.",
                        0,
                        credential_summary,
                        diagnostics,
                    );
                };
                if target.court != "TJRS" {
                    diagnostics.push(DiagnosticStep::new(
                        "authenticated_a1",
                        StepStatus::Skipped,
                        "Diagnóstico autenticado mTLS ao vivo está ativo apenas para portais eproc/TJRS neste runtime.",
                    ));
                    return make_response(
                        portal,
                        checked_at,
                        DiagnoseStatus::NotImplementedLive,
                        "Pré-requisitos A1/TOTP validados no cofre; diagnóstico mTLS ao vivo ainda não disponível para este tribunal.",
                        0,
                        credential_summary,
                        diagnostics,
                    );
                }
                if dry_run {
                    diagnostics.push(DiagnosticStep::new(
                        "authenticated_a1",
                        StepStatus::Ok,
                        "Certificado A1/PFX e pré-requisitos do cofre validados localmente para mTLS somente leitura.",
                    ));
                    diagnostics.push(DiagnosticStep::new(
                        "network",
                        StepStatus::Skipped,
                        "Modo dry-run: nenhuma requisição mTLS enviada ao eproc/TJRS.",
                    ));
                    return make_response(
                        portal,
                        checked_at,
                        DiagnoseStatus::Ok,
                        "Pré-validação local A1/TOTP do eproc/TJRS concluída (dry-run).",
                        0,
                        credential_summary,
                        diagnostics,
                    );
                }

                let (allowlist, mtls_allowed_origins) =
                    eproc_authenticated_transport_scope(runtime, portal_entry, &target);
                let client = runtime.build_client_with_identity_and_mtls(
                    &allowlist,
                    Some(identity.clone()),
                    &mtls_allowed_origins,
                );
                let mut cookie_jar = CookieJar::new();
                let options = EprocTjrsDiagnosticOptions {
                    portal_id: target.id.clone(),
                    start_url: runtime
                        .allow_loopback_http_test
                        .then(|| runtime.eproc_diag_start_url_override.clone())
                        .flatten(),
                    totp_code: effective_totp_code.map(Into::into),
                    totp_field_name: None,
                    max_steps: 6,
                    allow_loopback_http_test: runtime.allow_loopback_http_test,
                    client_cert_metadata: Some(identity.metadata().clone()),
                };

                match diagnose_eproc_tjrs_read_only(client.as_ref(), &mut cookie_jar, &options) {
                    Ok(outcome) => {
                        let (status, step_status, summary, items_found) = match outcome.status {
                            EprocDiagnosticStatus::SessionValid => {
                                let count = outcome
                                    .panel_summary
                                    .as_ref()
                                    .map(|panel| panel.recognized_processes)
                                    .unwrap_or(0);
                                (
                                    DiagnoseStatus::Ok,
                                    StepStatus::Ok,
                                    format!(
                                        "Diagnóstico autenticado mTLS/TOTP no eproc/TJRS concluído ({count} processo(s) reconhecido(s))."
                                    ),
                                    count,
                                )
                            }
                            EprocDiagnosticStatus::CaptchaRequired => (
                                DiagnoseStatus::CaptchaRequired,
                                StepStatus::Warn,
                                "Portal eproc/TJRS exigiu verificação humana (CAPTCHA); nenhum contorno foi tentado."
                                    .to_string(),
                                0,
                            ),
                            EprocDiagnosticStatus::TotpRequired => (
                                DiagnoseStatus::AuthRequired,
                                StepStatus::Warn,
                                "Portal eproc/TJRS exigiu código TOTP válido para concluir o diagnóstico."
                                    .to_string(),
                                0,
                            ),
                            EprocDiagnosticStatus::AuthRequired => (
                                DiagnoseStatus::AuthRequired,
                                StepStatus::Warn,
                                "Portal eproc/TJRS exigiu autenticação válida para acessar o painel."
                                    .to_string(),
                                0,
                            ),
                            EprocDiagnosticStatus::RateLimited => (
                                DiagnoseStatus::RateLimited,
                                StepStatus::Warn,
                                "Limite temporário atingido no portal eproc/TJRS.".to_string(),
                                0,
                            ),
                            EprocDiagnosticStatus::PortalUnavailable => (
                                DiagnoseStatus::Unavailable,
                                StepStatus::Error,
                                "Portal eproc/TJRS indisponível durante o diagnóstico mTLS."
                                    .to_string(),
                                0,
                            ),
                        };
                        let totp_note = if outcome.totp_submitted {
                            "TOTP submetido em memória"
                        } else {
                            "TOTP não submetido"
                        };
                        diagnostics.push(DiagnosticStep::new(
                            "eproc_mtls_diagnose",
                            step_status,
                            format!(
                                "{} (transporte: {}, etapas: {}, {totp_note}).",
                                outcome.detail, outcome.transport, outcome.steps_executed
                            ),
                        ));
                        make_response(
                            portal,
                            checked_at,
                            status,
                            summary,
                            items_found,
                            credential_summary,
                            diagnostics,
                        )
                    }
                    Err(violation) => {
                        diagnostics.push(DiagnosticStep::new(
                            "read_only_guard",
                            StepStatus::Error,
                            format!(
                                "Ação mutante bloqueada pela guarda somente leitura: {} (alvo bloqueado: {}).",
                                violation.reason, violation.blocked_target
                            ),
                        ));
                        make_response(
                            portal,
                            checked_at,
                            DiagnoseStatus::Unavailable,
                            "Diagnóstico interrompido pela guarda somente leitura antes de enviar ação mutante.",
                            0,
                            credential_summary,
                            diagnostics,
                        )
                    }
                }
            } else {
                diagnostics.push(DiagnosticStep::new(
                    "parameters",
                    StepStatus::Warn,
                    "Nenhum credentialId nem par CNJ + accessKey foi informado.",
                ));
                make_response(
                    portal,
                    checked_at,
                    DiagnoseStatus::ConfigMissing,
                    "Informe credentialId para validar o cofre ou CNJ + accessKey para consulta pública.",
                    0,
                    credential_summary,
                    diagnostics,
                )
            }
        }
    }
}

fn diagnose_pje(
    checked_at: &str,
    portal_id_opt: Option<&str>,
    _credential: Option<&JudicialCredential>,
    dry_run: bool,
    runtime: &CollectorRuntime,
    credential_summary: Option<DiagnoseCredentialSummary>,
    mut diagnostics: Vec<DiagnosticStep>,
) -> DiagnoseResponse {
    let requested_id = portal_id_opt
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .unwrap_or(DEFAULT_PJE_PORTAL_ID);
    let Some(portal) = get_pje_portal_by_id(requested_id) else {
        diagnostics.push(DiagnosticStep::new(
            "portal_registry",
            StepStatus::Error,
            "Portal PJe não consta nas rotas confirmadas.",
        ));
        return make_response(
            "pje",
            checked_at,
            DiagnoseStatus::ConfigMissing,
            "Portal PJe sem rota confirmada no registro.",
            0,
            credential_summary,
            diagnostics,
        );
    };
    diagnostics.push(DiagnosticStep::new(
        "portal_registry",
        StepStatus::Ok,
        format!(
            "Portal PJe {} ({}) encontrado com rota de leitura confirmada.",
            portal.id, portal.court
        ),
    ));

    if dry_run {
        diagnostics.push(DiagnosticStep::new(
            "network",
            StepStatus::Skipped,
            "Modo dry-run: nenhuma requisição HTTP enviada ao PJe.",
        ));
        diagnostics.push(DiagnosticStep::new(
            "authenticated_a1",
            StepStatus::Warn,
            "Login autenticado PJe (A1/PJeOffice/navegador/JSF) ainda não está ativo neste runtime.",
        ));
        return make_response(
            "pje",
            checked_at,
            DiagnoseStatus::NotImplementedLive,
            "Rota PJe confirmada e pré-requisitos locais validados; login autenticado A1/PJeOffice ainda não está ativo.",
            0,
            credential_summary,
            diagnostics,
        );
    }

    let allow_host = runtime
        .pje_base_url_override
        .as_deref()
        .and_then(host_from_url)
        .or_else(|| host_from_url(portal.url))
        .unwrap_or_else(|| "pje.trt4.jus.br".to_string());
    let client = runtime.build_client(&[allow_host]);

    match fetch_pje_confirmed_route_with_target(
        client.as_ref(),
        portal,
        "panel",
        runtime.pje_base_url_override.as_deref(),
        runtime.allow_loopback_http_test,
    ) {
        Ok(response) => {
            if response.status == 401 || response.status == 403 {
                diagnostics.push(DiagnosticStep::new(
                    "pje_fetch",
                    StepStatus::Warn,
                    format!("Rota PJe exigiu autenticação (HTTP {}).", response.status),
                ));
                return make_response(
                    "pje",
                    checked_at,
                    DiagnoseStatus::AuthRequired,
                    "O portal PJe exigiu sessão autenticada (A1/SSO ainda pendente).",
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
            if response.status == 429 {
                diagnostics.push(DiagnosticStep::new(
                    "pje_fetch",
                    StepStatus::Warn,
                    "Portal PJe limitou requisições (HTTP 429).",
                ));
                return make_response(
                    "pje",
                    checked_at,
                    DiagnoseStatus::RateLimited,
                    "Limite temporário atingido no portal PJe.",
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
            if !response.is_success() {
                diagnostics.push(DiagnosticStep::new(
                    "pje_fetch",
                    StepStatus::Error,
                    format!("Rota confirmada do PJe respondeu HTTP {}.", response.status),
                ));
                return make_response(
                    "pje",
                    checked_at,
                    DiagnoseStatus::Unavailable,
                    "Rota somente leitura do PJe indisponível no momento.",
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
            if detect_pje_captcha(&response.body) {
                diagnostics.push(DiagnosticStep::new(
                    "pje_fetch",
                    StepStatus::Warn,
                    "Desafio CAPTCHA detectado na rota do PJe; nada foi contornado.",
                ));
                return make_response(
                    "pje",
                    checked_at,
                    DiagnoseStatus::CaptchaRequired,
                    "Portal PJe exigiu verificação humana (CAPTCHA).",
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
            if detect_pje_login_page(&response.body) {
                diagnostics.push(DiagnosticStep::new(
                    "pje_fetch",
                    StepStatus::Warn,
                    "Portal PJe redirecionou para página de autenticação (SSO/senha); login A1/PJeOffice ainda não está ativo.",
                ));
                return make_response(
                    "pje",
                    checked_at,
                    DiagnoseStatus::AuthRequired,
                    "O portal PJe exigiu autenticação para acessar o painel.",
                    0,
                    credential_summary,
                    diagnostics,
                );
            }
            let text = html_to_text(&response.body);
            let rows: Vec<PjeProcessRowInput> = text
                .lines()
                .enumerate()
                .map(|(index, line)| PjeProcessRowInput {
                    id: format!("row-{index}"),
                    text: line.to_string(),
                })
                .collect();
            let count = parse_pje_process_rows(&rows).len();
            diagnostics.push(DiagnosticStep::new(
                "pje_fetch",
                StepStatus::Ok,
                format!(
                    "Rota confirmada do PJe respondeu HTTP {} ({count} processo(s) identificado(s) na listagem).",
                    response.status
                ),
            ));
            make_response(
                "pje",
                checked_at,
                DiagnoseStatus::Ok,
                format!("Diagnóstico somente leitura do PJe concluído ({count} processo(s))."),
                count,
                credential_summary,
                diagnostics,
            )
        }
        Err(error) => {
            let status = match error.status_code {
                Some(401 | 403) => DiagnoseStatus::AuthRequired,
                Some(429) => DiagnoseStatus::RateLimited,
                _ => match error.code.as_str() {
                    "PJE-ROUTE-NOT-CONFIRMED" => DiagnoseStatus::ConfigMissing,
                    _ => DiagnoseStatus::Unavailable,
                },
            };
            diagnostics.push(DiagnosticStep::new(
                "pje_fetch",
                StepStatus::Error,
                error.message,
            ));
            make_response(
                "pje",
                checked_at,
                status,
                "Consulta somente leitura ao PJe não pôde ser concluída.",
                0,
                credential_summary,
                diagnostics,
            )
        }
    }
}

fn diagnose_domicilio(
    now_unix: i64,
    checked_at: &str,
    _credential: Option<&JudicialCredential>,
    dry_run: bool,
    runtime: &CollectorRuntime,
    credential_summary: Option<DiagnoseCredentialSummary>,
    mut diagnostics: Vec<DiagnosticStep>,
) -> DiagnoseResponse {
    let Some(session) = &runtime.domicilio_session else {
        diagnostics.push(DiagnosticStep::new(
            "session",
            StepStatus::Warn,
            "Sessão em memória (Bearer + tenantId) do Domicílio Eletrônico ausente; login A1/PDPJ autenticado ainda não está ativo neste runtime.",
        ));
        return make_response(
            "domicilio",
            checked_at,
            DiagnoseStatus::AuthRequired,
            "Sessão autenticada do Domicílio Eletrônico não está disponível em memória.",
            0,
            credential_summary,
            diagnostics,
        );
    };

    diagnostics.push(DiagnosticStep::new(
        "session",
        StepStatus::Ok,
        "Sessão em memória do Domicílio Eletrônico presente (valores ocultos).",
    ));

    if dry_run {
        diagnostics.push(DiagnosticStep::new(
            "network",
            StepStatus::Skipped,
            "Modo dry-run: nenhuma requisição HTTP enviada ao Domicílio Eletrônico.",
        ));
        return make_response(
            "domicilio",
            checked_at,
            DiagnoseStatus::Ok,
            "Pré-validação local do Domicílio Eletrônico concluída (dry-run).",
            0,
            credential_summary,
            diagnostics,
        );
    }

    let window = capture_window_from_unix(now_unix, true);
    let params = DomicilioListingParams::for_window(&window.data_inicio, &window.data_fim, 0);
    let base_url = runtime
        .domicilio_base_url_override
        .as_deref()
        .unwrap_or(DOMICILIO_BASE_URL);
    let allowed_origins: Vec<String> = match &runtime.domicilio_base_url_override {
        Some(custom) => atrium_judicial::http::parse_url(custom)
            .map(|parts| vec![parts.origin()])
            .unwrap_or_default(),
        None => DOMICILIO_ALLOWED_API_ORIGINS
            .iter()
            .map(|origin| (*origin).to_string())
            .collect(),
    };
    let allowlist: Vec<String> = allowed_origins
        .iter()
        .filter_map(|origin| host_from_url(origin))
        .collect();
    let client = runtime.build_client(&allowlist);

    match list_domicilio_communications_with_policy(
        client.as_ref(),
        base_url,
        session.as_ref(),
        &params,
        1,
        &allowed_origins,
        runtime.allow_loopback_http_test,
    ) {
        Ok(result) => {
            let count = result.items.len();
            diagnostics.push(DiagnosticStep::new(
                "domicilio_list",
                StepStatus::Ok,
                format!(
                    "Listagem somente leitura concluída ({} a {}, {count} comunicação(ões)).",
                    result.data_inicio, result.data_fim
                ),
            ));
            make_response(
                "domicilio",
                checked_at,
                DiagnoseStatus::Ok,
                format!("Diagnóstico do Domicílio Eletrônico concluído ({count} item(ns))."),
                count,
                credential_summary,
                diagnostics,
            )
        }
        Err(error) => {
            let (status, summary) = match error.code.as_str() {
                "DOMICILIO_GEO_BLOCKED" => (
                    DiagnoseStatus::GeoBlocked,
                    "Acesso ao Domicílio Eletrônico (PDPJ) bloqueado geograficamente (WAF/GeoIP HTTP 403). Execute de um IP brasileiro ou configure ATRIUM_JUDICIAL_EGRESS_PROXY.",
                ),
                "DOMICILIO_UNAUTHORIZED"
                | "DOMICILIO_FORBIDDEN"
                | "DOMICILIO_NOT_AUTHENTICATED" => (
                    DiagnoseStatus::AuthRequired,
                    "Consulta somente leitura ao Domicílio Eletrônico não pôde ser concluída.",
                ),
                "DOMICILIO_RATE_LIMITED" => (
                    DiagnoseStatus::RateLimited,
                    "Consulta somente leitura ao Domicílio Eletrônico não pôde ser concluída.",
                ),
                "DOMICILIO_WINDOW_INVALID" | "DOMICILIO_WINDOW_EXCEEDED" => (
                    DiagnoseStatus::ConfigMissing,
                    "Consulta somente leitura ao Domicílio Eletrônico não pôde ser concluída.",
                ),
                _ => (
                    DiagnoseStatus::Unavailable,
                    "Consulta somente leitura ao Domicílio Eletrônico não pôde ser concluída.",
                ),
            };
            diagnostics.push(DiagnosticStep::new(
                "domicilio_list",
                StepStatus::Error,
                error.message,
            ));
            make_response(
                "domicilio",
                checked_at,
                status,
                summary,
                0,
                credential_summary,
                diagnostics,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::SystemClock;

    #[test]
    fn request_debug_redige_segredos() {
        let request = DiagnoseRequest {
            portal: "eproc".to_string(),
            portal_id: None,
            credential_id: None,
            oab_number: None,
            oab_uf: None,
            cnj: Some("5000001-79.2026.8.21.0016".to_string()),
            access_key: Some("CHAVE-SUPER-SECRETA".to_string()),
            totp_code: Some("123456".to_string()),
            dry_run: true,
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("CHAVE-SUPER-SECRETA"));
        assert!(!debug.contains("123456"));
        assert!(debug.contains("<redigido>"));
    }

    #[test]
    fn dry_run_de_portal_invalido_e_tjrs_sem_credencial() {
        let runtime = CollectorRuntime::default();
        let clock = SystemClock;
        let bad_req = DiagnoseRequest {
            portal: "inexistente".to_string(),
            dry_run: true,
            portal_id: None,
            credential_id: None,
            oab_number: None,
            oab_uf: None,
            cnj: None,
            access_key: None,
            totp_code: None,
        };
        let bad = run_collector_diagnose(None, "ws-default", &bad_req, &runtime, &clock);
        assert!(!bad.ok);
        assert!(bad.read_only);
        assert_eq!(bad.status, DiagnoseStatus::ConfigMissing);

        let tjrs_req = DiagnoseRequest {
            portal: "tjrs".to_string(),
            dry_run: true,
            portal_id: None,
            credential_id: None,
            oab_number: None,
            oab_uf: None,
            cnj: None,
            access_key: None,
            totp_code: None,
        };
        let tjrs = run_collector_diagnose(None, "ws-default", &tjrs_req, &runtime, &clock);
        assert!(!tjrs.ok);
        assert!(tjrs.read_only);
        assert_eq!(tjrs.status, DiagnoseStatus::ConfigMissing);
    }

    #[test]
    fn collect_known_secrets_ignora_senha_curta_e_redige_senha_longa() {
        let req = DiagnoseRequest {
            portal: "tjrs".to_string(),
            portal_id: None,
            credential_id: None,
            oab_number: None,
            oab_uf: None,
            cnj: None,
            access_key: None,
            totp_code: None,
            dry_run: true,
        };
        let runtime = CollectorRuntime::default();
        let make_cred = |password: &str| {
            let cert =
                atrium_security::CertificateCredential::from_pfx_base64("QUJDRA==", password)
                    .expect("cert");
            JudicialCredential::create(atrium_security::NewJudicialCredential {
                id: "cred-1".to_string(),
                label: "TJRS".to_string(),
                portal: "tjrs".to_string(),
                oab_number: "123456".to_string(),
                oab_uf: "RS".to_string(),
                holder_name: None,
                certificate: Some(cert),
                totp: None,
                metadata: CertificateMetadata::default(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                updated_at: "2026-01-01T00:00:00Z".to_string(),
            })
            .expect("cred")
        };

        let short_cred = make_cred("de");
        let short_secrets = collect_known_secrets(&req, Some(&short_cred), &runtime);
        assert!(
            !short_secrets.iter().any(|s| s == "de"),
            "senha curta não deve entrar na lista de redação"
        );
        let short_resp = finalize_response(
            make_response(
                "tjrs",
                "2026-01-01T00:00:00Z",
                DiagnoseStatus::Ok,
                "Diagnóstico de teste concluído.",
                0,
                None,
                vec![DiagnosticStep::new(
                    "check",
                    StepStatus::Ok,
                    "Validação de credencial concluída.",
                )],
            ),
            &short_secrets,
        );
        assert_eq!(short_resp.summary, "Diagnóstico de teste concluído.");
        assert_eq!(
            short_resp.diagnostics[0].detail,
            "Validação de credencial concluída."
        );

        let long_cred = make_cred("senha-a1-real");
        let long_secrets = collect_known_secrets(&req, Some(&long_cred), &runtime);
        assert!(long_secrets.iter().any(|s| s == "senha-a1-real"));
        let long_resp = finalize_response(
            make_response(
                "tjrs",
                "2026-01-01T00:00:00Z",
                DiagnoseStatus::Unavailable,
                "Falha contendo senha-a1-real.",
                0,
                None,
                vec![DiagnosticStep::new(
                    "check",
                    StepStatus::Error,
                    "Detalhe com senha-a1-real.",
                )],
            ),
            &long_secrets,
        );
        assert!(!long_resp.summary.contains("senha-a1-real"));
        assert!(!long_resp.diagnostics[0].detail.contains("senha-a1-real"));
    }

    #[test]
    fn eproc_authenticated_scope_inclui_sso_e_mtls_sem_alargar_consulta_publica() {
        let runtime = CollectorRuntime::default();
        let tjrs1 = get_eproc_portal("tjrs-eproc-1g").expect("tjrs-eproc-1g");
        let target1 = EprocSearchTarget::from(tjrs1);
        let (allow1, mtls1) = eproc_authenticated_transport_scope(&runtime, Some(tjrs1), &target1);
        let expected_hosts_1 = vec![
            "certificado.sso.cloud.pje.jus.br".to_string(),
            "eproc1g.tjrs.jus.br".to_string(),
            "keycloak-eks.tjrs.jus.br".to_string(),
            "keycloak-httpd-mtls.tjrs.jus.br".to_string(),
            "sso.cloud.pje.jus.br".to_string(),
        ];
        assert_eq!(allow1, expected_hosts_1);
        assert_eq!(
            mtls1,
            expected_hosts_1
                .iter()
                .map(|host| format!("https://{host}"))
                .collect::<Vec<_>>()
        );
        // Consulta pública por chave permanece restrita ao host único do portal.
        let public1: Vec<String> = target1.allowlist().into_iter().collect();
        assert_eq!(public1, vec!["eproc1g.tjrs.jus.br".to_string()]);
        assert!(!allow1.iter().any(|h| h == "eproc2g.tjrs.jus.br"));
        assert!(!allow1.iter().any(|h| h.contains('*')));

        let tjrs2 = get_eproc_portal("tjrs-eproc-2g").expect("tjrs-eproc-2g");
        let target2 = EprocSearchTarget::from(tjrs2);
        let (allow2, mtls2) = eproc_authenticated_transport_scope(&runtime, Some(tjrs2), &target2);
        assert!(allow2.contains(&"eproc2g.tjrs.jus.br".to_string()));
        assert!(allow2.contains(&"sso.cloud.pje.jus.br".to_string()));
        assert!(mtls2.contains(&"https://keycloak-httpd-mtls.tjrs.jus.br".to_string()));
        assert!(!allow2.contains(&"eproc1g.tjrs.jus.br".to_string()));

        // Overrides de start_url e SSO só entram quando loopback está ativo e são
        // estritamente 127.0.0.1 (política simétrica — S-3).
        let prod_with_override = CollectorRuntime::default()
            .with_eproc_diag_start_url_override("https://127.0.0.1:41001/eproc/login")
            .with_eproc_diag_sso_origins_override([
                "https://127.0.0.1:41002",
                "https://evil.example",
                "http://127.0.0.1:41003",
            ]);
        let (prod_allow, prod_mtls) =
            eproc_authenticated_transport_scope(&prod_with_override, Some(tjrs1), &target1);
        assert!(
            !prod_allow.iter().any(|h| h == "127.0.0.1"),
            "sem allow_loopback_http_test, override loopback não deve entrar em allowlist"
        );
        assert!(
            !prod_mtls.iter().any(|o| o.contains("127.0.0.1")),
            "sem allow_loopback_http_test, override loopback não deve entrar em mtls_origins"
        );
        assert!(prod_allow.contains(&"eproc1g.tjrs.jus.br".to_string()));
        assert!(prod_mtls.contains(&"https://sso.cloud.pje.jus.br".to_string()));

        let loopback_with_override = prod_with_override.with_allow_loopback_http_test(true);
        let (loop_allow, loop_mtls) =
            eproc_authenticated_transport_scope(&loopback_with_override, Some(tjrs1), &target1);
        assert_eq!(loop_allow, vec!["127.0.0.1".to_string()]);
        assert_eq!(
            loop_mtls,
            vec![
                "https://127.0.0.1:41001".to_string(),
                "https://127.0.0.1:41002".to_string(),
            ]
        );
    }

    #[test]
    fn diagnose_public_search_nao_recebe_hosts_sso_na_allowlist() {
        use atrium_judicial::http::{
            HttpRequest, HttpResponse, TransportError, TransportErrorCode,
        };
        let captured_allowlist = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_bg = captured_allowlist.clone();

        struct RejectClient;
        impl HttpClient for RejectClient {
            fn execute(&self, _req: &HttpRequest) -> Result<HttpResponse, TransportError> {
                Err(TransportError::new(
                    TransportErrorCode::HostNotAllowed,
                    "host bloqueado no teste",
                ))
            }
        }

        let factory: HttpClientFactory = Arc::new(move |allowlist| {
            *captured_bg.lock().expect("lock") = allowlist.to_vec();
            Box::new(RejectClient)
        });
        let runtime = CollectorRuntime::default().with_http_factory(factory);
        let req = DiagnoseRequest {
            portal: "eproc".to_string(),
            portal_id: Some("tjrs-eproc-1g".to_string()),
            credential_id: None,
            oab_number: None,
            oab_uf: None,
            cnj: Some("5000001-79.2026.8.21.0016".to_string()),
            access_key: Some("CHAVE-PUBLICA-SINTETICA".to_string()),
            totp_code: None,
            dry_run: false,
        };
        let resp = run_collector_diagnose(None, "ws-default", &req, &runtime, &SystemClock);
        assert!(!resp.ok);
        assert_eq!(
            *captured_allowlist.lock().expect("lock"),
            vec!["eproc1g.tjrs.jus.br".to_string()]
        );
    }
}
