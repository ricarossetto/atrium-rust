//! Cliente HTTP/JSON da camada wasm (contratos equivalentes aos do Senda).
//!
//! O backend é a autoridade para sessão, papel, CSRF, revisão e conteúdo.
//! Este módulo contém apenas DTOs e a decisão pura de mapeamento de status;
//! o transporte `fetch` vive em `wasm.rs` sob `cfg(target_arch = "wasm32")`.
//! Falha de rede, 401, 403, 409 e 5xx nunca viram sucesso.

use serde::Deserialize;

/// Resposta mínima de `/api/health` (campos extras do Senda são ignorados).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HealthResponse {
    pub ok: bool,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default, rename = "storeStatus")]
    pub store_status: Option<String>,
    #[serde(default, rename = "storeIntegrity")]
    pub store_integrity: Option<String>,
    #[serde(default, rename = "schemaVersion")]
    pub schema_version: Option<u64>,
}

impl HealthResponse {
    fn normalized_store_status(&self) -> Option<String> {
        self.store_status
            .as_deref()
            .map(|status| status.trim().to_ascii_uppercase())
    }

    /// `Some(true)` para status de armazenamento aceitos como operacionais:
    /// `READY`, `INITIALIZING` e `NEW_INSTALL` (instalação nova válida).
    pub fn store_ready(&self) -> Option<bool> {
        self.normalized_store_status()
            .map(|status| matches!(status.as_str(), "READY" | "INITIALIZING" | "NEW_INSTALL"))
    }

    /// `Some(true)` quando o backend informa `storeIntegrity: "ok"`.
    pub fn integrity_ok(&self) -> Option<bool> {
        self.store_integrity
            .as_deref()
            .map(|value| value.trim().eq_ignore_ascii_case("ok"))
    }

    /// Instalação nova aceita: `ok=true`, `storeStatus=NEW_INSTALL` e
    /// integridade ausente ou `ok` (nunca com integridade degradada).
    pub fn is_new_install(&self) -> bool {
        self.is_operational() && self.normalized_store_status().as_deref() == Some("NEW_INSTALL")
    }

    /// Saúde operacional: `ok` verdadeiro e armazenamento não degradado.
    /// `NEW_INSTALL` com integridade ok é sucesso de instalação nova, não erro.
    /// Campos ausentes (backend mínimo) não são tratados como falha, mas o
    /// rótulo da UI informa que o estado do armazenamento não foi informado.
    pub fn is_operational(&self) -> bool {
        self.ok && self.store_ready() != Some(false) && self.integrity_ok() != Some(false)
    }

    /// Detalhe legível quando `/api/health` não está operacional (nunca sucesso).
    /// `ok=false`, `storeStatus` desconhecido/recuperação/versão incompatível e
    /// `storeIntegrity` diferente de `ok` continuam sendo falha explícita.
    pub fn degradation_detail(&self) -> Option<String> {
        if !self.ok {
            return Some(
                "O backend respondeu /api/health com ok=false (saúde degradada).".to_string(),
            );
        }
        if self.store_ready() == Some(false) || self.integrity_ok() == Some(false) {
            let status = self.store_status.as_deref().unwrap_or("não informado");
            let integrity = self.store_integrity.as_deref().unwrap_or("não informada");
            return Some(format!(
                "O backend respondeu /api/health com saúde degradada (storeStatus={status}, \
                 storeIntegrity={integrity}). A interface não presume estado operacional \
                 saudável nem grava dados."
            ));
        }
        None
    }
}

/// Resposta mínima de `/api/auth/status` (somente leitura de sessão).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthStatus {
    pub authenticated: bool,
    #[serde(default)]
    pub configured: Option<bool>,
}

/// Resumo somente leitura de `/api/state` (projeção já autorizada pelo backend).
///
/// A UI não tenta reproduzir o escopo de acesso nem persistir o estado: apenas
/// exibe contagens e metadados públicos do envelope recebido.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateSummary {
    /// `stateStatus` do envelope do Senda (`READY`, `NEW_INSTALL`,
    /// `RECOVERY_REQUIRED`, `FUTURE_SCHEMA_ERROR`) ou `None` em resposta direta.
    pub state_status: Option<String>,
    /// Mensagem declarada pelo envelope (ex.: recuperação/versão incompatível).
    pub message: Option<String>,
    pub revision: Option<String>,
    pub schema_version: Option<u64>,
    pub processes: usize,
    pub publications: usize,
    pub tasks: usize,
    pub agenda: usize,
    pub contacts: usize,
}

impl StateSummary {
    /// Texto curto com as contagens recebidas do backend.
    pub fn counts_label(&self) -> String {
        format!(
            "{} processo(s), {} publicação(ões), {} tarefa(s), {} compromisso(s), {} contato(s)",
            self.processes, self.publications, self.tasks, self.agenda, self.contacts
        )
    }

    pub fn normalized_status(&self) -> Option<String> {
        self.state_status
            .as_deref()
            .map(|status| status.trim().to_ascii_uppercase())
    }

    pub fn is_new_install(&self) -> bool {
        self.normalized_status().as_deref() == Some("NEW_INSTALL")
    }

    pub fn is_unavailable_status(&self) -> bool {
        matches!(
            self.normalized_status().as_deref(),
            Some("RECOVERY_REQUIRED") | Some("RECOVERY") | Some("FUTURE_SCHEMA_ERROR")
        )
    }
}

/// Últimas informações conhecidas da sondagem do backend (somente leitura).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiInfo {
    /// Resultado operacional de `/api/health`; `None` = não verificado.
    pub health_ok: Option<bool>,
    /// `storeStatus` declarado pelo backend (ex.: `READY`, `NEW_INSTALL`).
    pub store_status: Option<String>,
    /// `storeIntegrity` declarado pelo backend (ex.: `ok`, `degraded`).
    pub store_integrity: Option<String>,
    /// Resultado de `/api/auth/status` quando a saúde respondeu.
    pub authenticated: Option<bool>,
    /// Resumo de `/api/state` quando a sessão estava autenticada.
    pub state: Option<StateSummary>,
    /// Motivo legível de indisponibilidade/fallback (nunca mascara erro).
    pub detail: Option<String>,
}

impl ApiInfo {
    pub fn connected(&self) -> bool {
        self.health_ok == Some(true)
    }
}

/// Erro tipado do cliente HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// Servidor inacessível ou resposta ilegível.
    Unavailable(String),
    /// Sem sessão válida (401).
    Unauthorized,
    /// Sem permissão (403).
    Forbidden,
    /// Conflito de revisão (409): outra revisão venceu no servidor.
    Conflict(String),
    /// Falha do servidor (5xx) ou inesperada.
    Server(u16, String),
}

impl ApiError {
    /// Mensagem durável em português, sem prometer sucesso.
    pub fn message(&self) -> String {
        match self {
            ApiError::Unavailable(detail) => {
                format!("Não foi possível alcançar o backend. {detail} Nenhum dado foi salvo.")
            }
            ApiError::Unauthorized => {
                "Sessão não autenticada (401). Faça login no backend para continuar.".to_string()
            }
            ApiError::Forbidden => {
                "Permissão negada (403). Esta ação exige um papel que você não possui.".to_string()
            }
            ApiError::Conflict(detail) => format!(
                "Conflito de revisão (409). {detail} Nada foi sobrescrito; recarregue os \
                 dados antes de continuar."
            ),
            ApiError::Server(status, detail) => {
                format!("O backend respondeu {status}. {detail} A operação não foi confirmada.")
            }
        }
    }
}

/// Mapeia um status HTTP para erro tipado. `None` significa sucesso (2xx).
pub fn map_status(status: u16, body: &str) -> Option<ApiError> {
    match status {
        200..=299 => None,
        401 => Some(ApiError::Unauthorized),
        403 => Some(ApiError::Forbidden),
        409 => Some(ApiError::Conflict(body.trim().to_string())),
        other => Some(ApiError::Server(other, body.trim().to_string())),
    }
}

/// Decisão pura: usa-se o modo demonstração quando a saúde não confirmou `ok`.
/// Quando o backend responde com erro (5xx, corpo inválido etc.), o erro é
/// exibido; a demonstração só permanece como pano de fundo identificado.
pub fn should_use_demo(health: Option<&HealthResponse>) -> bool {
    !matches!(health, Some(response) if response.is_operational())
}

/// Interpreta o corpo de `/api/health`.
pub fn parse_health(body: &str) -> Result<HealthResponse, ApiError> {
    serde_json::from_str(body)
        .map_err(|err| ApiError::Unavailable(format!("Resposta de saúde ilegível: {err}")))
}

/// Interpreta o corpo de `/api/auth/status`.
pub fn parse_auth_status(body: &str) -> Result<AuthStatus, ApiError> {
    serde_json::from_str(body).map_err(|err| {
        ApiError::Unavailable(format!("Resposta de sessão (auth/status) ilegível: {err}"))
    })
}

fn revision_label(value: Option<&serde_json::Value>) -> Option<String> {
    match value {
        Some(serde_json::Value::String(text)) if !text.trim().is_empty() => {
            Some(text.trim().to_string())
        }
        Some(serde_json::Value::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

fn json_count(collection: &str, value: &serde_json::Value) -> Option<usize> {
    let candidate = value
        .get("state")
        .and_then(|state| state.get(collection))
        .or_else(|| value.get(collection));
    candidate
        .and_then(serde_json::Value::as_array)
        .map(Vec::len)
}

/// Extrai um resumo honesto do envelope de `/api/state`.
///
/// Aceita tanto `{ revision, state: { ... } }` (formato do Senda) quanto o
/// objeto de estado direto. Rejeita JSON que não tenha nenhuma coleção
/// reconhecível, para nunca apresentar um corpo estranho como estado válido.
pub fn parse_state_summary(body: &str) -> Result<StateSummary, ApiError> {
    let value: serde_json::Value = serde_json::from_str(body).map_err(|err| {
        ApiError::Unavailable(format!("Resposta de estado (/api/state) ilegível: {err}"))
    })?;
    if !value.is_object() {
        return Err(ApiError::Unavailable(
            "Resposta de estado não é um objeto JSON.".to_string(),
        ));
    }
    let state_status = value
        .get("stateStatus")
        .and_then(serde_json::Value::as_str)
        .map(|status| status.trim().to_ascii_uppercase());
    let message = value
        .get("message")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            value
                .get("recoveryDetails")
                .and_then(|details| details.get("message"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        });
    let state = value.get("state").unwrap_or(&value);
    let schema_version = state
        .get("schemaVersion")
        .or_else(|| value.get("schemaVersion"))
        .and_then(serde_json::Value::as_u64);
    let revision = revision_label(
        value
            .get("revision")
            .or_else(|| value.get("dataVersion"))
            .or_else(|| state.get("dataVersion")),
    );
    match state_status.as_deref() {
        Some("NEW_INSTALL") => {
            return Ok(StateSummary {
                state_status: Some("NEW_INSTALL".to_string()),
                message: Some(message.unwrap_or_else(|| {
                    "Instalação nova: ainda não há estado persistido no workspace.".to_string()
                })),
                revision: None,
                schema_version,
                processes: 0,
                publications: 0,
                tasks: 0,
                agenda: 0,
                contacts: 0,
            });
        }
        Some("RECOVERY_REQUIRED") | Some("RECOVERY") | Some("FUTURE_SCHEMA_ERROR") => {
            let status = state_status.clone().unwrap_or_default();
            let default_message = if status == "FUTURE_SCHEMA_ERROR" {
                "Versão de dados incompatível com esta versão do ATRIUM."
            } else {
                "O ATRIUM encontrou um problema ao abrir os dados existentes. Nenhum dado foi sobrescrito."
            };
            return Ok(StateSummary {
                state_status,
                message: Some(message.unwrap_or_else(|| default_message.to_string())),
                revision: None,
                schema_version,
                processes: 0,
                publications: 0,
                tasks: 0,
                agenda: 0,
                contacts: 0,
            });
        }
        Some("READY") | None => {}
        Some(other) => {
            return Err(ApiError::Unavailable(format!(
                "Resposta de estado com stateStatus desconhecido: {other}."
            )));
        }
    }
    let mut recognized = false;
    let processes = json_count("processes", &value);
    let publications = json_count("publications", &value).or_else(|| {
        let intimation_count = json_count("intimations", &value);
        if intimation_count.is_some() {
            recognized = true;
        }
        intimation_count
    });
    let tasks = json_count("tasks", &value);
    let agenda = json_count("agenda", &value);
    let contacts = json_count("contacts", &value);
    recognized = recognized
        || processes.is_some()
        || tasks.is_some()
        || agenda.is_some()
        || contacts.is_some();
    if !recognized {
        return Err(ApiError::Unavailable(match state_status.as_deref() {
            Some("READY") => "Envelope READY sem coleções reconhecíveis do ATRIUM.".to_string(),
            _ => "Resposta de estado sem coleções reconhecíveis do ATRIUM.".to_string(),
        }));
    }
    Ok(StateSummary {
        state_status,
        message,
        revision,
        schema_version,
        processes: processes.unwrap_or(0),
        publications: publications.unwrap_or(0),
        tasks: tasks.unwrap_or(0),
        agenda: agenda.unwrap_or(0),
        contacts: contacts.unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_mapeia_erros_honestos() {
        assert_eq!(map_status(200, "ok"), None);
        assert_eq!(map_status(204, ""), None);
        assert_eq!(map_status(401, ""), Some(ApiError::Unauthorized));
        assert_eq!(map_status(403, ""), Some(ApiError::Forbidden));
        assert!(matches!(
            map_status(409, "revisão defasada"),
            Some(ApiError::Conflict(_))
        ));
        assert!(matches!(
            map_status(500, "falha"),
            Some(ApiError::Server(500, _))
        ));
        assert!(ApiError::Conflict("x".into()).message().contains("409"));
        assert!(ApiError::Server(503, "fora".into())
            .message()
            .contains("503"));
        assert!(ApiError::Unauthorized.message().contains("401"));
        assert!(ApiError::Forbidden.message().contains("403"));
    }

    #[test]
    fn demonstracao_apenas_sem_backend() {
        assert!(should_use_demo(None));
        assert!(should_use_demo(Some(&HealthResponse {
            ok: false,
            service: None,
            version: None,
            store_status: None,
            store_integrity: None,
            schema_version: None,
        })));
        assert!(!should_use_demo(Some(&HealthResponse {
            ok: true,
            service: None,
            version: None,
            store_status: None,
            store_integrity: None,
            schema_version: None,
        })));
        assert!(should_use_demo(Some(&HealthResponse {
            ok: true,
            service: None,
            version: None,
            store_status: Some("RECOVERY_REQUIRED".to_string()),
            store_integrity: Some("degraded".to_string()),
            schema_version: None,
        })));
        let parsed = parse_health(
            r#"{"ok":true,"service":"atrium-api","storeStatus":"READY","storeIntegrity":"ok"}"#,
        )
        .expect("JSON válido");
        assert!(parsed.ok);
        assert_eq!(parsed.service.as_deref(), Some("atrium-api"));
        assert_eq!(parsed.store_status.as_deref(), Some("READY"));
        assert_eq!(parsed.store_integrity.as_deref(), Some("ok"));
        assert!(parsed.is_operational());
        assert!(parsed.degradation_detail().is_none());
        assert!(parse_health("não é JSON").is_err());

        let degraded = parse_health(
            r#"{"ok":true,"storeStatus":"RECOVERY_REQUIRED","storeIntegrity":"degraded"}"#,
        )
        .expect("JSON válido");
        assert!(!degraded.is_operational());
        let detail = degraded.degradation_detail().expect("detalhe");
        assert!(detail.contains("RECOVERY_REQUIRED"));
        assert!(detail.contains("degraded"));

        let new_install_ok =
            parse_health(r#"{"ok":true,"storeStatus":"NEW_INSTALL","storeIntegrity":"ok"}"#)
                .expect("JSON válido");
        assert!(new_install_ok.is_operational());
        assert!(new_install_ok.is_new_install());
        assert!(new_install_ok.degradation_detail().is_none());
        assert!(!should_use_demo(Some(&new_install_ok)));

        let new_install_degraded =
            parse_health(r#"{"ok":true,"storeStatus":"NEW_INSTALL","storeIntegrity":"degraded"}"#)
                .expect("JSON válido");
        assert!(!new_install_degraded.is_operational());
        assert!(!new_install_degraded.is_new_install());
        assert!(new_install_degraded
            .degradation_detail()
            .expect("detalhe")
            .contains("NEW_INSTALL"));

        for status in [
            "RECOVERY_REQUIRED",
            "RECOVERY",
            "FUTURE_SCHEMA_ERROR",
            "DESCONHECIDO",
        ] {
            let response = parse_health(&format!(
                r#"{{"ok":true,"storeStatus":"{status}","storeIntegrity":"ok"}}"#
            ))
            .expect("JSON válido");
            assert!(!response.is_operational(), "status {status} deve falhar");
            assert!(response
                .degradation_detail()
                .expect("detalhe")
                .contains(status));
        }

        let bad_integrity =
            parse_health(r#"{"ok":true,"storeStatus":"READY","storeIntegrity":"degraded"}"#)
                .expect("JSON válido");
        assert!(!bad_integrity.is_operational());
        assert!(bad_integrity.degradation_detail().is_some());

        let minimal = parse_health(r#"{"ok":true}"#).expect("JSON mínimo");
        assert!(minimal.is_operational());
        assert_eq!(minimal.store_ready(), None);
        assert_eq!(minimal.integrity_ok(), None);
    }

    #[test]
    fn auth_status_ignora_campos_extras() {
        let parsed = parse_auth_status(
            r#"{"configured":true,"authenticated":true,"user":{"username":"advogada.teste"}}"#,
        )
        .expect("JSON válido");
        assert!(parsed.authenticated);
        assert_eq!(parsed.configured, Some(true));
        assert!(parse_auth_status("null").is_err());
    }

    #[test]
    fn resumo_de_estado_aceita_envelope_e_estado_direto() {
        let envelope = r#"{
            "revision": 42,
            "state": {
                "schemaVersion": 12,
                "processes": [{"id":"p1"},{"id":"p2"}],
                "intimations": [{"id":"i1"}],
                "tasks": [],
                "agenda": [{"id":"a1"}],
                "contacts": [{"id":"c1"},{"id":"c2"},{"id":"c3"}]
            }
        }"#;
        let summary = parse_state_summary(envelope).expect("envelope válido");
        assert_eq!(summary.revision.as_deref(), Some("42"));
        assert_eq!(summary.schema_version, Some(12));
        assert_eq!(summary.processes, 2);
        assert_eq!(summary.publications, 1);
        assert_eq!(summary.tasks, 0);
        assert_eq!(summary.agenda, 1);
        assert_eq!(summary.contacts, 3);
        assert!(summary.counts_label().contains("2 processo"));

        let direct = r#"{"schemaVersion":12,"processes":[],"publications":[],"tasks":[]}"#;
        let direct_summary = parse_state_summary(direct).expect("estado direto");
        assert_eq!(direct_summary.processes, 0);
        assert!(direct_summary.revision.is_none());

        assert!(parse_state_summary("não é JSON").is_err());
        assert!(parse_state_summary(r#"{"foo":"bar"}"#).is_err());
        assert!(parse_state_summary("[1,2]").is_err());
    }

    #[test]
    fn envelopes_state_status_do_senda_sao_honestos() {
        let new_install = parse_state_summary(
            r#"{"stateStatus":"NEW_INSTALL","state":null,"revision":null,"schemaVersion":12,"dataVersion":12}"#,
        )
        .expect("NEW_INSTALL válido");
        assert!(new_install.is_new_install());
        assert_eq!(new_install.schema_version, Some(12));
        assert_eq!(new_install.revision, None);
        assert_eq!(new_install.processes, 0);
        assert!(new_install
            .message
            .as_deref()
            .expect("msg")
            .contains("Instalação nova"));

        let recovery = parse_state_summary(
            r#"{"stateStatus":"RECOVERY_REQUIRED","state":null,"revision":null,"recoveryDetails":{"message":"backup íntegro disponível"},"message":"O ATRIUM encontrou um problema"}"#,
        )
        .expect("RECOVERY_REQUIRED válido");
        assert!(recovery.is_unavailable_status());
        assert_eq!(
            recovery.normalized_status().as_deref(),
            Some("RECOVERY_REQUIRED")
        );
        assert!(recovery
            .message
            .as_deref()
            .expect("msg")
            .contains("problema"));

        let recovery_short = parse_state_summary(
            r#"{"stateStatus":"RECOVERY","state":null,"revision":null,"message":"recuperação necessária"}"#,
        )
        .expect("RECOVERY válido");
        assert!(recovery_short.is_unavailable_status());
        assert!(recovery_short
            .message
            .as_deref()
            .expect("msg")
            .contains("recuperação necessária"));

        let future = parse_state_summary(
            r#"{"stateStatus":"FUTURE_SCHEMA_ERROR","state":null,"revision":null,"recoveryDetails":{"message":"schema 13 > 12"}}"#,
        )
        .expect("FUTURE_SCHEMA_ERROR válido");
        assert!(future.is_unavailable_status());
        assert!(future
            .message
            .as_deref()
            .expect("msg")
            .contains("schema 13"));

        let ready = parse_state_summary(
            r#"{"stateStatus":"READY","state":{"schemaVersion":12,"processes":[],"intimations":[],"tasks":[],"agenda":[],"contacts":[]},"revision":7}"#,
        )
        .expect("READY válido");
        assert_eq!(ready.normalized_status().as_deref(), Some("READY"));
        assert_eq!(ready.revision.as_deref(), Some("7"));

        assert!(parse_state_summary(r#"{"stateStatus":"READY","state":null}"#).is_err());
        assert!(parse_state_summary(r#"{"stateStatus":"QUALQUER"}"#).is_err());
    }
}
