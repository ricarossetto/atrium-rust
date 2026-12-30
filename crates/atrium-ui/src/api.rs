//! Cliente HTTP/JSON da camada wasm (contratos equivalentes aos do Senda).
//!
//! O backend é a autoridade para sessão, papel, CSRF, revisão e conteúdo.
//! Este módulo contém apenas DTOs, parsing tolerante e a decisão pura de
//! mapeamento de status; o transporte `fetch` vive em `wasm.rs` sob
//! `cfg(target_arch = "wasm32")`.
//!
//! Contratos cobertos:
//! - `GET /api/health` (saúde operacional);
//! - `GET /api/auth/status`, `POST /api/auth/setup|setup/verify|login|logout`,
//!   `POST /api/auth/trusted-device/revoke`, `GET /api/auth/trusted-devices`,
//!   `DELETE /api/auth/trusted-devices/{id}`, `POST /api/auth/trusted-devices/revoke-all`,
//!   `POST /api/auth/mfa/enroll|verify|disable|rotate`,
//!   `POST /api/auth/step-up`, `POST /api/auth/password/change` e
//!   `POST /api/auth/password/forgot|reset` (contrato documentado no README;
//!   rota ausente no servidor é exibida como 404 honesto). O setup real do
//!   `atrium-server` é em duas etapas: `/api/auth/setup` devolve o desafio
//!   `{setupToken, manualSecret, otpauthUrl, expiresAt}` e
//!   `/api/auth/setup/verify` conclui com `{setupToken, code}` ou
//!   `{setupToken, skipMfa:true}`; respostas legadas já autenticadas também
//!   são aceitas;
//! - administração de contas e convites (`GET /api/admin/users`,
//!   `GET|POST /api/admin/invites`, `DELETE /api/admin/invites/{id}`,
//!   `POST /api/auth/invite/accept`,
//!   `POST /api/admin/users/{id}/status|role`,
//!   `POST /api/admin/ownership/transfer`), backups (`GET|POST /api/system/backups`,
//!   `POST /api/system/backups/restore`) e cálculos CNIS/servidor
//!   (`POST /api/calculations/cnis/import`, `POST /api/calculations/run`);
//! - busca global (`GET /api/search?q=...&limit=25`), fila de coleta judicial
//!   (`GET|POST /api/judicial/jobs`, `POST /api/judicial/jobs/{id}/run`),
//!   comunicações (`GET /api/communications?limit=50`), documentos cifrados
//!   (`GET|POST /api/documents`, `DELETE /api/documents/{id}`) e workspaces
//!   (`GET /api/workspaces`);
//! - `GET|POST /api/state` (envelope `{revision, state}` ou estado direto,
//!   schema 12, concorrência otimista por `If-Match`/ETag + `expectedRevision`
//!   + `X-CSRF-Token`);
//! - cofre judicial e diagnóstico somente leitura dos coletores:
//!   `GET|POST /api/judicial/credentials`, `DELETE /api/judicial/credentials/{id}`,
//!   `POST /api/judicial/credentials/{id}/totp/verify` e
//!   `POST /api/judicial/collectors/diagnose` (metadados sem segredos; contrato
//!   completo no README do crate).
//!
//! Falha de rede, 401, 403, 404, 409, 429 e 5xx nunca viram sucesso. Nenhum
//! segredo de formulário é impresso em `Debug` ou em mensagem de erro.

use std::collections::HashSet;

use atrium_core::item_ids::id_key;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::model::{
    date_only, first_non_empty, format_date_br, time_from_iso, truncate_chars, AgendaEvent,
    Contact, ContactRole, DemoData, IntegrationSource, Priority, Process, Publication,
    SavedCalculation, Task, TaskStatus, Treatment, Unreadable, SUMMARY_MAX_CHARS,
};

/// Caminho do estado da aplicação.
pub const STATE_PATH: &str = "/api/state";
/// Caminho do estado público de autenticação.
pub const AUTH_STATUS_PATH: &str = "/api/auth/status";
/// Cadastro do primeiro responsável (primeira etapa: desafio em duas etapas
/// ou sessão imediata no adaptador legado).
pub const AUTH_SETUP_PATH: &str = "/api/auth/setup";
/// Conclusão do setup em duas etapas (`setupToken` + `code`/`skipMfa`).
pub const AUTH_SETUP_VERIFY_PATH: &str = "/api/auth/setup/verify";
/// Login de usuário e senha (com código TOTP quando exigido).
pub const AUTH_LOGIN_PATH: &str = "/api/auth/login";
/// Encerramento da sessão.
pub const AUTH_LOGOUT_PATH: &str = "/api/auth/logout";
/// Revogação do navegador confiável atual (exige sessão e `X-CSRF-Token`).
pub const AUTH_TRUSTED_DEVICE_REVOKE_PATH: &str = "/api/auth/trusted-device/revoke";
pub const AUTH_TRUSTED_DEVICES_PATH: &str = "/api/auth/trusted-devices";
pub const AUTH_TRUSTED_DEVICES_REVOKE_ALL_PATH: &str = "/api/auth/trusted-devices/revoke-all";
/// Solicitação de redefinição de senha (quando o servidor oferecer).
pub const AUTH_FORGOT_PATH: &str = "/api/auth/password/forgot";
/// Conclusão da redefinição de senha (quando o servidor oferecer).
pub const AUTH_RESET_PATH: &str = "/api/auth/password/reset";
/// Início da ativação de MFA da conta autenticada.
pub const AUTH_MFA_ENROLL_PATH: &str = "/api/auth/mfa/enroll";
/// Confirmação da ativação de MFA da conta autenticada.
pub const AUTH_MFA_VERIFY_PATH: &str = "/api/auth/mfa/verify";
/// Desativação do MFA da conta autenticada.
pub const AUTH_MFA_DISABLE_PATH: &str = "/api/auth/mfa/disable";
/// Rotação do MFA / regeneração de códigos de recuperação (exige `X-Step-Up-Token`).
pub const AUTH_MFA_ROTATE_PATH: &str = "/api/auth/mfa/rotate";
/// Reautenticação pontual (`step-up`) por escopo.
pub const AUTH_STEP_UP_PATH: &str = "/api/auth/step-up";
/// Troca autenticada de senha.
pub const AUTH_PASSWORD_CHANGE_PATH: &str = "/api/auth/password/change";
/// Listagem administrativa de usuários.
pub const ADMIN_USERS_PATH: &str = "/api/admin/users";
/// Listagem e emissão administrativa de convites.
pub const ADMIN_INVITES_PATH: &str = "/api/admin/invites";
/// Aceite público de convite (`POST /api/auth/invite/accept`).
pub const AUTH_INVITE_ACCEPT_PATH: &str = "/api/auth/invite/accept";
/// Busca global no servidor (`GET /api/search?q=<termo>&limit=25`).
pub const SEARCH_PATH: &str = "/api/search";
/// Limite padrão de resultados da busca global.
pub const GLOBAL_SEARCH_LIMIT: usize = 25;
/// Fila de coleta judicial (`GET|POST /api/judicial/jobs`).
pub const JUDICIAL_JOBS_PATH: &str = "/api/judicial/jobs";
/// Comunicações capturadas (`GET /api/communications?limit=50`).
pub const COMMUNICATIONS_PATH: &str = "/api/communications";
/// Limite padrão da listagem de comunicações capturadas.
pub const COMMUNICATIONS_LIMIT: usize = 50;
/// Documentos cifrados (`GET|POST /api/documents`, `DELETE /api/documents/{id}`).
pub const DOCUMENTS_PATH: &str = "/api/documents";
/// Limite padrão da listagem de documentos cifrados.
pub const DOCUMENTS_LIMIT: usize = 50;
/// Limite máximo de tamanho de documento enviado em memória (5 MiB).
pub const MAX_DOCUMENT_BYTES: usize = 5 * 1024 * 1024;
/// Workspaces disponíveis na sessão (`GET /api/workspaces`).
pub const WORKSPACES_PATH: &str = "/api/workspaces";
/// Transferência de titularidade do escritório (exige `X-Step-Up-Token`).
pub const ADMIN_OWNERSHIP_TRANSFER_PATH: &str = "/api/admin/ownership/transfer";
/// Listagem e criação de backups do sistema (admin).
pub const SYSTEM_BACKUPS_PATH: &str = "/api/system/backups";
/// Restauração de backup (admin + `X-Step-Up-Token`).
pub const SYSTEM_BACKUPS_RESTORE_PATH: &str = "/api/system/backups/restore";
/// Estado de atualizações do aplicativo (admin).
pub const SYSTEM_UPDATES_PATH: &str = "/api/system/updates";
/// Verificação manual de atualizações do aplicativo (admin + CSRF).
pub const SYSTEM_UPDATES_CHECK_PATH: &str = "/api/system/updates/check";
/// Aplicação de atualização verificada do aplicativo (admin + CSRF).
pub const SYSTEM_UPDATES_APPLY_PATH: &str = "/api/system/updates/apply";
/// Rollback para versão anterior do aplicativo (admin + CSRF).
pub const SYSTEM_UPDATES_ROLLBACK_PATH: &str = "/api/system/updates/rollback";
/// Preferências de atualização automática (admin + CSRF).
pub const SYSTEM_UPDATES_SETTINGS_PATH: &str = "/api/system/updates/settings";
/// Importação de extrato CNIS (XLSX/PDF/CSV/texto) no backend.
pub const CALCULATIONS_CNIS_IMPORT_PATH: &str = "/api/calculations/cnis/import";
/// Execução de cálculo estruturado no backend.
pub const CALCULATIONS_RUN_PATH: &str = "/api/calculations/run";
/// Geração de memorial de cálculo em HTML no backend (Onda 5).
pub const CALCULATIONS_MEMORIAL_PATH: &str = "/api/calculations/memorial";
/// Inspeção de payload QR `otpauth-migration://` ou `otpauth://` (Onda 5).
pub const JUDICIAL_CREDENTIALS_INSPECT_QR_PATH: &str = "/api/judicial/credentials/inspect-qr";
/// Trilha de auditoria do cofre judicial (Onda 5).
pub const JUDICIAL_CREDENTIALS_AUDIT_PATH: &str = "/api/judicial/credentials/audit";
/// Limite padrão da listagem da trilha de auditoria do cofre.
pub const CREDENTIALS_AUDIT_LIMIT: usize = 50;
/// Limite de tamanho do payload de QR code enviado para inspeção (8 KiB).
pub const MAX_QR_PAYLOAD_BYTES: usize = 8192;
/// Limite de tamanho do arquivo CNIS enviado em memória (10 MiB).
pub const MAX_CNIS_UPLOAD_BYTES: usize = 10 * 1024 * 1024;
/// Limite de tamanho da imagem de QR code TOTP lida localmente (5 MiB).
pub const MAX_QR_IMAGE_BYTES: usize = 5 * 1024 * 1024;
/// Escopos aceitos pelo contrato de step-up (`atrium-security::StepUpScope`).
pub const STEP_UP_SCOPES: &[&str] = &[
    "vault:write",
    "account:mfa",
    "account:password",
    "office:ownership",
    "backup:restore",
    "admin:users",
    "backup:create",
    "updates:manage",
];
/// Status aceitos para atualização administrativa de usuários.
pub const ADMIN_USER_STATUSES: &[&str] = &["active", "suspended", "inactive"];
/// Papéis atribuíveis via convite ou alteração de papel (titularidade usa rota própria).
/// Espelha os 8 papéis atribuíveis de fábrica de `RoleCatalog::factory_roles()` mais os
/// dois alias legados aceitos pelo `atrium-server` (`admin` e `collaborator`).
pub const ADMIN_ASSIGNABLE_ROLES: &[&str] = &[
    "admin",
    "office_manager",
    "partner",
    "associate",
    "contractor",
    "paralegal",
    "intern",
    "finance",
    "operations",
    "collaborator",
];
/// Tipos de cálculo aceitos pelo formulário de execução no servidor.
pub const CALCULATION_KINDS: &[&str] = &[
    "cnis",
    "previdenciario",
    "lc142",
    "tempo_contribuicao",
    "civel",
    "trabalhista",
];
/// Tipos de cálculo aceitos na geração de memorial HTML (`POST /api/calculations/memorial`).
pub const MEMORIAL_CALCULATION_KINDS: &[&str] =
    &["previdenciario", "lc142", "civel", "trabalhista"];
/// Cofre de credenciais judiciais.
pub const JUDICIAL_CREDENTIALS_PATH: &str = "/api/judicial/credentials";
/// Diagnóstico somente leitura dos coletores judiciais.
pub const JUDICIAL_COLLECTORS_DIAGNOSE_PATH: &str = "/api/judicial/collectors/diagnose";
/// Limite de tamanho do certificado A1/PFX em bytes (1 MiB, alinhado a `atrium-security`).
pub const MAX_PFX_BYTES: usize = 1024 * 1024;
/// Portais aceitos pelo cofre judicial (`atrium-security`).
pub const CREDENTIAL_PORTALS: &[&str] = &["tjrs", "eproc", "pje", "domicilio"];
/// Portais/fontes aceitos no diagnóstico somente leitura dos coletores.
pub const DIAGNOSE_PORTALS: &[&str] = &["tjrs", "eproc", "pje", "djen", "datajud", "domicilio"];
/// Versão atual do schema do estado.
pub const STATE_SCHEMA_VERSION: u64 = 12;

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

    /// Diagnóstico para registro técnico quando `/api/health` não está operacional
    /// (nunca sucesso). A tela mostra [`HEALTH_PROBLEM`], não este texto.
    /// `ok=false`, `storeStatus` desconhecido/recuperação/versão incompatível e
    /// `storeIntegrity` diferente de `ok` continuam sendo falha explícita.
    pub fn degradation_detail(&self) -> Option<String> {
        if !self.ok {
            return Some("Servidor sem condições de uso (ok=false).".to_string());
        }
        if self.store_ready() == Some(false) || self.integrity_ok() == Some(false) {
            let status = self.store_status.as_deref().unwrap_or("não informado");
            let integrity = self.store_integrity.as_deref().unwrap_or("não informada");
            return Some(format!(
                "Servidor sem condições de uso (storeStatus={status}, storeIntegrity={integrity})."
            ));
        }
        None
    }
}

/// Perfil público do usuário autenticado (sem hash, sal ou segredo).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthUser {
    #[serde(default, deserialize_with = "de_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub username: String,
    #[serde(default, alias = "name", deserialize_with = "de_string")]
    pub display_name: String,
    #[serde(default, deserialize_with = "de_string")]
    pub email: String,
    #[serde(default, deserialize_with = "de_string")]
    pub role: String,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub oab: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub oab_uf: Option<String>,
    #[serde(default, deserialize_with = "de_bool")]
    pub judicial_monitoring_enabled: bool,
    #[serde(default, deserialize_with = "de_string")]
    pub office_role_id: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_principal: bool,
    #[serde(default, deserialize_with = "de_lenient_vec")]
    pub permissions: Vec<String>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub mfa_enabled: Option<bool>,
}

impl AuthUser {
    /// Nome de exibição, caindo para o usuário.
    pub fn label(&self) -> String {
        first_non_empty([
            self.display_name.as_str(),
            self.username.as_str(),
            "Sua conta",
        ])
    }

    /// OAB formatada (`OAB/RS 123456`), quando declarada.
    pub fn oab_label(&self) -> Option<String> {
        let number = self.oab.as_deref()?.trim();
        if number.is_empty() {
            return None;
        }
        match self.oab_uf.as_deref().map(str::trim) {
            Some(uf) if !uf.is_empty() => Some(format!("OAB/{uf} {number}")),
            _ => Some(format!("OAB {number}")),
        }
    }

    /// Papéis/permissões administrativas alinhados a `is_judicial_admin` do
    /// `atrium-server` (o backend permanece como autoridade final).
    pub fn is_admin(&self) -> bool {
        let role = self.role.trim().to_ascii_lowercase();
        let office_role = self.office_role_id.trim().to_ascii_lowercase();
        self.is_principal
            || matches!(
                role.as_str(),
                "master_admin" | "admin" | "office_principal" | "office_manager"
            )
            || office_role == "office_principal"
            || self.permissions.iter().any(|permission| {
                matches!(
                    permission.trim(),
                    "office.principal" | "office.manage" | "integrations.manage"
                )
            })
    }

    /// Rótulo em português do papel declarado (prefere `officeRoleId` quando
    /// preenchido; o valor bruto continua no estado).
    pub fn role_label(&self) -> String {
        let effective = if !self.office_role_id.trim().is_empty() {
            self.office_role_id.trim()
        } else {
            self.role.trim()
        };
        let label = match effective.to_ascii_lowercase().as_str() {
            "master_admin" => "Administrador principal",
            "admin" => "Administrador",
            "office_principal" => "Titular do escritório",
            "office_manager" => "Gestor do escritório",
            "partner" => "Sócio(a)",
            "associate" => "Advogado(a)",
            "contractor" => "Contratado(a)",
            "paralegal" => "Paralegal",
            "intern" => "Estagiário(a)",
            "finance" => "Financeiro",
            "operations" => "Operações",
            "collaborator" => "Colaborador(a)",
            "secretary" => "Secretaria",
            _ => "",
        };
        if label.is_empty() {
            if effective.is_empty() {
                "sessão autenticada".to_string()
            } else {
                effective.to_string()
            }
        } else {
            label.to_string()
        }
    }
}

/// Resposta mínima de `/api/auth/status` (somente leitura de sessão).
/// `Debug` redige o token CSRF (nunca imprimir segredo de sessão).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthStatus {
    pub authenticated: bool,
    #[serde(default)]
    pub configured: Option<bool>,
    #[serde(default)]
    pub user: Option<AuthUser>,
    #[serde(default)]
    pub csrf_token: Option<String>,
    #[serde(default)]
    pub mfa_required: Option<bool>,
    #[serde(default)]
    pub trusted_device: Option<bool>,
}

impl std::fmt::Debug for AuthStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthStatus")
            .field("authenticated", &self.authenticated)
            .field("configured", &self.configured)
            .field("user", &self.user)
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "[redigido]"),
            )
            .field("mfa_required", &self.mfa_required)
            .field("trusted_device", &self.trusted_device)
            .finish()
    }
}

/// Resposta de login/setup/logout (campos extras são ignorados).
/// `Debug` redige o token CSRF e os códigos de recuperação.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthSessionResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub authenticated: bool,
    #[serde(default)]
    pub csrf_token: Option<String>,
    #[serde(default)]
    pub user: Option<AuthUser>,
    #[serde(default)]
    pub mfa_required: Option<bool>,
    #[serde(default)]
    pub trusted_device: Option<bool>,
    #[serde(default)]
    pub recovery_codes: Vec<String>,
    #[serde(default)]
    pub message: Option<String>,
}

impl std::fmt::Debug for AuthSessionResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSessionResponse")
            .field("ok", &self.ok)
            .field("authenticated", &self.authenticated)
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "[redigido]"),
            )
            .field("user", &self.user)
            .field("mfa_required", &self.mfa_required)
            .field("trusted_device", &self.trusted_device)
            .field(
                "recovery_codes",
                &format!("[{} código(s) redigido(s)]", self.recovery_codes.len()),
            )
            .field("message", &self.message)
            .finish()
    }
}

/// Regra pura: a resposta de login pede segundo fator?
///
/// Reconhece somente sinais explícitos do contrato (`mfaRequired: true`,
/// `requiresMfa: true` ou código conhecido), nunca texto livre adivinhado.
/// Vale para respostas 2xx de challenge e para erros 401/428.
pub fn login_requires_mfa(body: &str) -> bool {
    serde_json::from_str::<Value>(body)
        .ok()
        .is_some_and(|value| {
            value.get("mfaRequired").and_then(Value::as_bool) == Some(true)
                || value.get("requiresMfa").and_then(Value::as_bool) == Some(true)
                || value
                    .get("code")
                    .and_then(Value::as_str)
                    .is_some_and(|code| {
                        matches!(code, "MFA_REQUIRED" | "TOTP_REQUIRED" | "MFA_CODE_REQUIRED")
                    })
        })
}

/// Corpo do login (nunca impresso em log; `Debug` redige a senha).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_browser: Option<bool>,
}

impl LoginRequest {
    pub fn new(username: &str, password: &str, code: Option<&str>) -> Self {
        Self {
            username: username.trim().to_string(),
            password: password.to_string(),
            code: code
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
            trust_browser: None,
        }
    }

    /// Define se o navegador atual deve ser marcado como confiável no login.
    /// Quando `false`, o campo é omitido do JSON enviado ao servidor.
    pub fn with_trust_browser(mut self, trust_browser: bool) -> Self {
        self.trust_browser = if trust_browser { Some(true) } else { None };
        self
    }
}

/// Resposta de `POST /api/auth/trusted-device/revoke`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct RevokeTrustedDeviceResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub revoked: Option<bool>,
    #[serde(default)]
    pub message: Option<String>,
}

/// Interpreta a resposta de revogação do dispositivo confiável.
pub fn parse_revoke_trusted_device(body: &str) -> Result<RevokeTrustedDeviceResponse, ApiError> {
    if body.trim().is_empty() {
        return Ok(RevokeTrustedDeviceResponse {
            ok: true,
            revoked: None,
            message: None,
        });
    }
    let parsed: RevokeTrustedDeviceResponse =
        serde_json::from_str(body).map_err(|_| unexpected_response())?;
    if !parsed.ok {
        let message = parsed
            .message
            .clone()
            .unwrap_or_else(|| "Não foi possível revogar o dispositivo.".to_string());
        return Err(ApiError::Server(200, message));
    }
    Ok(parsed)
}

/// Item de `GET /api/auth/trusted-devices` (o servidor não envia token nem hash).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedDeviceItem {
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub expires_at_ms: u64,
    #[serde(default)]
    pub last_used_at_ms: Option<u64>,
    #[serde(default)]
    pub is_current: bool,
}

/// Interpreta `GET /api/auth/trusted-devices`.
pub fn parse_trusted_devices(body: &str) -> Result<Vec<TrustedDeviceItem>, ApiError> {
    #[derive(Deserialize)]
    struct Response {
        devices: Vec<TrustedDeviceItem>,
    }
    serde_json::from_str::<Response>(body)
        .map(|parsed| parsed.devices)
        .map_err(|_| unexpected_response())
}

/// Caminho de `DELETE /api/auth/trusted-devices/{id}`.
pub fn trusted_device_path(id: &str) -> String {
    format!(
        "{AUTH_TRUSTED_DEVICES_PATH}/{}",
        encode_path_segment(id.trim())
    )
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &self.username)
            .field("password", &"[redigida]")
            .field("code", &self.code.as_ref().map(|_| "[redigido]"))
            .field("trust_browser", &self.trust_browser)
            .finish()
    }
}

/// Corpo do setup do primeiro responsável (senha e token de bootstrap
/// redigidos em `Debug`).
///
/// `bootstrapToken` é opcional e só deve ser enviado quando o operador o
/// fornecer: o `atrium-server` exige esse valor (comparado em tempo constante)
/// quando configurado com `SETUP_BOOTSTRAP_TOKEN`/`ATRIUM_SETUP_BOOTSTRAP_TOKEN`
/// e recusa o campo se o servidor não o tiver configurado. O `bootToken` do
/// shell desktop (`ATRIUM_BOOT_TOKEN` em `GET /api/health`) é outro contrato e
/// não deve ser reaproveitado como `bootstrapToken`.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupRequest {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab_uf: Option<String>,
    pub enable_monitoring: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap_token: Option<String>,
}

impl SetupRequest {
    /// Normaliza o token de bootstrap: vazio/só espaços equivale a ausente
    /// (não enviar o campo evita `400 BOOTSTRAP_TOKEN_UNCONFIGURED`).
    pub fn with_bootstrap_token(mut self, token: Option<&str>) -> Self {
        self.bootstrap_token = token
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        self
    }
}

impl std::fmt::Debug for SetupRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupRequest")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("email", &self.email)
            .field("password", &"[redigida]")
            .field(
                "confirm_password",
                &self.confirm_password.as_ref().map(|_| "[redigida]"),
            )
            .field("oab", &self.oab)
            .field("oab_uf", &self.oab_uf)
            .field("enable_monitoring", &self.enable_monitoring)
            .field(
                "bootstrap_token",
                &self.bootstrap_token.as_ref().map(|_| "[redigido]"),
            )
            .finish()
    }
}

/// Corpo de `POST /api/auth/setup/verify` (token e código redigidos em `Debug`).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupVerifyRequest {
    pub setup_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub skip_mfa: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl SetupVerifyRequest {
    /// Conclui o setup com o código TOTP do autenticador.
    pub fn with_code(setup_token: &str, code: &str) -> Self {
        let code = code.trim();
        Self {
            setup_token: setup_token.trim().to_string(),
            code: if code.is_empty() {
                None
            } else {
                Some(code.to_string())
            },
            skip_mfa: false,
        }
    }

    /// Conclui o setup sem ativar segundo fator (`skipMfa: true`).
    pub fn skip_mfa(setup_token: &str) -> Self {
        Self {
            setup_token: setup_token.trim().to_string(),
            code: None,
            skip_mfa: true,
        }
    }
}

impl std::fmt::Debug for SetupVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupVerifyRequest")
            .field(
                "setup_token",
                &if self.setup_token.is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .field("code", &self.code.as_ref().map(|_| "[redigido]"))
            .field("skip_mfa", &self.skip_mfa)
            .finish()
    }
}

/// Desafio do setup em duas etapas devolvido por `POST /api/auth/setup`.
///
/// `setupToken`, segredo TOTP e URI `otpauth://` são exibidos apenas nesta
/// etapa, vivem somente em memória e são redigidos em `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SetupChallenge {
    pub setup_token: String,
    pub manual_secret: String,
    pub otpauth_url: String,
    pub expires_at_ms: Option<u64>,
    /// QR opcional já validado como data URL raster (`png/jpeg/gif/webp`).
    pub qr_data_url: Option<String>,
    /// `true` apenas na pré-visualização local sem servidor.
    pub demo_preview: bool,
}

impl SetupChallenge {
    /// Pré-visualização sintética sem backend: nenhum token/servidor real.
    pub fn demo_preview() -> Self {
        Self {
            setup_token: String::new(),
            manual_secret: "DEMO-NAO-USAR".to_string(),
            otpauth_url: "otpauth://totp/ATRIUM:DEMONSTRACAO?secret=DEMONSTRACAO&issuer=ATRIUM"
                .to_string(),
            expires_at_ms: None,
            qr_data_url: None,
            demo_preview: true,
        }
    }

    /// `true` quando o desafio informou expiração e ela já passou.
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms
            .is_some_and(|expires_at_ms| now_ms >= expires_at_ms)
    }

    /// Validade em hora local, quando o servidor informou `expiresAt`.
    pub fn expires_label(&self) -> Option<String> {
        self.expires_at_ms
            .map(|ms| format!("Válido até {}.", format_datetime_local(ms)))
    }
}

impl SetupChallenge {
    /// Zera em memória todos os segredos do desafio.
    pub(crate) fn scrub(&mut self) {
        scrub_string(&mut self.setup_token);
        scrub_string(&mut self.manual_secret);
        scrub_string(&mut self.otpauth_url);
        if let Some(mut qr) = self.qr_data_url.take() {
            scrub_string(&mut qr);
        }
        self.expires_at_ms = None;
    }
}

impl Drop for SetupChallenge {
    fn drop(&mut self) {
        self.scrub();
    }
}

impl std::fmt::Debug for SetupChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupChallenge")
            .field(
                "setup_token",
                &if self.setup_token.is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .field(
                "manual_secret",
                &if self.manual_secret.is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .field(
                "otpauth_url",
                &if self.otpauth_url.is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .field("expires_at_ms", &self.expires_at_ms)
            .field(
                "qr_data_url",
                &self.qr_data_url.as_ref().map(|_| "[redigido]"),
            )
            .field("demo_preview", &self.demo_preview)
            .finish()
    }
}

/// Resposta de `POST /api/auth/setup`: desafio em duas etapas (servidor real)
/// ou sessão já autenticada (adaptador legado).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupResponse {
    Challenge(SetupChallenge),
    Session(AuthSessionResponse),
}

/// Formata milissegundos Unix como `YYYY-MM-DDTHH:MM:SSZ` (UTC, sem dependências).
pub fn format_timestamp_ms_utc(ms: u64) -> String {
    let total_seconds = ms / 1000;
    let days = (total_seconds / 86_400) as i64;
    let seconds_of_day = total_seconds % 86_400;
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Minutos a subtrair do UTC para obter a hora local. No host (testes) é UTC.
fn local_offset_minutes(ms: u64) -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms as f64));
        let offset = date.get_timezone_offset();
        if offset.is_finite() {
            return offset as i64;
        }
        0
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = ms;
        0
    }
}

/// Data e hora locais (`DD/MM/AAAA HH:MM`); vazio quando o carimbo é zero.
pub fn format_datetime_local(ms: u64) -> String {
    if ms == 0 {
        return String::new();
    }
    let offset_ms = local_offset_minutes(ms).saturating_mul(60_000);
    let local = ms.saturating_add_signed(offset_ms.saturating_neg());
    let iso = format_timestamp_ms_utc(local);
    format!("{} {}", format_date_br(&iso), time_from_iso(&iso))
}

/// Carimbo do servidor em data e hora locais. Só a data continua só a data;
/// texto que não é data devolve vazio.
pub fn format_when(raw: &str) -> String {
    let raw = raw.trim();
    if date_only(raw).is_empty() {
        return String::new();
    }
    match parse_iso_ms(raw) {
        Some(ms) => format_datetime_local(ms),
        None => format!("{} {}", format_date_br(raw), time_from_iso(raw))
            .trim()
            .to_string(),
    }
}

/// Converte ISO 8601 com fuso (`Z` ou `±HH:MM`) em milissegundos Unix.
fn parse_iso_ms(raw: &str) -> Option<u64> {
    let (date, time) = raw.split_once('T')?;
    let (clock, offset_minutes) = if let Some(clock) = time.strip_suffix(['Z', 'z']) {
        (clock, 0)
    } else {
        let at = time.rfind(['+', '-'])?;
        let (hours, minutes) = time.get(at + 1..)?.split_once(':')?;
        let total = hours.parse::<i64>().ok()? * 60 + minutes.parse::<i64>().ok()?;
        let sign = if time.get(at..=at)? == "-" { -1 } else { 1 };
        (time.get(..at)?, sign * total)
    };
    let mut date_parts = date.split('-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (
        date_parts.next()??,
        date_parts.next()??,
        date_parts.next()??,
    );
    let mut clock_parts = clock.split(':');
    let hour = clock_parts.next()?.parse::<i64>().ok()?;
    let minute = clock_parts.next()?.parse::<i64>().ok()?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
    {
        return None;
    }
    // Dias desde 1970-01-01 no calendário gregoriano (algoritmo de Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let minutes = days * 1_440 + hour * 60 + minute - offset_minutes;
    u64::try_from(minutes * 60_000).ok()
}

/// Pedido de recuperação de senha.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForgotPasswordRequest {
    pub identifier: String,
}

/// Conclusão da recuperação de senha (token e nova senha redigidos em `Debug`).
/// Alinhado ao `atrium-server` do Item 76 (`{ "token", "newPassword" }`).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetPasswordRequest {
    pub token: String,
    pub new_password: String,
}

impl std::fmt::Debug for ResetPasswordRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetPasswordRequest")
            .field("token", &"[redigido]")
            .field("new_password", &"[redigida]")
            .finish()
    }
}

/// Resumo do envelope de estado (`/api/state`).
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
    pub calculations: usize,
    pub sources: usize,
}

impl StateSummary {
    /// Texto curto com as contagens recebidas do backend.
    pub fn counts_label(&self) -> String {
        format!(
            "{} processo(s), {} publicação(ões), {} tarefa(s), {} compromisso(s), {} contato(s), \
             {} cálculo(s) salvo(s), {} fonte(s)",
            self.processes,
            self.publications,
            self.tasks,
            self.agenda,
            self.contacts,
            self.calculations,
            self.sources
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

    /// Total de registros operacionais resumidos.
    pub fn total_items(&self) -> usize {
        self.processes
            + self.publications
            + self.tasks
            + self.agenda
            + self.contacts
            + self.calculations
            + self.sources
    }
}

/// Coleções reais do estado já normalizadas em view models, com o resumo do
/// envelope, objeto JSON bruto (para preservar campos não renderizados em
/// `POST /api/state`) e o `ETag` HTTP recebido. `state_present=false` em
/// instalação nova sem estado persistido.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedState {
    pub summary: StateSummary,
    pub data: DemoData,
    pub state_present: bool,
    pub raw_state: Option<Value>,
    pub etag: Option<String>,
}

impl LoadedState {
    /// Anexa o cabeçalho `ETag` devolvido pelo servidor em `GET /api/state`.
    pub fn with_etag(mut self, etag: Option<String>) -> Self {
        self.etag = etag
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        self
    }
}

/// Corpo de `POST /api/state` para concorrência otimista.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StateSaveRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<String>,
    pub state: Value,
}

/// Resposta de sucesso de `POST /api/state`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateSaveResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub revision: Option<String>,
    #[serde(default)]
    pub schema_version: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub updated_at: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub message: Option<String>,
}

/// Interpreta a resposta de `POST /api/state`.
pub fn parse_state_save_response(body: &str) -> Result<StateSaveResponse, ApiError> {
    let parsed: StateSaveResponse =
        serde_json::from_str(body).map_err(|_| unexpected_response())?;
    if !parsed.ok {
        let message = parsed
            .message
            .clone()
            .unwrap_or_else(|| "Não foi possível salvar.".to_string());
        return Err(ApiError::Server(200, message));
    }
    Ok(parsed)
}

/// Calcula o valor do cabeçalho `If-Match` para `POST /api/state`.
/// Prefere o `ETag` devolvido por `GET /api/state`; se ausente, usa a revisão
/// entre aspas. Em instalação nova (`None`, `None`) omite o cabeçalho.
pub fn if_match_header_value(etag: Option<&str>, revision: Option<&str>) -> Option<String> {
    if let Some(etag) = etag.map(str::trim).filter(|value| !value.is_empty()) {
        return Some(etag.to_string());
    }
    let revision = revision.map(str::trim).filter(|value| !value.is_empty())?;
    let clean = revision.trim_matches('"');
    if clean.is_empty() {
        return None;
    }
    Some(format!("\"{clean}\""))
}

/// Extrai `currentRevision` de um corpo `409 REVISION_CONFLICT`, quando presente.
pub fn error_current_revision(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|value| revision_label(value.get("currentRevision")))
}

/// Mapeia falhas de `POST /api/state` preservando mensagens claras em pt-BR
/// para `409 REVISION_CONFLICT`, `422 FUTURE_SCHEMA` e `423 RECOVERY_REQUIRED`.
pub fn map_state_mutation_error(status: u16, body: &str, retry_after: Option<&str>) -> ApiError {
    let base = map_status_with_retry_after(status, body, retry_after)
        .unwrap_or_else(|| ApiError::Server(status, String::new()));
    let code = error_code(body);
    let detail = describe_error_body(body);
    match status {
        409 => {
            let current = error_current_revision(body)
                .map(|rev| format!(" (revisão atual no servidor: {rev})"))
                .unwrap_or_default();
            let text = if detail.is_empty() {
                format!("Conflito de revisão detectado{current}.")
            } else {
                format!("{detail}{current}")
            };
            ApiError::Conflict(text)
        }
        422 if code.as_deref() == Some("FUTURE_SCHEMA") => {
            ApiError::Validation("Atualize o ATRIUM para salvar.".to_string())
        }
        423 => ApiError::Locked(if detail.is_empty() {
            "Os dados do servidor estão em recuperação. Fale com o administrador.".to_string()
        } else {
            detail
        }),
        _ => base,
    }
}

/// Garante um objeto JSON base para mutações de `/api/state`. Em instalação nova
/// cria `{"schemaVersion": 12}`.
pub fn ensure_state_object(raw_state: Option<&Value>, schema_version: Option<u64>) -> Value {
    match raw_state {
        Some(Value::Object(_)) => raw_state.cloned().unwrap_or_else(|| {
            serde_json::json!({ "schemaVersion": schema_version.unwrap_or(STATE_SCHEMA_VERSION) })
        }),
        _ => serde_json::json!({
            "schemaVersion": schema_version.unwrap_or(STATE_SCHEMA_VERSION)
        }),
    }
}

/// Nome de status de tarefa reconhecido pelo estado persistido.
pub fn task_status_to_senda(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Pending => "pendente",
        TaskStatus::InProgress => "em_andamento",
        TaskStatus::Review => "em_revisao",
        TaskStatus::Done => "concluida",
        TaskStatus::Archived => "arquivada",
    }
}

/// Nome de prioridade reconhecido pelo estado persistido.
pub fn priority_to_senda(priority: Priority) -> &'static str {
    match priority {
        Priority::Low => "baixa",
        Priority::Normal => "normal",
        Priority::High => "alta",
    }
}

fn find_publication_mut<'a>(state: &'a mut Value, target_id: &str) -> Option<&'a mut Value> {
    let map = state.as_object_mut()?;
    let key = match map.get("intimations").and_then(Value::as_array) {
        Some(items) if !items.is_empty() => "intimations",
        _ => match map.get("publications").and_then(Value::as_array) {
            Some(_) => "publications",
            None => return None,
        },
    };
    let items = map.get_mut(key)?.as_array_mut()?;
    items.iter_mut().enumerate().find_map(|(index, item)| {
        let obj = item.as_object()?;
        let id_field = obj.get("id").map(value_text).unwrap_or_default();
        let key_field = obj.get("key").map(value_text).unwrap_or_default();
        let external_field = obj.get("externalId").map(value_text).unwrap_or_default();
        let id = first_non_empty([
            id_field.as_str(),
            key_field.as_str(),
            external_field.as_str(),
        ]);
        let effective = if id.is_empty() {
            format!("publication-{index}")
        } else {
            id
        };
        if effective == target_id {
            Some(item)
        } else {
            None
        }
    })
}

/// Atualiza leitura (`unread` e `read` quando presente) no JSON bruto do estado.
pub fn apply_publication_read_to_json(state: &mut Value, id: &str, read: bool) -> bool {
    let Some(item) = find_publication_mut(state, id).and_then(Value::as_object_mut) else {
        return false;
    };
    item.insert("unread".to_string(), Value::Bool(!read));
    if item.contains_key("read") {
        item.insert("read".to_string(), Value::Bool(read));
    }
    true
}

/// Atualiza o tratamento (`treatmentStatus`) no JSON bruto do estado,
/// mantendo eventuais chaves legadas (`treatment`/`status`) coerentes.
pub fn apply_publication_treatment_to_json(
    state: &mut Value,
    id: &str,
    treatment: Treatment,
) -> bool {
    let Some(item) = find_publication_mut(state, id).and_then(Value::as_object_mut) else {
        return false;
    };
    let value = Value::String(treatment.as_senda_str().to_string());
    item.insert("treatmentStatus".to_string(), value.clone());
    if item.contains_key("treatment") {
        item.insert("treatment".to_string(), value.clone());
    }
    if item.contains_key("status") {
        item.insert("status".to_string(), value);
    }
    true
}

/// Atualiza a situação de uma tarefa no JSON bruto do estado.
pub fn apply_task_status_to_json(state: &mut Value, id: &str, status: TaskStatus) -> bool {
    let Some(items) = state
        .as_object_mut()
        .and_then(|map| map.get_mut("tasks"))
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let Some(item) = items.iter_mut().enumerate().find_map(|(index, item)| {
        let obj = item.as_object()?;
        let raw_id = obj.get("id").map(value_text).unwrap_or_default();
        let effective = if raw_id.trim().is_empty() {
            format!("task-{index}")
        } else {
            raw_id.trim().to_string()
        };
        if effective == id {
            Some(item)
        } else {
            None
        }
    }) else {
        return false;
    };
    let Some(obj) = item.as_object_mut() else {
        return false;
    };
    obj.insert(
        "status".to_string(),
        Value::String(task_status_to_senda(status).to_string()),
    );
    true
}

/// Acrescenta uma nova tarefa operacional ao JSON bruto do estado.
pub fn append_task_to_json(state: &mut Value, task: &Task) -> bool {
    let Some(map) = state.as_object_mut() else {
        return false;
    };
    let mut entry = serde_json::Map::new();
    entry.insert("id".to_string(), Value::String(task.id.clone()));
    entry.insert("title".to_string(), Value::String(task.title.clone()));
    if !task.client.trim().is_empty() {
        entry.insert("client".to_string(), Value::String(task.client.clone()));
    }
    if !task.due_on.trim().is_empty() {
        entry.insert("deadline".to_string(), Value::String(task.due_on.clone()));
    }
    entry.insert(
        "priority".to_string(),
        Value::String(priority_to_senda(task.priority).to_string()),
    );
    entry.insert(
        "status".to_string(),
        Value::String(task_status_to_senda(task.status).to_string()),
    );
    entry.insert("fatal".to_string(), Value::Bool(task.fatal));
    entry.insert("active".to_string(), Value::Bool(true));
    let item = Value::Object(entry);
    match map.get_mut("tasks") {
        Some(Value::Array(items)) => {
            items.push(item);
            true
        }
        Some(_) => false,
        None => {
            map.insert("tasks".to_string(), Value::Array(vec![item]));
            true
        }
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

/// Corpo que o cliente não reconhece.
const UNEXPECTED_RESPONSE: &str = "O servidor enviou uma resposta inesperada. Tente novamente.";

/// Falha de rede ou servidor fora do ar.
pub const CONNECTION_FAILED: &str = "Sem conexão com o servidor. Nada foi salvo. Tente novamente.";

/// Servidor no ar, mas sem condições de abrir os dados.
pub const HEALTH_PROBLEM: &str =
    "Os dados do servidor apresentaram um problema. Fale com o administrador.";

fn unexpected_response() -> ApiError {
    ApiError::Unavailable(UNEXPECTED_RESPONSE.to_string())
}

/// Erro tipado do cliente HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// Servidor inacessível ou resposta ilegível.
    Unavailable(String),
    /// Sem sessão válida (401), com a mensagem segura do backend quando houver.
    Unauthorized { detail: Option<String> },
    /// Sem permissão (403), com a mensagem segura do backend quando houver.
    Forbidden { detail: Option<String> },
    /// Rota ou registro ausente (404).
    NotFound(String),
    /// Conflito de revisão (409): outra revisão venceu no servidor.
    Conflict(String),
    /// Limite de tentativas (429), com `Retry-After` quando informado.
    Throttled {
        retry_after: Option<String>,
        detail: String,
    },
    /// Entrada recusada pelo backend (400/422), com mensagem segura.
    Validation(String),
    /// Workspace bloqueado em modo de recuperação (423).
    Locked(String),
    /// Falha do servidor (5xx) ou inesperada.
    Server(u16, String),
}

fn optional_detail(detail: String) -> Option<String> {
    let trimmed = detail.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

impl ApiError {
    /// Mensagem da tela: o que aconteceu e o que fazer, sem rota nem campo interno.
    pub fn message(&self) -> String {
        let with_code = |detail: &str, code: u16| {
            let detail = detail.trim();
            format!("{} ({code}).", detail.trim_end_matches('.'))
        };
        match self {
            ApiError::Unavailable(detail) if detail == UNEXPECTED_RESPONSE => detail.clone(),
            ApiError::Unavailable(_) => CONNECTION_FAILED.to_string(),
            ApiError::Unauthorized { detail } => with_code(
                detail
                    .as_deref()
                    .unwrap_or("Entre novamente para continuar"),
                401,
            ),
            ApiError::Forbidden { detail } => with_code(
                detail
                    .as_deref()
                    .unwrap_or("Você não tem permissão para esta ação"),
                403,
            ),
            ApiError::NotFound(detail) if !detail.trim().is_empty() => with_code(detail, 404),
            ApiError::NotFound(_) => "Não encontrado (404).".to_string(),
            ApiError::Conflict(detail) if !detail.trim().is_empty() => {
                format!("Não foi possível salvar (409). {}", detail.trim())
            }
            ApiError::Conflict(_) => {
                "Outra pessoa salvou antes de você (409). Recarregue os dados.".to_string()
            }
            ApiError::Throttled { retry_after, .. } => {
                let wait = retry_after
                    .as_deref()
                    .map(|value| format!(" Tente novamente em {value} s."))
                    .unwrap_or_default();
                format!("Muitas tentativas (429).{wait}")
            }
            ApiError::Validation(detail) if !detail.trim().is_empty() => detail.trim().to_string(),
            ApiError::Validation(_) => "Confira os dados informados.".to_string(),
            ApiError::Locked(detail) => format!("Gravação bloqueada (423). {}", detail.trim())
                .trim_end()
                .to_string(),
            // 2xx com recusa explícita: o texto já vem pronto para a tela.
            ApiError::Server(status, detail)
                if (200..300).contains(status) && !detail.trim().is_empty() =>
            {
                detail.trim().to_string()
            }
            ApiError::Server(status, _) => {
                format!("O servidor falhou ({status}). Tente novamente.")
            }
        }
    }

    /// Código HTTP associado, quando houver.
    pub fn status_code(&self) -> Option<u16> {
        match self {
            ApiError::Unauthorized { .. } => Some(401),
            ApiError::Forbidden { .. } => Some(403),
            ApiError::NotFound(_) => Some(404),
            ApiError::Conflict(_) => Some(409),
            ApiError::Throttled { .. } => Some(429),
            ApiError::Validation(_) => Some(422),
            ApiError::Locked(_) => Some(423),
            ApiError::Server(status, _) => Some(*status),
            ApiError::Unavailable(_) => None,
        }
    }

    /// Verdadeiro quando a falha é de sessão (o formulário de acesso deve
    /// continuar disponível).
    pub fn is_auth_failure(&self) -> bool {
        matches!(
            self,
            ApiError::Unauthorized { .. } | ApiError::Forbidden { .. }
        )
    }
}

/// Mensagem segura de um corpo de erro do backend: usa `message`/`error`/
/// `detail` de JSON conhecido; HTML e texto puro não são ecoados (evita
/// refletir conteúdo arbitrário do servidor na interface).
pub fn describe_error_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        for key in ["message", "error", "detail"] {
            if let Some(text) = value.get(key).and_then(Value::as_str) {
                let text = text.trim();
                if !text.is_empty() {
                    return truncate_chars(text, 300);
                }
            }
        }
        return String::new();
    }
    if trimmed.starts_with('<') {
        return String::new();
    }
    String::new()
}

/// Mapeia um status HTTP para erro tipado. `None` significa sucesso (2xx).
pub fn map_status(status: u16, body: &str) -> Option<ApiError> {
    map_status_with_retry_after(status, body, None)
}

/// Como [`map_status`], registrando o cabeçalho `Retry-After` do 429.
pub fn map_status_with_retry_after(
    status: u16,
    body: &str,
    retry_after: Option<&str>,
) -> Option<ApiError> {
    let detail = describe_error_body(body);
    match status {
        200..=299 => None,
        401 => Some(ApiError::Unauthorized {
            detail: optional_detail(detail),
        }),
        403 => Some(ApiError::Forbidden {
            detail: optional_detail(detail),
        }),
        404 => Some(ApiError::NotFound(detail)),
        409 => Some(ApiError::Conflict(detail)),
        429 => Some(ApiError::Throttled {
            retry_after: retry_after
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string),
            detail,
        }),
        400 | 422 => Some(ApiError::Validation(detail)),
        423 => Some(ApiError::Locked(detail)),
        other => Some(ApiError::Server(other, detail)),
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
    serde_json::from_str(body).map_err(|_| unexpected_response())
}

/// Interpreta o corpo de `/api/auth/status`.
pub fn parse_auth_status(body: &str) -> Result<AuthStatus, ApiError> {
    serde_json::from_str(body).map_err(|_| unexpected_response())
}

/// Interpreta a resposta de login/setup/logout.
pub fn parse_auth_session(body: &str) -> Result<AuthSessionResponse, ApiError> {
    serde_json::from_str(body).map_err(|_| unexpected_response())
}

/// Extrai o `code` público estável de um corpo de erro JSON, sem ecoar HTML.
pub fn error_code(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body).ok().and_then(|value| {
        value
            .get("code")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|code| !code.is_empty())
            .map(str::to_string)
    })
}

fn first_json_string(object: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        object.get(*key).and_then(|value| match value {
            Value::String(text) => {
                let trimmed = text.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            }
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        })
    })
}

fn timestamp_ms(value: Option<&Value>) -> Option<u64> {
    let value = value?;
    match value {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_f64().filter(|n| *n >= 0.0).map(|n| n as u64)),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// Interpreta a resposta de `POST /api/auth/setup`.
///
/// O `atrium-server` real devolve o desafio
/// `{setupToken, manualSecret, otpauthUrl, expiresAt}` sem cookie de sessão; o
/// adaptador legado devolve `{authenticated, csrfToken, user, recoveryCodes?}`
/// já autenticado. Ambos são tratados explicitamente, nunca por acidente.
pub fn parse_setup_response(body: &str) -> Result<SetupResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let Some(object) = value.as_object() else {
        return Err(unexpected_response());
    };
    if object.get("ok").and_then(Value::as_bool) == Some(false) {
        let message = object
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Não foi possível criar o primeiro acesso.");
        return Err(ApiError::Server(200, message.to_string()));
    }
    let challenge_keys = [
        "setupToken",
        "setup_token",
        "manualSecret",
        "manual_secret",
        "otpauthUrl",
        "otpauth_url",
        "expiresAt",
        "expires_at",
    ];
    if challenge_keys.iter().any(|key| object.contains_key(*key)) {
        let setup_token = first_json_string(object, &["setupToken", "setup_token"])
            .ok_or_else(unexpected_response)?;
        let manual_secret =
            first_json_string(object, &["manualSecret", "manual_secret"]).unwrap_or_default();
        let otpauth_url =
            first_json_string(object, &["otpauthUrl", "otpauth_url"]).unwrap_or_default();
        let expires_at_ms =
            timestamp_ms(object.get("expiresAt").or_else(|| object.get("expires_at")));
        let qr_data_url = ["qrDataUrl", "qr_data_url", "qrCode"]
            .iter()
            .find_map(|key| object.get(*key).and_then(Value::as_str))
            .and_then(sanitize_qr_data_url);
        return Ok(SetupResponse::Challenge(SetupChallenge {
            setup_token,
            manual_secret,
            otpauth_url,
            expires_at_ms,
            qr_data_url,
            demo_preview: false,
        }));
    }
    let session: AuthSessionResponse =
        serde_json::from_value(value).map_err(|_| unexpected_response())?;
    Ok(SetupResponse::Session(session))
}

// ---------------------------------------------------------------------------
// Deserializadores tolerantes (legado, campos ausentes e tipos mistos)
// ---------------------------------------------------------------------------

fn value_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn de_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(value.as_ref().map(value_text).unwrap_or_default())
}

fn de_opt_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| {
        let text = value_text(&value).trim().to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }))
}

fn de_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(value.is_some_and(|value| match value {
        Value::Bool(flag) => flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "sim" | "yes" | "ok" | "ativo" | "active"
        ),
        _ => false,
    }))
}

fn de_opt_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(value.map(|value| match value {
        Value::Bool(flag) => flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "sim" | "yes"
        ),
        _ => false,
    }))
}

/// Vetor tolerante: itens inválidos são omitidos em vez de derrubar a coleção
/// inteira; valor que não é array vira vetor vazio.
fn de_lenient_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let value = Value::deserialize(deserializer)?;
    Ok(match value {
        Value::Array(items) => items
            .into_iter()
            .filter_map(|item| serde_json::from_value(item).ok())
            .collect(),
        _ => Vec::new(),
    })
}

fn nivel_sigilo_is_positive(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v.is_finite() && v > 0.0),
        Some(Value::String(s)) => s
            .trim()
            .parse::<f64>()
            .is_ok_and(|v| v.is_finite() && v > 0.0),
        _ => false,
    }
}

fn domicilio_meta_is_secret(value: Option<&Value>) -> bool {
    let Some(meta) = value.and_then(Value::as_object) else {
        return false;
    };
    if meta
        .get("segredoJustica")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    nivel_sigilo_is_positive(meta.get("nivelSigilo"))
}

fn normalize_process_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 10 {
        Some(digits)
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

/// Sinalizadores oficiais de segredo de justiça em paridade com
/// `atrium_core::privacy::extra_is_secret`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecrecyFlagsDto {
    #[serde(default, deserialize_with = "de_bool")]
    pub segredo_justica: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub secret_justice: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub secret: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub segredo: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_secret: bool,
    #[serde(default)]
    pub nivel_sigilo: Option<Value>,
    #[serde(default)]
    pub domicilio_meta: Option<Value>,
}

impl SecrecyFlagsDto {
    pub fn is_secret(&self) -> bool {
        self.segredo_justica
            || self.secret_justice
            || self.secret
            || self.segredo
            || self.is_secret
            || nivel_sigilo_is_positive(self.nivel_sigilo.as_ref())
            || domicilio_meta_is_secret(self.domicilio_meta.as_ref())
    }
}

// ---------------------------------------------------------------------------
// DTOs do estado (schema 12, tolerantes a campos ausentes/legados)
// ---------------------------------------------------------------------------

/// Nomes antigos aceitos para cada campo.
type Aliases = &'static [(&'static str, &'static [&'static str])];

/// Registro de uma coleção do estado. Os nomes antigos são resolvidos antes da
/// leitura: com `alias` do serde, um registro que trouxesse os dois nomes seria
/// recusado por campo repetido.
trait StateRecord: DeserializeOwned {
    const ALIASES: Aliases = &[];

    fn read(mut item: Value) -> Option<Self> {
        let map = item.as_object_mut()?;
        for (field, aliases) in Self::ALIASES {
            for alias in *aliases {
                let old = map.remove(*alias);
                if map.get(*field).is_none_or(is_blank) {
                    if let Some(old) = old {
                        map.insert((*field).to_string(), old);
                    }
                }
            }
        }
        serde_json::from_value(item).ok()
    }
}

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.trim().is_empty(),
        _ => false,
    }
}

/// Coleção do estado: o que não pôde ser lido é contado, para a tela avisar.
#[derive(Debug, Clone)]
pub struct Records<T> {
    pub items: Vec<T>,
    pub unreadable: usize,
}

impl<T> Default for Records<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            unreadable: 0,
        }
    }
}

fn de_records<'de, D, T>(deserializer: D) -> Result<Records<T>, D::Error>
where
    D: Deserializer<'de>,
    T: StateRecord,
{
    let mut records = Records::default();
    match Value::deserialize(deserializer)? {
        Value::Null => {}
        Value::Array(items) => {
            for item in items {
                match T::read(item) {
                    Some(record) => records.items.push(record),
                    None => records.unreadable += 1,
                }
            }
        }
        _ => records.unreadable = 1,
    }
    Ok(records)
}

/// Processo de `/api/state` (`processes[]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessDto {
    #[serde(default, deserialize_with = "de_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub number: String,
    #[serde(default, deserialize_with = "de_string")]
    pub client: String,
    #[serde(default, deserialize_with = "de_string")]
    pub court: String,
    #[serde(default, deserialize_with = "de_string")]
    pub opposing: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub secrecy: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub restricted: bool,
    #[serde(flatten)]
    pub secrecy_flags: SecrecyFlagsDto,
    #[serde(default, deserialize_with = "de_string")]
    pub area: String,
    #[serde(default, deserialize_with = "de_string")]
    pub action_type: String,
    #[serde(default, deserialize_with = "de_string")]
    pub last_movement: String,
    #[serde(default, deserialize_with = "de_lenient_vec")]
    pub movements: Vec<Value>,
    #[serde(default, deserialize_with = "de_lenient_vec")]
    pub notes: Vec<Value>,
    #[serde(default, deserialize_with = "de_string")]
    pub status: String,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub scope: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub private_owner_user_id: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub owner_user_id: Option<String>,
    #[serde(default, deserialize_with = "de_bool")]
    pub capture_suppressed: bool,
}

impl StateRecord for ProcessDto {
    const ALIASES: Aliases = &[
        ("number", &["processNumber", "numero"]),
        ("client", &["clientName", "author"]),
        ("court", &["courtName", "tribunal", "orgao"]),
        ("opposing", &["opposingParty", "parteContraria"]),
        ("area", &["areaJuridica", "legalArea"]),
        ("lastMovement", &["ultimoMovimento"]),
        ("movements", &["movimentacoes"]),
    ];
}

fn notes_text(items: &[Value]) -> String {
    items
        .iter()
        .map(movement_text)
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn movement_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.trim().to_string(),
        Value::Object(map) => {
            let date = ["date", "data", "publishedAt", "createdAt", "movementDate"]
                .iter()
                .find_map(|key| map.get(*key).map(value_text))
                .unwrap_or_default();
            let text = [
                "description",
                "text",
                "summary",
                "title",
                "name",
                "movement",
            ]
            .iter()
            .find_map(|key| map.get(*key).map(value_text))
            .unwrap_or_default();
            let text = text.trim();
            let date = date.trim();
            match (date.is_empty(), text.is_empty()) {
                (true, true) => String::new(),
                (true, false) => text.to_string(),
                (false, true) => date.to_string(),
                (false, false) => format!("{} — {}", crate::model::format_date_br(date), text),
            }
        }
        other => value_text(other).trim().to_string(),
    }
}

impl ProcessDto {
    /// Converte para o view model, com defaults seguros e identificador
    /// estável mesmo quando o registro legado não traz `id`.
    pub fn to_view(&self, index: usize) -> Process {
        let id = if self.id.trim().is_empty() {
            format!("process-{index}")
        } else {
            self.id.trim().to_string()
        };
        let movements: Vec<String> = self
            .movements
            .iter()
            .map(movement_text)
            .filter(|text| !text.is_empty())
            .collect();
        let last_movement = first_non_empty([
            self.last_movement.as_str(),
            movements.first().map(String::as_str).unwrap_or(""),
        ]);
        Process {
            id,
            number: self.number.trim().to_string(),
            court: self.court.trim().to_string(),
            client: self.client.trim().to_string(),
            opposing: self.opposing.trim().to_string(),
            secrecy: self.secrecy || self.restricted || self.secrecy_flags.is_secret(),
            area: self.area.trim().to_string(),
            action_type: self.action_type.trim().to_string(),
            last_movement,
            movements,
            notes: notes_text(&self.notes),
        }
    }
}

/// Publicação/intimação de `/api/state` (`intimations[]`, legado
/// `publications[]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationDto {
    #[serde(default, deserialize_with = "de_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub external_id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub title: String,
    #[serde(default, deserialize_with = "de_string")]
    pub description: String,
    #[serde(default, deserialize_with = "de_string")]
    pub text: String,
    #[serde(default, deserialize_with = "de_string")]
    pub process: String,
    #[serde(default, deserialize_with = "de_string")]
    pub process_id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub client: String,
    #[serde(default, deserialize_with = "de_string")]
    pub court_name: String,
    #[serde(default, deserialize_with = "de_string")]
    pub source: String,
    #[serde(default, rename = "type", deserialize_with = "de_string")]
    pub pub_type: String,
    #[serde(default, deserialize_with = "de_string")]
    pub published_at: String,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub disponibilizado_em: Option<String>,
    #[serde(default, deserialize_with = "de_string")]
    pub treatment_status: String,
    #[serde(default, deserialize_with = "de_string")]
    pub treatment: String,
    #[serde(default, deserialize_with = "de_string")]
    pub status: String,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub unread: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub read: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub scope: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub private_owner_user_id: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub owner_user_id: Option<String>,
    #[serde(default, deserialize_with = "de_bool")]
    pub restricted: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub secrecy: bool,
    #[serde(flatten)]
    pub secrecy_flags: SecrecyFlagsDto,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub deadline: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub fatal_deadline: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub created_at: Option<String>,
}

impl StateRecord for PublicationDto {
    const ALIASES: Aliases = &[
        ("id", &["key"]),
        ("description", &["summary"]),
        ("process", &["processNumber", "numeroProcesso"]),
        ("processId", &["process_id"]),
        ("client", &["clientName"]),
        ("courtName", &["court", "tribunal", "origin"]),
        ("publishedAt", &["publicationDate", "data", "date"]),
    ];
}

impl PublicationDto {
    pub fn to_view(&self, index: usize) -> Publication {
        let id = first_non_empty([self.id.as_str(), self.external_id.as_str()]);
        let id = if id.is_empty() {
            format!("publication-{index}")
        } else {
            id
        };
        let summary = first_non_empty([
            self.description.as_str(),
            self.title.as_str(),
            self.text.as_str(),
        ]);
        let summary = truncate_chars(&summary, SUMMARY_MAX_CHARS);
        let published_on = date_only(
            self.disponibilizado_em
                .as_deref()
                .or(Some(self.published_at.as_str()))
                .or(self.created_at.as_deref())
                .unwrap_or(""),
        );
        let court = first_non_empty([
            self.court_name.as_str(),
            self.pub_type.as_str(),
            self.source.as_str(),
        ]);
        let read = match (self.read, self.unread) {
            (Some(read), _) => read,
            (None, Some(unread)) => !unread,
            // O Senda trata `unread` ausente como falso (lida).
            (None, None) => true,
        };
        let raw_treatment = first_non_empty([
            self.treatment_status.as_str(),
            self.treatment.as_str(),
            self.status.as_str(),
        ]);
        Publication {
            id,
            court,
            process_number: self.process.trim().to_string(),
            client: self.client.trim().to_string(),
            summary,
            published_on,
            read,
            treatment: Treatment::from_senda_str(&raw_treatment),
            particular: self.scope.as_deref().is_some_and(|scope| {
                scope.trim().eq_ignore_ascii_case("private")
                    || scope.trim().eq_ignore_ascii_case("particular")
            }),
            owner: first_non_empty([
                self.private_owner_user_id.as_deref().unwrap_or(""),
                self.owner_user_id.as_deref().unwrap_or(""),
            ]),
            secrecy: self.secrecy || self.restricted || self.secrecy_flags.is_secret(),
            deadline: self.deadline.clone(),
            fatal_deadline: self.fatal_deadline.clone(),
        }
    }
}

/// Tarefa de `/api/state` (`tasks[]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskDto {
    #[serde(default, deserialize_with = "de_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub title: String,
    #[serde(default, deserialize_with = "de_string")]
    pub description: String,
    #[serde(default, deserialize_with = "de_string")]
    pub status: String,
    #[serde(default, deserialize_with = "de_string")]
    pub priority: String,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub deadline: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub due_date: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub fatal_deadline: Option<String>,
    #[serde(default, deserialize_with = "de_string")]
    pub client: String,
    #[serde(default, deserialize_with = "de_string")]
    pub process: String,
    #[serde(default, deserialize_with = "de_string")]
    pub process_id: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub fatal: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub active: bool,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub scope: Option<String>,
    #[serde(default, deserialize_with = "de_bool")]
    pub secrecy: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub restricted: bool,
    #[serde(flatten)]
    pub secrecy_flags: SecrecyFlagsDto,
}

impl StateRecord for TaskDto {
    const ALIASES: Aliases = &[
        ("dueDate", &["dueOn", "due"]),
        ("process", &["processNumber", "numeroProcesso"]),
        ("processId", &["process_id"]),
    ];
}

impl TaskDto {
    pub fn to_view(&self, index: usize) -> Task {
        let id = if self.id.trim().is_empty() {
            format!("task-{index}")
        } else {
            self.id.trim().to_string()
        };
        let title = first_non_empty([
            self.title.as_str(),
            truncate_chars(&self.description, SUMMARY_MAX_CHARS).as_str(),
        ]);
        let title = if title.is_empty() {
            "Tarefa sem título".to_string()
        } else {
            title
        };
        let due_on = date_only(
            self.deadline
                .as_deref()
                .or(self.due_date.as_deref())
                .unwrap_or(""),
        );
        let fatal = self.fatal
            || self
                .fatal_deadline
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty());
        Task {
            id,
            title,
            client: first_non_empty([self.client.as_str(), self.process.as_str()]),
            due_on,
            priority: Priority::from_senda(&self.priority),
            status: TaskStatus::from_senda(&self.status),
            fatal,
            secrecy: self.secrecy || self.restricted || self.secrecy_flags.is_secret(),
        }
    }
}

/// Compromisso de `/api/state` (`agenda[]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgendaDto {
    #[serde(default, deserialize_with = "de_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub title: String,
    #[serde(default, deserialize_with = "de_string")]
    pub date: String,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub time: Option<String>,
    #[serde(default, deserialize_with = "de_string")]
    pub status: String,
    #[serde(default, deserialize_with = "de_string")]
    pub notes: String,
    #[serde(default, deserialize_with = "de_string")]
    pub client: String,
    #[serde(default, deserialize_with = "de_string")]
    pub process: String,
    #[serde(default, deserialize_with = "de_string")]
    pub process_id: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub secrecy: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub restricted: bool,
    #[serde(flatten)]
    pub secrecy_flags: SecrecyFlagsDto,
}

impl StateRecord for AgendaDto {
    const ALIASES: Aliases = &[
        ("date", &["start", "dateTime"]),
        ("notes", &["description"]),
        ("process", &["processNumber", "numeroProcesso"]),
        ("processId", &["process_id"]),
    ];
}

impl AgendaDto {
    pub fn to_view(&self, index: usize) -> AgendaEvent {
        let id = if self.id.trim().is_empty() {
            format!("agenda-{index}")
        } else {
            self.id.trim().to_string()
        };
        let date = date_only(&self.date);
        let date = if date.is_empty() {
            self.date
                .trim()
                .chars()
                .filter(|ch| !ch.is_control())
                .collect()
        } else {
            date
        };
        let time = first_non_empty([
            self.time.as_deref().unwrap_or(""),
            time_from_iso(&self.date).as_str(),
        ]);
        let kind = first_non_empty([self.status.as_str(), "Compromisso"]);
        let detail = first_non_empty([
            self.notes.as_str(),
            self.client.as_str(),
            self.process.as_str(),
        ]);
        AgendaEvent {
            id,
            title: if self.title.trim().is_empty() {
                "Compromisso sem título".to_string()
            } else {
                self.title.trim().to_string()
            },
            date,
            time,
            kind,
            detail,
            secrecy: self.secrecy || self.restricted || self.secrecy_flags.is_secret(),
        }
    }
}

/// Contato de `/api/state` (`contacts[]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactDto {
    #[serde(default, deserialize_with = "de_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub name: String,
    #[serde(default, deserialize_with = "de_string")]
    pub email: String,
    #[serde(default, deserialize_with = "de_string")]
    pub phone: String,
    #[serde(default, rename = "type", deserialize_with = "de_string")]
    pub contact_type: String,
    #[serde(default, deserialize_with = "de_lenient_vec")]
    pub related_process_numbers: Vec<String>,
    /// Texto ou, em dado antigo, lista de anotações.
    #[serde(default)]
    pub note: Value,
    #[serde(default, deserialize_with = "de_bool")]
    pub secrecy: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub restricted: bool,
    #[serde(flatten)]
    pub secrecy_flags: SecrecyFlagsDto,
}

impl StateRecord for ContactDto {
    const ALIASES: Aliases = &[
        ("phone", &["telephone"]),
        ("type", &["role", "contactType"]),
        ("note", &["notes"]),
    ];
}

impl ContactDto {
    pub fn to_view(&self, index: usize) -> Contact {
        let id = if self.id.trim().is_empty() {
            format!("contact-{index}")
        } else {
            self.id.trim().to_string()
        };
        let related = self.related_process_numbers.join(", ");
        Contact {
            id,
            name: if self.name.trim().is_empty() {
                "Contato sem nome".to_string()
            } else {
                self.name.trim().to_string()
            },
            role: ContactRole::from_senda(&self.contact_type),
            email: self.email.trim().to_string(),
            phone: self.phone.trim().to_string(),
            note: match &self.note {
                Value::Array(items) => notes_text(items),
                note => first_non_empty([value_text(note).as_str(), related.as_str()]),
            },
            secrecy: self.secrecy || self.restricted || self.secrecy_flags.is_secret(),
        }
    }
}

/// Fonte/integração de `/api/state` (`sources[]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceDto {
    #[serde(default, deserialize_with = "de_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub name: String,
    #[serde(default, deserialize_with = "de_string")]
    pub short: String,
    #[serde(default, deserialize_with = "de_string")]
    pub method: String,
    #[serde(default, deserialize_with = "de_string")]
    pub status: String,
    #[serde(default, deserialize_with = "de_string")]
    pub detail: String,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub last_check: Option<String>,
}

impl StateRecord for SourceDto {}

impl SourceDto {
    pub fn to_view(&self, index: usize) -> IntegrationSource {
        let id = if self.id.trim().is_empty() {
            format!("source-{index}")
        } else {
            self.id.trim().to_string()
        };
        let normalized = self.status.trim().to_ascii_lowercase();
        let healthy = matches!(
            normalized.as_str(),
            "ok" | "ativo" | "active" | "connected" | "online" | "ready"
        );
        let detail = first_non_empty([
            self.detail.as_str(),
            self.last_check.as_deref().unwrap_or(""),
        ]);
        IntegrationSource {
            id,
            name: if self.name.trim().is_empty() {
                "Fonte sem nome".to_string()
            } else {
                self.name.trim().to_string()
            },
            kind: first_non_empty([self.method.as_str(), self.short.as_str()]),
            status_label: if self.status.trim().is_empty() {
                "Somente leitura".to_string()
            } else {
                self.status.trim().to_string()
            },
            healthy,
            detail,
        }
    }
}

/// Cálculo salvo de `/api/state` (`calculations[]`), somente leitura.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CalculationDto {
    #[serde(default, deserialize_with = "de_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_string")]
    pub tipo: String,
    #[serde(default, deserialize_with = "de_string")]
    pub titulo: String,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub status: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub created_at: Option<String>,
    #[serde(default)]
    pub resultado: Value,
}

impl StateRecord for CalculationDto {
    const ALIASES: Aliases = &[("titulo", &["title"])];
}

impl CalculationDto {
    pub fn to_view(&self, index: usize) -> SavedCalculation {
        let id = if self.id.trim().is_empty() {
            format!("calculation-{index}")
        } else {
            self.id.trim().to_string()
        };
        let summary = self
            .resultado
            .get("resumo")
            .and_then(Value::as_str)
            .map(|text| truncate_chars(text, SUMMARY_MAX_CHARS))
            .unwrap_or_default();
        SavedCalculation {
            id,
            kind: self.tipo.trim().to_string(),
            title: self.titulo.trim().to_string(),
            status: self.status.clone().unwrap_or_default(),
            created_at: self.created_at.clone().unwrap_or_default(),
            summary,
        }
    }
}

/// Objeto de estado do Senda (`state` do envelope), tolerante a coleções
/// ausentes e a registros legados.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateDto {
    #[serde(default, alias = "version")]
    pub schema_version: Option<u64>,
    #[serde(default)]
    pub data_version: Option<u64>,
    #[serde(default)]
    pub app_version: Option<String>,
    #[serde(default, deserialize_with = "de_records")]
    pub processes: Records<ProcessDto>,
    #[serde(default, deserialize_with = "de_records")]
    pub intimations: Records<PublicationDto>,
    /// Nome legado aceito quando `intimations` não existe.
    #[serde(default, deserialize_with = "de_records")]
    pub publications: Records<PublicationDto>,
    #[serde(default, deserialize_with = "de_records")]
    pub tasks: Records<TaskDto>,
    #[serde(default, deserialize_with = "de_records")]
    pub agenda: Records<AgendaDto>,
    #[serde(default, deserialize_with = "de_records")]
    pub contacts: Records<ContactDto>,
    #[serde(default, deserialize_with = "de_records")]
    pub calculations: Records<CalculationDto>,
    #[serde(default, deserialize_with = "de_records")]
    pub sources: Records<SourceDto>,
}

impl StateDto {
    /// Normaliza as coleções em view models das telas.
    pub fn to_view_data(&self) -> DemoData {
        let publications_dto = if self.intimations.items.is_empty() {
            &self.publications
        } else {
            &self.intimations
        };
        let processes: Vec<Process> = self
            .processes
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| item.to_view(index))
            .collect();
        let mut secret_process_ids = HashSet::new();
        let mut secret_process_numbers = HashSet::new();
        for proc_view in &processes {
            if proc_view.secrecy {
                if !proc_view.id.trim().is_empty() {
                    secret_process_ids.insert(id_key(&proc_view.id));
                }
                if let Some(key) = normalize_process_key(&proc_view.number) {
                    secret_process_numbers.insert(key);
                }
            }
        }
        let publications = publications_dto
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let mut view = item.to_view(index);
                if !view.secrecy {
                    let by_id = !item.process_id.trim().is_empty()
                        && secret_process_ids.contains(&id_key(&item.process_id));
                    let by_number = normalize_process_key(&item.process)
                        .is_some_and(|key| secret_process_numbers.contains(&key));
                    if by_id || by_number {
                        view.secrecy = true;
                    }
                }
                view
            })
            .collect();
        let tasks = self
            .tasks
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let mut view = item.to_view(index);
                if !view.secrecy {
                    let by_id = !item.process_id.trim().is_empty()
                        && secret_process_ids.contains(&id_key(&item.process_id));
                    let by_number = normalize_process_key(&item.process)
                        .is_some_and(|key| secret_process_numbers.contains(&key));
                    if by_id || by_number {
                        view.secrecy = true;
                    }
                }
                view
            })
            .collect();
        let agenda = self
            .agenda
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let mut view = item.to_view(index);
                if !view.secrecy {
                    let by_id = !item.process_id.trim().is_empty()
                        && secret_process_ids.contains(&id_key(&item.process_id));
                    let by_number = normalize_process_key(&item.process)
                        .is_some_and(|key| secret_process_numbers.contains(&key));
                    if by_id || by_number {
                        view.secrecy = true;
                    }
                }
                view
            })
            .collect();
        let contacts = self
            .contacts
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let mut view = item.to_view(index);
                if !view.secrecy {
                    let by_number = item.related_process_numbers.iter().any(|num| {
                        normalize_process_key(num)
                            .is_some_and(|key| secret_process_numbers.contains(&key))
                    });
                    if by_number {
                        view.secrecy = true;
                    }
                }
                view
            })
            .collect();
        DemoData {
            unreadable: Unreadable {
                processes: self.processes.unreadable,
                publications: self.intimations.unreadable + self.publications.unreadable,
                tasks: self.tasks.unreadable,
                agenda: self.agenda.unreadable,
                contacts: self.contacts.unreadable,
                sources: self.sources.unreadable,
                calculations: self.calculations.unreadable,
            },
            processes,
            publications,
            tasks,
            agenda,
            contacts,
            sources: self
                .sources
                .items
                .iter()
                .enumerate()
                .map(|(index, item)| item.to_view(index))
                .collect(),
            calculations: self
                .calculations
                .items
                .iter()
                .enumerate()
                .map(|(index, item)| item.to_view(index))
                .collect(),
        }
    }
}

fn revision_label(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.trim().to_string()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

fn json_count(collection: &str, value: &Value) -> Option<usize> {
    let candidate = value
        .get("state")
        .and_then(|state| state.get(collection))
        .or_else(|| value.get(collection));
    candidate.and_then(Value::as_array).map(Vec::len)
}

/// Interpreta `/api/state` completo: envelope `{ revision, state }` ou estado
/// direto. Devolve o resumo do envelope e as coleções normalizadas.
///
/// Rejeita JSON que não tenha nenhuma coleção reconhecível, para nunca
/// apresentar um corpo estranho como estado válido.
pub fn parse_state(body: &str) -> Result<LoadedState, ApiError> {
    let mut value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    if !value.is_object() {
        return Err(unexpected_response());
    }
    let state_status = value
        .get("stateStatus")
        .and_then(Value::as_str)
        .map(|status| status.trim().to_ascii_uppercase());
    // Envelope de instalação nova do servidor: `{state:null, revision:null,
    // schemaVersion:12, updatedAt:null}` sem `stateStatus`. Não há estado
    // persistido; tratar como erro esconderia um backend saudável.
    let empty_envelope = value.get("state").is_some_and(Value::is_null)
        && value.get("revision").is_none_or(Value::is_null)
        && value.get("schemaVersion").is_some();
    let state_status = if state_status.is_none() && empty_envelope {
        Some("NEW_INSTALL".to_string())
    } else {
        state_status
    };
    let message = value
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            value
                .get("recoveryDetails")
                .and_then(|details| details.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    let schema_version = value
        .get("state")
        .and_then(|state| state.get("schemaVersion"))
        .or_else(|| value.get("schemaVersion"))
        .and_then(Value::as_u64);
    let revision = revision_label(
        value
            .get("revision")
            .or_else(|| value.get("dataVersion"))
            .or_else(|| {
                value
                    .get("state")
                    .and_then(|state| state.get("dataVersion"))
            }),
    );
    match state_status.as_deref() {
        Some("NEW_INSTALL") => {
            return Ok(LoadedState {
                summary: StateSummary {
                    state_status: Some("NEW_INSTALL".to_string()),
                    message: Some(message.unwrap_or_else(|| "Instalação nova.".to_string())),
                    revision: None,
                    schema_version,
                    ..StateSummary::default()
                },
                data: DemoData::default(),
                state_present: false,
                raw_state: None,
                etag: None,
            });
        }
        Some("RECOVERY_REQUIRED") | Some("RECOVERY") | Some("FUTURE_SCHEMA_ERROR") => {
            let status = state_status.clone().unwrap_or_default();
            let default_message = if status == "FUTURE_SCHEMA_ERROR" {
                "Versão de dados incompatível com esta versão do ATRIUM."
            } else {
                "Os dados do servidor apresentaram um problema. Fale com o administrador."
            };
            return Ok(LoadedState {
                summary: StateSummary {
                    state_status,
                    message: Some(message.unwrap_or_else(|| default_message.to_string())),
                    revision: None,
                    schema_version,
                    ..StateSummary::default()
                },
                data: DemoData::default(),
                state_present: false,
                raw_state: None,
                etag: None,
            });
        }
        Some("READY") | None => {}
        Some(_) => {
            return Err(unexpected_response());
        }
    }
    // Mesma fonte para contagem e exibição: `intimations` (oficial) quando tem
    // itens; senão o legado `publications` (inclusive quando `intimations`
    // existe vazio). Nenhuma das duas some do reconhecimento do estado.
    let intimations = json_count("intimations", &value);
    let legacy_publications = json_count("publications", &value);
    let publications = match (intimations, legacy_publications) {
        (Some(count), _) if count > 0 => Some(count),
        (Some(_), Some(legacy)) => Some(legacy),
        (Some(count), None) => Some(count),
        (None, legacy) => legacy,
    };
    let processes = json_count("processes", &value);
    let tasks = json_count("tasks", &value);
    let agenda = json_count("agenda", &value);
    let contacts = json_count("contacts", &value);
    let calculations = json_count("calculations", &value);
    let sources = json_count("sources", &value);
    let recognized = processes.is_some()
        || publications.is_some()
        || tasks.is_some()
        || agenda.is_some()
        || contacts.is_some()
        || calculations.is_some()
        || sources.is_some();
    if !recognized {
        return Err(unexpected_response());
    }
    let raw_state_val = match value.as_object_mut().and_then(|obj| {
        if obj.get("state").is_some_and(Value::is_object) {
            obj.remove("state")
        } else {
            None
        }
    }) {
        Some(state) => state,
        None => value,
    };
    let dto = StateDto::deserialize(&raw_state_val).map_err(|_| unexpected_response())?;
    let raw_state = Some(raw_state_val);
    let summary = StateSummary {
        state_status,
        message,
        revision,
        schema_version: schema_version.or(dto.schema_version),
        processes: processes.unwrap_or(0),
        publications: publications.unwrap_or(0),
        tasks: tasks.unwrap_or(0),
        agenda: agenda.unwrap_or(0),
        contacts: contacts.unwrap_or(0),
        calculations: calculations.unwrap_or(0),
        sources: sources.unwrap_or(0),
    };
    Ok(LoadedState {
        summary,
        data: dto.to_view_data(),
        state_present: true,
        raw_state,
        etag: None,
    })
}

/// Resumo do envelope (compatibilidade com chamadas anteriores).
pub fn parse_state_summary(body: &str) -> Result<StateSummary, ApiError> {
    parse_state(body).map(|loaded| loaded.summary)
}

// ---------------------------------------------------------------------------
// Cofre judicial: contrato de cliente (metadados sem segredos)
// ---------------------------------------------------------------------------

/// Metadados públicos de uma credencial judicial (nunca inclui PFX, senha,
/// segredo TOTP ou URI otpauth).
///
/// Aceita simultaneamente os nomes legados (`oab`, `hasPfx`) e os nomes novos
/// (`oabNumber`, `hasCertificate`) emitidos por `PublicCredentialMetadata` do
/// `atrium-server` real, sem erro `duplicate field`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialMetadata {
    pub id: String,
    pub label: String,
    pub portal: String,
    pub oab: String,
    pub oab_uf: String,
    pub holder_name: Option<String>,
    pub has_pfx: bool,
    pub has_totp: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialMetadataRaw {
    #[serde(default, deserialize_with = "de_string")]
    id: String,
    #[serde(default, deserialize_with = "de_string")]
    label: String,
    #[serde(default, deserialize_with = "de_string")]
    portal: String,
    #[serde(default, deserialize_with = "de_opt_string")]
    oab: Option<String>,
    #[serde(default, rename = "oabNumber", deserialize_with = "de_opt_string")]
    oab_number: Option<String>,
    #[serde(default, deserialize_with = "de_string")]
    oab_uf: String,
    #[serde(default, deserialize_with = "de_opt_string")]
    holder_name: Option<String>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    has_pfx: Option<bool>,
    #[serde(default, rename = "hasCertificate", deserialize_with = "de_opt_bool")]
    has_certificate: Option<bool>,
    #[serde(default, deserialize_with = "de_bool")]
    has_totp: bool,
    #[serde(default, deserialize_with = "de_string")]
    created_at: String,
    #[serde(default, deserialize_with = "de_string")]
    updated_at: String,
}

impl<'de> Deserialize<'de> for CredentialMetadata {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = CredentialMetadataRaw::deserialize(deserializer)?;
        Ok(Self {
            id: raw.id,
            label: raw.label,
            portal: raw.portal,
            oab: raw.oab.or(raw.oab_number).unwrap_or_default(),
            oab_uf: raw.oab_uf,
            holder_name: raw.holder_name,
            has_pfx: raw.has_pfx.or(raw.has_certificate).unwrap_or(false),
            has_totp: raw.has_totp,
            created_at: raw.created_at,
            updated_at: raw.updated_at,
        })
    }
}

impl CredentialMetadata {
    /// Rótulo curto: nome declarado e portal.
    pub fn label_with_portal(&self) -> String {
        let label = self.display_label();
        let portal = portal_label(&self.portal);
        if portal.is_empty() || label.eq_ignore_ascii_case(portal) {
            label
        } else {
            format!("{label} ({portal})")
        }
    }

    /// Rótulo informado no cadastro, sem expor o identificador interno.
    pub fn display_label(&self) -> String {
        first_non_empty([self.label.as_str(), "Credencial judicial"])
    }

    /// Fatores presentes, em texto.
    pub fn factors_label(&self) -> String {
        let mut factors: Vec<&str> = Vec::new();
        if self.has_pfx {
            factors.push("Certificado");
        }
        if self.has_totp {
            factors.push("autenticador");
        }
        match factors.as_slice() {
            ["autenticador"] => "Autenticador".to_string(),
            _ => factors.join(" e "),
        }
    }
}

/// Campos não sensíveis do formulário de credencial.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialDraft {
    pub label: String,
    pub portal: String,
    pub oab: String,
    pub oab_uf: String,
    pub holder_name: String,
    pub pfx_file_name: String,
    /// Índice da conta escolhida na inspeção de `otpauth-migration://`.
    pub qr_account_index: Option<usize>,
}

impl CredentialDraft {
    /// Rascunho com o portal mínimo atendido (TJRS) já selecionado.
    pub fn with_defaults() -> Self {
        Self {
            portal: "tjrs".to_string(),
            ..Self::default()
        }
    }

    /// Limpa os campos não sensíveis depois de um envio concluído.
    pub fn reset(&mut self) {
        *self = Self::with_defaults();
    }
}

/// Campos sensíveis do formulário: existem apenas em memória durante o envio
/// e são limpos em seguida. `Debug` redige todos os valores.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CredentialSecrets {
    /// Conteúdo do certificado A1/PFX em base64 (sem cabeçalho data URL).
    pub pfx_base64: String,
    /// Senha do certificado.
    pub password: String,
    /// Segredo TOTP em base32.
    pub totp_secret: String,
    /// URI `otpauth://...` lida do QR.
    pub otpauth_uri: String,
}

impl std::fmt::Debug for CredentialSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialSecrets")
            .field(
                "pfx_base64",
                &if self.pfx_base64.is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .field("password", &"[redigida]")
            .field("totp_secret", &"[redigido]")
            .field("otpauth_uri", &"[redigido]")
            .finish()
    }
}

impl CredentialSecrets {
    /// Sobrescreve todos os campos sensíveis em memória com zeros.
    pub fn scrub(&mut self) {
        scrub_string(&mut self.pfx_base64);
        scrub_string(&mut self.password);
        scrub_string(&mut self.totp_secret);
        scrub_string(&mut self.otpauth_uri);
    }
}

/// Corpo de `POST /api/judicial/credentials`. `Debug` redige segredos e a
/// serialização omite campos vazios.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialPayload {
    pub label: String,
    pub portal: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub oab: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub oab_uf: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pfx_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pfx_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otpauth_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qr_account_index: Option<usize>,
}

impl Drop for CredentialPayload {
    fn drop(&mut self) {
        if let Some(mut v) = self.pfx_base64.take() {
            scrub_string(&mut v);
        }
        if let Some(mut v) = self.password.take() {
            scrub_string(&mut v);
        }
        if let Some(mut v) = self.totp_secret.take() {
            scrub_string(&mut v);
        }
        if let Some(mut v) = self.otpauth_uri.take() {
            scrub_string(&mut v);
        }
    }
}

impl std::fmt::Debug for CredentialPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialPayload")
            .field("label", &self.label)
            .field("portal", &self.portal)
            .field("oab", &self.oab)
            .field("oab_uf", &self.oab_uf)
            .field("holder_name", &self.holder_name)
            .field(
                "pfx_base64",
                &self.pfx_base64.as_ref().map(|_| "[redigido]"),
            )
            .field("pfx_file_name", &self.pfx_file_name)
            .field("password", &self.password.as_ref().map(|_| "[redigida]"))
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "[redigido]"),
            )
            .field(
                "otpauth_uri",
                &self.otpauth_uri.as_ref().map(|_| "[redigido]"),
            )
            .field("qr_account_index", &self.qr_account_index)
            .finish()
    }
}

/// Remove o cabeçalho `data:*;base64,` e espaços de um valor base64.
pub fn normalize_base64(value: &str) -> String {
    let trimmed = value.trim();
    let body = match trimmed.split_once(',') {
        Some((prefix, rest)) if prefix.trim_start().starts_with("data:") => rest,
        _ => trimmed,
    };
    body.chars().filter(|ch| !ch.is_whitespace()).collect()
}

fn is_base64_text(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '-' | '_'))
}

/// Erro de validação do cadastro de credencial associado ao ID do campo na UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialValidationError {
    pub field: &'static str,
    pub message: &'static str,
}

/// Monta o payload do cofre a partir do rascunho e dos campos sensíveis.
///
/// O segredo nunca é ecoado: a mensagem de erro fala apenas do campo.
pub fn build_credential_payload(
    draft: &CredentialDraft,
    secrets: &CredentialSecrets,
) -> Result<CredentialPayload, &'static str> {
    build_credential_payload_detailed(draft, secrets).map_err(|err| err.message)
}

/// Variante de [`build_credential_payload`] que também identifica o ID do campo
/// inválido para destaque visual (`aria-invalid`), scroll e foco na UI.
pub fn build_credential_payload_detailed(
    draft: &CredentialDraft,
    secrets: &CredentialSecrets,
) -> Result<CredentialPayload, CredentialValidationError> {
    let label = draft.label.trim();
    if label.is_empty() {
        return Err(CredentialValidationError {
            field: "credential-label",
            message: "Informe um rótulo para a credencial.",
        });
    }
    let portal = draft.portal.trim().to_ascii_lowercase();
    if portal.is_empty() {
        return Err(CredentialValidationError {
            field: "credential-portal",
            message: "Selecione o portal judicial da credencial.",
        });
    }
    let mut pfx = normalize_base64(&secrets.pfx_base64);
    let mut totp_secret = secrets.totp_secret.trim().to_string();
    let mut otpauth_uri = secrets.otpauth_uri.trim().to_string();
    if !pfx.is_empty() && !is_base64_text(&pfx) {
        scrub_string(&mut pfx);
        scrub_string(&mut totp_secret);
        scrub_string(&mut otpauth_uri);
        return Err(CredentialValidationError {
            field: "credential-pfx",
            message: "O certificado A1 não é válido. Escolha um arquivo .pfx ou .p12.",
        });
    }
    if !pfx.is_empty() && secrets.password.is_empty() {
        scrub_string(&mut pfx);
        scrub_string(&mut totp_secret);
        scrub_string(&mut otpauth_uri);
        return Err(CredentialValidationError {
            field: "credential-password",
            message: "Informe a senha do certificado A1.",
        });
    }
    if pfx.is_empty() && totp_secret.is_empty() && otpauth_uri.is_empty() {
        return Err(CredentialValidationError {
            field: "credential-pfx",
            message: "Anexe o certificado A1 ou informe o código do autenticador.",
        });
    }
    let has_totp_secret = !totp_secret.is_empty();
    let oab_uf = draft.oab_uf.trim().to_ascii_uppercase();
    if !oab_uf.is_empty()
        && (oab_uf.chars().count() != 2 || !oab_uf.chars().all(|c| c.is_ascii_alphabetic()))
    {
        scrub_string(&mut pfx);
        scrub_string(&mut totp_secret);
        scrub_string(&mut otpauth_uri);
        return Err(CredentialValidationError {
            field: "credential-oab-uf",
            message: "Informe a UF da OAB com duas letras (ex.: RS).",
        });
    }
    let holder_name = draft.holder_name.trim();
    if holder_name.chars().any(char::is_control) {
        scrub_string(&mut pfx);
        scrub_string(&mut totp_secret);
        scrub_string(&mut otpauth_uri);
        return Err(CredentialValidationError {
            field: "credential-holder-name",
            message: "O nome do titular contém caracteres inválidos.",
        });
    }
    let pfx_file_name = draft.pfx_file_name.trim();
    let final_otpauth_uri = if has_totp_secret || otpauth_uri.is_empty() {
        scrub_string(&mut otpauth_uri);
        None
    } else {
        Some(otpauth_uri)
    };
    let qr_account_index = if final_otpauth_uri.is_some() {
        draft.qr_account_index
    } else {
        None
    };
    Ok(CredentialPayload {
        label: label.to_string(),
        portal,
        oab: draft.oab.trim().to_string(),
        oab_uf,
        holder_name: if holder_name.is_empty() {
            None
        } else {
            Some(holder_name.to_string())
        },
        pfx_base64: if pfx.is_empty() { None } else { Some(pfx) },
        pfx_file_name: if pfx_file_name.is_empty() {
            None
        } else {
            Some(pfx_file_name.to_string())
        },
        password: if secrets.password.is_empty() {
            None
        } else {
            Some(secrets.password.clone())
        },
        totp_secret: if totp_secret.is_empty() {
            None
        } else {
            Some(totp_secret)
        },
        otpauth_uri: final_otpauth_uri,
        qr_account_index,
    })
}

/// Codifica bytes em base64 padrão com padding (sem dependência externa).
pub fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(ALPHABET[(first >> 2) as usize]));
        out.push(char::from(
            ALPHABET[(((first & 0b11) << 4) | (second >> 4)) as usize],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                ALPHABET[(((second & 0b1111) << 2) | (third >> 6)) as usize],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[(third & 0b11_1111) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Credencial devolvida por `POST /api/judicial/credentials`: metadados e,
/// quando a API gerar, o QR/URI TOTP para exibição única.
/// `Debug` redige `qr_data_url` e `otpauth_uri` (nunca expor segredo TOTP).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SavedCredential {
    pub metadata: Option<CredentialMetadata>,
    pub qr_data_url: Option<String>,
    pub otpauth_uri: Option<String>,
}

impl std::fmt::Debug for SavedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedCredential")
            .field("metadata", &self.metadata)
            .field(
                "qr_data_url",
                &self.qr_data_url.as_ref().map(|_| "[redigido]"),
            )
            .field(
                "otpauth_uri",
                &self.otpauth_uri.as_ref().map(|_| "[redigido]"),
            )
            .finish()
    }
}

/// Interpreta a resposta de cadastro de credencial. O QR só é aceito como
/// data URL de imagem raster; a URI só é aceita com esquema `otpauth://`.
/// Não cria metadados fantasma vazios em caso de erro no campo `credential`.
pub fn parse_credential_saved(body: &str) -> Result<SavedCredential, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let Some(object) = value.as_object() else {
        return Err(unexpected_response());
    };
    if object.get("ok").and_then(Value::as_bool) == Some(false) {
        let message = object
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Não foi possível salvar a credencial.");
        return Err(ApiError::Server(200, message.to_string()));
    }
    let metadata = if let Some(item) = object.get("credential") {
        serde_json::from_value::<CredentialMetadata>(item.clone())
            .ok()
            .filter(|meta| !meta.id.trim().is_empty())
    } else if object
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|id| !id.trim().is_empty())
    {
        serde_json::from_value::<CredentialMetadata>(value.clone())
            .ok()
            .filter(|meta| !meta.id.trim().is_empty())
    } else {
        None
    };
    let qr_data_url = object
        .get("qrDataUrl")
        .or_else(|| object.get("qrCode"))
        .and_then(Value::as_str)
        .and_then(sanitize_qr_data_url);
    let otpauth_uri = object
        .get("otpauthUri")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| value.to_ascii_lowercase().starts_with("otpauth://"))
        .map(str::to_string);
    Ok(SavedCredential {
        metadata,
        qr_data_url,
        otpauth_uri,
    })
}

/// Percent-encoda um segmento de caminho (id do registro).
pub fn encode_path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Caminho de remoção de uma credencial.
pub fn credential_delete_path(id: &str) -> String {
    format!(
        "{JUDICIAL_CREDENTIALS_PATH}/{}",
        encode_path_segment(id.trim())
    )
}

/// Caminho de verificação de código TOTP de uma credencial.
pub fn credential_totp_verify_path(id: &str) -> String {
    format!(
        "{JUDICIAL_CREDENTIALS_PATH}/{}/totp/verify",
        encode_path_segment(id.trim())
    )
}

/// Corpo de `POST /api/judicial/credentials/{id}/totp/verify` (`Debug` redige o código).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct TotpVerifyRequest {
    pub code: String,
}

impl TotpVerifyRequest {
    pub fn new(code: &str) -> Result<Self, &'static str> {
        let trimmed = code.trim();
        let digits: String = trimmed.chars().filter(|ch| !ch.is_whitespace()).collect();
        if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("Informe o código do autenticador com 6 dígitos.");
        }
        Ok(Self { code: digits })
    }
}

impl std::fmt::Debug for TotpVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpVerifyRequest")
            .field("code", &"[redigido]")
            .finish()
    }
}

/// Resposta de verificação TOTP de uma credencial judicial.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TotpVerifyResponse {
    pub ok: bool,
    pub valid: bool,
    pub message: Option<String>,
    pub verified_at: Option<String>,
}

/// Interpreta a resposta de `POST /api/judicial/credentials/{id}/totp/verify`
/// de forma fail-closed: exige campo booleano explícito `valid` ou `matched`
/// (salvo recusa explícita `ok: false`).
pub fn parse_totp_verify_response(body: &str) -> Result<TotpVerifyResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let Some(object) = value.as_object() else {
        return Err(unexpected_response());
    };
    let ok = object.get("ok").and_then(Value::as_bool);
    let message = first_json_string(object, &["message", "detail", "error"]);
    let verified_at = first_json_string(object, &["verifiedAt", "checkedAt"]);
    if ok == Some(false) {
        return Ok(TotpVerifyResponse {
            ok: false,
            valid: false,
            message,
            verified_at,
        });
    }
    let Some(valid_flag) = object
        .get("valid")
        .or_else(|| object.get("matched"))
        .and_then(Value::as_bool)
    else {
        return Err(unexpected_response());
    };
    Ok(TotpVerifyResponse {
        ok: ok.unwrap_or(true),
        valid: valid_flag,
        message,
        verified_at,
    })
}

/// Campos não sensíveis do formulário de diagnóstico somente leitura.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnoseDraft {
    pub portal: String,
    pub credential_id: String,
    pub oab_number: String,
    pub oab_uf: String,
    pub cnj: String,
    pub dry_run: bool,
}

impl Default for DiagnoseDraft {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl DiagnoseDraft {
    pub fn with_defaults() -> Self {
        Self {
            portal: "tjrs".to_string(),
            credential_id: String::new(),
            oab_number: String::new(),
            oab_uf: String::new(),
            cnj: String::new(),
            dry_run: true,
        }
    }
}

/// Segredos transitórios do diagnóstico (memória apenas; `Debug` redige tudo).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DiagnoseSecrets {
    pub access_key: String,
    pub totp_code: String,
}

impl std::fmt::Debug for DiagnoseSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagnoseSecrets")
            .field(
                "access_key",
                &if self.access_key.trim().is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .field(
                "totp_code",
                &if self.totp_code.trim().is_empty() {
                    "[vazio]"
                } else {
                    "[redigido]"
                },
            )
            .finish()
    }
}

/// Corpo de `POST /api/judicial/collectors/diagnose`.
/// `Debug` redige `access_key` e `totp_code`.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnoseRequest {
    pub portal: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab_uf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnj: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
    pub dry_run: bool,
}

impl std::fmt::Debug for DiagnoseRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagnoseRequest")
            .field("portal", &self.portal)
            .field("credential_id", &self.credential_id)
            .field("oab_number", &self.oab_number)
            .field("oab_uf", &self.oab_uf)
            .field("cnj", &self.cnj)
            .field(
                "access_key",
                &self.access_key.as_ref().map(|_| "[redigido]"),
            )
            .field("totp_code", &self.totp_code.as_ref().map(|_| "[redigido]"))
            .field("dry_run", &self.dry_run)
            .finish()
    }
}

fn opt_trimmed(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Valida e monta o corpo de `POST /api/judicial/collectors/diagnose` sem ecoar segredos.
pub fn build_diagnose_request(
    draft: &DiagnoseDraft,
    secrets: &DiagnoseSecrets,
) -> Result<DiagnoseRequest, &'static str> {
    let portal = draft.portal.trim().to_ascii_lowercase();
    if !DIAGNOSE_PORTALS.contains(&portal.as_str()) {
        return Err("Selecione um portal válido para o diagnóstico.");
    }
    let oab_uf = opt_trimmed(&draft.oab_uf).map(|uf| uf.to_ascii_uppercase());
    if let Some(uf) = &oab_uf {
        if uf.chars().count() != 2 || !uf.chars().all(|ch| ch.is_ascii_alphabetic()) {
            return Err("Informe a UF da OAB com duas letras (ex.: RS).");
        }
    }
    let oab_number = opt_trimmed(&draft.oab_number);
    if oab_number.is_some() != oab_uf.is_some() {
        return Err("Informe o número e a UF da OAB.");
    }
    let totp_code = opt_trimmed(&secrets.totp_code);
    if let Some(code) = &totp_code {
        if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("O código do autenticador deve ter 6 dígitos.");
        }
    }
    Ok(DiagnoseRequest {
        portal,
        credential_id: opt_trimmed(&draft.credential_id),
        oab_number,
        oab_uf,
        cnj: opt_trimmed(&draft.cnj),
        access_key: opt_trimmed(&secrets.access_key),
        totp_code,
        dry_run: draft.dry_run,
    })
}

/// Nome curto do portal; vazio quando desconhecido.
pub fn portal_label(portal: &str) -> &'static str {
    match portal.trim().to_ascii_lowercase().as_str() {
        "tjrs" => "TJRS",
        "eproc" => "eproc",
        "pje" => "PJe",
        "domicilio" => "Domicílio Judicial",
        "djen" => "DJEN",
        "datajud" => "DataJud",
        _ => "",
    }
}

/// Item individual retornado em `diagnostics[]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiagnoseEntry {
    pub step: String,
    pub status: String,
    pub message: String,
}

impl DiagnoseEntry {
    pub fn is_failure(&self) -> bool {
        matches!(
            self.status.trim().to_ascii_lowercase().as_str(),
            "error" | "erro" | "fail" | "failed" | "falha" | "blocked"
        )
    }
}

/// Resposta sanitizada de `POST /api/judicial/collectors/diagnose`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollectorDiagnoseResponse {
    pub ok: bool,
    pub read_only: Option<bool>,
    pub status: String,
    pub summary: String,
    pub checked_at: Option<String>,
    pub items_found: Option<u64>,
    pub credential_summary: Option<String>,
    pub diagnostics: Vec<DiagnoseEntry>,
}

fn summarize_credential_value(value: Option<&Value>) -> Option<String> {
    let value = value?;
    match value {
        Value::String(text) => opt_trimmed(text),
        Value::Object(map) => {
            let mut parts: Vec<String> = Vec::new();
            if let Some(label) = first_json_string(map, &["label"]) {
                parts.push(label);
            }
            if let Some(portal) = first_json_string(map, &["portal"]) {
                let name = portal_label(&portal);
                if !name.is_empty() {
                    parts.push(name.to_string());
                }
            }
            if let Some(oab_masked) = first_json_string(map, &["oabMasked", "oab_masked"]) {
                parts.push(oab_masked);
            } else {
                let oab = first_json_string(map, &["oabNumber", "oab"]);
                let uf = first_json_string(map, &["oabUf"]);
                match (oab, uf) {
                    (Some(number), Some(uf)) => parts.push(format!("OAB/{uf} {number}")),
                    (Some(number), None) => parts.push(format!("OAB {number}")),
                    _ => {}
                }
            }
            let has_pfx = map
                .get("hasCertificate")
                .or_else(|| map.get("hasPfx"))
                .and_then(Value::as_bool);
            let has_totp = map.get("hasTotp").and_then(Value::as_bool);
            if has_pfx == Some(true) {
                parts.push("certificado A1".to_string());
            }
            if has_totp == Some(true) {
                parts.push("autenticador".to_string());
            }
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(", "))
            }
        }
        _ => None,
    }
}

fn parse_diagnose_entries(value: Option<&Value>) -> Vec<DiagnoseEntry> {
    let Some(Value::Array(items)) = value else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| match item {
            Value::String(text) => {
                let text = text.trim();
                (!text.is_empty()).then(|| DiagnoseEntry {
                    step: String::new(),
                    status: String::new(),
                    message: text.to_string(),
                })
            }
            Value::Object(map) => {
                let step =
                    first_json_string(map, &["step", "name", "check", "code"]).unwrap_or_default();
                let status = first_json_string(map, &["status", "level"]).unwrap_or_else(|| {
                    match map.get("ok").and_then(Value::as_bool) {
                        Some(true) => "ok".to_string(),
                        Some(false) => "falha".to_string(),
                        None => String::new(),
                    }
                });
                let message =
                    first_json_string(map, &["message", "detail", "summary"]).unwrap_or_default();
                if step.is_empty() && status.is_empty() && message.is_empty() {
                    None
                } else {
                    Some(DiagnoseEntry {
                        step,
                        status,
                        message,
                    })
                }
            }
            _ => None,
        })
        .collect()
}

/// Interpreta a resposta de `POST /api/judicial/collectors/diagnose` sem
/// aceitar HTML bruto nem derrubar a tela por campos ausentes/extras.
pub fn parse_collector_diagnose_response(
    body: &str,
) -> Result<CollectorDiagnoseResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let Some(object) = value.as_object() else {
        return Err(unexpected_response());
    };
    let ok = object.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let read_only = object.get("readOnly").and_then(Value::as_bool);
    let status = first_json_string(object, &["status"]).unwrap_or_else(|| {
        if ok {
            "ok".to_string()
        } else {
            "falha".to_string()
        }
    });
    let summary = first_json_string(object, &["summary", "message", "detail"]).unwrap_or_default();
    let checked_at = first_json_string(object, &["checkedAt", "timestamp"]);
    let items_found = object.get("itemsFound").and_then(Value::as_u64);
    let credential_summary = summarize_credential_value(object.get("credentialSummary"));
    let diagnostics = parse_diagnose_entries(object.get("diagnostics"));
    Ok(CollectorDiagnoseResponse {
        ok,
        read_only,
        status,
        summary,
        checked_at,
        items_found,
        credential_summary,
        diagnostics,
    })
}

/// Interpreta a lista de credenciais (array direto ou `{credentials: [...]}`).
/// Itens malformados são omitidos; nenhum segredo é esperado na resposta.
pub fn parse_credentials(body: &str) -> Result<Vec<CredentialMetadata>, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    if let Some(object) = value.as_object() {
        if object.get("ok").and_then(Value::as_bool) == Some(false) {
            let message = object
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Não foi possível alterar as credenciais.");
            return Err(ApiError::Server(200, message.to_string()));
        }
    }
    let items = match &value {
        Value::Array(items) => items.clone(),
        Value::Object(object) => match object.get("credentials") {
            Some(Value::Array(items)) => items.clone(),
            Some(_) => return Err(unexpected_response()),
            None => Vec::new(),
        },
        _ => return Err(unexpected_response()),
    };
    Ok(items
        .into_iter()
        .filter_map(|item| serde_json::from_value(item).ok())
        .collect())
}

/// Nome de arquivo de PFX aceito (extensão .pfx/.p12), sem caminho.
pub fn normalize_pfx_file_name(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    let lower = base.to_ascii_lowercase();
    if !(lower.ends_with(".pfx") || lower.ends_with(".p12")) {
        return None;
    }
    Some(base.to_string())
}

fn is_strict_base64_text(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

/// Valida uma data URL de imagem de QR recebida da API (nunca HTML/SVG bruto).
/// Exige igualdade exata do prefixo `data:image/png|jpeg|gif|webp;base64` e
/// payload em base64 padrão estrito (sem base64url nem parâmetros extras).
pub fn sanitize_qr_data_url(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let (prefix, payload) = trimmed.split_once(',')?;
    let prefix_lower = prefix.to_ascii_lowercase();
    if !matches!(
        prefix_lower.as_str(),
        "data:image/png;base64"
            | "data:image/jpeg;base64"
            | "data:image/gif;base64"
            | "data:image/webp;base64"
    ) {
        return None;
    }
    if !is_strict_base64_text(payload) {
        return None;
    }
    Some(trimmed.to_string())
}

// ---------------------------------------------------------------------------
// Conta, MFA, Step-Up, Troca de Senha, Admin, Backups, CNIS e QR TOTP
// ---------------------------------------------------------------------------

/// Rótulo em português para um escopo de step-up.
pub fn step_up_scope_label(scope: &str) -> &'static str {
    match scope.trim() {
        "vault:write" => "Credenciais judiciais",
        "account:mfa" => "Verificação em duas etapas",
        "account:password" => "Alteração de senha da conta",
        "office:ownership" => "Transferência de titularidade",
        "backup:restore" => "Restauração de backup",
        "admin:users" => "Gestão de usuários, papéis e convites",
        "backup:create" => "Criação de backup",
        "updates:manage" => "Atualização do aplicativo",
        _ => "Ação sensível",
    }
}

/// Rótulo em português para um papel administrativo/de escritório.
pub fn role_display_label(role: &str) -> String {
    let label = match role.trim().to_ascii_lowercase().as_str() {
        "master_admin" => "Administrador principal",
        "admin" => "Administrador",
        "office_principal" => "Titular do escritório",
        "office_manager" => "Gestor do escritório",
        "partner" => "Sócio(a)",
        "associate" => "Advogado(a)",
        "contractor" => "Contratado(a)",
        "paralegal" => "Paralegal",
        "intern" => "Estagiário(a)",
        "finance" => "Financeiro",
        "operations" => "Operações",
        "secretary" => "Secretaria",
        "collaborator" => "Colaborador(a)",
        _ => "",
    };
    if label.is_empty() {
        let trimmed = role.trim();
        if trimmed.is_empty() {
            "não informado".to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        label.to_string()
    }
}

/// Rótulo em português para o status de usuário administrativo.
pub fn user_status_label(status: &str) -> String {
    match status.trim().to_ascii_lowercase().as_str() {
        "active" | "ativo" => "Ativo".to_string(),
        "suspended" | "suspenso" => "Suspenso".to_string(),
        "inactive" | "inativo" => "Inativo".to_string(),
        "disabled" | "desativado" => "Desativado".to_string(),
        "pending_approval" | "pendente" => "Pendente de aprovação".to_string(),
        "" => "Desconhecido".to_string(),
        other => other.to_string(),
    }
}

/// Rótulo em português para o status de convite.
pub fn invite_status_label(status: &str) -> String {
    match status.trim().to_ascii_lowercase().as_str() {
        "pending" | "pendente" => "Pendente".to_string(),
        "accepted" | "aceito" => "Aceito".to_string(),
        "revoked" | "revogado" => "Revogado".to_string(),
        "expired" | "expirado" => "Expirado".to_string(),
        "" => "Pendente".to_string(),
        other => other.to_string(),
    }
}

/// Converte campo de data/hora JSON (ISO string ou ms Unix) em texto seguro.
fn format_json_datetime(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number
            .as_u64()
            .or_else(|| number.as_f64().filter(|n| *n >= 0.0).map(|n| n as u64))
            .map(format_timestamp_ms_utc)
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn redacted_opt(value: &Option<String>) -> &'static str {
    match value {
        Some(text) if !text.is_empty() => "[redigido]",
        Some(_) => "[vazio]",
        None => "None",
    }
}

fn redacted_str(value: &str) -> &'static str {
    if value.is_empty() {
        "[vazio]"
    } else {
        "[redigido]"
    }
}

fn parse_json_object(value: &Value) -> Result<&serde_json::Map<String, Value>, ApiError> {
    value.as_object().ok_or_else(unexpected_response)
}

fn ensure_ok_flag(object: &serde_json::Map<String, Value>, fallback: &str) -> Result<(), ApiError> {
    if object.get("ok").and_then(Value::as_bool) == Some(false) {
        let message = first_json_string(object, &["message", "error", "detail"])
            .unwrap_or_else(|| fallback.to_string());
        return Err(ApiError::Server(200, message));
    }
    Ok(())
}

// ----- MFA da conta -----

/// Desafio devolvido por `POST /api/auth/mfa/enroll` (ou início de rotação).
/// `Debug` redige `enroll_token`, `manual_secret`, `otpauth_url` e `qr_data_url`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MfaEnrollChallenge {
    pub enroll_token: String,
    pub manual_secret: String,
    pub otpauth_url: String,
    pub expires_at_ms: Option<u64>,
    pub qr_data_url: Option<String>,
    pub is_rotation: bool,
}

impl MfaEnrollChallenge {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms
            .is_some_and(|expires_at_ms| now_ms >= expires_at_ms)
    }

    pub fn expires_label(&self) -> Option<String> {
        self.expires_at_ms
            .map(|ms| format!("Válido até {}.", format_datetime_local(ms)))
    }
}

impl MfaEnrollChallenge {
    /// Zera em memória todos os segredos do desafio.
    pub(crate) fn scrub(&mut self) {
        scrub_string(&mut self.enroll_token);
        scrub_string(&mut self.manual_secret);
        scrub_string(&mut self.otpauth_url);
        if let Some(mut qr) = self.qr_data_url.take() {
            scrub_string(&mut qr);
        }
        self.expires_at_ms = None;
    }
}

impl Drop for MfaEnrollChallenge {
    fn drop(&mut self) {
        self.scrub();
    }
}

impl std::fmt::Debug for MfaEnrollChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaEnrollChallenge")
            .field("enroll_token", &redacted_str(&self.enroll_token))
            .field("manual_secret", &redacted_str(&self.manual_secret))
            .field("otpauth_url", &redacted_str(&self.otpauth_url))
            .field("expires_at_ms", &self.expires_at_ms)
            .field("qr_data_url", &redacted_opt(&self.qr_data_url))
            .field("is_rotation", &self.is_rotation)
            .finish()
    }
}

/// Interpreta `POST /api/auth/mfa/enroll` sem aceitar `qrDataUrl` não raster.
pub fn parse_mfa_enroll_response(body: &str) -> Result<MfaEnrollChallenge, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(
        object,
        "Não foi possível iniciar a verificação em duas etapas.",
    )?;
    let enroll_token = first_json_string(object, &["enrollToken", "enroll_token"])
        .ok_or_else(unexpected_response)?;
    let manual_secret =
        first_json_string(object, &["manualSecret", "manual_secret"]).unwrap_or_default();
    let otpauth_url = first_json_string(object, &["otpauthUrl", "otpauth_url"])
        .filter(|uri| uri.to_ascii_lowercase().starts_with("otpauth://"))
        .unwrap_or_default();
    let expires_at_ms = timestamp_ms(object.get("expiresAt").or_else(|| object.get("expires_at")));
    let qr_data_url = ["qrDataUrl", "qr_data_url", "qrCode"]
        .iter()
        .find_map(|key| object.get(*key).and_then(Value::as_str))
        .and_then(sanitize_qr_data_url);
    Ok(MfaEnrollChallenge {
        enroll_token,
        manual_secret,
        otpauth_url,
        expires_at_ms,
        qr_data_url,
        is_rotation: false,
    })
}

/// Corpo de `POST /api/auth/mfa/verify` (`Debug` redige token e código).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaVerifyRequest {
    pub enroll_token: String,
    pub code: String,
}

impl MfaVerifyRequest {
    pub fn new(enroll_token: &str, code: &str) -> Result<Self, &'static str> {
        let token = enroll_token.trim();
        if token.is_empty() {
            return Err("A ativação expirou. Comece novamente.");
        }
        let digits: String = code.chars().filter(|ch| !ch.is_whitespace()).collect();
        if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("Informe o código do autenticador com 6 dígitos.");
        }
        Ok(Self {
            enroll_token: token.to_string(),
            code: digits,
        })
    }
}

impl std::fmt::Debug for MfaVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaVerifyRequest")
            .field("enroll_token", &redacted_str(&self.enroll_token))
            .field("code", &redacted_str(&self.code))
            .finish()
    }
}

/// Resposta de `POST /api/auth/mfa/verify` (`Debug` redige `recovery_codes`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MfaVerifyResponse {
    pub ok: bool,
    pub mfa_enabled: bool,
    pub recovery_codes: Vec<String>,
}

impl std::fmt::Debug for MfaVerifyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaVerifyResponse")
            .field("ok", &self.ok)
            .field("mfa_enabled", &self.mfa_enabled)
            .field(
                "recovery_codes",
                &format!("[{} código(s) redigido(s)]", self.recovery_codes.len()),
            )
            .finish()
    }
}

fn parse_string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

pub fn parse_mfa_verify_response(body: &str) -> Result<MfaVerifyResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(
        object,
        "Não foi possível ativar a verificação em duas etapas.",
    )?;
    let mfa_enabled = object
        .get("mfaEnabled")
        .or_else(|| object.get("mfa_enabled"))
        .and_then(Value::as_bool)
        .ok_or_else(unexpected_response)?;
    Ok(MfaVerifyResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        mfa_enabled,
        recovery_codes: parse_string_list(
            object
                .get("recoveryCodes")
                .or_else(|| object.get("recovery_codes")),
        ),
    })
}

/// Corpo de `POST /api/auth/mfa/disable` (`Debug` redige senha, código e recuperação).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaDisableRequest {
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
}

impl MfaDisableRequest {
    pub fn new(password: &str, code: &str, recovery_code: &str) -> Result<Self, &'static str> {
        if password.is_empty() {
            return Err("Informe sua senha.");
        }
        let code = opt_trimmed(code);
        let recovery_code = opt_trimmed(recovery_code);
        if code.is_none() && recovery_code.is_none() {
            return Err("Informe o código do autenticador ou um código de recuperação.");
        }
        Ok(Self {
            password: password.to_string(),
            code,
            recovery_code,
        })
    }
}

impl std::fmt::Debug for MfaDisableRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaDisableRequest")
            .field("password", &redacted_str(&self.password))
            .field("code", &redacted_opt(&self.code))
            .field("recovery_code", &redacted_opt(&self.recovery_code))
            .finish()
    }
}

/// Resposta de `POST /api/auth/mfa/disable`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MfaDisableResponse {
    pub ok: bool,
    pub mfa_enabled: bool,
    /// CSRF da sessão nova emitida pelo servidor (a anterior foi revogada).
    pub csrf_token: Option<String>,
}

impl std::fmt::Debug for MfaDisableResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaDisableResponse")
            .field("ok", &self.ok)
            .field("mfa_enabled", &self.mfa_enabled)
            .field("csrf_token", &redacted_opt(&self.csrf_token))
            .finish()
    }
}

pub fn parse_mfa_disable_response(body: &str) -> Result<MfaDisableResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(
        object,
        "Não foi possível desativar a verificação em duas etapas.",
    )?;
    let mfa_enabled = object
        .get("mfaEnabled")
        .or_else(|| object.get("mfa_enabled"))
        .and_then(Value::as_bool)
        .ok_or_else(unexpected_response)?;
    Ok(MfaDisableResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        mfa_enabled,
        csrf_token: first_json_string(object, &["csrfToken", "csrf_token"]),
    })
}

/// Classifica se um HTTP `401` representa sessão expirada/ausente (deve encerrar
/// a sessão local) versus falha pontual de credencial/segundo fator digitado.
///
/// Em endpoints que recebem senha/TOTP/código de recuperação (`accepts_credentials = true`),
/// apenas códigos explícitos de sessão (`NOT_AUTHENTICATED`, `UNAUTHENTICATED`,
/// `SESSION_EXPIRED`, `INVALID_SESSION`) derrubam a sessão local.
pub fn is_session_expired_401(status: u16, body: &str, accepts_credentials: bool) -> bool {
    if status != 401 {
        return false;
    }
    match error_code(body).as_deref() {
        Some("NOT_AUTHENTICATED" | "UNAUTHENTICATED" | "SESSION_EXPIRED" | "INVALID_SESSION") => {
            true
        }
        Some(_) => false,
        None => !accepts_credentials,
    }
}

/// Corpo de `POST /api/auth/mfa/rotate` alinhado ao Item 76 (`Debug` redige segredos).
///
/// O servidor aceita exclusivamente `action: "recovery_codes"` ou `action: "totp"`
/// e exige `X-Step-Up-Token` em toda chamada a `/api/auth/mfa/rotate`.
/// Para iniciar a rotação TOTP, é obrigatório informar `code` ou `recoveryCode` atual.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaRotateRequest {
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enroll_token: Option<String>,
}

impl MfaRotateRequest {
    /// Inicia a rotação do segredo TOTP (`action: "totp"`), exigindo o segundo fator atual.
    pub fn start_totp_rotate(code: &str, recovery_code: &str) -> Result<Self, &'static str> {
        let digits: String = code.chars().filter(|ch| !ch.is_whitespace()).collect();
        let code_opt = if digits.is_empty() {
            None
        } else if digits.len() == 6 && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            Some(digits)
        } else {
            return Err("Informe o código do autenticador atual com 6 dígitos.");
        };
        let recovery_opt = opt_trimmed(recovery_code);
        if code_opt.is_none() && recovery_opt.is_none() {
            return Err("Informe o código do autenticador ou um código de recuperação.");
        }
        Ok(Self {
            action: "totp".to_string(),
            code: code_opt,
            recovery_code: recovery_opt,
            enroll_token: None,
        })
    }

    /// Inicia a rotação só com o `X-Step-Up-Token` `account:mfa`: a confirmação
    /// de identidade já provou o segundo fator e o código não é pedido de novo.
    pub fn start_after_step_up() -> Self {
        Self {
            action: "totp".to_string(),
            code: None,
            recovery_code: None,
            enroll_token: None,
        }
    }

    /// Confirma a rotação TOTP em `/api/auth/mfa/rotate` (alternativa a `/api/auth/mfa/verify`;
    /// exige um novo `X-Step-Up-Token` quando enviada para `/rotate`).
    pub fn confirm_rotate(enroll_token: &str, code: &str) -> Result<Self, &'static str> {
        let token = enroll_token.trim();
        if token.is_empty() {
            return Err("A troca expirou. Comece novamente.");
        }
        let digits: String = code.chars().filter(|ch| !ch.is_whitespace()).collect();
        if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("Informe o código do autenticador com 6 dígitos.");
        }
        Ok(Self {
            action: "totp".to_string(),
            code: Some(digits),
            recovery_code: None,
            enroll_token: Some(token.to_string()),
        })
    }

    /// Regenera códigos de recuperação (`action: "recovery_codes"`).
    pub fn regenerate_recovery_codes() -> Self {
        Self {
            action: "recovery_codes".to_string(),
            code: None,
            recovery_code: None,
            enroll_token: None,
        }
    }
}

impl std::fmt::Debug for MfaRotateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaRotateRequest")
            .field("action", &self.action)
            .field("code", &redacted_opt(&self.code))
            .field("recovery_code", &redacted_opt(&self.recovery_code))
            .field("enroll_token", &redacted_opt(&self.enroll_token))
            .finish()
    }
}

/// Resposta de `POST /api/auth/mfa/rotate` (`Debug` redige segredos).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MfaRotateResponse {
    pub ok: bool,
    pub recovery_codes: Vec<String>,
    pub enroll_token: Option<String>,
    pub manual_secret: Option<String>,
    pub otpauth_url: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub qr_data_url: Option<String>,
}

impl MfaRotateResponse {
    pub fn into_challenge(self) -> Option<MfaEnrollChallenge> {
        let enroll_token = self.enroll_token?;
        Some(MfaEnrollChallenge {
            enroll_token,
            manual_secret: self.manual_secret.unwrap_or_default(),
            otpauth_url: self.otpauth_url.unwrap_or_default(),
            expires_at_ms: self.expires_at_ms,
            qr_data_url: self.qr_data_url,
            is_rotation: true,
        })
    }
}

impl std::fmt::Debug for MfaRotateResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaRotateResponse")
            .field("ok", &self.ok)
            .field(
                "recovery_codes",
                &format!("[{} código(s) redigido(s)]", self.recovery_codes.len()),
            )
            .field("enroll_token", &redacted_opt(&self.enroll_token))
            .field("manual_secret", &redacted_opt(&self.manual_secret))
            .field("otpauth_url", &redacted_opt(&self.otpauth_url))
            .field("expires_at_ms", &self.expires_at_ms)
            .field("qr_data_url", &redacted_opt(&self.qr_data_url))
            .finish()
    }
}

pub fn parse_mfa_rotate_response(body: &str) -> Result<MfaRotateResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível concluir a troca.")?;
    let otpauth_url = first_json_string(object, &["otpauthUrl", "otpauth_url"])
        .filter(|uri| uri.to_ascii_lowercase().starts_with("otpauth://"));
    let qr_data_url = ["qrDataUrl", "qr_data_url", "qrCode"]
        .iter()
        .find_map(|key| object.get(*key).and_then(Value::as_str))
        .and_then(sanitize_qr_data_url);
    Ok(MfaRotateResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        recovery_codes: parse_string_list(
            object
                .get("recoveryCodes")
                .or_else(|| object.get("recovery_codes")),
        ),
        enroll_token: first_json_string(object, &["enrollToken", "enroll_token"]),
        manual_secret: first_json_string(object, &["manualSecret", "manual_secret"]),
        otpauth_url,
        expires_at_ms: timestamp_ms(object.get("expiresAt").or_else(|| object.get("expires_at"))),
        qr_data_url,
    })
}

// ----- Step-up (reautenticação por escopo) -----

/// Corpo de `POST /api/auth/step-up` (`Debug` redige senha, código e recuperação).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StepUpRequest {
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
}

impl StepUpRequest {
    pub fn new(
        scope: &str,
        password: &str,
        code: &str,
        recovery_code: &str,
    ) -> Result<Self, &'static str> {
        let scope = scope.trim();
        if !STEP_UP_SCOPES.contains(&scope) {
            return Err("Esta ação não está disponível.");
        }
        let password = (!password.is_empty()).then(|| password.to_string());
        let code = opt_trimmed(code);
        let recovery_code = opt_trimmed(recovery_code);
        if password.is_none() && code.is_none() && recovery_code.is_none() {
            return Err("Informe a senha, o código do autenticador ou um código de recuperação.");
        }
        Ok(Self {
            scope: scope.to_string(),
            password,
            code,
            recovery_code,
        })
    }
}

impl std::fmt::Debug for StepUpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepUpRequest")
            .field("scope", &self.scope)
            .field("password", &redacted_opt(&self.password))
            .field("code", &redacted_opt(&self.code))
            .field("recovery_code", &redacted_opt(&self.recovery_code))
            .finish()
    }
}

/// Resposta de `POST /api/auth/step-up` (`Debug` redige `step_up_token`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct StepUpResponse {
    pub step_up_token: String,
    pub scope: String,
    pub expires_at_ms: Option<u64>,
}

impl StepUpResponse {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms
            .is_some_and(|expires_at_ms| now_ms >= expires_at_ms)
    }

    pub fn expires_label(&self) -> Option<String> {
        self.expires_at_ms
            .map(|ms| format!("{} (UTC)", format_timestamp_ms_utc(ms)))
    }
}

impl std::fmt::Debug for StepUpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepUpResponse")
            .field("step_up_token", &redacted_str(&self.step_up_token))
            .field("scope", &self.scope)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

pub fn parse_step_up_response(body: &str) -> Result<StepUpResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível confirmar sua identidade.")?;
    let step_up_token = first_json_string(object, &["stepUpToken", "step_up_token"])
        .ok_or_else(unexpected_response)?;
    let scope = first_json_string(object, &["scope"]).unwrap_or_default();
    let expires_at_ms = timestamp_ms(object.get("expiresAt").or_else(|| object.get("expires_at")));
    Ok(StepUpResponse {
        step_up_token,
        scope,
        expires_at_ms,
    })
}

// ----- Troca de senha autenticada -----

/// Corpo de `POST /api/auth/password/change` (`Debug` redige ambas as senhas).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChangeRequest {
    pub current_password: String,
    pub new_password: String,
}

impl PasswordChangeRequest {
    pub fn new(current_password: &str, new_password: &str) -> Result<Self, &'static str> {
        if current_password.is_empty() {
            return Err("Informe sua senha atual.");
        }
        if new_password.is_empty() {
            return Err("Informe a nova senha.");
        }
        if new_password == current_password {
            return Err("A nova senha deve ser diferente da senha atual.");
        }
        Ok(Self {
            current_password: current_password.to_string(),
            new_password: new_password.to_string(),
        })
    }
}

impl std::fmt::Debug for PasswordChangeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordChangeRequest")
            .field("current_password", &redacted_str(&self.current_password))
            .field("new_password", &redacted_str(&self.new_password))
            .finish()
    }
}

/// Resposta de `POST /api/auth/password/change`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PasswordChangeResponse {
    pub ok: bool,
    pub sessions_revoked: u64,
    /// CSRF da sessão nova emitida pelo servidor (a anterior foi revogada).
    pub csrf_token: Option<String>,
}

impl std::fmt::Debug for PasswordChangeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordChangeResponse")
            .field("ok", &self.ok)
            .field("sessions_revoked", &self.sessions_revoked)
            .field("csrf_token", &redacted_opt(&self.csrf_token))
            .finish()
    }
}

pub fn parse_password_change_response(body: &str) -> Result<PasswordChangeResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível alterar a senha.")?;
    let sessions_revoked = object
        .get("sessionsRevoked")
        .or_else(|| object.get("sessions_revoked"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Ok(PasswordChangeResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        sessions_revoked,
        csrf_token: first_json_string(object, &["csrfToken", "csrf_token"]),
    })
}

// ----- Administração de usuários, convites e titularidade -----

/// Usuário público retornado em `/api/admin/users`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminUserItem {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub role: String,
    pub office_role_id: String,
    pub status: String,
    pub mfa_enabled: bool,
    pub is_principal: bool,
    pub created_at: String,
}

impl AdminUserItem {
    pub fn label(&self) -> String {
        first_non_empty([
            self.display_name.as_str(),
            self.username.as_str(),
            self.email.as_str(),
            self.id.as_str(),
        ])
    }

    /// Papel efetivo do escritório (`officeRoleId` quando preenchido, senão `role`).
    pub fn effective_role(&self) -> &str {
        let office = self.office_role_id.trim();
        if !office.is_empty() {
            office
        } else {
            self.role.trim()
        }
    }

    pub fn is_principal_or_master(&self) -> bool {
        self.is_principal
            || self
                .office_role_id
                .trim()
                .eq_ignore_ascii_case("office_principal")
            || matches!(
                self.role.trim().to_ascii_lowercase().as_str(),
                "office_principal" | "master_admin"
            )
    }
}

fn parse_admin_user_value(value: &Value) -> Option<AdminUserItem> {
    let obj = value.as_object()?;
    let id = first_json_string(obj, &["id"]).unwrap_or_default();
    if id.is_empty() {
        return None;
    }
    let mfa_enabled = obj
        .get("mfaEnabled")
        .or_else(|| obj.get("mfa_enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_principal = obj
        .get("isPrincipal")
        .or_else(|| obj.get("is_principal"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Some(AdminUserItem {
        id,
        username: first_json_string(obj, &["username"]).unwrap_or_default(),
        display_name: first_json_string(obj, &["displayName", "display_name"]).unwrap_or_default(),
        email: first_json_string(obj, &["email"]).unwrap_or_default(),
        role: first_json_string(obj, &["role"]).unwrap_or_default(),
        office_role_id: first_json_string(obj, &["officeRoleId", "office_role_id"])
            .unwrap_or_default(),
        status: first_json_string(obj, &["status"]).unwrap_or_default(),
        mfa_enabled,
        is_principal,
        created_at: format_json_datetime(obj.get("createdAt").or_else(|| obj.get("created_at"))),
    })
}

pub fn parse_admin_users(body: &str) -> Result<Vec<AdminUserItem>, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível carregar os usuários.")?;
    let Some(items) = object.get("users").and_then(Value::as_array) else {
        return Err(unexpected_response());
    };
    Ok(items.iter().filter_map(parse_admin_user_value).collect())
}

/// Convite público retornado em `/api/admin/invites` (sem token).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminInviteItem {
    pub id: String,
    pub email: String,
    pub role: String,
    pub office_role_id: String,
    pub status: String,
    pub expires_at: String,
    pub created_at: String,
}

impl AdminInviteItem {
    /// Papel efetivo do escritório (`officeRoleId` quando preenchido, senão `role`).
    pub fn effective_role(&self) -> &str {
        let office = self.office_role_id.trim();
        if !office.is_empty() {
            office
        } else {
            self.role.trim()
        }
    }
}

fn parse_admin_invite_value(value: &Value) -> Option<AdminInviteItem> {
    let obj = value.as_object()?;
    let id = first_json_string(obj, &["id"]).unwrap_or_default();
    if id.is_empty() {
        return None;
    }
    Some(AdminInviteItem {
        id,
        email: first_json_string(obj, &["email"]).unwrap_or_default(),
        role: first_json_string(obj, &["role"]).unwrap_or_default(),
        office_role_id: first_json_string(obj, &["officeRoleId", "office_role_id"])
            .unwrap_or_default(),
        status: first_json_string(obj, &["status"]).unwrap_or_default(),
        expires_at: format_json_datetime(obj.get("expiresAt").or_else(|| obj.get("expires_at"))),
        created_at: format_json_datetime(obj.get("createdAt").or_else(|| obj.get("created_at"))),
    })
}

pub fn parse_admin_invites(body: &str) -> Result<Vec<AdminInviteItem>, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível carregar os convites.")?;
    let Some(items) = object.get("invites").and_then(Value::as_array) else {
        return Err(unexpected_response());
    };
    Ok(items.iter().filter_map(parse_admin_invite_value).collect())
}

/// Corpo de `POST /api/admin/invites`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateInviteRequest {
    pub email: String,
    pub role: String,
}

impl CreateInviteRequest {
    pub fn new(email: &str, role: &str) -> Result<Self, &'static str> {
        let email = email.trim();
        if email.is_empty() || !email.contains('@') || email.chars().any(char::is_control) {
            return Err("Informe um e-mail válido para o convite.");
        }
        let role = role.trim();
        if role.is_empty() || role.chars().any(char::is_control) {
            return Err("Selecione um papel válido para o convite.");
        }
        Ok(Self {
            email: email.to_string(),
            role: role.to_string(),
        })
    }
}

/// Resposta `201` de `POST /api/admin/invites` (`Debug` redige `invite_token`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CreateInviteResponse {
    pub invite: AdminInviteItem,
    pub invite_token: String,
}

impl std::fmt::Debug for CreateInviteResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateInviteResponse")
            .field("invite", &self.invite)
            .field("invite_token", &redacted_str(&self.invite_token))
            .finish()
    }
}

pub fn parse_create_invite_response(body: &str) -> Result<CreateInviteResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível criar o convite.")?;
    let invite = object
        .get("invite")
        .and_then(parse_admin_invite_value)
        .ok_or_else(unexpected_response)?;
    let invite_token =
        first_json_string(object, &["inviteToken", "invite_token"]).unwrap_or_default();
    Ok(CreateInviteResponse {
        invite,
        invite_token,
    })
}

/// Resposta de `DELETE /api/admin/invites/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminInviteRevokeResponse {
    pub ok: bool,
    pub revoked: bool,
}

pub fn parse_admin_invite_revoke_response(
    body: &str,
) -> Result<AdminInviteRevokeResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível revogar o convite.")?;
    Ok(AdminInviteRevokeResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        revoked: object
            .get("revoked")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    })
}

pub fn admin_invite_delete_path(id: &str) -> String {
    format!("{ADMIN_INVITES_PATH}/{}", encode_path_segment(id.trim()))
}

pub fn admin_user_status_path(id: &str) -> String {
    format!(
        "{ADMIN_USERS_PATH}/{}/status",
        encode_path_segment(id.trim())
    )
}

pub fn admin_user_role_path(id: &str) -> String {
    format!("{ADMIN_USERS_PATH}/{}/role", encode_path_segment(id.trim()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminUserStatusRequest {
    pub status: String,
}

impl AdminUserStatusRequest {
    pub fn new(status: &str) -> Result<Self, &'static str> {
        let status = status.trim().to_ascii_lowercase();
        if !ADMIN_USER_STATUSES.contains(&status.as_str()) {
            return Err("Selecione uma situação válida.");
        }
        Ok(Self { status })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminUserRoleRequest {
    pub role: String,
}

impl AdminUserRoleRequest {
    pub fn new(role: &str) -> Result<Self, &'static str> {
        let role = role.trim();
        if role.is_empty() || role.chars().any(char::is_control) {
            return Err("Selecione um papel válido.");
        }
        Ok(Self {
            role: role.to_string(),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminUserMutationResponse {
    pub ok: bool,
    pub user: Option<AdminUserItem>,
}

pub fn parse_admin_user_mutation_response(
    body: &str,
) -> Result<AdminUserMutationResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível alterar o usuário.")?;
    let user = object.get("user").and_then(parse_admin_user_value);
    Ok(AdminUserMutationResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        user,
    })
}

/// Corpo de `POST /api/admin/ownership/transfer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipTransferRequest {
    pub target_user_id: String,
}

impl OwnershipTransferRequest {
    pub fn new(target_user_id: &str) -> Result<Self, &'static str> {
        let id = target_user_id.trim();
        if id.is_empty() || id.chars().any(char::is_control) {
            return Err("Selecione o usuário que receberá a titularidade.");
        }
        Ok(Self {
            target_user_id: id.to_string(),
        })
    }
}

/// Resposta de `POST /api/admin/ownership/transfer`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnershipTransferResponse {
    pub ok: bool,
    pub previous_owner_id: String,
    pub new_owner_id: String,
}

pub fn parse_ownership_transfer_response(
    body: &str,
) -> Result<OwnershipTransferResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível transferir a titularidade.")?;
    Ok(OwnershipTransferResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        previous_owner_id: first_json_string(object, &["previousOwnerId", "previous_owner_id"])
            .unwrap_or_default(),
        new_owner_id: first_json_string(object, &["newOwnerId", "new_owner_id"])
            .unwrap_or_default(),
    })
}

// ----- Backups e restauração -----

/// Metadado de backup retornado por `GET /api/system/backups`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupEntry {
    pub name: String,
    pub size_bytes: u64,
    pub created_at: String,
}

impl BackupEntry {
    pub fn size_label(&self) -> String {
        if self.size_bytes >= 1024 * 1024 {
            let whole = self.size_bytes / (1024 * 1024);
            let frac = ((self.size_bytes % (1024 * 1024)) * 10) / (1024 * 1024);
            format!("{whole},{frac} MiB")
        } else if self.size_bytes >= 1024 {
            let whole = self.size_bytes / 1024;
            format!("{whole} KiB")
        } else {
            format!("{} B", self.size_bytes)
        }
    }
}

fn parse_backup_entry(value: &Value) -> Option<BackupEntry> {
    let obj = value.as_object()?;
    let name = first_json_string(obj, &["name"])?;
    let size_bytes = obj
        .get("sizeBytes")
        .or_else(|| obj.get("size_bytes"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Some(BackupEntry {
        name,
        size_bytes,
        created_at: format_json_datetime(obj.get("createdAt").or_else(|| obj.get("created_at"))),
    })
}

pub fn parse_backups_list(body: &str) -> Result<Vec<BackupEntry>, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível carregar os backups.")?;
    let Some(items) = object.get("backups").and_then(Value::as_array) else {
        return Err(unexpected_response());
    };
    Ok(items.iter().filter_map(parse_backup_entry).collect())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupCreateResponse {
    pub ok: bool,
    pub backup: Option<BackupEntry>,
}

pub fn parse_backup_create_response(body: &str) -> Result<BackupCreateResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível criar o backup.")?;
    Ok(BackupCreateResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        backup: object.get("backup").and_then(parse_backup_entry),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupRestoreRequest {
    pub name: String,
}

impl BackupRestoreRequest {
    pub fn new(name: &str) -> Result<Self, &'static str> {
        let name = name.trim();
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err("Nome de backup inválido.");
        }
        Ok(Self {
            name: name.to_string(),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupRestoreResponse {
    pub ok: bool,
    pub restored_from: String,
    pub revision: String,
}

pub fn parse_backup_restore_response(body: &str) -> Result<BackupRestoreResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível restaurar o backup.")?;
    Ok(BackupRestoreResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        restored_from: first_json_string(object, &["restoredFrom", "restored_from"])
            .unwrap_or_default(),
        revision: first_json_string(object, &["revision"]).unwrap_or_default(),
    })
}

// ----- Importação CNIS e execução de cálculos no servidor -----

/// Classifica o arquivo CNIS pelo nome e devolve `(nome_base, formato)`.
pub fn classify_cnis_file_name(value: &str) -> Option<(String, &'static str)> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    let lower = base.to_ascii_lowercase();
    let format = if lower.ends_with(".xlsx") {
        "xlsx"
    } else if lower.ends_with(".pdf") {
        "pdf"
    } else if lower.ends_with(".csv") {
        "csv"
    } else if lower.ends_with(".txt") {
        "text"
    } else {
        return None;
    };
    Some((base.to_string(), format))
}

/// Corpo de `POST /api/calculations/cnis/import` (`Debug` redige `content_base64` e `text`).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CnisImportRequest {
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl CnisImportRequest {
    pub fn from_file(format: &str, content_base64: &str) -> Result<Self, &'static str> {
        let format = format.trim().to_ascii_lowercase();
        if !matches!(format.as_str(), "xlsx" | "pdf" | "csv" | "text") {
            return Err("Formato CNIS inválido (use .xlsx, .pdf, .csv ou .txt).");
        }
        let encoded = normalize_base64(content_base64);
        if encoded.is_empty() || !is_base64_text(&encoded) {
            return Err("Não foi possível ler o arquivo CNIS.");
        }
        let max_base64_len = MAX_CNIS_UPLOAD_BYTES.div_ceil(3) * 4;
        if encoded.len() > max_base64_len {
            return Err("O arquivo CNIS excede o limite de 10 MiB.");
        }
        Ok(Self {
            format,
            content_base64: Some(encoded),
            text: None,
        })
    }

    pub fn from_text(text: &str) -> Result<Self, &'static str> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err("Anexe um arquivo CNIS (.xlsx, .pdf, .csv) ou cole o texto do extrato.");
        }
        if trimmed.len() > MAX_CNIS_UPLOAD_BYTES {
            return Err("O texto CNIS excede o limite de 10 MiB.");
        }
        Ok(Self {
            format: "text".to_string(),
            content_base64: None,
            text: Some(trimmed.to_string()),
        })
    }
}

impl std::fmt::Debug for CnisImportRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CnisImportRequest")
            .field("format", &self.format)
            .field("content_base64", &redacted_opt(&self.content_base64))
            .field("text", &redacted_opt(&self.text))
            .finish()
    }
}

/// Resumo apresentacional de um vínculo CNIS devolvido pelo backend.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CnisLinkSummary {
    pub employer: String,
    pub cnpj: String,
    pub period: String,
    pub competencies: String,
    pub indicators: String,
}

/// Extrai campos legíveis de um item arbitrário de `links[]` para exibição escapada.
pub fn summarize_cnis_link(value: &Value) -> CnisLinkSummary {
    let Some(obj) = value.as_object() else {
        return CnisLinkSummary {
            employer: truncate_chars(&value_text(value), 240),
            ..CnisLinkSummary::default()
        };
    };
    let employer = first_json_string(
        obj,
        &[
            "employer",
            "empregador",
            "origem",
            "company",
            "name",
            "titulo",
            "vinculo",
            "label",
        ],
    )
    .unwrap_or_else(|| truncate_chars(&value.to_string(), 160));
    let cnpj = first_json_string(obj, &["cnpj", "documento", "nit"]).unwrap_or_default();
    let start = first_json_string(obj, &["startDate", "start", "inicio", "dataInicio"]);
    let end = first_json_string(obj, &["endDate", "end", "fim", "dataFim"]);
    let period = match (start, end) {
        (Some(s), Some(e)) => format!("{s} a {e}"),
        (Some(s), None) => format!("desde {s}"),
        (None, Some(e)) => format!("até {e}"),
        (None, None) => first_json_string(obj, &["period", "periodo"]).unwrap_or_default(),
    };
    let competencies = obj
        .get("remuneracoes")
        .or_else(|| obj.get("competencias"))
        .or_else(|| obj.get("remunerations"))
        .or_else(|| obj.get("entries"))
        .and_then(Value::as_array)
        .map(|items| items.len().to_string())
        .or_else(|| first_json_string(obj, &["competenciesCount", "competenciasCount"]))
        .unwrap_or_default();
    let indicators = match obj.get("indicadores").or_else(|| obj.get("indicators")) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Some(Value::String(text)) => text.trim().to_string(),
        _ => String::new(),
    };
    CnisLinkSummary {
        employer,
        cnpj,
        period,
        competencies,
        indicators,
    }
}

/// Resposta de `POST /api/calculations/cnis/import` (`Debug` redige `links` por PII).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CnisImportResponse {
    pub ok: bool,
    pub source: String,
    pub links: Vec<Value>,
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for CnisImportResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CnisImportResponse")
            .field("ok", &self.ok)
            .field("source", &self.source)
            .field(
                "links",
                &format!("[{} vínculo(s) redigido(s)]", self.links.len()),
            )
            .field("warnings", &format!("[{} aviso(s)]", self.warnings.len()))
            .finish()
    }
}

pub fn parse_cnis_import_response(body: &str) -> Result<CnisImportResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível importar o CNIS.")?;
    let links = object
        .get("links")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let warnings = parse_string_list(object.get("warnings"));
    Ok(CnisImportResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        source: first_json_string(object, &["source"]).unwrap_or_default(),
        links,
        warnings,
    })
}

/// Corpo de `POST /api/calculations/run` (`Debug` redige `payload` por conter dados do caso).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CalculationRunRequest {
    pub kind: String,
    pub payload: Value,
}

impl CalculationRunRequest {
    pub fn new(kind: &str, raw_payload_json: &str) -> Result<Self, &'static str> {
        let kind = kind.trim();
        if kind.is_empty() || kind.chars().any(char::is_control) {
            return Err("Selecione o tipo de cálculo.");
        }
        let payload: Value = serde_json::from_str(raw_payload_json.trim())
            .map_err(|_| "Confira os dados do cálculo.")?;
        if !payload.is_object() {
            return Err("Confira os dados do cálculo.");
        }
        Ok(Self {
            kind: kind.to_string(),
            payload,
        })
    }
}

impl std::fmt::Debug for CalculationRunRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CalculationRunRequest")
            .field("kind", &self.kind)
            .field("payload", &"[payload redigido]")
            .finish()
    }
}

/// Rótulo de um campo conhecido de resultado de cálculo.
fn calculation_field_label(key: &str) -> Option<&'static str> {
    Some(match key {
        "total" | "totalBrl" | "valorTotal" => "Total",
        "rmi" | "rmiBrl" => "Renda mensal inicial",
        "rmiBruta" => "Renda mensal inicial bruta",
        "salarioBeneficio" => "Salário de benefício",
        "somaSalarios" => "Soma dos salários",
        "coeficiente" => "Coeficiente",
        "competencias" => "Competências",
        "carenciaMeses" => "Carência em meses",
        "beneficio" => "Benefício",
        "tempoTotal" => "Tempo total",
        "elegivel" | "eligible" => "Elegível",
        "resumo" => "Resumo",
        "status" => "Situação",
        "fator" => "Fator previdenciário",
        "debitosAtualizados" => "Débitos atualizados",
        "custasDespesas" => "Custas e despesas",
        "juros" => "Juros",
        "jurosCompensatorios" => "Juros compensatórios",
        "multa" => "Multa",
        "multaContratual" => "Multa contratual",
        "multaArt523" => "Multa do art. 523",
        "honorarios" => "Honorários",
        "honorariosArt523" => "Honorários do art. 523",
        "custasFinais" => "Custas finais",
        "abatimentos" => "Abatimentos",
        "proventos" => "Proventos",
        "descontos" => "Descontos",
        "liquido" => "Líquido",
        "saldo" => "Saldo de salário",
        "decimo" => "Décimo terceiro",
        "feriasProporcionais" => "Férias proporcionais",
        "feriasVencidas" => "Férias vencidas",
        "aviso" => "Aviso prévio",
        "multaFgts" => "Multa do FGTS",
        _ => return None,
    })
}

/// Resposta de `POST /api/calculations/run` (`Debug` resume sem despejar valores).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CalculationRunResponse {
    pub ok: bool,
    pub kind: String,
    pub result: Value,
}

impl CalculationRunResponse {
    /// Campos conhecidos do resultado, com rótulo; o restante fica no detalhe avançado.
    pub fn summary_rows(&self) -> Vec<(String, String)> {
        let Some(result) = self.result.as_object() else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        for source in [
            result.get("resumo").and_then(Value::as_object),
            Some(result),
        ]
        .into_iter()
        .flatten()
        {
            for (key, value) in source {
                if let (Some(label), Some(text)) =
                    (calculation_field_label(key), json_scalar_display(value))
                {
                    rows.push((label.to_string(), text));
                }
            }
        }
        if let Some(total) = result.get("total").and_then(Value::as_object) {
            let part = |key: &str| total.get(key).and_then(Value::as_i64).unwrap_or_default();
            rows.push((
                "Tempo total".to_string(),
                format!(
                    "{} anos, {} meses e {} dias",
                    part("anos"),
                    part("meses"),
                    part("dias")
                ),
            ));
        }
        rows
    }

    /// JSON formatado para exibição escapada via `escape_html`.
    pub fn pretty_result(&self) -> String {
        serde_json::to_string_pretty(&self.result).unwrap_or_else(|_| self.result.to_string())
    }
}

impl std::fmt::Debug for CalculationRunResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CalculationRunResponse")
            .field("ok", &self.ok)
            .field("kind", &self.kind)
            .field("result", &"[resultado redigido]")
            .finish()
    }
}

pub fn parse_calculation_run_response(body: &str) -> Result<CalculationRunResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível calcular.")?;
    Ok(CalculationRunResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        kind: first_json_string(object, &["kind"]).unwrap_or_default(),
        result: object.get("result").cloned().unwrap_or(Value::Null),
    })
}

// ----- Validação de payload extraído de imagem QR TOTP -----

/// Tipo público (não sensível) do payload QR TOTP carregado em memória.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrTotpKind {
    OtpAuthUri,
    OtpAuthMigration,
    Base32Secret,
}

impl QrTotpKind {
    pub fn label(self) -> &'static str {
        match self {
            QrTotpKind::OtpAuthUri => "QR Code lido",
            QrTotpKind::OtpAuthMigration => "QR Code lido",
            QrTotpKind::Base32Secret => "QR Code lido",
        }
    }
}

/// Segredo extraído localmente de um QR code via `BarcodeDetector` (`Debug` redige).
#[derive(Clone, PartialEq, Eq)]
pub enum TotpQrPayload {
    OtpAuthUri(String),
    OtpAuthMigration(String),
    Base32Secret(String),
}

impl TotpQrPayload {
    pub fn kind(&self) -> QrTotpKind {
        match self {
            TotpQrPayload::OtpAuthUri(_) => QrTotpKind::OtpAuthUri,
            TotpQrPayload::OtpAuthMigration(_) => QrTotpKind::OtpAuthMigration,
            TotpQrPayload::Base32Secret(_) => QrTotpKind::Base32Secret,
        }
    }

    pub fn into_inner(self) -> String {
        match self {
            TotpQrPayload::OtpAuthUri(value)
            | TotpQrPayload::OtpAuthMigration(value)
            | TotpQrPayload::Base32Secret(value) => value,
        }
    }
}

impl std::fmt::Debug for TotpQrPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TotpQrPayload::OtpAuthUri(_) => {
                f.debug_tuple("OtpAuthUri").field(&"[redigido]").finish()
            }
            TotpQrPayload::OtpAuthMigration(_) => f
                .debug_tuple("OtpAuthMigration")
                .field(&"[redigido]")
                .finish(),
            TotpQrPayload::Base32Secret(_) => {
                f.debug_tuple("Base32Secret").field(&"[redigido]").finish()
            }
        }
    }
}

/// Valida imagem permitida para leitura local de QR code (`png`/`jpeg`/`webp`).
/// Quando `mime` é informado explicitamente, ele é autoritativo (evita aceitar
/// `image/svg+xml` renomeado para `.png`); fallback por extensão só ocorre com MIME vazio.
pub fn is_supported_qr_image(mime: &str, file_name: &str) -> bool {
    let mime_lower = mime.trim().to_ascii_lowercase();
    if !mime_lower.is_empty() {
        return matches!(
            mime_lower.as_str(),
            "image/png" | "image/jpeg" | "image/jpg" | "image/webp"
        );
    }
    let name_lower = file_name.trim().to_ascii_lowercase();
    name_lower.ends_with(".png")
        || name_lower.ends_with(".jpg")
        || name_lower.ends_with(".jpeg")
        || name_lower.ends_with(".webp")
}

/// Extrai e valida payload `otpauth://`, `otpauth-migration://` ou segredo
/// base32 lido de um QR code. Rejeita URLs comuns, texto arbitrário e caracteres
/// de controle.
pub fn extract_totp_from_qr_payload(raw: &str) -> Result<TotpQrPayload, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("O QR Code está vazio.");
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Este QR Code não é compatível.");
    }
    if starts_with_ignore_ascii_case(trimmed, "otpauth-migration://") {
        if trimmed.len() > MAX_QR_PAYLOAD_BYTES {
            return Err("Este QR Code não é compatível.");
        }
        return Ok(TotpQrPayload::OtpAuthMigration(trimmed.to_string()));
    }
    if trimmed.len() > 2048 {
        return Err("Este QR Code não é compatível.");
    }
    if starts_with_ignore_ascii_case(trimmed, "otpauth://totp/")
        || starts_with_ignore_ascii_case(trimmed, "otpauth://hotp/")
    {
        return Ok(TotpQrPayload::OtpAuthUri(trimmed.to_string()));
    }
    let mut cleaned: String = trimmed
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-')
        .map(|ch| ch.to_ascii_uppercase())
        .collect();
    let unpadded = cleaned.trim_end_matches('=');
    let valid_chars = cleaned
        .bytes()
        .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7' | b'='));
    if valid_chars && (16..=128).contains(&unpadded.len()) {
        return Ok(TotpQrPayload::Base32Secret(cleaned));
    }
    scrub_string(&mut cleaned);
    Err("Este QR Code não é de um autenticador. Cole o código.")
}

// ----- Onda 3B-3: utilitários, convite, busca global, fila, comunicações, documentos e workspaces -----

/// Sobrescreve os bytes do buffer de uma `String` com zeros (sem `unsafe`).
pub fn scrub_string(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

/// Indica rota ausente/ainda não implementada no servidor (`404` ou `501`).
pub fn is_route_unavailable(err: &ApiError) -> bool {
    matches!(err, ApiError::NotFound(_) | ApiError::Server(501, _))
}

fn validate_strong_password(password: &str) -> Result<(), &'static str> {
    let len = password.chars().count();
    if !(10..=128).contains(&len) {
        return Err("A senha deve ter entre 10 e 128 caracteres.");
    }
    let has_upper = password.chars().any(|ch| ch.is_ascii_uppercase());
    let has_lower = password.chars().any(|ch| ch.is_ascii_lowercase());
    let has_digit = password.chars().any(|ch| ch.is_ascii_digit());
    let has_symbol = password
        .chars()
        .any(|ch| !ch.is_ascii_alphanumeric() && !ch.is_control());
    let groups =
        u8::from(has_upper) + u8::from(has_lower) + u8::from(has_digit) + u8::from(has_symbol);
    if groups < 3 {
        return Err(
            "A senha deve combinar ao menos três grupos: maiúsculas, minúsculas, números ou símbolos.",
        );
    }
    Ok(())
}

/// Corpo de `POST /api/auth/invite/accept` (`Debug` redige token e senha; `Drop` limpa buffers).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptInviteRequest {
    pub invite_token: String,
    pub username: String,
    pub display_name: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

impl AcceptInviteRequest {
    pub fn new(
        invite_token: &str,
        username: &str,
        display_name: &str,
        password: &str,
        confirm_password: &str,
        email: &str,
    ) -> Result<Self, &'static str> {
        let invite_token = invite_token.trim();
        if invite_token.is_empty()
            || invite_token.len() > 2048
            || invite_token
                .chars()
                .any(|ch| ch.is_control() || ch.is_ascii_whitespace())
        {
            return Err("Informe um código de convite válido.");
        }
        let username = username.trim().to_ascii_lowercase();
        let username_bytes = username.as_bytes();
        if !(3..=32).contains(&username_bytes.len())
            || !username_bytes[0].is_ascii_alphanumeric()
            || !username_bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(
                "O usuário deve ter entre 3 e 32 caracteres, começar com letra ou número e usar apenas letras, números, ponto, hífen ou sublinhado.",
            );
        }
        let display_name = display_name.trim();
        let display_len = display_name.chars().count();
        if !(3..=100).contains(&display_len) || display_name.chars().any(char::is_control) {
            return Err("Informe seu nome completo (3 a 100 caracteres).");
        }
        validate_strong_password(password)?;
        if password != confirm_password {
            return Err("A confirmação de senha não coincide com a senha informada.");
        }
        let email_trimmed = email.trim();
        let email = if email_trimmed.is_empty() {
            None
        } else if !email_trimmed.contains('@')
            || email_trimmed
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err("Informe um e-mail válido ou deixe o campo em branco.");
        } else {
            Some(email_trimmed.to_string())
        };
        Ok(Self {
            invite_token: invite_token.to_string(),
            username,
            display_name: display_name.to_string(),
            password: password.to_string(),
            email,
        })
    }
}

impl std::fmt::Debug for AcceptInviteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptInviteRequest")
            .field("invite_token", &"[redigido]")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("password", &"[redigida]")
            .field("email", &self.email)
            .finish()
    }
}

impl Drop for AcceptInviteRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.invite_token);
        scrub_string(&mut self.password);
    }
}

/// Resposta `201` de `POST /api/auth/invite/accept`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcceptInviteResponse {
    pub ok: bool,
    pub user: AdminUserItem,
}

pub fn parse_invite_accept_response(body: &str) -> Result<AcceptInviteResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível aceitar o convite.")?;
    let user = object
        .get("user")
        .and_then(parse_admin_user_value)
        .ok_or_else(unexpected_response)?;
    Ok(AcceptInviteResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        user,
    })
}

// ----- Busca global -----

/// Monta o caminho `GET /api/search?q=<termo>&limit=<n>`.
pub fn global_search_path(query: &str, limit: usize) -> String {
    let effective_limit = limit.clamp(1, 100);
    format!(
        "{SEARCH_PATH}?q={}&limit={effective_limit}",
        encode_path_segment(query.trim())
    )
}

/// Formata mensagens contextuais para falhas de `POST /api/auth/invite/accept`
/// (evita prefixos de sessão expirada em `401` ou conflito de revisão em `409`).
pub fn format_invite_accept_error(err: &ApiError) -> String {
    match err {
        ApiError::Unauthorized { detail } => {
            let text = detail
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Peça um novo código ao administrador.");
            format!("Convite inválido ou expirado (401). {text}")
        }
        ApiError::Conflict(detail) => {
            let text = if detail.trim().is_empty() {
                "Já existe uma conta cadastrada com estes dados."
            } else {
                detail.trim()
            };
            format!("Não foi possível criar a conta (409). {text}")
        }
        ApiError::NotFound(_) | ApiError::Server(501, _) => {
            "Os convites não estão disponíveis neste servidor.".to_string()
        }
        _ => err.message(),
    }
}

/// Item devolvido por `GET /api/search` (`Debug` omite título/trecho para evitar vazar dados).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GlobalSearchItem {
    pub kind: String,
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub matched_field: String,
    pub updated_at: String,
}

impl std::fmt::Debug for GlobalSearchItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GlobalSearchItem")
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("title", &redacted_str(&self.title))
            .field("subtitle", &redacted_str(&self.subtitle))
            .field("matched_field", &self.matched_field)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl GlobalSearchItem {
    pub fn kind_label(&self) -> &'static str {
        match self.kind.trim().to_ascii_lowercase().as_str() {
            "process" => "Processo",
            "contact" => "Contato",
            "lead" => "Atendimento",
            "task" => "Tarefa",
            "publication" => "Publicação",
            "appointment" => "Compromisso",
            "note" => "Nota",
            "movement" => "Andamento",
            "financial" => "Financeiro",
            "calculation" => "Cálculo",
            "document" => "Documento",
            "communication" => "Comunicação",
            "prompt" => "Prompt",
            "audit" => "Auditoria",
            _ => "Registro",
        }
    }

    pub fn target_screen_key(&self) -> Option<&'static str> {
        match self.kind.trim().to_ascii_lowercase().as_str() {
            "process" | "document" | "movement" => Some("processos"),
            "contact" | "lead" => Some("contatos"),
            "task" => Some("tarefas"),
            "publication" | "communication" | "note" => Some("publicacoes"),
            "appointment" => Some("agenda"),
            "calculation" => Some("calculos"),
            _ => None,
        }
    }
}

/// Resposta de `GET /api/search`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalSearchResponse {
    pub ok: bool,
    pub query: String,
    pub total: usize,
    pub items: Vec<GlobalSearchItem>,
}

fn parse_search_item_value(value: &Value) -> Option<GlobalSearchItem> {
    let obj = value.as_object()?;
    let id = first_json_string(obj, &["id"]).unwrap_or_default();
    let title = first_json_string(obj, &["title", "name", "label"]).unwrap_or_default();
    if id.is_empty() || title.is_empty() {
        return None;
    }
    Some(GlobalSearchItem {
        kind: first_json_string(obj, &["kind", "entityType", "entity_type", "type"])
            .unwrap_or_default(),
        id,
        title,
        subtitle: first_json_string(
            obj,
            &["subtitle", "snippet", "context", "summary", "description"],
        )
        .unwrap_or_default(),
        matched_field: first_json_string(obj, &["matchedField", "matched_field"])
            .unwrap_or_default(),
        updated_at: format_json_datetime(obj.get("updatedAt").or_else(|| obj.get("updated_at"))),
    })
}

pub fn parse_global_search_response(body: &str) -> Result<GlobalSearchResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível buscar.")?;
    let raw_items = object
        .get("items")
        .or_else(|| object.get("results"))
        .and_then(Value::as_array)
        .ok_or_else(unexpected_response)?;
    let items: Vec<GlobalSearchItem> = raw_items
        .iter()
        .filter_map(parse_search_item_value)
        .collect();
    let total = object
        .get("total")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(items.len());
    Ok(GlobalSearchResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        query: first_json_string(object, &["query", "q"]).unwrap_or_default(),
        total,
        items,
    })
}

// ----- Fila de coleta judicial -----

/// Caminho de execução manual de um job (`POST /api/judicial/jobs/{id}/run`).
pub fn judicial_job_run_path(id: &str) -> String {
    format!(
        "{JUDICIAL_JOBS_PATH}/{}/run",
        encode_path_segment(id.trim())
    )
}

/// Job da fila de coleta judicial.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JudicialJobItem {
    pub id: String,
    pub portal: String,
    pub kind: String,
    pub status: String,
    pub dry_run: bool,
    pub attempts: u64,
    pub max_attempts: Option<u64>,
    pub last_error: String,
    pub credential_id: Option<String>,
    pub oab_number: Option<String>,
    pub oab_uf: Option<String>,
    pub cnj: Option<String>,
    pub mode: String,
    pub summary: String,
    pub created_at: String,
    pub updated_at: String,
    pub next_run_at: String,
}

impl JudicialJobItem {
    pub fn status_label(&self) -> String {
        match self.status.trim().to_ascii_lowercase().as_str() {
            "pending" | "queued" | "pendente" => "Na fila".to_string(),
            "running" | "in_progress" | "executando" => "Executando".to_string(),
            "succeeded" | "completed" | "done" | "ok" | "concluido" => "Concluído".to_string(),
            "failed" | "error" | "falhou" => "Falhou".to_string(),
            "failed_permanent" => "Falhou permanentemente".to_string(),
            "cancelled" | "canceled" | "cancelado" => "Cancelado".to_string(),
            "retry" | "retrying" => "Aguardando nova tentativa".to_string(),
            "" => "Desconhecido".to_string(),
            other => other.to_string(),
        }
    }

    pub fn mode_label(&self) -> &'static str {
        if self.dry_run {
            return "Simulação";
        }
        match self.mode.trim().to_ascii_lowercase().as_str() {
            "first_capture" => "Primeira captura",
            "routine" => "Rotina",
            "dry_run" => "Simulação",
            _ => "Ao vivo",
        }
    }

    pub fn attempts_label(&self) -> String {
        match self.max_attempts {
            Some(max) if max > 0 => format!("{}/{max}", self.attempts),
            _ => self.attempts.to_string(),
        }
    }

    pub fn is_running(&self) -> bool {
        matches!(
            self.status.trim().to_ascii_lowercase().as_str(),
            "running" | "in_progress" | "executando"
        )
    }
}

/// Corpo de `POST /api/judicial/jobs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateJudicialJobRequest {
    pub portal: String,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab_uf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnj: Option<String>,
}

impl CreateJudicialJobRequest {
    pub fn new(
        portal: &str,
        dry_run: bool,
        kind: &str,
        credential_id: &str,
        oab_number: &str,
        oab_uf: &str,
        cnj: &str,
    ) -> Result<Self, &'static str> {
        let portal = portal.trim().to_ascii_lowercase();
        if !DIAGNOSE_PORTALS.contains(&portal.as_str()) {
            return Err("Selecione um portal válido.");
        }
        let clean_opt = |raw: &str| -> Result<Option<String>, &'static str> {
            let trimmed = raw.trim();
            if trimmed.chars().any(char::is_control) {
                return Err("Há caracteres inválidos nos campos da coleta.");
            }
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        };
        let oab_uf = clean_opt(oab_uf)?.map(|uf| uf.to_ascii_uppercase());
        if let Some(uf) = &oab_uf {
            if uf.len() != 2 || !uf.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err("Informe a UF da OAB com duas letras (ex.: RS).");
            }
        }
        Ok(Self {
            portal,
            dry_run,
            kind: clean_opt(kind)?,
            credential_id: clean_opt(credential_id)?,
            oab_number: clean_opt(oab_number)?,
            oab_uf,
            cnj: clean_opt(cnj)?,
        })
    }
}

fn first_json_datetime(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> String {
    for key in keys {
        if let Some(value) = obj.get(*key) {
            if value.is_null() {
                continue;
            }
            let formatted = format_json_datetime(Some(value));
            if !formatted.is_empty() {
                return formatted;
            }
        }
    }
    String::new()
}

fn parse_judicial_job_value(value: &Value) -> Option<JudicialJobItem> {
    let obj = value.as_object()?;
    let id = first_json_string(obj, &["id", "jobId", "job_id"]).unwrap_or_default();
    if id.is_empty() {
        return None;
    }
    let mode = first_json_string(obj, &["mode"]).unwrap_or_default();
    let dry_run = obj
        .get("dryRun")
        .or_else(|| obj.get("dry_run"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| mode.trim().eq_ignore_ascii_case("dry_run"));
    let attempts = obj
        .get("attempts")
        .or_else(|| obj.get("attemptCount"))
        .or_else(|| obj.get("attempt_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let max_attempts = obj
        .get("maxAttempts")
        .or_else(|| obj.get("max_attempts"))
        .and_then(Value::as_u64);
    let raw_error = first_json_string(
        obj,
        &[
            "lastError",
            "last_error",
            "lastErrorKind",
            "last_error_kind",
            "errorRedacted",
            "error_redacted",
            "error",
            "errorMessage",
        ],
    )
    .unwrap_or_default();
    let last_error = truncate_chars(&raw_error, 400);
    let raw_summary =
        first_json_string(obj, &["summary", "message", "resultSummary"]).unwrap_or_default();
    Some(JudicialJobItem {
        id,
        portal: first_json_string(obj, &["portal", "source", "collector"]).unwrap_or_default(),
        kind: first_json_string(obj, &["kind", "type", "jobType"]).unwrap_or_default(),
        status: first_json_string(obj, &["status", "state"]).unwrap_or_default(),
        dry_run,
        attempts,
        max_attempts,
        last_error,
        credential_id: first_json_string(obj, &["credentialId", "credential_id"]),
        oab_number: first_json_string(obj, &["oabNumber", "oab_number", "oab"]),
        oab_uf: first_json_string(obj, &["oabUf", "oab_uf"]),
        cnj: first_json_string(obj, &["cnj", "processNumber"]),
        mode,
        summary: truncate_chars(&raw_summary, 300),
        created_at: first_json_datetime(
            obj,
            &["createdAt", "created_at", "createdAtMs", "created_at_ms"],
        ),
        updated_at: first_json_datetime(
            obj,
            &["updatedAt", "updated_at", "updatedAtMs", "updated_at_ms"],
        ),
        next_run_at: first_json_datetime(
            obj,
            &[
                "nextRunAt",
                "next_run_at",
                "nextAttemptAtMs",
                "next_attempt_at_ms",
                "scheduledAt",
            ],
        ),
    })
}

pub fn parse_judicial_jobs(body: &str) -> Result<Vec<JudicialJobItem>, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    if let Some(arr) = value.as_array() {
        return Ok(arr.iter().filter_map(parse_judicial_job_value).collect());
    }
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível carregar as coletas.")?;
    let items = object
        .get("jobs")
        .or_else(|| object.get("items"))
        .and_then(Value::as_array)
        .ok_or_else(unexpected_response)?;
    Ok(items.iter().filter_map(parse_judicial_job_value).collect())
}

pub fn parse_judicial_job_response(body: &str) -> Result<JudicialJobItem, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível concluir a coleta.")?;
    let job_value = object.get("job").unwrap_or(&value);
    parse_judicial_job_value(job_value).ok_or_else(unexpected_response)
}

// ----- Comunicações capturadas -----

/// Monta o caminho `GET /api/communications?limit=<n>`.
pub fn communications_list_path(limit: usize) -> String {
    format!("{COMMUNICATIONS_PATH}?limit={}", limit.clamp(1, 200))
}

/// Comunicação judicial capturada (exibição somente leitura; `Debug` redige CNJ/resumo/destinatário).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CommunicationItem {
    pub id: String,
    pub process_cnj: String,
    pub court: String,
    pub kind: String,
    pub summary: String,
    pub recipient: String,
    pub published_at: String,
    pub status: String,
}

impl std::fmt::Debug for CommunicationItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommunicationItem")
            .field("id", &self.id)
            .field("process_cnj", &redacted_str(&self.process_cnj))
            .field("court", &self.court)
            .field("kind", &self.kind)
            .field("summary", &redacted_str(&self.summary))
            .field("recipient", &redacted_str(&self.recipient))
            .field("published_at", &self.published_at)
            .field("status", &self.status)
            .finish()
    }
}

fn parse_communication_value(value: &Value) -> Option<CommunicationItem> {
    let obj = value.as_object()?;
    let id = first_json_string(obj, &["id"]).unwrap_or_default();
    if id.is_empty() {
        return None;
    }
    let raw_summary = first_json_string(
        obj,
        &[
            "summary",
            "subject",
            "title",
            "content",
            "texto",
            "body",
            "description",
        ],
    )
    .unwrap_or_default();
    Some(CommunicationItem {
        id,
        process_cnj: first_json_string(
            obj,
            &[
                "processCnj",
                "process_cnj",
                "cnj",
                "processNumber",
                "numeroProcesso",
                "processId",
            ],
        )
        .unwrap_or_default(),
        court: first_json_string(obj, &["court", "tribunal", "organ", "orgao", "source"])
            .unwrap_or_default(),
        kind: first_json_string(obj, &["kind", "tipo", "type", "channel"]).unwrap_or_default(),
        summary: truncate_chars(&raw_summary, SUMMARY_MAX_CHARS),
        recipient: first_json_string(obj, &["recipient", "destinatario", "party"])
            .unwrap_or_default(),
        published_at: first_json_datetime(
            obj,
            &[
                "publishedAt",
                "published_at",
                "receivedAt",
                "sentAt",
                "date",
                "dataDisponibilizacao",
                "ingestedAt",
                "ingested_at",
                "createdAt",
                "updatedAt",
            ],
        ),
        status: first_json_string(
            obj,
            &["status", "treatmentStatus", "treatment_status", "state"],
        )
        .unwrap_or_default(),
    })
}

pub fn parse_communications(body: &str) -> Result<Vec<CommunicationItem>, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    if let Some(arr) = value.as_array() {
        return Ok(arr.iter().filter_map(parse_communication_value).collect());
    }
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível carregar as comunicações.")?;
    let items = object
        .get("communications")
        .or_else(|| object.get("items"))
        .and_then(Value::as_array)
        .ok_or_else(unexpected_response)?;
    Ok(items.iter().filter_map(parse_communication_value).collect())
}

// ----- Documentos cifrados -----

/// Monta o caminho `GET /api/documents?limit=<n>`.
pub fn documents_list_path(limit: usize) -> String {
    format!("{DOCUMENTS_PATH}?limit={}", limit.clamp(1, 200))
}

/// Monta o caminho `DELETE /api/documents/{id}`.
pub fn document_delete_path(id: &str) -> String {
    format!("{DOCUMENTS_PATH}/{}", encode_path_segment(id.trim()))
}

/// Formata tamanho de arquivo em B, KiB ou MiB.
pub fn format_file_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        let tenths = bytes.saturating_mul(10) / MIB;
        format!("{},{} MiB", tenths / 10, tenths % 10)
    } else if bytes >= KIB {
        let tenths = bytes.saturating_mul(10) / KIB;
        format!("{},{} KiB", tenths / 10, tenths % 10)
    } else {
        format!("{bytes} B")
    }
}

/// Sanitiza o nome do arquivo enviado (remove prefixo de pasta e recusa caracteres de controle).
pub fn sanitize_document_name(raw: &str) -> Result<String, &'static str> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    if base.is_empty() || base == "." || base == ".." {
        return Err("Informe um nome de arquivo válido.");
    }
    if base.chars().any(char::is_control) {
        return Err("O nome do arquivo contém caracteres inválidos.");
    }
    if base.chars().count() > 180 {
        return Err("O nome do arquivo excede 180 caracteres.");
    }
    Ok(base.to_string())
}

/// Valida alfabeto base64 e tamanho decodificado máximo sem alocar cópia integral.
pub fn validate_base64_size_limit(encoded: &str, max_bytes: usize) -> Result<usize, String> {
    let mut total_chars: usize = 0;
    let mut pad_count: usize = 0;
    let mut saw_pad = false;
    for ch in encoded.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if ch == '=' {
            saw_pad = true;
            pad_count = pad_count.saturating_add(1);
            if pad_count > 2 {
                return Err("Não foi possível ler o arquivo.".to_string());
            }
        } else if saw_pad
            || !ch.is_ascii()
            || !(ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/'))
        {
            return Err("Não foi possível ler o arquivo.".to_string());
        }
        total_chars = total_chars.saturating_add(1);
    }
    if total_chars == 0 {
        return Err("Selecione um arquivo antes de enviar.".to_string());
    }
    if !total_chars.is_multiple_of(4) {
        return Err("Não foi possível ler o arquivo.".to_string());
    }
    let decoded = (total_chars / 4)
        .saturating_mul(3)
        .saturating_sub(pad_count);
    if decoded == 0 {
        return Err("O arquivo selecionado está vazio.".to_string());
    }
    if decoded > max_bytes {
        return Err(format!(
            "O documento excede o limite de {}.",
            format_file_size(max_bytes as u64)
        ));
    }
    Ok(decoded)
}

/// Metadado de documento cifrado retornado por `/api/documents` (`Debug` redige nome/vínculo/digest).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DocumentItem {
    pub id: String,
    pub name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub process_id: Option<String>,
    pub sha256: Option<String>,
    pub encrypted: Option<bool>,
    pub created_at: String,
}

impl std::fmt::Debug for DocumentItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocumentItem")
            .field("id", &self.id)
            .field("name", &redacted_str(&self.name))
            .field("mime_type", &self.mime_type)
            .field("size_bytes", &self.size_bytes)
            .field(
                "process_id",
                &self.process_id.as_ref().map(|_| "[redigido]"),
            )
            .field("sha256", &self.sha256.as_ref().map(|_| "[redigido]"))
            .field("encrypted", &self.encrypted)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Corpo de `POST /api/documents` (`Debug` redige `content_base64`; `Drop` limpa buffer).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadDocumentRequest {
    pub name: String,
    pub mime_type: String,
    pub content_base64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<String>,
}

impl UploadDocumentRequest {
    pub fn new(
        name: &str,
        mime_type: &str,
        content_base64: &str,
        process_id: &str,
    ) -> Result<Self, String> {
        let name = sanitize_document_name(name).map_err(str::to_string)?;
        let mime_trimmed = mime_type.trim();
        let mime_type = if mime_trimmed.is_empty() {
            "application/octet-stream".to_string()
        } else if mime_trimmed.chars().any(char::is_control)
            || !mime_trimmed.contains('/')
            || mime_trimmed.chars().count() > 120
        {
            return Err("O tipo do arquivo não é válido.".to_string());
        } else {
            mime_trimmed.to_string()
        };
        let proc_trimmed = process_id.trim();
        let process_id = if proc_trimmed.is_empty() {
            None
        } else if proc_trimmed.chars().any(char::is_control) {
            return Err("Selecione um processo válido.".to_string());
        } else {
            Some(proc_trimmed.to_string())
        };
        validate_base64_size_limit(content_base64, MAX_DOCUMENT_BYTES)?;
        let cleaned_b64: String = content_base64
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        Ok(Self {
            name,
            mime_type,
            content_base64: cleaned_b64,
            process_id,
        })
    }
}

impl std::fmt::Debug for UploadDocumentRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadDocumentRequest")
            .field("name", &self.name)
            .field("mime_type", &self.mime_type)
            .field("content_base64", &"[redigido]")
            .field("process_id", &self.process_id)
            .finish()
    }
}

impl Drop for UploadDocumentRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.content_base64);
    }
}

/// Resposta de `DELETE /api/documents/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocumentDeleteResponse {
    pub ok: bool,
    pub deleted: bool,
}

fn parse_document_value(value: &Value) -> Option<DocumentItem> {
    let obj = value.as_object()?;
    let id = first_json_string(obj, &["id", "documentId", "document_id"]).unwrap_or_default();
    if id.is_empty() {
        return None;
    }
    let size_bytes = obj
        .get("sizeBytes")
        .or_else(|| obj.get("size_bytes"))
        .or_else(|| obj.get("size"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let encrypted = obj
        .get("encrypted")
        .or_else(|| obj.get("isEncrypted"))
        .and_then(Value::as_bool);
    Some(DocumentItem {
        id,
        name: first_json_string(obj, &["name", "fileName", "filename", "title"])
            .unwrap_or_default(),
        mime_type: first_json_string(obj, &["mimeType", "mime_type", "contentType"])
            .unwrap_or_default(),
        size_bytes,
        process_id: first_json_string(obj, &["processId", "process_id"]),
        sha256: first_json_string(obj, &["sha256", "digest", "checksum"]),
        encrypted,
        created_at: format_json_datetime(
            obj.get("createdAt")
                .or_else(|| obj.get("created_at"))
                .or_else(|| obj.get("uploadedAt")),
        ),
    })
}

pub fn parse_documents(body: &str) -> Result<Vec<DocumentItem>, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    if let Some(arr) = value.as_array() {
        return Ok(arr.iter().filter_map(parse_document_value).collect());
    }
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível carregar os documentos.")?;
    let items = object
        .get("documents")
        .or_else(|| object.get("items"))
        .and_then(Value::as_array)
        .ok_or_else(unexpected_response)?;
    Ok(items.iter().filter_map(parse_document_value).collect())
}

pub fn parse_document_saved(body: &str) -> Result<DocumentItem, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível adicionar o documento.")?;
    let doc_value = object.get("document").unwrap_or(&value);
    parse_document_value(doc_value).ok_or_else(unexpected_response)
}

pub fn parse_document_delete_response(body: &str) -> Result<DocumentDeleteResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível remover o documento.")?;
    Ok(DocumentDeleteResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        deleted: object
            .get("deleted")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    })
}

// ----- Workspaces -----

/// Workspace retornado por `GET /api/workspaces`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceItem {
    pub id: String,
    pub name: String,
    pub slug: Option<String>,
    pub active: bool,
    pub role: Option<String>,
}

impl WorkspaceItem {
    pub fn label(&self) -> String {
        first_non_empty([
            self.name.as_str(),
            self.slug.as_deref().unwrap_or(""),
            self.id.as_str(),
        ])
    }
}

/// Resposta de `GET /api/workspaces`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspacesResponse {
    pub ok: bool,
    pub active_workspace_id: Option<String>,
    pub items: Vec<WorkspaceItem>,
}

impl WorkspacesResponse {
    pub fn active_workspace(&self) -> Option<&WorkspaceItem> {
        if let Some(id) = self.active_workspace_id.as_deref() {
            if let Some(found) = self.items.iter().find(|item| item.id == id) {
                return Some(found);
            }
        }
        self.items.iter().find(|item| item.active).or_else(|| {
            if self.items.len() == 1 {
                self.items.first()
            } else {
                None
            }
        })
    }
}

fn workspace_flag(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> bool {
    keys.iter()
        .find_map(|key| obj.get(*key))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn parse_workspace_value(value: &Value) -> Option<WorkspaceItem> {
    let obj = value.as_object()?;
    let id = first_json_string(obj, &["id", "workspaceId", "workspace_id"]).unwrap_or_default();
    if id.is_empty() {
        return None;
    }
    let active = workspace_flag(obj, &["active", "isActive", "isCurrent", "current"]);
    Some(WorkspaceItem {
        id,
        name: first_json_string(
            obj,
            &["displayName", "display_name", "name", "label", "title"],
        )
        .unwrap_or_default(),
        slug: first_json_string(obj, &["slug"]),
        active,
        role: first_json_string(obj, &["role", "officeRoleId", "office_role_id"]),
    })
}

fn find_default_workspace_id(raw_arr: &[Value]) -> Option<String> {
    raw_arr.iter().find_map(|v| {
        let obj = v.as_object()?;
        if workspace_flag(obj, &["isDefault", "is_default"]) {
            first_json_string(obj, &["id", "workspaceId", "workspace_id"])
        } else {
            None
        }
    })
}

pub fn parse_workspaces(body: &str) -> Result<WorkspacesResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    if let Some(arr) = value.as_array() {
        let items: Vec<WorkspaceItem> = arr.iter().filter_map(parse_workspace_value).collect();
        let active_workspace_id = items
            .iter()
            .find(|w| w.active)
            .map(|w| w.id.clone())
            .or_else(|| find_default_workspace_id(arr));
        return Ok(WorkspacesResponse {
            ok: true,
            active_workspace_id,
            items,
        });
    }
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível carregar os escritórios.")?;
    let raw_arr = object
        .get("workspaces")
        .or_else(|| object.get("items"))
        .and_then(Value::as_array)
        .ok_or_else(unexpected_response)?;
    let items: Vec<WorkspaceItem> = raw_arr.iter().filter_map(parse_workspace_value).collect();
    let active_workspace_id = first_json_string(
        object,
        &[
            "activeWorkspaceId",
            "active_workspace_id",
            "currentWorkspaceId",
        ],
    )
    .or_else(|| {
        object
            .get("activeWorkspace")
            .and_then(Value::as_object)
            .and_then(|obj| first_json_string(obj, &["id", "workspaceId", "workspace_id"]))
    })
    .or_else(|| items.iter().find(|w| w.active).map(|w| w.id.clone()))
    .or_else(|| find_default_workspace_id(raw_arr));
    Ok(WorkspacesResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        active_workspace_id,
        items,
    })
}

// ----- Onda 5: Memorial HTML, inspeção QR `otpauth-migration` e auditoria do cofre -----

/// Compara prefixo ASCII sem alocar cópia em minúsculas (evita duplicar segredos em heap).
pub fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Indica se o texto começa com `otpauth-migration://` (sem alocar cópia).
pub fn is_otpauth_migration_uri(raw: &str) -> bool {
    starts_with_ignore_ascii_case(raw.trim(), "otpauth-migration://")
}

/// Sanitiza o nome de arquivo de memorial para `[a-zA-Z0-9._-]` terminando em `.html`.
/// Remove diretórios, caracteres de controle, espaços e sequências `..`.
pub fn sanitize_memorial_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let mut cleaned = String::with_capacity(base.len().min(128));
    let mut prev_dot = false;
    for ch in base.chars() {
        let mapped = if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            Some(ch)
        } else if ch.is_whitespace() {
            Some('-')
        } else {
            None
        };
        if let Some(c) = mapped {
            if c == '.' && prev_dot {
                continue;
            }
            prev_dot = c == '.';
            cleaned.push(c);
        }
    }
    let trimmed = cleaned.trim_matches(['.', '-']);
    let mut stem =
        if trimmed.len() >= 5 && trimmed[trimmed.len() - 5..].eq_ignore_ascii_case(".html") {
            trimmed[..trimmed.len() - 5].to_string()
        } else if trimmed.len() >= 4 && trimmed[trimmed.len() - 4..].eq_ignore_ascii_case(".htm") {
            trimmed[..trimmed.len() - 4].to_string()
        } else {
            trimmed.to_string()
        };
    while stem.ends_with(['.', '-']) {
        stem.pop();
    }
    if stem.len() > 120 {
        stem.truncate(120);
        while stem.ends_with(['.', '-']) {
            stem.pop();
        }
    }
    if stem.is_empty() {
        "memorial-calculo.html".to_string()
    } else {
        format!("{stem}.html")
    }
}

fn clean_memorial_meta(
    raw: &str,
    max_chars: usize,
    ctrl_err: &'static str,
    len_err: &'static str,
) -> Result<Option<String>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ctrl_err);
    }
    if trimmed.chars().count() > max_chars {
        return Err(len_err);
    }
    Ok(Some(trimmed.to_string()))
}

/// Corpo de `POST /api/calculations/memorial` (`Debug` redige metadados e payload).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CalculationMemorialRequest {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub titulo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub numero_processo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interessado: Option<String>,
    pub payload: Value,
}

impl CalculationMemorialRequest {
    pub fn new(
        kind: &str,
        titulo: &str,
        numero_processo: &str,
        interessado: &str,
        raw_payload_json: &str,
    ) -> Result<Self, &'static str> {
        let normalized_kind = kind.trim().to_ascii_lowercase();
        if !MEMORIAL_CALCULATION_KINDS.contains(&normalized_kind.as_str()) {
            return Err(
                "O memorial só está disponível para Previdenciário, LC 142, Cível e Trabalhista.",
            );
        }
        let payload: Value = serde_json::from_str(raw_payload_json.trim())
            .map_err(|_| "Confira os dados do cálculo.")?;
        if !payload.is_object() {
            return Err("Confira os dados do cálculo.");
        }
        Ok(Self {
            kind: normalized_kind,
            titulo: clean_memorial_meta(
                titulo,
                160,
                "O título do memorial contém caracteres inválidos.",
                "O título do memorial não pode exceder 160 caracteres.",
            )?,
            numero_processo: clean_memorial_meta(
                numero_processo,
                64,
                "O número do processo contém caracteres inválidos.",
                "O número do processo não pode exceder 64 caracteres.",
            )?,
            interessado: clean_memorial_meta(
                interessado,
                160,
                "O nome do interessado contém caracteres inválidos.",
                "O nome do interessado não pode exceder 160 caracteres.",
            )?,
            payload,
        })
    }
}

impl std::fmt::Debug for CalculationMemorialRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CalculationMemorialRequest")
            .field("kind", &self.kind)
            .field("titulo", &self.titulo.as_ref().map(|_| "[redigido]"))
            .field(
                "numero_processo",
                &self.numero_processo.as_ref().map(|_| "[redigido]"),
            )
            .field(
                "interessado",
                &self.interessado.as_ref().map(|_| "[redigido]"),
            )
            .field("payload", &"[payload redigido]")
            .finish()
    }
}

/// Resposta de `POST /api/calculations/memorial` (`Debug` redige HTML e dados do memorial).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CalculationMemorialResponse {
    pub ok: bool,
    pub kind: String,
    pub filename: String,
    pub content_type: String,
    pub sha256: String,
    pub memorial: Value,
    pub html: String,
}

impl CalculationMemorialResponse {
    /// Nome do arquivo sanitizado para `[a-zA-Z0-9._-]` terminando em `.html`.
    pub fn safe_filename(&self) -> String {
        sanitize_memorial_filename(&self.filename)
    }

    /// Prefixo curto (16 caracteres) do digest SHA-256 para exibição segura.
    pub fn short_sha256(&self) -> String {
        let trimmed = self.sha256.trim();
        let out: String = trimmed
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(16)
            .collect();
        if !out.is_empty() && out.len() == trimmed.len().min(16) {
            out
        } else {
            trimmed.chars().take(16).collect()
        }
    }

    /// Avisos textuais extraídos de `memorial.warnings` ou `memorial.avisos`.
    pub fn warnings(&self) -> Vec<String> {
        let Some(obj) = self.memorial.as_object() else {
            return Vec::new();
        };
        obj.get("warnings")
            .or_else(|| obj.get("avisos"))
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Pares rótulo/valor resumidos de `destaque`/`kpis` (`atrium_calculos::memorial`),
    /// mantendo fallback para `totais`, `totals` ou campos escalares conhecidos.
    pub fn totals(&self) -> Vec<(String, String)> {
        let Some(obj) = self.memorial.as_object() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(destaque) = obj.get("destaque").and_then(Value::as_object) {
            if let Some(valor) = destaque
                .get("valorPrincipal")
                .or_else(|| destaque.get("valor_principal"))
                .and_then(json_scalar_display)
            {
                let label = destaque
                    .get("eyebrow")
                    .and_then(json_scalar_display)
                    .unwrap_or_else(|| "Valor principal".to_string());
                out.push((label, valor));
            }
            if let Some(sec_valor) = destaque
                .get("secundarioValor")
                .or_else(|| destaque.get("secundario_valor"))
                .and_then(json_scalar_display)
            {
                let sec_label = destaque
                    .get("secundarioRotulo")
                    .or_else(|| destaque.get("secundario_rotulo"))
                    .and_then(json_scalar_display)
                    .unwrap_or_else(|| "Valor secundário".to_string());
                out.push((sec_label, sec_valor));
            }
        }
        if let Some(kpis) = obj.get("kpis").and_then(Value::as_array) {
            for kpi in kpis {
                let Some(kobj) = kpi.as_object() else {
                    continue;
                };
                if let (Some(rotulo), Some(valor)) = (
                    kobj.get("rotulo").and_then(json_scalar_display),
                    kobj.get("valor").and_then(json_scalar_display),
                ) {
                    out.push((rotulo, valor));
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
        if let Some(totals_obj) = obj
            .get("totais")
            .or_else(|| obj.get("totals"))
            .and_then(Value::as_object)
        {
            for (k, v) in totals_obj {
                if let Some(text) = json_scalar_display(v) {
                    out.push((calculation_field_label(k).unwrap_or(k).to_string(), text));
                }
            }
            return out;
        }
        for key in [
            "total",
            "totalBrl",
            "valorTotal",
            "rmi",
            "rmiBrl",
            "beneficio",
            "tempoTotal",
            "status",
            "elegivel",
            "eligible",
            "resumo",
        ] {
            if let Some(text) = obj.get(key).and_then(json_scalar_display) {
                out.push((
                    calculation_field_label(key).unwrap_or(key).to_string(),
                    text,
                ));
            }
        }
        out
    }
}

impl Drop for CalculationMemorialResponse {
    fn drop(&mut self) {
        scrub_string(&mut self.html);
    }
}

fn json_scalar_display(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "sim" } else { "não" }.to_string()),
        _ => None,
    }
}

impl std::fmt::Debug for CalculationMemorialResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CalculationMemorialResponse")
            .field("ok", &self.ok)
            .field("kind", &self.kind)
            .field("filename", &self.safe_filename())
            .field("content_type", &self.content_type)
            .field("sha256", &self.short_sha256())
            .field("memorial", &"[memorial redigido]")
            .field("html", &format!("[{} bytes redigido]", self.html.len()))
            .finish()
    }
}

pub fn parse_calculation_memorial_response(
    body: &str,
) -> Result<CalculationMemorialResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível gerar o memorial.")?;
    let html = object
        .get("html")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(unexpected_response)?;
    let raw_filename = first_json_string(object, &["filename", "fileName"]).unwrap_or_default();
    Ok(CalculationMemorialResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        kind: first_json_string(object, &["kind"]).unwrap_or_default(),
        filename: sanitize_memorial_filename(&raw_filename),
        content_type: first_json_string(object, &["contentType", "content_type"])
            .unwrap_or_else(|| "text/html; charset=utf-8".to_string()),
        sha256: first_json_string(object, &["sha256"]).unwrap_or_default(),
        memorial: object.get("memorial").cloned().unwrap_or(Value::Null),
        html: html.to_string(),
    })
}

/// Corpo de `POST /api/judicial/credentials/inspect-qr` (`Debug` redige payload; `Drop` zeroiza).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QrInspectRequest {
    pub qr_payload: String,
}

impl QrInspectRequest {
    pub fn new(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Escolha a imagem do QR Code ou cole o código.");
        }
        if trimmed.len() > MAX_QR_PAYLOAD_BYTES {
            return Err("Este QR Code não é compatível.");
        }
        if trimmed.chars().any(char::is_control) {
            return Err("Este QR Code não é compatível.");
        }
        if !starts_with_ignore_ascii_case(trimmed, "otpauth-migration://")
            && !starts_with_ignore_ascii_case(trimmed, "otpauth://totp/")
            && !starts_with_ignore_ascii_case(trimmed, "otpauth://hotp/")
        {
            return Err("Este código não é de um autenticador.");
        }
        Ok(Self {
            qr_payload: trimmed.to_string(),
        })
    }
}

impl Drop for QrInspectRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.qr_payload);
    }
}

impl std::fmt::Debug for QrInspectRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrInspectRequest")
            .field("qr_payload", &"[redigido]")
            .finish()
    }
}

/// Metadado mascarado de uma conta retornada por `inspect-qr` (`Debug` redige rótulos).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct QrAccountInfo {
    pub index: usize,
    pub issuer: String,
    pub account_masked: String,
    pub label_masked: String,
    pub algorithm: String,
    pub digits: u32,
    pub otp_type: String,
    pub totp_compatible: bool,
}

impl std::fmt::Debug for QrAccountInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrAccountInfo")
            .field("index", &self.index)
            .field("issuer", &self.issuer)
            .field("account_masked", &"[mascarado redigido]")
            .field("label_masked", &"[mascarado redigido]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("otp_type", &self.otp_type)
            .field("totp_compatible", &self.totp_compatible)
            .finish()
    }
}

/// Resposta de `POST /api/judicial/credentials/inspect-qr`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QrInspectResponse {
    pub ok: bool,
    pub format: String,
    pub count: usize,
    pub version: Option<u32>,
    pub batch_size: Option<u32>,
    pub batch_index: Option<u32>,
    pub accounts: Vec<QrAccountInfo>,
}

impl QrInspectResponse {
    /// Quando há exatamente uma conta compatível com TOTP, retorna seu índice para pré-seleção.
    pub fn auto_selected_index(&self) -> Option<usize> {
        let mut iter = self.accounts.iter().filter(|acc| acc.totp_compatible);
        let first = iter.next()?;
        if iter.next().is_none() {
            Some(first.index)
        } else {
            None
        }
    }
}

fn parse_qr_account_value(fallback_index: usize, value: &Value) -> Option<QrAccountInfo> {
    let obj = value.as_object()?;
    let index = obj
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(fallback_index);
    let issuer = first_json_string(obj, &["issuer"]).unwrap_or_default();
    let account_masked =
        first_json_string(obj, &["accountMasked", "account_masked"]).unwrap_or_default();
    let label_masked = first_json_string(obj, &["labelMasked", "label_masked"]).unwrap_or_default();
    let algorithm = first_json_string(obj, &["algorithm"]).unwrap_or_else(|| "SHA1".to_string());
    let digits = obj
        .get("digits")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(6);
    let otp_type =
        first_json_string(obj, &["otpType", "otp_type"]).unwrap_or_else(|| "TOTP".to_string());
    let totp_compatible = obj
        .get("totpCompatible")
        .or_else(|| obj.get("totp_compatible"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Some(QrAccountInfo {
        index,
        issuer,
        account_masked,
        label_masked,
        algorithm,
        digits,
        otp_type,
        totp_compatible,
    })
}

pub fn parse_qr_inspect_response(body: &str) -> Result<QrInspectResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível ler o QR Code.")?;
    let accounts: Vec<QrAccountInfo> = object
        .get("accounts")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .filter_map(|(idx, item)| parse_qr_account_value(idx, item))
                .collect()
        })
        .unwrap_or_default();
    let count = object
        .get("count")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(accounts.len());
    let parse_opt_u32 = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| object.get(*k))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
    };
    Ok(QrInspectResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        format: first_json_string(object, &["format"]).unwrap_or_default(),
        count,
        version: parse_opt_u32(&["version"]),
        batch_size: parse_opt_u32(&["batchSize", "batch_size"]),
        batch_index: parse_opt_u32(&["batchIndex", "batch_index"]),
        accounts,
    })
}

/// Monta o caminho `GET /api/judicial/credentials/audit?limit=<n>[&action=...][&credentialId=...]`.
pub fn credentials_audit_path(limit: usize, action: &str, credential_id: &str) -> String {
    let effective_limit = limit.clamp(1, 200);
    let mut path = format!("{JUDICIAL_CREDENTIALS_AUDIT_PATH}?limit={effective_limit}");
    let action_trimmed = action.trim();
    if !action_trimmed.is_empty() {
        path.push_str("&action=");
        path.push_str(&encode_path_segment(action_trimmed));
    }
    let cred_trimmed = credential_id.trim();
    if !cred_trimmed.is_empty() {
        path.push_str("&credentialId=");
        path.push_str(&encode_path_segment(cred_trimmed));
    }
    path
}

/// Entrada da trilha de auditoria do cofre judicial (`Debug` redige campos sensíveis).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CredentialAuditEntry {
    pub timestamp: String,
    pub action: String,
    pub credential_id: String,
    pub portal: String,
    pub actor: String,
    pub outcome: String,
    pub detail: String,
}

impl CredentialAuditEntry {
    /// Verdadeiro em negação ou falha: a única situação que recebe selo.
    pub fn is_failure(&self) -> bool {
        !matches!(self.outcome_label(), "Concluído" | "Código válido" | "")
    }

    /// Resultado em português.
    pub fn outcome_label(&self) -> &'static str {
        match self.outcome.trim().to_ascii_lowercase().as_str() {
            "" => "",
            "ok" | "success" | "succeeded" | "allowed" | "sucesso" => "Concluído",
            "valid" | "valido" | "válido" => "Código válido",
            "invalid" | "invalido" | "inválido" => "Código inválido",
            "denied" | "rejected" | "blocked" => "Negado",
            "auth_required" => "Autenticação necessária",
            "captcha_required" => "Captcha exigido",
            "partial" => "Concluído em parte",
            "rate_limited" => "Muitas tentativas",
            "geo_blocked" => "Bloqueio regional",
            "unavailable" => "Portal indisponível",
            "config_missing" => "Configuração incompleta",
            "not_implemented_live" => "Portal não suportado",
            _ => "Falha",
        }
    }

    /// Ação em português.
    pub fn action_label(&self) -> &'static str {
        let action = self.action.trim();
        CREDENTIAL_AUDIT_ACTIONS
            .iter()
            .find(|(key, _)| *key == action)
            .map_or("Outra ação", |(_, label)| *label)
    }
}

/// Ações registradas pelo servidor no histórico de credenciais.
pub const CREDENTIAL_AUDIT_ACTIONS: &[(&str, &str)] = &[
    ("credential.created", "Credencial criada"),
    ("credential.updated", "Credencial alterada"),
    ("credential.deleted", "Credencial removida"),
    ("credential.totp_verified", "Autenticador testado"),
    ("collector.diagnosed", "Diagnóstico executado"),
];

impl std::fmt::Debug for CredentialAuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialAuditEntry")
            .field("timestamp", &self.timestamp)
            .field("action", &self.action)
            .field("credential_id", &"[redigido]")
            .field("portal", &self.portal)
            .field("actor", &"[redigido]")
            .field("outcome", &self.outcome)
            .field("detail", &"[redigido]")
            .finish()
    }
}

/// Resposta de `GET /api/judicial/credentials/audit`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialAuditResponse {
    pub ok: bool,
    pub workspace_id: String,
    pub total: usize,
    pub truncated: bool,
    pub entries: Vec<CredentialAuditEntry>,
}

fn parse_credential_audit_entry(value: &Value) -> Option<CredentialAuditEntry> {
    let obj = value.as_object()?;
    Some(CredentialAuditEntry {
        timestamp: first_json_datetime(obj, &["timestamp", "createdAt", "created_at", "at"]),
        action: first_json_string(obj, &["action"]).unwrap_or_default(),
        credential_id: first_json_string(obj, &["credentialId", "credential_id"])
            .unwrap_or_default(),
        portal: first_json_string(obj, &["portal"]).unwrap_or_default(),
        actor: first_json_string(obj, &["actor", "user", "username"]).unwrap_or_default(),
        outcome: first_json_string(obj, &["outcome", "status", "result"]).unwrap_or_default(),
        detail: first_json_string(obj, &["detail", "message", "label"]).unwrap_or_default(),
    })
}

pub fn parse_credential_audit_response(body: &str) -> Result<CredentialAuditResponse, ApiError> {
    let value: Value = serde_json::from_str(body).map_err(|_| unexpected_response())?;
    let object = parse_json_object(&value)?;
    ensure_ok_flag(object, "Não foi possível carregar o histórico.")?;
    let entries: Vec<CredentialAuditEntry> = object
        .get("entries")
        .or_else(|| object.get("items"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(parse_credential_audit_entry)
                .collect()
        })
        .unwrap_or_default();
    let total = object
        .get("total")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(entries.len());
    let truncated = object
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(CredentialAuditResponse {
        ok: object.get("ok").and_then(Value::as_bool).unwrap_or(true),
        workspace_id: first_json_string(object, &["workspaceId", "workspace_id"])
            .unwrap_or_default(),
        total,
        truncated,
        entries,
    })
}

// ----- Atualizações do aplicativo -----

/// Estado sanitizado de atualizações retornado por `/api/system/updates*`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemUpdateStatus {
    #[serde(default)]
    pub current_version: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub managed_install: bool,
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub auto_update_enabled: bool,
    #[serde(default)]
    pub check_interval_minutes: u64,
    #[serde(default)]
    pub feed_configured: bool,
    #[serde(default)]
    pub keys_configured: bool,
    #[serde(default)]
    pub update_in_progress: bool,
    #[serde(default)]
    pub last_checked_at: Option<String>,
    #[serde(default)]
    pub available_version: Option<String>,
    #[serde(default)]
    pub release_notes: Option<String>,
    #[serde(default)]
    pub restart_required: bool,
    #[serde(default)]
    pub previous_version: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub rolled_back_from: Option<String>,
}

impl SystemUpdateStatus {
    /// Nome amigável da plataforma para exibição na interface.
    pub fn platform_label(&self) -> String {
        match self.platform.as_str() {
            "windows-x64" => "Windows (x64)".to_string(),
            "windows-arm64" => "Windows (ARM64)".to_string(),
            "macos-arm64" => "macOS (Apple Silicon)".to_string(),
            "macos-x64" => "macOS (Intel)".to_string(),
            "linux-x64" => "Linux (x64)".to_string(),
            "linux-arm64" => "Linux (ARM64)".to_string(),
            other if !other.is_empty() => other.to_string(),
            _ => "".to_string(),
        }
    }
}

/// Corpo enviado a `POST /api/system/updates/settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemUpdateSettingsRequest {
    pub auto_update_enabled: bool,
    pub check_interval_minutes: u64,
    pub channel: String,
}

/// Faz o parse da resposta de `/api/system/updates*`.
pub fn parse_system_update_status(body: &str) -> Result<SystemUpdateStatus, ApiError> {
    serde_json::from_str(body).map_err(|_| unexpected_response())
}

/// Serializa as preferências de atualização para envio ao servidor.
pub fn serialize_system_update_settings(
    req: &SystemUpdateSettingsRequest,
) -> Result<String, ApiError> {
    serde_json::to_string(req)
        .map_err(|_| ApiError::Validation("Não foi possível enviar. Tente novamente.".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_mapeia_erros_honestos() {
        assert_eq!(map_status(200, "ok"), None);
        assert_eq!(map_status(204, ""), None);
        assert_eq!(
            map_status(401, ""),
            Some(ApiError::Unauthorized { detail: None })
        );
        assert_eq!(
            map_status(403, ""),
            Some(ApiError::Forbidden { detail: None })
        );
        assert!(matches!(
            map_status(409, "revisão defasada"),
            Some(ApiError::Conflict(_))
        ));
        assert!(matches!(
            map_status(500, "falha"),
            Some(ApiError::Server(500, _))
        ));
        assert!(matches!(
            map_status(404, r#"{"message":"Rota não encontrada."}"#),
            Some(ApiError::NotFound(_))
        ));
        assert!(matches!(
            map_status(422, r#"{"message":"schema futuro"}"#),
            Some(ApiError::Validation(_))
        ));
        let throttled =
            map_status_with_retry_after(429, r#"{"message":"muitas tentativas"}"#, Some("30"))
                .expect("429");
        assert!(matches!(
            throttled,
            ApiError::Throttled {
                retry_after: Some(_),
                ..
            }
        ));
        assert!(throttled.message().contains("429"));
        assert!(throttled.message().contains("30"));
        assert_eq!(throttled.status_code(), Some(429));
        // 401/403 preservam a mensagem segura do backend (login/CSRF).
        let unauthorized = map_status(401, r#"{"message":"Usuário ou senha inválido."}"#)
            .expect("401 com detalhe");
        assert!(unauthorized
            .message()
            .contains("Usuário ou senha inválido (401)."));
        assert_eq!(unauthorized.status_code(), Some(401));
        let forbidden = map_status(
            403,
            r#"{"message":"Validação de segurança da sessão ausente ou inválida."}"#,
        )
        .expect("403 com detalhe");
        assert!(forbidden
            .message()
            .contains("Validação de segurança da sessão"));
        assert!(ApiError::Conflict("x".into()).message().contains("409"));
        assert!(ApiError::Server(503, "fora".into())
            .message()
            .contains("503"));
        assert!(ApiError::Unauthorized { detail: None }
            .message()
            .contains("401"));
        assert!(ApiError::Forbidden { detail: None }
            .message()
            .contains("403"));
        assert!(ApiError::NotFound("rota".into()).message().contains("404"));
        // Corpos estranhos não são ecoados em HTML/JSON de erro.
        assert_eq!(describe_error_body("<html>erro</html>"), "");
        assert_eq!(describe_error_body("texto puro com senha=abc"), "");
        assert_eq!(
            describe_error_body(r#"{"message":"Falha segura."}"#),
            "Falha segura."
        );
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
        assert_eq!(parsed.user.expect("usuário").username, "advogada.teste");
        assert!(parse_auth_status("null").is_err());
    }

    #[test]
    fn auth_status_completo_traz_usuario_csrf_e_mfa() {
        let parsed = parse_auth_status(
            r#"{"configured":true,"authenticated":true,
                "user":{"id":"u1","username":"ana","displayName":"Ana Teste","email":"ana@example.test",
                        "role":"admin","oab":"123456","oabUf":"RS","judicialMonitoringEnabled":true},
                "csrfToken":"csrf-sintetico","mfaRequired":true,"trustedDevice":false}"#,
        )
        .expect("JSON válido");
        let user = parsed.user.expect("usuário");
        assert_eq!(user.label(), "Ana Teste");
        assert_eq!(user.oab_label().as_deref(), Some("OAB/RS 123456"));
        assert!(user.is_admin());
        assert_eq!(user.role_label(), "Administrador");
        assert_eq!(parsed.csrf_token.as_deref(), Some("csrf-sintetico"));
        assert_eq!(parsed.mfa_required, Some(true));
        assert_eq!(parsed.trusted_device, Some(false));

        let minimal =
            parse_auth_status(r#"{"authenticated":false,"configured":false}"#).expect("mínimo");
        assert!(!minimal.authenticated);
        assert!(minimal.user.is_none());
    }

    #[test]
    fn challenge_de_mfa_e_reconhecido_antes_de_tratar_2xx_como_sucesso() {
        assert!(login_requires_mfa(r#"{"mfaRequired":true}"#));
        assert!(login_requires_mfa(r#"{"requiresMfa":true}"#));
        assert!(login_requires_mfa(r#"{"code":"MFA_REQUIRED"}"#));
        assert!(login_requires_mfa(r#"{"code":"TOTP_REQUIRED"}"#));
        assert!(!login_requires_mfa(r#"{"mfaRequired":false}"#));
        assert!(!login_requires_mfa(r#"{"message":"informe o código"}"#));
        assert!(!login_requires_mfa("não é JSON"));
        assert!(!login_requires_mfa(""));
    }

    #[test]
    fn debug_de_tipos_publicos_redige_csrf_e_recuperacao() {
        let status = AuthStatus {
            authenticated: true,
            configured: Some(true),
            user: None,
            csrf_token: Some("CSRF-SECRET".to_string()),
            mfa_required: None,
            trusted_device: None,
        };
        assert!(!format!("{status:?}").contains("CSRF-SECRET"));
        assert!(format!("{status:?}").contains("redigido"));
        let session = AuthSessionResponse {
            authenticated: true,
            csrf_token: Some("CSRF-SESSION".to_string()),
            recovery_codes: vec!["RECOVERY-SECRET".to_string()],
            ..AuthSessionResponse::default()
        };
        let debug = format!("{session:?}");
        assert!(!debug.contains("CSRF-SESSION"));
        assert!(!debug.contains("RECOVERY-SECRET"));
        assert!(debug.contains("1 código(s) redigido(s)"));
    }

    #[test]
    fn resposta_de_login_e_setup_parseia_sem_expor_segredo() {
        let login = parse_auth_session(
            r#"{"authenticated":true,"csrfToken":"csrf-1","mfaRequired":false,
                "user":{"username":"ana","displayName":"Ana","role":"master_admin"},
                "recoveryCodes":["11111-22222"]}"#,
        )
        .expect("login");
        assert!(login.authenticated);
        assert_eq!(login.csrf_token.as_deref(), Some("csrf-1"));
        assert_eq!(login.recovery_codes.len(), 1);
        let request = LoginRequest::new("ana", "senha-sintetica-super-secreta", Some("123456"));
        let debug = format!("{request:?}");
        assert!(!debug.contains("senha-sintetica-super-secreta"));
        assert!(debug.contains("redigida"));
        let json = serde_json::to_string(&request).expect("json");
        assert!(json.contains("\"code\":\"123456\""));
        assert!(!json.contains("trustBrowser"));
        let setup = SetupRequest {
            username: "ana".into(),
            display_name: "Ana".into(),
            email: "ana@example.test".into(),
            password: "senha-sintetica-super-secreta".into(),
            confirm_password: Some("senha-sintetica-super-secreta".into()),
            oab: Some("123456".into()),
            oab_uf: Some("RS".into()),
            enable_monitoring: true,
            bootstrap_token: Some("bootstrap-sintetico".into()),
        };
        assert!(!format!("{setup:?}").contains("senha-sintetica-super-secreta"));
        assert!(!format!("{setup:?}").contains("bootstrap-sintetico"));
        let reset = ResetPasswordRequest {
            token: "token-sintetico".into(),
            new_password: "senha-sintetica".into(),
        };
        assert!(!format!("{reset:?}").contains("senha-sintetica"));
        let reset_json = serde_json::to_string(&reset).expect("json reset");
        assert!(reset_json.contains(r#""newPassword":"senha-sintetica""#));
    }

    #[test]
    fn setup_em_duas_etapas_parseia_desafio_sessao_e_qr_seguro() {
        let challenge = parse_setup_response(
            r#"{"setupToken":"setup-token-sintetico","manualSecret":"JBSWY3DPEHPK3PXP",
                "otpauthUrl":"otpauth://totp/ATRIUM:ana?secret=JBSWY3DPEHPK3PXP&issuer=ATRIUM",
                "expiresAt":1700000000000,
                "qrDataUrl":"data:image/png;base64,QUJD"}"#,
        )
        .expect("desafio válido");
        let SetupResponse::Challenge(challenge) = challenge else {
            panic!("esperava desafio em duas etapas");
        };
        assert_eq!(challenge.setup_token, "setup-token-sintetico");
        assert_eq!(challenge.manual_secret, "JBSWY3DPEHPK3PXP");
        assert!(challenge.otpauth_url.starts_with("otpauth://totp/"));
        assert_eq!(challenge.expires_at_ms, Some(1_700_000_000_000));
        assert_eq!(
            challenge.qr_data_url.as_deref(),
            Some("data:image/png;base64,QUJD")
        );
        assert!(!challenge.demo_preview);
        assert!(!challenge.is_expired(1_699_999_999_999));
        assert!(challenge.is_expired(1_700_000_000_000));
        assert_eq!(format_timestamp_ms_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            challenge.expires_label().as_deref(),
            Some("Válido até 14/11/2023 22:13.")
        );
        let debug = format!("{challenge:?}");
        for secret in [
            "setup-token-sintetico",
            "JBSWY3DPEHPK3PXP",
            "secret=JBSWY3DPEHPK3PXP",
            "data:image/png",
        ] {
            assert!(!debug.contains(secret), "desafio vazou no Debug: {secret}");
        }

        // QR inválido (HTML/SVG/JS) nunca é aceito para renderização.
        for qr in [
            "data:text/html,<b>x</b>",
            "data:image/svg+xml;base64,PHN2Zz4=",
            "javascript:alert(1)",
        ] {
            let body = format!(
                r#"{{"setupToken":"tok","manualSecret":"SEG","otpauthUrl":"otpauth://totp/X?secret=SEG","expiresAt":"1700000000000","qrDataUrl":"{qr}"}}"#
            );
            let parsed = parse_setup_response(&body).expect("desafio com QR inválido");
            let SetupResponse::Challenge(challenge) = parsed else {
                panic!("esperava desafio");
            };
            assert!(challenge.qr_data_url.is_none(), "QR inválido aceito: {qr}");
            assert_eq!(challenge.expires_at_ms, Some(1_700_000_000_000));
        }

        // Resposta legada (sessão imediata) continua aceita explicitamente.
        let legacy = parse_setup_response(
            r#"{"authenticated":true,"csrfToken":"csrf-1",
                "user":{"username":"ana","displayName":"Ana","role":"master_admin"},
                "recoveryCodes":["11111-22222"]}"#,
        )
        .expect("sessão legada");
        let SetupResponse::Session(session) = legacy else {
            panic!("esperava sessão legada");
        };
        assert!(session.authenticated);
        assert_eq!(session.user.expect("usuário").username, "ana");
        assert_eq!(session.recovery_codes.len(), 1);

        assert!(parse_setup_response(r#"{"manualSecret":"SEG"}"#).is_err());
        assert!(parse_setup_response("[1,2]").is_err());
        assert!(parse_setup_response("não é JSON").is_err());
        assert!(parse_setup_response(r#"{"ok":false,"message":"recusado"}"#).is_err());
    }

    #[test]
    fn setup_verify_serializa_code_ou_skip_mfa_e_redige_segredos() {
        let with_code = SetupVerifyRequest::with_code(" setup-token ", " 123456 ");
        let json = serde_json::to_string(&with_code).expect("json");
        assert_eq!(json, r#"{"setupToken":"setup-token","code":"123456"}"#);
        let debug = format!("{with_code:?}");
        assert!(!debug.contains("setup-token"));
        assert!(!debug.contains("123456"));
        assert!(debug.contains("redigido"));

        let skip = SetupVerifyRequest::skip_mfa("setup-token");
        let json = serde_json::to_string(&skip).expect("json");
        assert_eq!(json, r#"{"setupToken":"setup-token","skipMfa":true}"#);
        assert!(!json.contains("code"));
        assert!(!format!("{skip:?}").contains("setup-token"));

        let empty_code = SetupVerifyRequest::with_code("setup-token", "   ");
        let json = serde_json::to_string(&empty_code).expect("json");
        assert_eq!(json, r#"{"setupToken":"setup-token"}"#);
    }

    #[test]
    fn bootstrap_token_e_enviado_quando_informado_e_nunca_em_debug() {
        let request = SetupRequest {
            username: "ana".into(),
            display_name: "Ana".into(),
            email: "ana@example.test".into(),
            password: "senha-sintetica".into(),
            ..SetupRequest::default()
        }
        .with_bootstrap_token(Some("  bootstrap-sintetico  "));
        assert_eq!(
            request.bootstrap_token.as_deref(),
            Some("bootstrap-sintetico")
        );
        let json = serde_json::to_string(&request).expect("json");
        assert!(json.contains(r#""bootstrapToken":"bootstrap-sintetico""#));
        assert!(!format!("{request:?}").contains("bootstrap-sintetico"));

        for empty in [None, Some(""), Some("   ")] {
            let request = SetupRequest::default().with_bootstrap_token(empty);
            assert!(request.bootstrap_token.is_none());
            let json = serde_json::to_string(&request).expect("json");
            assert!(!json.contains("bootstrapToken"));
        }
        assert_eq!(
            error_code(r#"{"message":"x","code":"BOOTSTRAP_TOKEN_REQUIRED"}"#).as_deref(),
            Some("BOOTSTRAP_TOKEN_REQUIRED")
        );
        assert_eq!(error_code("<html>x</html>"), None);
        assert_eq!(error_code(r#"{"code":"  "}"#), None);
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

    const RICH_STATE: &str = r#"{
        "revision": "rev-sintetica-1",
        "schemaVersion": 12,
        "state": {
            "schemaVersion": 12,
            "dataVersion": 12,
            "appVersion": "3.5.1-teste",
            "settings": {"officeName": "Escritório Sintético"},
            "terms": [{"id":"t1","name":"Advogada Sintética","registration":"OAB/RS 000000"}],
            "processes": [
                {
                    "id": "p-1",
                    "number": "0001234-56.2026.8.21.0001",
                    "client": "Cliente Sintético",
                    "court": "TJRS",
                    "area": "Cível",
                    "opposingParty": "Parte Sintética",
                    "secrecy": true,
                    "lastMovement": "Despacho sintético",
                    "movements": [
                        {"date": "2026-06-12", "description": "Juntada sintética"},
                        "28/05/2026 — Despacho sintético"
                    ]
                },
                {
                    "processNumber": "10098765420268210502",
                    "clientName": "Outro Cliente Sintético",
                    "tribunal": "TRT4",
                    "restricted": true,
                    "movements": "não é array"
                }
            ],
            "intimations": [
                {
                    "id": "i-1",
                    "title": "Intimação sintética",
                    "text": "Teor sintético longo",
                    "process": "00012345620268210001",
                    "client": "Cliente Sintético",
                    "type": "djen",
                    "disponibilizadoEm": "2026-06-16T08:00:00.000Z",
                    "treatmentStatus": "in_review",
                    "unread": true,
                    "scope": "private",
                    "privateOwnerUserId": "advogada.teste",
                    "restricted": true,
                    "deadline": "2026-07-01",
                    "fatalDeadline": null
                },
                {
                    "externalId": "djen:2",
                    "summary": "Resumo legado",
                    "publishedAt": "2026-06-15",
                    "read": false,
                    "status": "treated"
                }
            ],
            "tasks": [
                {
                    "id": "t-1",
                    "title": "Tarefa sintética",
                    "status": "em_andamento",
                    "priority": "alta",
                    "deadline": "2026-06-20",
                    "fatalDeadline": "2026-06-21",
                    "client": "Cliente Sintético",
                    "active": true
                },
                {"title": "Tarefa legada sem id", "status": "concluida"}
            ],
            "agenda": [
                {"id":"a-1","title":"Audiência sintética","date":"2026-06-18T14:00:00.000Z","status":"agendado","notes":"Sala 1"},
                {"title":"Compromisso legado","date":"2026-06-19","time":"10:30"}
            ],
            "contacts": [
                {"id":"c-1","name":"Cliente Sintético","email":"cliente@example.test","phone":"(51) 90000-0001","type":"cliente","relatedProcessNumbers":["00012345620268210001"]},
                {"name":"Contato legado","role":"perito","telephone":"(51) 90000-0002"}
            ],
            "calculations": [
                {"id":"calc-1","tipo":"civel","titulo":"Cálculo sintético","status":"rascunho","createdAt":"2026-06-10T10:00:00.000Z","resultado":{"resumo":"Total sintético"}}
            ],
            "sources": [
                {"id":"s-1","name":"DJEN Sintético","method":"API pública","status":"ok","detail":"Somente leitura"},
                {"name":"Fonte legada","short":"LEG","status":"off"}
            ]
        }
    }"#;

    #[test]
    fn estado_rico_real_mapeia_as_colecoes_com_defaults_seguros() {
        let loaded = parse_state(RICH_STATE).expect("estado rico");
        assert_eq!(loaded.summary.revision.as_deref(), Some("rev-sintetica-1"));
        assert_eq!(loaded.summary.schema_version, Some(12));
        assert!(loaded.state_present);
        assert_eq!(loaded.summary.processes, 2);
        assert_eq!(loaded.summary.publications, 2);
        assert_eq!(loaded.summary.tasks, 2);
        assert_eq!(loaded.summary.agenda, 2);
        assert_eq!(loaded.summary.contacts, 2);
        assert_eq!(loaded.summary.calculations, 1);
        assert_eq!(loaded.summary.sources, 2);

        let data = &loaded.data;
        assert_eq!(data.processes[0].display_client(), "Segredo de justiça");
        assert_eq!(
            data.processes[0].display_number(),
            "0001234-56.2026.8.21.0001"
        );
        assert_eq!(data.processes[0].movements.len(), 2);
        assert!(data.processes[0].movements[0].contains("Juntada sintética"));
        assert_eq!(data.processes[1].id, "process-1");
        assert!(data.processes[1].secrecy, "restricted mascara como segredo");
        assert!(data.processes[1].movements.is_empty());

        let pub_item = &data.publications[0];
        assert_eq!(pub_item.published_on, "2026-06-16");
        assert_eq!(pub_item.treatment, Treatment::InReview);
        assert!(!pub_item.read);
        assert!(pub_item.particular);
        assert!(pub_item.secrecy);
        assert_eq!(pub_item.deadline.as_deref(), Some("2026-07-01"));
        assert_eq!(pub_item.declared_deadline(), Some("2026-07-01"));
        let legacy_pub = &data.publications[1];
        assert_eq!(legacy_pub.id, "djen:2");
        assert_eq!(legacy_pub.summary, "Resumo legado");
        assert!(!legacy_pub.read);
        assert_eq!(legacy_pub.treatment, Treatment::Treated);

        assert_eq!(data.tasks[0].status, TaskStatus::InProgress);
        assert_eq!(data.tasks[0].priority, Priority::High);
        assert!(data.tasks[0].fatal);
        assert_eq!(data.tasks[0].due_on, "2026-06-20");
        assert_eq!(data.tasks[1].status, TaskStatus::Done);
        assert_eq!(data.tasks[1].id, "task-1");

        assert_eq!(data.agenda[0].date, "2026-06-18");
        assert_eq!(data.agenda[0].time, "14:00");
        assert_eq!(data.agenda[0].kind, "agendado");
        assert_eq!(data.agenda[0].detail, "Sala 1");
        assert_eq!(data.agenda[1].time, "10:30");

        assert_eq!(data.contacts[0].role, ContactRole::Cliente);
        assert!(data.contacts[0].note.contains("0001234"));
        assert_eq!(data.contacts[1].role, ContactRole::Perito);
        assert_eq!(data.contacts[1].phone, "(51) 90000-0002");

        assert_eq!(data.calculations[0].label(), "Cálculo sintético");
        assert_eq!(data.calculations[0].summary, "Total sintético");
        assert!(data.sources[0].healthy);
        assert_eq!(data.sources[0].kind, "API pública");
        assert!(!data.sources[1].healthy);
        assert_eq!(data.sources[1].kind, "LEG");
    }

    #[test]
    fn estado_de_instalacao_nova_nao_tem_dados() {
        let loaded = parse_state(
            r#"{"stateStatus":"NEW_INSTALL","state":null,"schemaVersion":12,"revision":null}"#,
        )
        .expect("NEW_INSTALL");
        assert!(loaded.summary.is_new_install());
        assert!(!loaded.state_present);
        assert!(loaded.data.processes.is_empty());
        assert_eq!(loaded.summary.total_items(), 0);

        // Envelope real do servidor em instalação nova, sem stateStatus.
        let inferred =
            parse_state(r#"{"state":null,"revision":null,"schemaVersion":12,"updatedAt":null}"#)
                .expect("envelope vazio");
        assert!(inferred.summary.is_new_install());
        assert!(!inferred.state_present);
        // Corpo estranho continua sendo erro.
        assert!(parse_state(r#"{"state":null}"#).is_err());
        assert!(parse_state(r#"{"state":null,"revision":"r","schemaVersion":12}"#).is_err());
    }

    #[test]
    fn estado_tolera_campos_ausentes_e_legados_sem_panico() {
        let minimal = parse_state(r#"{"processes":[]}"#).expect("estado mínimo");
        assert_eq!(minimal.summary.processes, 0);
        assert!(minimal.data.publications.is_empty());
        let legacy = parse_state(
            r#"{"version":12,"publications":[{"id":"legacy-1","description":"Descrição"}],
                "contacts":[{"id":"c1","name":"Sem papel"}],
                "tasks":[{"id":"t1","title":"Sem status"}],
                "agenda":[{"id":"a1","title":"Sem data"}],
                "calculations":[{"id":"calc"}],
                "sources":[{"id":"src"}]}"#,
        )
        .expect("estado legado");
        assert_eq!(legacy.summary.schema_version, Some(12));
        assert_eq!(legacy.data.publications[0].id, "legacy-1");
        assert_eq!(legacy.data.contacts[0].role, ContactRole::Outro);
        assert_eq!(legacy.data.tasks[0].status, TaskStatus::Pending);
        assert_eq!(legacy.data.agenda[0].date, "");
        assert_eq!(legacy.data.agenda[0].kind, "Compromisso");
        assert_eq!(legacy.data.calculations[0].id, "calc");
        assert_eq!(legacy.data.sources[0].status_label, "Somente leitura");
    }

    #[test]
    fn estado_minimo_com_cada_colecao_isolada_e_aceito() {
        let only_intimations = parse_state(r#"{"intimations":[{"id":"i1"}]}"#)
            .expect("intimations isoladas é estado válido");
        assert_eq!(only_intimations.summary.publications, 1);
        assert_eq!(only_intimations.data.publications.len(), 1);
        assert_eq!(only_intimations.data.publications[0].id, "i1");

        // `intimations` vazio + legado `publications`: contagem e exibição
        // usam a mesma fonte (o legado).
        let legacy = parse_state(r#"{"intimations":[],"publications":[{"id":"p1"}]}"#)
            .expect("legado publications");
        assert_eq!(legacy.summary.publications, 1);
        assert_eq!(legacy.data.publications.len(), 1);
        assert_eq!(legacy.data.publications[0].id, "p1");

        // Com ambas preenchidas, a oficial vence nas duas etapas.
        let both = parse_state(r#"{"intimations":[{"id":"i1"}],"publications":[{"id":"p2"}]}"#)
            .expect("ambas");
        assert_eq!(both.summary.publications, 1);
        assert_eq!(both.data.publications.len(), 1);
        assert_eq!(both.data.publications[0].id, "i1");

        for body in [
            r#"{"processes":[]}"#,
            r#"{"tasks":[]}"#,
            r#"{"agenda":[]}"#,
            r#"{"contacts":[]}"#,
            r#"{"calculations":[]}"#,
            r#"{"sources":[]}"#,
        ] {
            assert!(parse_state(body).is_ok(), "coleção isolada: {body}");
        }
        assert!(parse_state(r#"{"intimations":"não é array"}"#).is_err());
    }

    #[test]
    fn registros_malformados_sao_omitidos_sem_derrubar_a_colecao() {
        let loaded = parse_state(
            r#"{"state":{"processes":[{"id":"ok"}, 42, "texto"],"tasks":[{"id":"t"},"x"]}}"#,
        )
        .expect("estado com ruído");
        assert_eq!(loaded.data.processes.len(), 1);
        assert_eq!(loaded.data.processes[0].id, "ok");
        assert_eq!(loaded.data.tasks.len(), 1);
        assert_eq!(loaded.summary.processes, 3, "contagem crua do envelope");
    }

    #[test]
    fn credenciais_parseiam_lista_e_envelope() {
        let list = parse_credentials(
            r#"[{"id":"cred-1","label":"TJRS","portal":"tjrs","hasPfx":true,"hasTotp":true},
                {"id":"cred-2","label":"Outro","portal":"trf4"}]"#,
        )
        .expect("lista");
        assert_eq!(list.len(), 2);
        assert!(list[0].has_pfx);
        assert_eq!(list[0].label_with_portal(), "TJRS");
        assert_eq!(list[0].factors_label(), "Certificado e autenticador");
        assert_eq!(list[1].factors_label(), "");

        let envelope = parse_credentials(r#"{"ok":true,"credentials":[{"id":"c","label":"x"}]}"#)
            .expect("envelope");
        assert_eq!(envelope.len(), 1);
        assert!(parse_credentials(r#"{"ok":true}"#)
            .expect("sem lista")
            .is_empty());
        assert!(parse_credentials(r#"{"ok":false,"message":"não integrado"}"#).is_err());
        assert!(parse_credentials("não é JSON").is_err());
    }

    #[test]
    fn payload_de_credencial_e_correto_e_redige_segredos() {
        let draft = CredentialDraft {
            label: "TJRS principal".to_string(),
            portal: "tjrs".to_string(),
            oab: "123456".to_string(),
            oab_uf: "rs".to_string(),
            holder_name: String::new(),
            pfx_file_name: "certificado.pfx".to_string(),
            qr_account_index: None,
        };
        let secrets = CredentialSecrets {
            pfx_base64: "data:application/x-pkcs12;base64,QUJDRA==".to_string(),
            password: "senha-sintetica-secreta".to_string(),
            totp_secret: "JBSWY3DPEHPK3PXP".to_string(),
            otpauth_uri: String::new(),
        };
        let payload = build_credential_payload(&draft, &secrets).expect("payload");
        assert_eq!(payload.portal, "tjrs");
        assert_eq!(payload.oab_uf, "RS");
        assert_eq!(payload.pfx_base64.as_deref(), Some("QUJDRA=="));
        assert_eq!(payload.pfx_file_name.as_deref(), Some("certificado.pfx"));
        assert_eq!(payload.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert!(payload.otpauth_uri.is_none());
        let json = serde_json::to_string(&payload).expect("json");
        assert!(json.contains("\"pfxBase64\":\"QUJDRA==\""));
        assert!(json.contains("\"totpSecret\""));
        assert!(!json.contains("data:application"));
        let debug = format!("{payload:?}");
        assert!(!debug.contains("senha-sintetica-secreta"));
        assert!(!debug.contains("JBSWY3DPEHPK3PXP"));
        assert!(!debug.contains("QUJDRA=="));
        assert!(debug.contains("redigid"));
        let secrets_debug = format!("{secrets:?}");
        assert!(!secrets_debug.contains("senha-sintetica-secreta"));
        assert!(!secrets_debug.contains("JBSWY3DPEHPK3PXP"));

        let only_totp = CredentialSecrets {
            otpauth_uri: "otpauth://totp/TJRS?secret=ABC".to_string(),
            ..CredentialSecrets::default()
        };
        let payload = build_credential_payload(&draft, &only_totp).expect("somente TOTP");
        assert!(payload.pfx_base64.is_none());
        assert!(payload.password.is_none());
        assert_eq!(
            payload.otpauth_uri.as_deref(),
            Some("otpauth://totp/TJRS?secret=ABC")
        );

        assert!(build_credential_payload(&CredentialDraft::default(), &secrets).is_err());
        assert!(build_credential_payload(&draft, &CredentialSecrets::default()).is_err());
        let pfx_without_password = CredentialSecrets {
            pfx_base64: "QUJD".to_string(),
            ..CredentialSecrets::default()
        };
        assert!(build_credential_payload(&draft, &pfx_without_password).is_err());
        let bad_uf = CredentialDraft {
            oab_uf: "RSS".to_string(),
            ..draft
        };
        assert!(build_credential_payload(&bad_uf, &secrets).is_err());
    }

    #[test]
    fn caminhos_e_qr_sao_normalizados_com_seguranca() {
        assert_eq!(encode_path_segment("cred-1"), "cred-1");
        assert_eq!(encode_path_segment("a/b c"), "a%2Fb%20c");
        assert_eq!(
            credential_delete_path("cred-1"),
            "/api/judicial/credentials/cred-1"
        );
        assert_eq!(
            normalize_pfx_file_name("C:\\tmp\\cert.pfx").as_deref(),
            Some("cert.pfx")
        );
        assert_eq!(
            normalize_pfx_file_name("cert.p12").as_deref(),
            Some("cert.p12")
        );
        assert_eq!(normalize_pfx_file_name("cert.txt"), None);
        assert_eq!(
            sanitize_qr_data_url("data:image/png;base64,QUJD").as_deref(),
            Some("data:image/png;base64,QUJD")
        );
        assert_eq!(sanitize_qr_data_url("data:text/html,<b>x</b>"), None);
        assert_eq!(
            sanitize_qr_data_url("data:image/svg+xml;base64,PHN2Zz4="),
            None
        );
        assert_eq!(normalize_base64(" data:image/png;base64, QUJD \n"), "QUJD");
    }

    #[test]
    fn base64_de_bytes_e_contrato_de_credencial_salva() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"A"), "QQ==");
        assert_eq!(encode_base64(b"AB"), "QUI=");
        assert_eq!(encode_base64(b"ABC"), "QUJD");
        assert_eq!(encode_base64(b"ABCD"), "QUJDRA==");
        assert_eq!(encode_base64(&[0, 255, 16]), "AP8Q");

        let saved = parse_credential_saved(
            r#"{"ok":true,"credential":{"id":"c1","label":"TJRS","portal":"tjrs","hasPfx":true},
                "qrDataUrl":"data:image/png;base64,QUJD",
                "otpauthUri":"otpauth://totp/TJRS?secret=ABC"}"#,
        )
        .expect("salva");
        assert_eq!(saved.metadata.expect("metadados").id, "c1");
        assert_eq!(
            saved.qr_data_url.as_deref(),
            Some("data:image/png;base64,QUJD")
        );
        assert_eq!(
            saved.otpauth_uri.as_deref(),
            Some("otpauth://totp/TJRS?secret=ABC")
        );

        let no_qr = parse_credential_saved(
            r#"{"ok":true,"qrCode":"data:text/html,<b>x</b>","otpauthUri":"javascript:alert(1)"}"#,
        )
        .expect("sem qr válido");
        assert!(no_qr.qr_data_url.is_none());
        assert!(no_qr.otpauth_uri.is_none());

        assert!(parse_credential_saved(r#"{"ok":false,"message":"não integrado"}"#).is_err());
        assert!(parse_credential_saved("[1,2]").is_err());
        assert!(parse_credential_saved("não é JSON").is_err());
    }

    #[test]
    fn lista_de_dispositivos_confiaveis_respeita_contrato() {
        let items = parse_trusted_devices(
            r#"{"devices":[{"id":"a_1","label":"Chrome em Windows","createdAtMs":1,
                "expiresAtMs":2,"lastUsedAtMs":null,"isCurrent":true},{"id":"b"}]}"#,
        )
        .expect("lista");
        assert_eq!(items.len(), 2);
        assert!(items[0].is_current && items[0].last_used_at_ms.is_none());
        assert_eq!((items[0].created_at_ms, items[0].expires_at_ms), (1, 2));
        assert!(!items[1].is_current);
        assert!(parse_trusted_devices("{}").is_err());
        assert_eq!(
            trusted_device_path("a/../b"),
            "/api/auth/trusted-devices/a%2F..%2Fb"
        );
    }

    #[test]
    fn trusted_device_e_revogacao_respeitam_contrato() {
        let req = LoginRequest::new("ana", "senha", Some("123456")).with_trust_browser(true);
        let json = serde_json::to_string(&req).expect("json");
        assert!(json.contains(r#""trustBrowser":true"#));
        let req_off = LoginRequest::new("ana", "senha", None).with_trust_browser(false);
        let json_off = serde_json::to_string(&req_off).expect("json");
        assert!(!json_off.contains("trustBrowser"));

        let ok = parse_revoke_trusted_device(r#"{"ok":true,"revoked":true}"#).expect("ok");
        assert!(ok.ok);
        assert_eq!(ok.revoked, Some(true));
        let none = parse_revoke_trusted_device(r#"{"ok":true,"revoked":false}"#).expect("none");
        assert_eq!(none.revoked, Some(false));
        assert!(parse_revoke_trusted_device("").expect("vazio").ok);
        assert!(parse_revoke_trusted_device(r#"{"ok":false,"message":"falha"}"#).is_err());
        assert!(parse_revoke_trusted_device("invalido").is_err());
    }

    #[test]
    fn mutacoes_de_estado_preservam_campos_brutos_e_tratam_etag_409_422_423() {
        assert_eq!(
            if_match_header_value(Some("\"etag-1\""), Some("rev-1")).as_deref(),
            Some("\"etag-1\"")
        );
        assert_eq!(
            if_match_header_value(None, Some("rev-2")).as_deref(),
            Some("\"rev-2\"")
        );
        assert_eq!(if_match_header_value(None, None), None);

        let saved = parse_state_save_response(
            r#"{"ok":true,"revision":"rev-2","schemaVersion":12,"updatedAt":"2026-12-18T12:00:00Z"}"#,
        )
        .expect("salvo");
        assert_eq!(saved.revision.as_deref(), Some("rev-2"));
        assert!(parse_state_save_response(r#"{"ok":false,"message":"recusado"}"#).is_err());

        let conflict = map_state_mutation_error(
            409,
            r#"{"code":"REVISION_CONFLICT","message":"Dados atualizados.","currentRevision":"rev-9"}"#,
            None,
        );
        assert!(matches!(conflict, ApiError::Conflict(_)));
        assert!(conflict.message().contains("rev-9"));

        let future = map_state_mutation_error(
            422,
            r#"{"code":"FUTURE_SCHEMA","message":"schema 13 > 12"}"#,
            None,
        );
        assert!(matches!(future, ApiError::Validation(_)));
        assert_eq!(future.message(), "Atualize o ATRIUM para salvar.");

        let locked =
            map_state_mutation_error(423, r#"{"message":"Modo de recuperação ativo."}"#, None);
        assert!(matches!(locked, ApiError::Locked(_)));
        assert_eq!(locked.status_code(), Some(423));
        assert!(locked.message().contains("423"));
        assert!(locked.message().contains("Modo de recuperação ativo."));

        let mut loaded = parse_state(RICH_STATE)
            .expect("rico")
            .with_etag(Some("\"etag-rich\"".to_string()));
        assert_eq!(loaded.etag.as_deref(), Some("\"etag-rich\""));
        let mut raw = ensure_state_object(loaded.raw_state.as_ref(), loaded.summary.schema_version);
        assert!(apply_publication_read_to_json(&mut raw, "i-1", true));
        assert_eq!(raw["intimations"][0]["unread"], Value::Bool(false));
        assert!(apply_publication_treatment_to_json(
            &mut raw,
            "i-1",
            Treatment::Treated
        ));
        assert_eq!(raw["intimations"][0]["treatmentStatus"], "treated");
        assert!(apply_task_status_to_json(&mut raw, "t-1", TaskStatus::Done));
        assert_eq!(raw["tasks"][0]["status"], "concluida");
        assert!(append_task_to_json(
            &mut raw,
            &Task {
                id: "t-nova".to_string(),
                title: "Nova tarefa sintética".to_string(),
                client: "Cliente Sintético".to_string(),
                due_on: "2026-12-30".to_string(),
                priority: Priority::High,
                status: TaskStatus::Pending,
                fatal: true,
                secrecy: false,
            }
        ));
        assert_eq!(raw["settings"]["officeName"], "Escritório Sintético");
        assert_eq!(raw["terms"][0]["id"], "t1");
        assert_eq!(
            raw["intimations"][0]["privateOwnerUserId"],
            "advogada.teste"
        );
        assert_eq!(raw["tasks"].as_array().expect("tasks").len(), 3);
        loaded.raw_state = Some(raw);
        assert!(loaded.raw_state.is_some());
    }

    #[test]
    fn credenciais_novos_campos_totp_verify_e_diagnostico_sao_validados_e_redigidos() {
        let items = parse_credentials(
            r#"{"ok":true,"credentials":[{"id":"c1","label":"TJRS A1","portal":"tjrs",
                "oabNumber":"123456","oabUf":"RS","holderName":"Titular Sintético",
                "hasCertificate":true,"hasTotp":true}]}"#,
        )
        .expect("lista compatível");
        assert_eq!(items[0].oab, "123456");
        assert_eq!(items[0].holder_name.as_deref(), Some("Titular Sintético"));
        assert!(items[0].has_pfx);
        assert!(items[0].has_totp);

        let draft = CredentialDraft {
            label: "Eproc RS".to_string(),
            portal: "eproc".to_string(),
            oab: "123456".to_string(),
            oab_uf: "RS".to_string(),
            holder_name: "Titular Teste".to_string(),
            pfx_file_name: String::new(),
            qr_account_index: None,
        };
        let secrets = CredentialSecrets {
            totp_secret: "JBSWY3DPEHPK3PXP".to_string(),
            ..CredentialSecrets::default()
        };
        let payload = build_credential_payload(&draft, &secrets).expect("payload");
        assert_eq!(payload.holder_name.as_deref(), Some("Titular Teste"));
        let json = serde_json::to_string(&payload).expect("json");
        assert!(json.contains(r#""holderName":"Titular Teste""#));

        assert_eq!(
            credential_totp_verify_path("cred-1"),
            "/api/judicial/credentials/cred-1/totp/verify"
        );
        let verify_req = TotpVerifyRequest::new("123 456").expect("código válido");
        assert_eq!(verify_req.code, "123456");
        assert!(!format!("{verify_req:?}").contains("123456"));
        assert!(TotpVerifyRequest::new("12a456").is_err());
        let ok_totp = parse_totp_verify_response(r#"{"ok":true,"valid":true,"message":"OK"}"#)
            .expect("totp ok");
        assert!(ok_totp.valid);
        let bad_totp = parse_totp_verify_response(r#"{"ok":true,"matched":false}"#).expect("bad");
        assert!(!bad_totp.valid);

        let diag_draft = DiagnoseDraft {
            portal: "tjrs".to_string(),
            credential_id: "cred-1".to_string(),
            oab_number: "123456".to_string(),
            oab_uf: "rs".to_string(),
            cnj: "0001234-56.2026.8.21.0001".to_string(),
            dry_run: true,
        };
        let diag_secrets = DiagnoseSecrets {
            access_key: "CHAVE-SECRETA-DIAG".to_string(),
            totp_code: "654321".to_string(),
        };
        let diag_req = build_diagnose_request(&diag_draft, &diag_secrets).expect("diag");
        let diag_json = serde_json::to_string(&diag_req).expect("diag json");
        assert!(diag_json.contains(r#""portal":"tjrs""#));
        assert!(diag_json.contains(r#""dryRun":true"#));
        assert!(diag_json.contains(r#""oabUf":"RS""#));
        let debug = format!("{diag_req:?} {diag_secrets:?}");
        assert!(!debug.contains("CHAVE-SECRETA-DIAG"));
        assert!(!debug.contains("654321"));

        let parsed = parse_collector_diagnose_response(
            r#"{"ok":true,"readOnly":true,"status":"ready","summary":"Leitura validada",
                "checkedAt":"2026-12-18T12:00:00Z","itemsFound":3,
                "credentialSummary":{"label":"TJRS","portal":"tjrs","oabNumber":"123456","oabUf":"RS","hasCertificate":true},
                "diagnostics":[{"step":"auth","status":"ok","message":"Sessão sintética"}, "extra"]}"#,
        )
        .expect("diagnóstico válido");
        assert!(parsed.ok);
        assert_eq!(parsed.read_only, Some(true));
        assert_eq!(parsed.items_found, Some(3));
        assert!(parsed
            .credential_summary
            .as_deref()
            .expect("resumo")
            .contains("OAB/RS 123456"));
        assert_eq!(parsed.diagnostics.len(), 2);

        let bad_oab = DiagnoseDraft {
            oab_uf: String::new(),
            ..diag_draft
        };
        assert!(build_diagnose_request(&bad_oab, &DiagnoseSecrets::default()).is_err());
    }

    #[test]
    fn regressao_b1_credential_metadata_dupla_e_saved_sem_fantasma() {
        // Payload exato de PublicCredentialMetadata em rust-vault-env:
        // oab + oabNumber e hasPfx + hasCertificate no mesmo objeto JSON.
        let real_json = r#"{
            "ok": true,
            "credentials": [{
                "id": "cred-real-1",
                "label": "TJRS Principal",
                "portal": "tjrs",
                "oab": "123456",
                "oabNumber": "123456",
                "oabUf": "RS",
                "holderName": "Titular Sintético",
                "hasPfx": true,
                "hasCertificate": true,
                "hasTotp": true,
                "createdAt": "2026-12-18T12:00:00Z",
                "updatedAt": "2026-12-18T12:00:00Z"
            }]
        }"#;
        let list = parse_credentials(real_json).expect("lista real");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "cred-real-1");
        assert_eq!(list[0].oab, "123456");
        assert_eq!(list[0].oab_uf, "RS");
        assert_eq!(list[0].holder_name.as_deref(), Some("Titular Sintético"));
        assert!(list[0].has_pfx);
        assert!(list[0].has_totp);

        // Também aceita só o par antigo ou só o par novo, e oab vazia + oabNumber preenchida.
        let fallback_oab = parse_credentials(
            r#"[{"id":"c2","label":"Eproc","portal":"eproc","oab":"","oabNumber":"654321","oabUf":"SC","hasCertificate":true}]"#,
        )
        .expect("fallback oab");
        assert_eq!(fallback_oab[0].oab, "654321");
        assert!(fallback_oab[0].has_pfx);

        // POST /api/judicial/credentials com PublicCredentialMetadata completo.
        let saved = parse_credential_saved(
            r#"{
                "ok": true,
                "credential": {
                    "id": "cred-real-1",
                    "label": "TJRS Principal",
                    "portal": "tjrs",
                    "oab": "123456",
                    "oabNumber": "123456",
                    "oabUf": "RS",
                    "holderName": "Titular Sintético",
                    "hasPfx": true,
                    "hasCertificate": true,
                    "hasTotp": true,
                    "createdAt": "2026-12-18T12:00:00Z",
                    "updatedAt": "2026-12-18T12:00:00Z"
                }
            }"#,
        )
        .expect("salva real");
        assert_eq!(
            saved.metadata.as_ref().map(|m| m.id.as_str()),
            Some("cred-real-1")
        );

        // Chave credential inválida nunca cai para objeto raiz criando item fantasma vazio.
        let bad_cred = parse_credential_saved(r#"{"ok":true,"credential":{"invalido":1}}"#)
            .expect("sem fantasma");
        assert!(bad_cred.metadata.is_none());
        let no_id = parse_credential_saved(r#"{"ok":true}"#).expect("sem id");
        assert!(no_id.metadata.is_none());
    }

    #[test]
    fn regressao_b2_publicacao_legada_roundtrip_sem_perda_e_id_vazio() {
        let initial = r#"{
            "stateStatus": "READY",
            "revision": "rev-1",
            "schemaVersion": 12,
            "state": {
                "schemaVersion": 12,
                "intimations": [
                    {"id": "i-1", "title": "Atual", "treatmentStatus": "untreated"},
                    {"id": "i-2", "title": "Legado status", "status": "untreated"},
                    {"id": "i-3", "title": "Legado treatment", "treatment": "in_review"},
                    {"id": "", "externalId": "ext-4", "title": "Sem id", "status": "untreated"}
                ]
            }
        }"#;
        let loaded = parse_state(initial).expect("estado inicial");
        assert_eq!(loaded.data.publications.len(), 4);
        let mut raw = ensure_state_object(loaded.raw_state.as_ref(), Some(12));
        assert!(apply_publication_treatment_to_json(
            &mut raw,
            "i-2",
            Treatment::Treated
        ));
        assert!(apply_publication_treatment_to_json(
            &mut raw,
            "i-3",
            Treatment::Discarded
        ));
        assert!(apply_publication_treatment_to_json(
            &mut raw,
            "ext-4",
            Treatment::Treated
        ));
        assert_eq!(raw["intimations"][1]["status"], "treated");
        assert_eq!(raw["intimations"][2]["treatment"], "discarded");

        let reloaded_json = serde_json::to_string(&serde_json::json!({
            "stateStatus": "READY",
            "revision": "rev-2",
            "schemaVersion": 12,
            "state": raw
        }))
        .expect("serializar");
        let reloaded = parse_state(&reloaded_json).expect("recarregar");
        assert_eq!(reloaded.data.publications.len(), 4);
        assert_eq!(reloaded.data.publications[0].id, "i-1");
        assert_eq!(reloaded.data.publications[1].id, "i-2");
        assert_eq!(reloaded.data.publications[1].treatment, Treatment::Treated);
        assert_eq!(reloaded.data.publications[2].id, "i-3");
        assert_eq!(
            reloaded.data.publications[2].treatment,
            Treatment::Discarded
        );
        assert_eq!(reloaded.data.publications[3].id, "ext-4");
        assert_eq!(reloaded.data.publications[3].treatment, Treatment::Treated);

        // Precedência determinística: treatmentStatus > treatment > status.
        let precedence = parse_state(
            r#"{"intimations":[{"id":"p","treatmentStatus":"treated","treatment":"in_review","status":"untreated"}]}"#,
        )
        .expect("precedência");
        assert_eq!(
            precedence.data.publications[0].treatment,
            Treatment::Treated
        );
    }

    #[test]
    fn regressao_i1_i2_i3_i4_i5() {
        // I-1: SavedCredential redige qr_data_url e otpauth_uri em Debug.
        let saved = SavedCredential {
            metadata: None,
            qr_data_url: Some("data:image/png;base64,QUJD".to_string()),
            otpauth_uri: Some("otpauth://totp/ATRIUM:x?secret=SEGREDO-TOTP".to_string()),
        };
        let debug = format!("{saved:?}");
        assert!(!debug.contains("SEGREDO-TOTP"));
        assert!(!debug.contains("data:image/png"));
        assert!(debug.contains("[redigido]"));

        // I-2: parse_totp_verify_response é fail-closed em "{}" / {"ok":true} e aceita {"valid":bool} sem ok.
        assert!(parse_totp_verify_response("{}").is_err());
        assert!(parse_totp_verify_response(r#"{"ok":true}"#).is_err());
        let refused = parse_totp_verify_response(r#"{"ok":false}"#).expect("recusa");
        assert!(!refused.ok && !refused.valid);
        let server_true = parse_totp_verify_response(r#"{"valid":true}"#).expect("valid true");
        assert!(server_true.ok && server_true.valid);
        let server_false = parse_totp_verify_response(r#"{"valid":false}"#).expect("valid false");
        assert!(server_false.ok && !server_false.valid);

        // I-3: sanitize_qr_data_url exige prefixo exato e base64 padrão estrito.
        assert!(sanitize_qr_data_url("data:image/png;base64,QUJD+/==").is_some());
        assert!(sanitize_qr_data_url("data:image/jpeg;base64,QUJD").is_some());
        assert!(sanitize_qr_data_url("data:image/gif;base64,QUJD").is_some());
        assert!(sanitize_qr_data_url("data:image/webp;base64,QUJD").is_some());
        for bad in [
            "data:image/png+svg+xml;base64,QUJD",
            "data:image/png;x=\"onerror=1\";base64,QUJD",
            "data:image/png;charset=utf-8;base64,QUJD",
            "data:image/png;base64,QUJD-_",
            "data:image/svg+xml;base64,PHN2Zz4=",
        ] {
            assert!(
                sanitize_qr_data_url(bad).is_none(),
                "QR deveria falhar: {bad}"
            );
        }

        // I-4: DiagnoseCredentialSummary.oabMasked do servidor real.
        let diag = parse_collector_diagnose_response(
            r#"{
                "ok": true,
                "readOnly": true,
                "portal": "tjrs",
                "status": "ok",
                "summary": "Conectividade OK",
                "checkedAt": "2026-12-18T12:00:00Z",
                "itemsFound": 2,
                "credentialSummary": {
                    "id": "cred-real-1",
                    "portal": "tjrs",
                    "label": "TJRS Principal",
                    "hasCertificate": true,
                    "hasTotp": true,
                    "oabMasked": "OAB/RS ***456"
                },
                "diagnostics": [{"step": "auth", "status": "ok", "detail": "Sessão verificada"}]
            }"#,
        )
        .expect("diag real");
        assert!(diag
            .credential_summary
            .as_deref()
            .expect("resumo")
            .contains("OAB/RS ***456"));
        assert_eq!(diag.diagnostics[0].message, "Sessão verificada");

        // I-5: AuthUser::is_admin alinhado a is_judicial_admin do servidor real.
        let principal_user: AuthUser = serde_json::from_str(
            r#"{"id":"u1","username":"socia","displayName":"Sócia","role":"partner",
                "officeRoleId":"office_principal","isPrincipal":true,
                "permissions":["integrations.manage"]}"#,
        )
        .expect("user");
        assert!(principal_user.is_admin());

        let perm_user: AuthUser = serde_json::from_str(
            r#"{"username":"gestor","role":"associate","permissions":["office.manage"]}"#,
        )
        .expect("perm user");
        assert!(perm_user.is_admin());

        let regular_user: AuthUser = serde_json::from_str(
            r#"{"username":"estag","role":"intern","officeRoleId":"intern","isPrincipal":false,"permissions":["tasks.read"]}"#,
        )
        .expect("regular user");
        assert!(!regular_user.is_admin());
    }

    #[test]
    fn b2_secrecy_flags_paridade_com_extra_is_secret() {
        let cases = [
            serde_json::json!({"secrecy": true}),
            serde_json::json!({"restricted": true}),
            serde_json::json!({"segredoJustica": true}),
            serde_json::json!({"secretJustice": true}),
            serde_json::json!({"secret": true}),
            serde_json::json!({"segredo": true}),
            serde_json::json!({"isSecret": true}),
            serde_json::json!({"nivelSigilo": 1}),
            serde_json::json!({"nivelSigilo": "2"}),
            serde_json::json!({"domicilioMeta": {"segredoJustica": true}}),
            serde_json::json!({"domicilioMeta": {"nivelSigilo": 3}}),
            serde_json::json!({"domicilioMeta": {"nivelSigilo": "4"}}),
        ];
        for (idx, payload) in cases.iter().enumerate() {
            let p: ProcessDto = serde_json::from_value(payload.clone()).expect("ProcessDto");
            assert!(
                p.to_view(idx).secrecy,
                "ProcessDto caso {idx} deve ser sigiloso"
            );
            let pub_dto: PublicationDto =
                serde_json::from_value(payload.clone()).expect("PublicationDto");
            assert!(
                pub_dto.to_view(idx).secrecy,
                "PublicationDto caso {idx} deve ser sigiloso"
            );
            let t: TaskDto = serde_json::from_value(payload.clone()).expect("TaskDto");
            assert!(
                t.to_view(idx).secrecy,
                "TaskDto caso {idx} deve ser sigiloso"
            );
            let a: AgendaDto = serde_json::from_value(payload.clone()).expect("AgendaDto");
            assert!(
                a.to_view(idx).secrecy,
                "AgendaDto caso {idx} deve ser sigiloso"
            );
            let c: ContactDto = serde_json::from_value(payload.clone()).expect("ContactDto");
            assert!(
                c.to_view(idx).secrecy,
                "ContactDto caso {idx} deve ser sigiloso"
            );
        }

        // Valores neutros, zero, negativos, inválidos ou não-finitos não ativam sigilo.
        let non_secret_cases = [
            serde_json::json!({
                "segredoJustica": false,
                "nivelSigilo": 0,
                "domicilioMeta": {"segredoJustica": false, "nivelSigilo": "0"}
            }),
            serde_json::json!({"nivelSigilo": -1}),
            serde_json::json!({"nivelSigilo": "-1"}),
            serde_json::json!({"nivelSigilo": "abc"}),
            serde_json::json!({"nivelSigilo": "Infinity"}),
            serde_json::json!({"nivelSigilo": "NaN"}),
            serde_json::json!({"domicilioMeta": {"nivelSigilo": "-2"}}),
            serde_json::json!({"domicilioMeta": {"nivelSigilo": "Infinity"}}),
            serde_json::json!({"domicilioMeta": {"nivelSigilo": "NaN"}}),
        ];
        for (idx, payload) in non_secret_cases.iter().enumerate() {
            let p: ProcessDto = serde_json::from_value(payload.clone()).expect("ProcessDto");
            assert!(
                !p.to_view(idx).secrecy,
                "ProcessDto caso negativo {idx} não deve ativar sigilo"
            );
            let a: AgendaDto = serde_json::from_value(payload.clone()).expect("AgendaDto");
            assert!(
                !a.to_view(idx).secrecy,
                "AgendaDto caso negativo {idx} não deve ativar sigilo"
            );
            let c: ContactDto = serde_json::from_value(payload.clone()).expect("ContactDto");
            assert!(
                !c.to_view(idx).secrecy,
                "ContactDto caso negativo {idx} não deve ativar sigilo"
            );
        }
    }
}
