//! Modelo de principal, papel, modo de acesso e resolução de permissões.

use super::{
    PERM_INTEGRATIONS_MANAGE, PERM_PRIVATE_MONITORING_SELF, PERM_PROCESSES_ASSIGN,
    PERM_SETTINGS_MANAGE,
};
use crate::roles::{
    factory_role, legacy_role_to_office_role, OFFICE_PERMISSIONS, PERM_AUDIT_READ,
    PERM_FINANCE_READ, PERM_FINANCE_WRITE, PERM_OFFICE_MANAGE, PERM_OFFICE_PRINCIPAL,
    PERM_PROCESSES_CREATE, PERM_PROCESSES_READ_ALL, PERM_PUBLICATIONS_TREAT,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

/// Modo de aplicação de controle de acesso no workspace.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Modo estrito (padrão fail-closed): aplica escopo privado,
    /// `captureSuppressed`, segregação financeira, secretaria e RBAC por
    /// processo/equipe/concessão.
    #[default]
    Enforced,
    /// Modo sombra (compatibilidade de migração do Senda): mantém escopo
    /// privado, `captureSuppressed`, segregação financeira e restrições de
    /// secretaria, relaxando apenas a atribuição de processos do escritório.
    Shadow,
}

impl AccessMode {
    /// Nome textual estável do modo de acesso.
    pub fn as_str(&self) -> &'static str {
        match self {
            AccessMode::Enforced => "enforced",
            AccessMode::Shadow => "shadow",
        }
    }
}

/// Papel do principal na projeção e na guarda de escrita.
///
/// Qualquer texto não reconhecido desserializa como [`PrincipalRole::Unknown`],
/// que falha fechado sem nenhum privilégio administrativo, financeiro ou privado.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalRole {
    /// Administrador mestre legado (equivalente a titularidade do escritório).
    MasterAdmin,
    /// Titular do escritório (`office_principal`).
    OfficePrincipal,
    /// Gestor do escritório (`office_manager` / legado `admin`).
    OfficeManager,
    /// Sócio (advogado; sem financeiro por padrão).
    Partner,
    /// Advogado associado.
    Associate,
    /// Advogado contratado.
    Contractor,
    /// Apoio jurídico / paralegal.
    Paralegal,
    /// Estagiário.
    Intern,
    /// Secretaria (restrição legada de coleções e financeiro).
    Secretary,
    /// Financeiro (acesso ao financeiro com referências mínimas).
    Finance,
    /// Operações (auditoria/configurações conforme delegação).
    Operations,
    /// Papel desconhecido ou não reconhecido (sempre fail-closed).
    #[default]
    #[serde(other)]
    Unknown,
}

impl PrincipalRole {
    /// Converte uma string de papel (legada ou de escritório) de forma
    /// fail-closed.
    pub fn from_role_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "master_admin" => PrincipalRole::MasterAdmin,
            "office_principal" => PrincipalRole::OfficePrincipal,
            "office_manager" | "admin" => PrincipalRole::OfficeManager,
            "partner" => PrincipalRole::Partner,
            "associate" | "collaborator" | "lawyer" => PrincipalRole::Associate,
            "contractor" => PrincipalRole::Contractor,
            "paralegal" => PrincipalRole::Paralegal,
            "intern" => PrincipalRole::Intern,
            "secretary" => PrincipalRole::Secretary,
            "finance" => PrincipalRole::Finance,
            "operations" => PrincipalRole::Operations,
            _ => PrincipalRole::Unknown,
        }
    }

    /// Identificador estável do papel em `snake_case`.
    pub fn as_str(&self) -> &'static str {
        match self {
            PrincipalRole::MasterAdmin => "master_admin",
            PrincipalRole::OfficePrincipal => "office_principal",
            PrincipalRole::OfficeManager => "office_manager",
            PrincipalRole::Partner => "partner",
            PrincipalRole::Associate => "associate",
            PrincipalRole::Contractor => "contractor",
            PrincipalRole::Paralegal => "paralegal",
            PrincipalRole::Intern => "intern",
            PrincipalRole::Secretary => "secretary",
            PrincipalRole::Finance => "finance",
            PrincipalRole::Operations => "operations",
            PrincipalRole::Unknown => "unknown",
        }
    }

    /// Identificador do papel de fábrica correspondente em [`crate::roles`],
    /// quando houver.
    pub fn office_role_id(&self) -> Option<&'static str> {
        match self {
            PrincipalRole::MasterAdmin | PrincipalRole::OfficePrincipal => Some("office_principal"),
            PrincipalRole::OfficeManager => Some("office_manager"),
            PrincipalRole::Partner => Some("partner"),
            PrincipalRole::Associate => Some("associate"),
            PrincipalRole::Contractor => Some("contractor"),
            PrincipalRole::Paralegal => Some("paralegal"),
            PrincipalRole::Intern => Some("intern"),
            PrincipalRole::Finance => Some("finance"),
            PrincipalRole::Operations => Some("operations"),
            PrincipalRole::Secretary | PrincipalRole::Unknown => None,
        }
    }

    /// Mapeia o papel legado de forma estrita e case-insensitive, preservando
    /// fail-closed para qualquer valor desconhecido.
    pub fn from_legacy_strict(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "master_admin" | "admin" => {
                PrincipalRole::from_role_str(legacy_role_to_office_role(&lower))
            }
            "office_principal" => PrincipalRole::OfficePrincipal,
            "office_manager" => PrincipalRole::OfficeManager,
            "secretary" => PrincipalRole::Secretary,
            "intern" => PrincipalRole::Intern,
            "paralegal" => PrincipalRole::Paralegal,
            "partner" => PrincipalRole::Partner,
            "associate" => PrincipalRole::Associate,
            "contractor" => PrincipalRole::Contractor,
            "finance" => PrincipalRole::Finance,
            "operations" => PrincipalRole::Operations,
            _ => PrincipalRole::Unknown,
        }
    }

    /// Indica se o papel pode receber `office.principal`.
    pub fn is_principal_role(&self) -> bool {
        matches!(
            self,
            PrincipalRole::MasterAdmin | PrincipalRole::OfficePrincipal
        )
    }

    /// Indica se o papel corresponde a membro advogado (`lawyer`).
    pub fn is_lawyer_role(&self) -> bool {
        matches!(
            self,
            PrincipalRole::MasterAdmin
                | PrincipalRole::OfficePrincipal
                | PrincipalRole::OfficeManager
                | PrincipalRole::Partner
                | PrincipalRole::Associate
                | PrincipalRole::Contractor
        )
    }
}

/// Escopo de visibilidade efetivo de um registro do estado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityScope {
    /// Registro do escritório (sujeito às permissões e atribuições).
    Office,
    /// Registro particular pertencente exclusivamente ao dono.
    Private,
    /// Registro suprimido da captura (`captureSuppressed`) ou alias (`mergedInto`).
    Suppressed,
}

/// Contexto autenticado e serializável do principal usado na projeção e na
/// guarda de escrita. Nunca carrega senhas, tokens ou chaves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalContext {
    /// Identificador estável do usuário.
    #[serde(default)]
    pub user_id: String,
    /// Nome de usuário (login).
    #[serde(default)]
    pub username: String,
    /// Nome de exibição opcional (usado como autor em novas entradas de auditoria).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Papel efetivo do principal (desconhecido ⇒ fail-closed).
    #[serde(default)]
    pub role: PrincipalRole,
    /// Tipo de membro (`"lawyer"` ou `"staff"`), quando informado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_kind: Option<String>,
    /// Allowlist explícita de permissões no catálogo [`OFFICE_PERMISSIONS`].
    /// Nunca é expandida automaticamente a partir de `role`.
    #[serde(default)]
    pub permissions: BTreeSet<String>,
    /// Identificadores das equipes às quais o principal pertence.
    #[serde(default)]
    pub team_ids: BTreeSet<String>,
    /// Allowlist explícita de IDs de processos acessíveis ao principal.
    /// Nunca libera processo `private` de terceiro, suprimido ou de outro workspace.
    #[serde(default)]
    pub allowed_process_ids: BTreeSet<String>,
    /// Identificador do escritório/workspace (`officeId` aceito como alias).
    /// Quando o registro possui `workspaceId`, exige correspondência exata
    /// (ausência no principal falha fechado).
    #[serde(default, alias = "officeId", skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Modo de acesso do workspace (padrão: [`AccessMode::Enforced`]).
    #[serde(default)]
    pub access_mode: AccessMode,
    /// Sinaliza titularidade do escritório (só tem efeito com papel titular).
    #[serde(default)]
    pub is_principal: bool,
    /// Bloqueio de escrita financeira por política/plano do workspace.
    #[serde(default)]
    pub finance_blocked_by_plan: bool,
    /// Instante de referência injetado (ms desde época Unix) para avaliar
    /// expiração de `accessGrants` sem ler o relógio do sistema.
    #[serde(default)]
    pub now_ms: i64,
}

impl PrincipalContext {
    /// Constrói o contexto carregando as permissões padrão do papel de fábrica
    /// (sem conceder nada para `Secretary` ou `Unknown`).
    pub fn from_role(
        user_id: impl Into<String>,
        username: impl Into<String>,
        role: PrincipalRole,
    ) -> Self {
        let permissions = role
            .office_role_id()
            .and_then(factory_role)
            .map(|r| {
                r.default_permissions
                    .iter()
                    .filter(|p| role.is_principal_role() || **p != PERM_OFFICE_PRINCIPAL)
                    .map(|p| (*p).to_string())
                    .collect()
            })
            .unwrap_or_default();
        let member_kind = match role {
            PrincipalRole::Partner | PrincipalRole::Associate | PrincipalRole::Contractor => {
                Some("lawyer".to_string())
            }
            PrincipalRole::Paralegal
            | PrincipalRole::Intern
            | PrincipalRole::Secretary
            | PrincipalRole::Finance
            | PrincipalRole::Operations => Some("staff".to_string()),
            _ => None,
        };
        Self {
            user_id: user_id.into(),
            username: username.into(),
            display_name: None,
            role,
            member_kind,
            permissions,
            team_ids: BTreeSet::new(),
            allowed_process_ids: BTreeSet::new(),
            workspace_id: None,
            access_mode: AccessMode::Enforced,
            is_principal: role.is_principal_role(),
            finance_blocked_by_plan: false,
            now_ms: 0,
        }
    }

    /// Constrói com allowlist explícita de permissões (filtrada pelo catálogo
    /// oficial e sem auto-expansão pelo papel).
    pub fn with_permissions(
        user_id: impl Into<String>,
        username: impl Into<String>,
        role: PrincipalRole,
        permissions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let perms: BTreeSet<String> = permissions
            .into_iter()
            .map(Into::into)
            .filter(|p| OFFICE_PERMISSIONS.contains(&p.as_str()))
            .filter(|p| role.is_principal_role() || p != PERM_OFFICE_PRINCIPAL)
            .collect();
        Self {
            user_id: user_id.into(),
            username: username.into(),
            display_name: None,
            role,
            member_kind: None,
            permissions: if role == PrincipalRole::Unknown {
                BTreeSet::new()
            } else {
                perms
            },
            team_ids: BTreeSet::new(),
            allowed_process_ids: BTreeSet::new(),
            workspace_id: None,
            access_mode: AccessMode::Enforced,
            is_principal: role.is_principal_role(),
            finance_blocked_by_plan: false,
            now_ms: 0,
        }
    }

    /// Define o identificador do escritório/workspace.
    pub fn with_workspace(mut self, workspace_id: impl Into<String>) -> Self {
        self.workspace_id = Some(workspace_id.into());
        self
    }

    /// Define as equipes às quais o principal pertence.
    pub fn with_teams(mut self, team_ids: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.team_ids = team_ids.into_iter().map(Into::into).collect();
        self
    }

    /// Define os processos explicitamente liberados ao principal.
    pub fn with_allowed_processes(
        mut self,
        process_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_process_ids = process_ids.into_iter().map(Into::into).collect();
        self
    }

    /// Define o modo de acesso (`enforced` ou `shadow`).
    pub fn with_access_mode(mut self, mode: AccessMode) -> Self {
        self.access_mode = mode;
        self
    }

    /// Define o instante de referência em ms para avaliar `accessGrants`.
    pub fn with_now_ms(mut self, now_ms: i64) -> Self {
        self.now_ms = now_ms;
        self
    }

    /// Define o bloqueio de escrita financeira por política/plano.
    pub fn with_finance_blocked(mut self, blocked: bool) -> Self {
        self.finance_blocked_by_plan = blocked;
        self
    }

    /// Identidade primária comparável (`user_id` ou `username`).
    pub fn identity(&self) -> &str {
        let uid = self.user_id.trim();
        if !uid.is_empty() {
            uid
        } else {
            self.username.trim()
        }
    }

    /// Nome do ator para carimbo em novas entradas de auditoria.
    pub fn actor_label(&self) -> String {
        self.display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let u = self.username.trim();
                (!u.is_empty()).then_some(u)
            })
            .or_else(|| {
                let id = self.user_id.trim();
                (!id.is_empty()).then_some(id)
            })
            .unwrap_or("Usuário autenticado")
            .chars()
            .take(100)
            .collect()
    }

    /// Verdadeiro quando o papel é desconhecido (fail-closed total).
    pub fn is_unknown(&self) -> bool {
        self.role == PrincipalRole::Unknown
    }

    /// Verdadeiro quando o principal está sujeito à restrição de secretaria.
    pub fn is_secretary_restricted(&self) -> bool {
        self.role == PrincipalRole::Secretary
    }

    /// Permissões efetivas filtradas pelo catálogo oficial (sempre vazias para
    /// `Unknown` e `Secretary`; `office.principal` exige papel titular).
    pub fn effective_permissions(&self) -> BTreeSet<&'static str> {
        if self.is_unknown() || self.is_secretary_restricted() {
            return BTreeSet::new();
        }
        let allow_principal = self.role.is_principal_role();
        OFFICE_PERMISSIONS
            .iter()
            .copied()
            .filter(|perm| {
                if *perm == PERM_OFFICE_PRINCIPAL && !allow_principal {
                    return false;
                }
                self.permissions.contains(*perm)
            })
            .collect()
    }

    /// Verifica se o principal detém efetivamente uma permissão do catálogo.
    pub fn has_permission(&self, permission: &str) -> bool {
        if self.is_unknown() || self.is_secretary_restricted() {
            return false;
        }
        if !OFFICE_PERMISSIONS.contains(&permission) {
            return false;
        }
        if permission == PERM_OFFICE_PRINCIPAL && !self.role.is_principal_role() {
            return false;
        }
        self.permissions.contains(permission)
    }

    /// Gestor de escritório (`office.manage` ou `processes.read_all`).
    pub fn is_manager(&self) -> bool {
        self.has_permission(PERM_OFFICE_MANAGE) || self.has_permission(PERM_PROCESSES_READ_ALL)
    }

    /// Pode criar novos processos (`processes.create` ou `office.manage`).
    pub fn can_create_processes(&self) -> bool {
        self.has_permission(PERM_PROCESSES_CREATE) || self.has_permission(PERM_OFFICE_MANAGE)
    }

    /// Pode ler blocos e coleções financeiras.
    pub fn can_read_finance(&self) -> bool {
        !self.is_unknown()
            && !self.is_secretary_restricted()
            && (self.has_permission(PERM_FINANCE_READ)
                || self.has_permission(PERM_FINANCE_WRITE)
                || self.has_permission(PERM_OFFICE_MANAGE))
    }

    /// Pode gravar coleções e campos financeiros (bloqueado pelo plano se ativo).
    pub fn can_write_finance(&self) -> bool {
        if self.finance_blocked_by_plan || self.is_unknown() || self.is_secretary_restricted() {
            return false;
        }
        self.has_permission(PERM_FINANCE_WRITE) || self.has_permission(PERM_OFFICE_MANAGE)
    }

    /// Pode tratar ou descartar publicações/intimações (`publications.treat` ou `office.manage`),
    /// independentemente do modo `Shadow`.
    pub fn can_treat_publications(&self) -> bool {
        if self.is_unknown() || self.is_secretary_restricted() {
            return false;
        }
        self.has_permission(PERM_PUBLICATIONS_TREAT) || self.has_permission(PERM_OFFICE_MANAGE)
    }

    /// Pode ler a trilha de auditoria (`audit.read` ou `office.manage`).
    pub fn can_read_audit(&self) -> bool {
        !self.is_unknown()
            && !self.is_secretary_restricted()
            && (self.has_permission(PERM_AUDIT_READ) || self.has_permission(PERM_OFFICE_MANAGE))
    }

    /// Pode administrar configurações administrativas (`office.manage` ou `settings.manage`).
    pub fn can_manage_settings(&self) -> bool {
        !self.is_unknown()
            && !self.is_secretary_restricted()
            && (self.has_permission(PERM_OFFICE_MANAGE)
                || self.has_permission(PERM_SETTINGS_MANAGE))
    }

    /// Pode administrar integrações/fontes (`office.manage`, `settings.manage` ou `integrations.manage`).
    pub fn can_manage_integrations(&self) -> bool {
        self.can_manage_settings() || self.has_permission(PERM_INTEGRATIONS_MANAGE)
    }

    /// Pode alterar atribuição de responsáveis/equipes/concessões de processos.
    pub fn can_assign_processes(&self) -> bool {
        self.has_permission(PERM_OFFICE_MANAGE) || self.has_permission(PERM_PROCESSES_ASSIGN)
    }

    /// Pode gerenciar termos oficiais do escritório (`office.manage`).
    pub fn can_manage_office_terms(&self) -> bool {
        self.has_permission(PERM_OFFICE_MANAGE)
    }

    /// Pode criar novos termos de monitoramento privados quando permitido pela política.
    pub fn can_create_private_terms(&self) -> bool {
        !self.identity().is_empty() && self.has_permission(PERM_PRIVATE_MONITORING_SELF)
    }

    /// Pode criar novos registros privados de domínio quando permitido pela política.
    pub fn can_create_private(&self) -> bool {
        let is_lawyer = self
            .member_kind
            .as_deref()
            .map(|k| k.trim().eq_ignore_ascii_case("lawyer"))
            .unwrap_or_else(|| self.role.is_lawyer_role());
        is_lawyer && self.can_create_private_terms()
    }

    /// Confere se uma string de identidade/dono corresponde a este principal.
    pub fn matches_identity(&self, candidate: &str) -> bool {
        let value = candidate.trim();
        if value.is_empty() || self.is_unknown() {
            return false;
        }
        let uid = self.user_id.trim();
        let uname = self.username.trim();
        (!uid.is_empty() && value == uid) || (!uname.is_empty() && value == uname)
    }

    /// Confere se um registro pertence ao mesmo workspace do principal.
    ///
    /// Quando o registro não declara `workspaceId`, é tratado como acervo de
    /// workspace único. Quando declara, exige `principal.workspace_id` igual.
    pub fn workspace_allows(&self, record: &Value) -> bool {
        let Some(raw_ws) = record.get("workspaceId") else {
            return true;
        };
        if raw_ws.is_null() {
            return true;
        }
        let Some(rec_ws) = raw_ws.as_str().map(str::trim) else {
            // Valor não-string para workspaceId falha fechado.
            return false;
        };
        if rec_ws.is_empty() {
            return true;
        }
        match self
            .workspace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(user_ws) => rec_ws == user_ws,
            None => false,
        }
    }

    /// Tag determinística do principal para composição do `ETag` de `/api/state`.
    pub fn principal_tag(&self) -> String {
        let perms: Vec<&str> = self.effective_permissions().into_iter().collect();
        let teams: Vec<&str> = self.team_ids.iter().map(String::as_str).collect();
        let allowed: Vec<&str> = self
            .allowed_process_ids
            .iter()
            .map(String::as_str)
            .collect();
        let ws = self.workspace_id.as_deref().unwrap_or("").trim();
        format!(
            "{ws}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.user_id.trim(),
            self.username.trim(),
            self.access_mode.as_str(),
            self.role.as_str(),
            if self.is_principal && self.role.is_principal_role() {
                "1"
            } else {
                "0"
            },
            if self.finance_blocked_by_plan {
                "1"
            } else {
                "0"
            },
            teams.join(","),
            allowed.join(","),
            perms.join(",")
        )
    }

    /// Calcula o `ETag` forte específico para este principal e revisão:
    /// `"sha256(revisao:principal_tag)[..32]"`.
    pub fn etag_for_revision(&self, revision: &str) -> String {
        let tag = self.principal_tag();
        let digest = Sha256::digest(format!("{revision}:{tag}").as_bytes());
        let mut hex = String::with_capacity(32);
        for byte in digest.iter().take(16) {
            let _ = fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
        }
        format!("\"{hex}\"")
    }
}
