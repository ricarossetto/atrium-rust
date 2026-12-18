//! Projeção determinística de estado por principal, escopo privado,
//! `captureSuppressed`, segregação financeira e guarda de escrita.
//!
//! Espelha e consolida as regras de `lib/office/access-control.mjs`,
//! `lib/office/finance-entry-scope.mjs`, `lib/http/state-routes.mjs` e
//! `server.mjs` (`saveClientAppStateUnlocked`) do ATRIUM Senda (schema 12),
//! sem rede, disco, relógio implícito nem estado global mutável.
//!
//! # Princípios fail-closed
//!
//! - Papel desconhecido (`PrincipalRole::Unknown`) ou conjunto vazio de
//!   permissões nunca recebe privilégio administrativo, financeiro ou de
//!   auditoria; a interseção com [`OFFICE_PERMISSIONS`] é sempre obrigatória.
//! - Registro com `captureSuppressed: true` ou alias de fusão (`mergedInto`)
//!   nunca aparece na projeção de leitura e é sempre preservado na escrita.
//! - Registro com `scope: "private"` (ou dono privado declarado) é visível
//!   **somente** ao próprio dono — nem `master_admin`/`office_principal` vê
//!   registro particular alheio.
//! - Vínculo com processo oculto (privado alheio, suprimido ou inacessível no
//!   modo `enforced`) oculta em cascata tarefas, publicações, comunicações,
//!   movimentos, documentos, notas, prazos, eventos, cálculos, lançamentos e
//!   referências dependentes (sem órfãos vazando título/partes/CNJ).
//! - Sem permissão de leitura financeira (`finance.read`/`finance.write`/
//!   `office.manage`), coleções e campos financeiros são zerados/removidos
//!   preservando a validade no schema 12 (`validate_state`).
//! - Credenciais/segredos residuais (`settings.geminiApiKey`, tokens, chaves)
//!   são sempre removidos na projeção e recusados/eliminados na escrita.
//! - `merge_projected_write` re-incorpora 100% dos registros ocultos do estado
//!   persistido e recusa com erro tipado qualquer colisão com `id` oculto,
//!   mutação financeira sem `finance.write`, alteração de configuração
//!   administrativa sem permissão ou remoção/alteração da trilha `audit`.
//! - As permissões seguem exatamente o catálogo oficial em notação com ponto
//!   de [`crate::roles::OFFICE_PERMISSIONS`] (`finance.read`, `finance.write`,
//!   `office.manage`, `office.principal`, `processes.read_all`, etc.).
//! - O mascaramento de nomes/partes sob segredo de justiça continua delegado a
//!   [`crate::privacy::mask_secret_value`], para não substituir textos reais
//!   pelo marcador de exibição durante o roundtrip de gravação.

use crate::calendar::{date_only_end_of_day_brt_ms, is_valid_date_only, parse_iso_timestamp_ms};
use crate::cnj::clean_cnj;
use crate::office_insights::PROCESS_FINANCE_FIELDS;
use crate::privacy::{is_private_scope, private_owner_of};
use crate::roles::{
    factory_role, legacy_role_to_office_role, OFFICE_PERMISSIONS, PERM_AGENDA_READ_ALL,
    PERM_AUDIT_READ, PERM_CLIENTS_READ_ALL, PERM_CRM_READ_ALL, PERM_DOCUMENTS_READ_ALL,
    PERM_FINANCE_READ, PERM_FINANCE_WRITE, PERM_OFFICE_MANAGE, PERM_OFFICE_PRINCIPAL,
    PERM_PROCESSES_READ_ALL, PERM_PUBLICATIONS_READ_ALL, PERM_TASKS_READ_ALL,
};
use crate::state::{find_dangerous_key, sanitize_state, validate_state, CURRENT_SCHEMA_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const PERM_PROCESSES_ASSIGN: &str = "processes.assign";
const PERM_SETTINGS_MANAGE: &str = "settings.manage";
const PERM_INTEGRATIONS_MANAGE: &str = "integrations.manage";
const PERM_PRIVATE_MONITORING_SELF: &str = "private_monitoring.self";

const MAX_ALIAS_HOPS: usize = 32;

/// Coleções esvaziadas para o papel legado `secretary` (espelho de
/// `SECRETARY_RESTRICTED_COLLECTIONS` do Senda).
pub const SECRETARY_RESTRICTED_COLLECTIONS: [&str; 9] = [
    "intimations",
    "communications",
    "calculations",
    "terms",
    "audit",
    "officeExpenses",
    "financialEntries",
    "officeRecurringExpenses",
    "officeImportRules",
];

/// Campos processuais removidos para o papel `secretary` e para qualquer
/// principal sem permissão de leitura financeira.
pub const SECRETARY_REDACTED_PROCESS_FIELDS: [&str; 13] = [
    "feeType",
    "feePercentage",
    "feeAmount",
    "feeMonthly",
    "feeStatus",
    "feeNotes",
    "feeInstallments",
    "receipts",
    "expenses",
    "requisitionType",
    "requisitionAmount",
    "requisitionBank",
    "requisitionStatus",
];

/// Coleções financeiras oficiais do escritório.
pub const FINANCE_COLLECTIONS: [&str; 4] = [
    "officeExpenses",
    "financialEntries",
    "officeRecurringExpenses",
    "officeImportRules",
];

/// Coleções financeiras opcionais adicionais reconhecidas quando presentes no JSON.
const OPTIONAL_FINANCE_COLLECTIONS: [&str; 4] =
    ["invoices", "accounts", "receipts", "feeInstallments"];

/// Coleções adicionais vinculadas a processos reconhecidas quando presentes no JSON.
const EXTRA_LINKED_COLLECTIONS: [&str; 3] = ["movements", "notes", "deadlines"];

/// Sub-coleções aninhadas dentro de um processo visível sujeitas a filtro privado/suprimido.
const NESTED_PROCESS_COLLECTIONS: [&str; 8] = [
    "movements",
    "notes",
    "deadlines",
    "events",
    "documents",
    "tasks",
    "publications",
    "intimations",
];

/// Chaves financeiras extras protegidas em processos (além de
/// [`PROCESS_FINANCE_FIELDS`] e [`SECRETARY_REDACTED_PROCESS_FIELDS`]).
const EXTRA_PROCESS_FINANCIAL_KEYS: [&str; 8] = [
    "financialSummary",
    "honorarios",
    "fees",
    "billing",
    "balance",
    "accounts",
    "payments",
    "invoices",
];

/// Chaves financeiras protegidas em contatos e leads.
const CONTACT_FINANCIAL_KEYS: [&str; 13] = [
    "financialSummary",
    "feeTotal",
    "totalBilled",
    "totalPaid",
    "pendingAmount",
    "balance",
    "honorarios",
    "fees",
    "invoices",
    "payments",
    "receipts",
    "expenses",
    "billing",
];

/// Blocos financeiros de topo protegidos por permissão financeira.
const TOP_LEVEL_FINANCIAL_BLOCKS: [&str; 7] = [
    "financialSummary",
    "financePortfolio",
    "financialInsights",
    "financeTotals",
    "billingSummary",
    "revenueSummary",
    "accountsSummary",
];

/// Chaves financeiras dentro de objetos de resumo/insights (`insights`, `stats`, `officeStats`).
const INSIGHT_FINANCIAL_KEYS: [&str; 12] = [
    "finance",
    "financial",
    "financialSummary",
    "financePortfolio",
    "financialInsights",
    "revenue",
    "revenueSummary",
    "fees",
    "expenses",
    "billing",
    "billingSummary",
    "portfolio",
];

/// Chaves de `settings` graváveis por não administradores (espelho de
/// `NON_ADMIN_WRITABLE_SETTINGS_KEYS` do Senda).
pub const NON_ADMIN_WRITABLE_SETTINGS_KEYS: [&str; 7] = [
    "activityInboxAcknowledged",
    "dismissedBanner",
    "guidedTourSeen",
    "a1Choice",
    "kanbanColumns",
    "dashboardWidgets",
    "processDiscoverySuppressions",
];

/// Chaves de `settings` apenas legíveis por não administradores (interface/exibição).
pub const NON_ADMIN_READABLE_SETTINGS_KEYS: [&str; 8] = [
    "officeName",
    "officeSlogan",
    "deadlineMode",
    "suspensions",
    "documentNamingTemplate",
    "demoMode",
    "calendarConfigured",
    "collectorConfigured",
];

/// Campos públicos de resumo de `sources` visíveis sem `integrations.manage`/`settings.manage`.
const PUBLIC_SOURCE_KEYS: [&str; 7] = [
    "id",
    "name",
    "short",
    "method",
    "status",
    "lastCheck",
    "detail",
];

/// Coleções permitidas para criação de registros privados quando habilitado pela política.
const DEFAULT_PRIVATE_ALLOWED_COLLECTIONS: [&str; 6] = [
    "processes",
    "tasks",
    "agenda",
    "contacts",
    "documents",
    "calculations",
];

/// Chaves normalizadas (minúsculas, sem `_`/`-`) consideradas credenciais/segredos residuais.
const CREDENTIAL_SECRET_KEYS: [&str; 31] = [
    "geminiapikey",
    "openaiapikey",
    "anthropicapikey",
    "datajudapikey",
    "apikey",
    "apisecret",
    "accesstoken",
    "refreshtoken",
    "clientsecret",
    "bearertoken",
    "webhooksecret",
    "smtppassword",
    "smtppass",
    "password",
    "passwordhash",
    "totpsecret",
    "privatekey",
    "pfxpassword",
    "certificatepassword",
    "sessionsecret",
    "encryptionkey",
    "bootstraptoken",
    "boottoken",
    "bottoken",
    "authtoken",
    "secretkey",
    "csrftoken",
    "idtoken",
    "apikeyencrypted",
    "credentialsecret",
    "masterkey",
];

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

    /// Mapeia o papel legado para [`PrincipalRole`] usando [`legacy_role_to_office_role`]
    /// apenas para `master_admin` e `admin`; qualquer outro valor desconhecido
    /// permanece [`PrincipalRole::Unknown`] (fail-closed).
    pub fn from_legacy_strict(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "master_admin" | "admin" => {
                PrincipalRole::from_role_str(legacy_role_to_office_role(raw.trim()))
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
    /// Registro suprimido da captura (`captureSuppressed: true`) ou alias (`mergedInto`).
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
    /// Nunca libera processo `private` de terceiro nem `captureSuppressed`.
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
        let Some(rec_ws) = trimmed_field(record, "workspaceId") else {
            return true;
        };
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
    ///
    /// Inclui workspace, `user_id`, `username`, modo de acesso, papel efetivo,
    /// bandeira de titularidade, bloqueio financeiro, equipes, processos
    /// explicitamente liberados e permissões efetivas ordenadas.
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

/// Contadores determinísticos do que foi ocultado ou redigido na projeção
/// (ou restaurado em `merge_projected_write`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectionStats {
    /// Processos ocultados.
    pub hidden_processes: usize,
    /// Registros ocultados por escopo privado alheio (ou sem dono).
    pub hidden_private: usize,
    /// Registros ocultados por `captureSuppressed: true`.
    pub hidden_suppressed: usize,
    /// Publicações ocultadas por serem aliases (`mergedInto`).
    pub hidden_aliases: usize,
    /// Registros dependentes ocultados em cascata por vínculo com processo/registro oculto.
    pub hidden_cascade: usize,
    /// Registros ocultados por falta de permissão/papel/atribuição.
    pub hidden_unauthorized: usize,
    /// Registros financeiros ocultados ou restaurados.
    pub hidden_financial_records: usize,
    /// Campos/blocos financeiros removidos ou restaurados.
    pub redacted_financial_fields: usize,
    /// Referências a processos ocultos removidas/restauradas em listas (ex.: `relatedProcessNumbers`).
    pub redacted_references: usize,
    /// Chaves de credenciais/segredos residuais removidas.
    pub redacted_secret_keys: usize,
    /// Chaves administrativas de `settings` removidas/restauradas.
    pub redacted_settings_keys: usize,
    /// Entradas da trilha de auditoria ocultadas/restauradas.
    pub hidden_audit_entries: usize,
    /// Chaves de `configuration` ocultadas/restauradas.
    pub hidden_configuration_keys: usize,
    /// Sub-itens ocultos dentro de processos visíveis (ex.: notas/movimentos privados).
    pub hidden_nested_items: usize,
    /// Campos extras de `sources` removidos/restaurados.
    pub redacted_source_fields: usize,
}

impl ProjectionStats {
    /// Soma total de ocultações e redações contabilizadas.
    pub fn total_hidden_or_redacted(&self) -> usize {
        self.hidden_processes
            + self.hidden_private
            + self.hidden_suppressed
            + self.hidden_aliases
            + self.hidden_cascade
            + self.hidden_unauthorized
            + self.hidden_financial_records
            + self.redacted_financial_fields
            + self.redacted_references
            + self.redacted_secret_keys
            + self.redacted_settings_keys
            + self.hidden_audit_entries
            + self.hidden_configuration_keys
            + self.hidden_nested_items
            + self.redacted_source_fields
    }
}

/// Resultado de [`project_state_for_principal`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectionResult {
    /// Estado JSON projetado, sanitizado e válido sob `validate_state`.
    pub state: Value,
    /// Contadores de ocultação e redação aplicados.
    pub stats: ProjectionStats,
    /// Tag determinística do principal usada na projeção (para `ETag`).
    pub principal_tag: String,
}

/// Política de mesclagem segura aplicada em [`merge_projected_write`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteMergePolicy {
    /// Permite que advogado elegível (`private_monitoring.self`) crie novos
    /// registros `scope: "private"` carimbados com o próprio identificador.
    #[serde(default)]
    pub allow_private_creation: bool,
    /// Permite criação de novos termos de monitoramento privados quando elegível.
    #[serde(default)]
    pub allow_private_term_creation: bool,
    /// Permite anexar novas entradas de auditoria (nunca remover/alterar existentes).
    #[serde(default = "default_true")]
    pub allow_client_audit_append: bool,
    /// Trata `documents` como autoridade exclusiva do servidor (recusa mutação).
    #[serde(default)]
    pub server_authoritative_documents: bool,
    /// Trata `communications` como autoridade exclusiva do servidor (recusa mutação).
    #[serde(default)]
    pub server_authoritative_communications: bool,
    /// Permite alteração de configurações administrativas por quem possui
    /// `office.manage` ou `settings.manage`.
    #[serde(default = "default_true")]
    pub allow_admin_settings_write: bool,
    /// Coleções habilitadas para criação de novos registros privados.
    #[serde(default = "default_private_collections")]
    pub allowed_private_collections: BTreeSet<String>,
}

fn default_true() -> bool {
    true
}

fn default_private_collections() -> BTreeSet<String> {
    DEFAULT_PRIVATE_ALLOWED_COLLECTIONS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

impl Default for WriteMergePolicy {
    fn default() -> Self {
        Self {
            allow_private_creation: false,
            allow_private_term_creation: false,
            allow_client_audit_append: true,
            server_authoritative_documents: false,
            server_authoritative_communications: false,
            allow_admin_settings_write: true,
            allowed_private_collections: default_private_collections(),
        }
    }
}

impl WriteMergePolicy {
    /// Política estrita equivalente ao flush do servidor: bloqueia mutações
    /// diretas em `documents` e `communications` e impede criação privada.
    pub fn strict() -> Self {
        Self {
            allow_private_creation: false,
            allow_private_term_creation: false,
            allow_client_audit_append: true,
            server_authoritative_documents: true,
            server_authoritative_communications: true,
            allow_admin_settings_write: true,
            allowed_private_collections: default_private_collections(),
        }
    }
}

/// Resultado de [`merge_projected_write`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteMergeResult {
    /// Estado final mesclado, sanitizado e validado em schema 12.
    pub state: Value,
    /// Contadores dos registros/campos ocultos re-incorporados do estado persistido.
    pub restored: ProjectionStats,
    /// Coleções/blocos efetivamente alterados pelo principal (ordenados).
    pub modified_collections: Vec<String>,
    /// Quantidade de chaves de segredos residuais descartadas na gravação.
    pub stripped_secret_keys: usize,
}

/// Erros tipados da projeção de leitura e da guarda de escrita.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ProjectionError {
    /// Estado inválido ou violação de contrato (schema 12 / chave perigosa).
    InvalidState(String),
    /// Tentativa de gravar/colidir com `id` (ou `externalId`) de registro oculto.
    HiddenRecordCollision {
        /// Nome da coleção ou bloco.
        collection: String,
        /// Identificador conflitante.
        record_id: String,
    },
    /// Tentativa de mutação sem permissão ou remoção/alteração de trilha protegida.
    UnauthorizedMutation {
        /// Coleção, campo ou bloco alvo.
        target: String,
        /// Motivo legível em português do Brasil.
        reason: String,
    },
}

impl ProjectionError {
    /// Código HTTP sugerido para a camada de servidor.
    pub fn status_code(&self) -> u16 {
        match self {
            ProjectionError::InvalidState(_) => 400,
            ProjectionError::HiddenRecordCollision { .. } => 409,
            ProjectionError::UnauthorizedMutation { .. } => 403,
        }
    }

    fn unauthorized(target: impl Into<String>, reason: impl Into<String>) -> Self {
        ProjectionError::UnauthorizedMutation {
            target: target.into(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProjectionError::InvalidState(msg) => write!(f, "{msg}"),
            ProjectionError::HiddenRecordCollision {
                collection,
                record_id,
            } => write!(
                f,
                "Conflito com registro oculto em '{collection}' (id: '{record_id}')."
            ),
            ProjectionError::UnauthorizedMutation { target, reason } => {
                write!(f, "Mutação não autorizada em '{target}': {reason}")
            }
        }
    }
}

impl std::error::Error for ProjectionError {}

// ---------------------------------------------------------------------------
// Auxiliares internos de acesso e classificação
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HideReason {
    Visible,
    Private,
    Suppressed,
    Alias,
    Cascade,
    Unauthorized,
}

impl HideReason {
    fn record_in(self, stats: &mut ProjectionStats, is_process: bool) {
        if self == HideReason::Visible {
            return;
        }
        if is_process {
            stats.hidden_processes += 1;
        }
        match self {
            HideReason::Visible => {}
            HideReason::Private => stats.hidden_private += 1,
            HideReason::Suppressed => stats.hidden_suppressed += 1,
            HideReason::Alias => stats.hidden_aliases += 1,
            HideReason::Cascade => stats.hidden_cascade += 1,
            HideReason::Unauthorized => stats.hidden_unauthorized += 1,
        }
    }
}

fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn trimmed_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    str_field(value, key)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn bool_field(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn is_suppressed(record: &Value) -> bool {
    bool_field(record, "captureSuppressed")
}

fn is_alias(record: &Value) -> bool {
    trimmed_field(record, "mergedInto").is_some()
}

fn record_private_info(record: &Value) -> (bool, Option<String>) {
    let scope = str_field(record, "scope");
    let private_owner = str_field(record, "privateOwnerUserId");
    let owner = str_field(record, "ownerUserId");
    let is_private = is_private_scope(scope, private_owner, owner);
    let effective_owner = private_owner_of(private_owner, owner).or_else(|| {
        if is_private {
            trimmed_field(record, "createdByUserId").map(str::to_string)
        } else {
            None
        }
    });
    (is_private, effective_owner)
}

/// Classifica o escopo de visibilidade de um registro individual.
pub fn classify_visibility(record: &Value) -> VisibilityScope {
    if is_suppressed(record) || is_alias(record) {
        return VisibilityScope::Suppressed;
    }
    let (is_private, _) = record_private_info(record);
    if is_private {
        VisibilityScope::Private
    } else {
        VisibilityScope::Office
    }
}

fn check_private_access(record: &Value, principal: &PrincipalContext) -> Option<HideReason> {
    let (is_private, owner) = record_private_info(record);
    if !is_private {
        return None;
    }
    if principal.is_unknown() || principal.is_secretary_restricted() {
        return Some(HideReason::Private);
    }
    match owner.as_deref() {
        Some(owner_id) if principal.matches_identity(owner_id) => None,
        _ => Some(HideReason::Private),
    }
}

fn is_credential_secret_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect();
    CREDENTIAL_SECRET_KEYS.contains(&normalized.as_str())
}

fn is_process_financial_key(key: &str) -> bool {
    PROCESS_FINANCE_FIELDS.contains(&key)
        || SECRETARY_REDACTED_PROCESS_FIELDS.contains(&key)
        || EXTRA_PROCESS_FINANCIAL_KEYS.contains(&key)
}

fn is_contact_financial_key(key: &str) -> bool {
    CONTACT_FINANCIAL_KEYS.contains(&key)
}

fn is_insight_financial_key(key: &str) -> bool {
    INSIGHT_FINANCIAL_KEYS.contains(&key)
}

fn is_header_secret_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "x-api-key" | "cookie" | "set-cookie"
    )
}

fn strip_credential_secrets(value: &Value, in_headers: bool) -> (Value, usize) {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            let mut stripped = 0usize;
            for (key, item) in map {
                if is_credential_secret_key(key) || (in_headers && is_header_secret_key(key)) {
                    stripped += 1;
                    continue;
                }
                let child_headers = key.eq_ignore_ascii_case("headers");
                let (clean, count) = strip_credential_secrets(item, child_headers);
                stripped += count;
                out.insert(key.clone(), clean);
            }
            (Value::Object(out), stripped)
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            let mut stripped = 0usize;
            for item in items {
                let (clean, count) = strip_credential_secrets(item, in_headers);
                stripped += count;
                out.push(clean);
            }
            (Value::Array(out), stripped)
        }
        other => (other.clone(), 0),
    }
}

fn find_credential_secret_key(value: &Value, path: &str, in_headers: bool) -> Option<String> {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if is_credential_secret_key(key) || (in_headers && is_header_secret_key(key)) {
                    return Some(child_path);
                }
                let child_headers = key.eq_ignore_ascii_case("headers");
                if let Some(found) = find_credential_secret_key(item, &child_path, child_headers) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child_path = format!("{path}[{idx}]");
                if let Some(found) = find_credential_secret_key(item, &child_path, in_headers) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn stable_json_string(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

fn record_lookup_keys(record: &Value) -> Vec<String> {
    let mut keys = Vec::new();
    for field in ["id", "externalId"] {
        if let Some(k) = trimmed_field(record, field) {
            if !keys.iter().any(|existing| existing == k) {
                keys.push(k.to_string());
            }
        }
    }
    keys
}

fn record_primary_id(record: &Value) -> Option<String> {
    trimmed_field(record, "id")
        .or_else(|| trimmed_field(record, "externalId"))
        .map(str::to_string)
}

fn grant_expiry_ms(grant: &Value) -> Option<i64> {
    if let Some(ms) = grant.get("expiresAtMs").and_then(Value::as_i64) {
        return Some(ms);
    }
    let raw = trimmed_field(grant, "expiresAt")?;
    if let Ok(num) = raw.parse::<i64>() {
        return (num > 0).then_some(num);
    }
    if raw.len() == 10 && is_valid_date_only(raw) {
        return date_only_end_of_day_brt_ms(raw);
    }
    parse_iso_timestamp_ms(raw)
}

fn grant_valid(grant: &Value, principal: &PrincipalContext) -> bool {
    let Some(uid) = trimmed_field(grant, "userId") else {
        return false;
    };
    if !principal.matches_identity(uid) {
        return false;
    }
    match grant_expiry_ms(grant) {
        Some(expiry) => expiry > principal.now_ms,
        // Texto de expiração inválido falha fechado; ausência de expiração autoriza.
        None => trimmed_field(grant, "expiresAt").is_none(),
    }
}

// ---------------------------------------------------------------------------
// Índices construídos exclusivamente a partir do estado persistido completo
// ---------------------------------------------------------------------------

struct ProcessIndex<'a> {
    by_id: BTreeMap<String, &'a Value>,
    by_number: BTreeMap<String, &'a Value>,
}

impl<'a> ProcessIndex<'a> {
    fn build(processes: &'a [Value]) -> Self {
        let mut by_id: BTreeMap<String, &'a Value> = BTreeMap::new();
        let mut by_number: BTreeMap<String, &'a Value> = BTreeMap::new();

        for process in processes {
            if !process.is_object() {
                continue;
            }
            for field in ["id", "processId"] {
                if let Some(id) = trimmed_field(process, field) {
                    by_id.entry(id.to_string()).or_insert(process);
                }
            }
            if is_suppressed(process) {
                // ID explícito resolve o suprimido (para bloquear dependentes),
                // mas número CNJ pula suprimidos para não sombrear o processo do escritório.
                continue;
            }
            let (curr_private, _) = record_private_info(process);
            for field in ["number", "processNumber"] {
                let Some(raw) = trimmed_field(process, field) else {
                    continue;
                };
                let digits = clean_cnj(raw);
                for key in [raw.to_string(), digits] {
                    if key.is_empty() {
                        continue;
                    }
                    let replace = match by_number.get(&key) {
                        None => true,
                        Some(existing) => {
                            let (existing_private, _) = record_private_info(existing);
                            existing_private && !curr_private
                        }
                    };
                    if replace {
                        by_number.insert(key, process);
                    }
                }
            }
        }
        Self { by_id, by_number }
    }

    fn by_explicit_id(&self, id: &str) -> Option<&'a Value> {
        let key = id.trim();
        if key.is_empty() {
            None
        } else {
            self.by_id.get(key).copied()
        }
    }

    fn by_number_or_digits(&self, raw: &str) -> Option<&'a Value> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(found) = self.by_number.get(trimmed) {
            return Some(*found);
        }
        let digits = clean_cnj(trimmed);
        if !digits.is_empty() {
            return self.by_number.get(&digits).copied();
        }
        None
    }

    fn find_for_record(&self, record: &Value) -> Option<&'a Value> {
        if !record.is_object() {
            return None;
        }
        if let Some(id) = trimmed_field(record, "processId") {
            if let Some(found) = self.by_explicit_id(id) {
                return Some(found);
            }
            // Se um processId foi informado, tenta também como número caso legado.
            if let Some(found) = self.by_number_or_digits(id) {
                return Some(found);
            }
        }
        for field in ["process", "processNumber"] {
            if let Some(raw) = trimmed_field(record, field) {
                if let Some(found) = self.by_explicit_id(raw) {
                    return Some(found);
                }
                if let Some(found) = self.by_number_or_digits(raw) {
                    return Some(found);
                }
            }
        }
        None
    }
}

struct ContactIndex<'a> {
    by_id: BTreeMap<String, &'a Value>,
}

impl<'a> ContactIndex<'a> {
    fn build(contacts: &'a [Value]) -> Self {
        let mut by_id = BTreeMap::new();
        for contact in contacts {
            if !contact.is_object() {
                continue;
            }
            if let Some(id) = trimmed_field(contact, "id") {
                by_id.entry(id.to_string()).or_insert(contact);
            }
        }
        Self { by_id }
    }

    fn get(&self, id: &str) -> Option<&'a Value> {
        let key = id.trim();
        if key.is_empty() {
            None
        } else {
            self.by_id.get(key).copied()
        }
    }
}

struct AccessContext<'a> {
    principal: &'a PrincipalContext,
    process_index: ProcessIndex<'a>,
    contact_index: ContactIndex<'a>,
    alias_targets: BTreeMap<String, String>,
    hidden_process_ids: BTreeSet<String>,
    hidden_process_numbers: BTreeSet<String>,
    hidden_publication_ids: BTreeSet<String>,
    hidden_contact_ids: BTreeSet<String>,
    visible_publication_ids: BTreeSet<String>,
}

impl<'a> AccessContext<'a> {
    fn build(persisted: &'a Map<String, Value>, principal: &'a PrincipalContext) -> Self {
        let processes = persisted
            .get("processes")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let contacts = persisted
            .get("contacts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let intimations = persisted
            .get("intimations")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let process_index = ProcessIndex::build(processes);
        let contact_index = ContactIndex::build(contacts);
        let mut alias_targets = BTreeMap::new();
        for pub_item in intimations {
            if let Some(target) = trimmed_field(pub_item, "mergedInto") {
                for key in record_lookup_keys(pub_item) {
                    alias_targets.insert(key, target.to_string());
                }
            }
        }

        let mut hidden_process_ids = BTreeSet::new();
        let mut hidden_process_numbers = BTreeSet::new();
        let mut visible_process_numbers = BTreeSet::new();
        for process in processes {
            if !process.is_object() {
                continue;
            }
            let reason = eval_process_access(process, principal);
            if reason == HideReason::Visible {
                for field in ["number", "processNumber"] {
                    if let Some(raw) = trimmed_field(process, field) {
                        visible_process_numbers.insert(raw.to_string());
                        let digits = clean_cnj(raw);
                        if !digits.is_empty() {
                            visible_process_numbers.insert(digits);
                        }
                    }
                }
            } else {
                for key in record_lookup_keys(process) {
                    hidden_process_ids.insert(key);
                }
                if let Some(pid) = trimmed_field(process, "processId") {
                    hidden_process_ids.insert(pid.to_string());
                }
                for field in ["number", "processNumber"] {
                    if let Some(raw) = trimmed_field(process, field) {
                        hidden_process_numbers.insert(raw.to_string());
                        let digits = clean_cnj(raw);
                        if !digits.is_empty() {
                            hidden_process_numbers.insert(digits);
                        }
                    }
                }
            }
        }
        // Se um processo visível do escritório compartilha o mesmo CNJ de um
        // processo privado/suprimido, o CNJ em si não deve ser tratado como oculto.
        hidden_process_numbers.retain(|n| !visible_process_numbers.contains(n));

        let mut ctx = Self {
            principal,
            process_index,
            contact_index,
            alias_targets,
            hidden_process_ids,
            hidden_process_numbers,
            hidden_publication_ids: BTreeSet::new(),
            hidden_contact_ids: BTreeSet::new(),
            visible_publication_ids: BTreeSet::new(),
        };

        for pub_item in intimations {
            if !pub_item.is_object() {
                continue;
            }
            let reason = ctx.eval_publication_access(pub_item);
            if reason == HideReason::Visible {
                for key in record_lookup_keys(pub_item) {
                    ctx.visible_publication_ids.insert(key);
                }
            } else if reason != HideReason::Alias {
                for key in record_lookup_keys(pub_item) {
                    ctx.hidden_publication_ids.insert(key);
                }
            }
        }

        for contact in contacts {
            if !contact.is_object() {
                continue;
            }
            let reason = ctx.eval_contact_access(contact);
            if reason != HideReason::Visible {
                for key in record_lookup_keys(contact) {
                    ctx.hidden_contact_ids.insert(key);
                }
            }
        }

        ctx
    }

    fn resolve_alias_target(&self, id: &str) -> String {
        let mut current = id.trim().to_string();
        let mut seen = BTreeSet::new();
        for _ in 0..MAX_ALIAS_HOPS {
            if !seen.insert(current.clone()) {
                break;
            }
            match self.alias_targets.get(&current) {
                Some(next) => current = next.clone(),
                None => break,
            }
        }
        current
    }

    fn references_hidden_publication(&self, record: &Value) -> bool {
        for field in [
            "publicationId",
            "intimationId",
            "sourceIntimationId",
            "linkedIntimationId",
            "intimationKey",
        ] {
            let Some(raw) = trimmed_field(record, field) else {
                continue;
            };
            let resolved = self.resolve_alias_target(raw);
            if self.hidden_publication_ids.contains(raw)
                || self.hidden_publication_ids.contains(&resolved)
            {
                return true;
            }
        }
        false
    }

    fn is_hidden_process_ref(&self, raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(process) = self.process_index.by_explicit_id(trimmed) {
            return eval_process_access(process, self.principal) != HideReason::Visible;
        }
        if self.hidden_process_ids.contains(trimmed) {
            return true;
        }
        let digits = clean_cnj(trimmed);
        self.hidden_process_numbers.contains(trimmed)
            || (!digits.is_empty() && self.hidden_process_numbers.contains(&digits))
    }

    fn process_link_state<'b>(&'b self, record: &Value) -> ProcessLink<'b> {
        if let (Some(owner_type), Some(owner_id)) = (
            trimmed_field(record, "ownerType"),
            trimmed_field(record, "ownerId"),
        ) {
            if owner_type.eq_ignore_ascii_case("process") {
                return match self.process_index.by_explicit_id(owner_id) {
                    Some(process) => ProcessLink::Found(process),
                    None => ProcessLink::MissingExplicit,
                };
            }
        }
        if let Some(pid) = trimmed_field(record, "processId") {
            if let Some(process) = self.process_index.by_explicit_id(pid) {
                return ProcessLink::Found(process);
            }
            if let Some(process) = self.process_index.by_number_or_digits(pid) {
                return ProcessLink::Found(process);
            }
            // processId explícito não resolvido falha fechado (evita órfão vazando dados).
            return ProcessLink::MissingExplicit;
        }
        if let Some(process) = self.process_index.find_for_record(record) {
            return ProcessLink::Found(process);
        }
        ProcessLink::None
    }

    fn explicit_contact_link<'b>(&'b self, record: &Value) -> ContactLink<'b> {
        if let (Some(owner_type), Some(owner_id)) = (
            trimmed_field(record, "ownerType"),
            trimmed_field(record, "ownerId"),
        ) {
            if owner_type.eq_ignore_ascii_case("contact") {
                return match self.contact_index.get(owner_id) {
                    Some(contact) => ContactLink::Found(contact),
                    None => ContactLink::MissingExplicit,
                };
            }
        }
        ContactLink::None
    }

    fn eval_linked_process(&self, process: &Value) -> HideReason {
        let reason = eval_process_access(process, self.principal);
        match reason {
            HideReason::Visible => HideReason::Visible,
            HideReason::Suppressed => HideReason::Suppressed,
            _ => HideReason::Cascade,
        }
    }

    fn eval_task_access(&self, task: &Value) -> HideReason {
        if !task.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(task) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(task) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(task, self.principal) {
            return reason;
        }
        let (is_private, _) = record_private_info(task);
        if is_private {
            if let ProcessLink::Found(p) = self.process_link_state(task) {
                let proc_reason = self.eval_linked_process(p);
                if proc_reason != HideReason::Visible {
                    return proc_reason;
                }
            }
            if self.references_hidden_publication(task) {
                return HideReason::Cascade;
            }
            return HideReason::Visible;
        }
        if self.references_hidden_publication(task) {
            return HideReason::Cascade;
        }
        match self.process_link_state(task) {
            ProcessLink::MissingExplicit => return HideReason::Cascade,
            ProcessLink::Found(p) => {
                let proc_reason = self.eval_linked_process(p);
                if proc_reason != HideReason::Visible {
                    return proc_reason;
                }
                return HideReason::Visible;
            }
            ProcessLink::None => {}
        }
        if self.principal.access_mode == AccessMode::Shadow {
            return HideReason::Visible;
        }
        if self.principal.has_permission(PERM_TASKS_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE)
        {
            return HideReason::Visible;
        }
        if let Some(assignee) = trimmed_field(task, "assigneeUserId") {
            if self.principal.matches_identity(assignee) {
                return HideReason::Visible;
            }
        }
        if task
            .get("followerUserIds")
            .and_then(Value::as_array)
            .is_some_and(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .any(|id| self.principal.matches_identity(id))
            })
        {
            return HideReason::Visible;
        }
        HideReason::Unauthorized
    }

    fn eval_publication_access(&self, item: &Value) -> HideReason {
        if !item.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(item) {
            return HideReason::Suppressed;
        }
        if is_alias(item) {
            return HideReason::Alias;
        }
        if self.principal.is_unknown() || self.principal.is_secretary_restricted() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(item) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(item, self.principal) {
            return reason;
        }
        let (is_private, _) = record_private_info(item);
        match self.process_link_state(item) {
            ProcessLink::MissingExplicit => return HideReason::Cascade,
            ProcessLink::Found(p) => {
                let proc_reason = self.eval_linked_process(p);
                if proc_reason != HideReason::Visible {
                    return proc_reason;
                }
                return HideReason::Visible;
            }
            ProcessLink::None => {}
        }
        if is_private {
            return HideReason::Visible;
        }
        if self.principal.access_mode == AccessMode::Shadow {
            return HideReason::Visible;
        }
        if self.principal.has_permission(PERM_PUBLICATIONS_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE)
        {
            HideReason::Visible
        } else {
            HideReason::Unauthorized
        }
    }

    fn eval_contact_access(&self, contact: &Value) -> HideReason {
        if !contact.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(contact) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(contact) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(contact, self.principal) {
            return reason;
        }
        let (is_private, _) = record_private_info(contact);
        match self.process_link_state(contact) {
            ProcessLink::MissingExplicit => return HideReason::Cascade,
            ProcessLink::Found(p) => {
                let (proc_private, _) = record_private_info(p);
                let proc_reason = self.eval_linked_process(p);
                if proc_reason != HideReason::Visible {
                    // Processo privado alheio/suprimido/inacessível vinculado diretamente bloqueia o contato.
                    if proc_private || is_suppressed(p) || !self.has_broad_client_read() {
                        return proc_reason;
                    }
                } else {
                    return HideReason::Visible;
                }
            }
            ProcessLink::None => {}
        }
        if is_private {
            return HideReason::Visible;
        }
        let (visible_refs, hidden_refs, hidden_priv_or_sup) = self.contact_ref_counts(contact);
        if hidden_priv_or_sup > 0 && visible_refs == 0 {
            return HideReason::Cascade;
        }
        if hidden_refs > 0 && visible_refs == 0 && !self.has_broad_client_read() {
            return HideReason::Cascade;
        }
        if self.principal.access_mode == AccessMode::Shadow {
            if hidden_refs > 0 && visible_refs == 0 && !self.has_broad_client_read() {
                return HideReason::Cascade;
            }
            return HideReason::Visible;
        }
        if self.has_broad_client_read() {
            return HideReason::Visible;
        }
        if visible_refs > 0 {
            return HideReason::Visible;
        }
        if self.principal.is_secretary_restricted() {
            return HideReason::Visible;
        }
        HideReason::Unauthorized
    }

    fn has_broad_client_read(&self) -> bool {
        self.principal.has_permission(PERM_CLIENTS_READ_ALL)
            || self.principal.has_permission(PERM_CRM_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE)
    }

    fn contact_ref_counts(&self, contact: &Value) -> (usize, usize, usize) {
        let mut visible = 0usize;
        let mut hidden = 0usize;
        let mut hidden_priv_or_sup = 0usize;
        for field in ["relatedProcessNumbers", "linkedProcessIds"] {
            let Some(arr) = contact.get(field).and_then(Value::as_array) else {
                continue;
            };
            for item in arr {
                let Some(raw) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };
                if self.is_hidden_process_ref(raw) {
                    hidden += 1;
                    let proc_opt = self
                        .process_index
                        .by_explicit_id(raw)
                        .or_else(|| self.process_index.by_number_or_digits(raw));
                    let is_priv_or_sup = proc_opt.is_some_and(|p| {
                        is_suppressed(p) || check_private_access(p, self.principal).is_some()
                    });
                    if is_priv_or_sup {
                        hidden_priv_or_sup += 1;
                    }
                } else if self.process_index.by_explicit_id(raw).is_some()
                    || self.process_index.by_number_or_digits(raw).is_some()
                {
                    visible += 1;
                }
            }
        }
        (visible, hidden, hidden_priv_or_sup)
    }

    fn eval_agenda_access(&self, event: &Value) -> HideReason {
        if !event.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(event) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(event) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(event, self.principal) {
            return reason;
        }
        let (is_private, _) = record_private_info(event);
        if self.references_hidden_publication(event) {
            return HideReason::Cascade;
        }
        match self.process_link_state(event) {
            ProcessLink::MissingExplicit => return HideReason::Cascade,
            ProcessLink::Found(p) => {
                let proc_reason = self.eval_linked_process(p);
                if proc_reason != HideReason::Visible {
                    return proc_reason;
                }
                return HideReason::Visible;
            }
            ProcessLink::None => {}
        }
        if is_private {
            return HideReason::Visible;
        }
        if self.principal.access_mode == AccessMode::Shadow {
            return HideReason::Visible;
        }
        if self.principal.has_permission(PERM_AGENDA_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE)
        {
            return HideReason::Visible;
        }
        if let Some(assignee) = trimmed_field(event, "assigneeUserId") {
            if self.principal.matches_identity(assignee) {
                return HideReason::Visible;
            }
        }
        if event
            .get("followerUserIds")
            .and_then(Value::as_array)
            .is_some_and(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .any(|id| self.principal.matches_identity(id))
            })
        {
            return HideReason::Visible;
        }
        HideReason::Unauthorized
    }

    fn eval_document_access(&self, doc: &Value) -> HideReason {
        if !doc.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(doc) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(doc) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(doc, self.principal) {
            return reason;
        }
        if self.references_hidden_publication(doc) {
            return HideReason::Cascade;
        }
        let broad_read = self.principal.has_permission(PERM_DOCUMENTS_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE);

        // Vínculo explícito de contato ou processo falha fechado se não resolver
        // ou se apontar para registro privado alheio/suprimido.
        let explicit_contact = match self.explicit_contact_link(doc) {
            ContactLink::MissingExplicit => return HideReason::Cascade,
            ContactLink::Found(c) => {
                if is_suppressed(c) {
                    return HideReason::Suppressed;
                }
                if check_private_access(c, self.principal).is_some() {
                    return HideReason::Cascade;
                }
                Some(c)
            }
            ContactLink::None => None,
        };

        let explicit_process = match self.process_link_state(doc) {
            ProcessLink::MissingExplicit => return HideReason::Cascade,
            ProcessLink::Found(p) => {
                let (proc_private, _) = record_private_info(p);
                let proc_reason = self.eval_linked_process(p);
                if proc_reason != HideReason::Visible
                    && (proc_private || is_suppressed(p) || !broad_read)
                {
                    return proc_reason;
                }
                Some(p)
            }
            ProcessLink::None => None,
        };

        let (is_private, _) = record_private_info(doc);
        if is_private {
            return HideReason::Visible;
        }
        if self.principal.access_mode == AccessMode::Shadow {
            return HideReason::Visible;
        }
        if broad_read {
            return HideReason::Visible;
        }
        if let Some(c) = explicit_contact {
            if self.eval_contact_access(c) == HideReason::Visible {
                return HideReason::Visible;
            }
        }
        if let Some(p) = explicit_process {
            if eval_process_access(p, self.principal) == HideReason::Visible {
                return HideReason::Visible;
            }
        }
        if self.principal.is_secretary_restricted()
            && explicit_process.is_none()
            && explicit_contact.is_none()
        {
            return HideReason::Visible;
        }
        HideReason::Unauthorized
    }

    fn eval_calculation_access(&self, calc: &Value) -> HideReason {
        if !calc.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(calc) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || self.principal.is_secretary_restricted() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(calc) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(calc, self.principal) {
            return reason;
        }
        let (is_private, _) = record_private_info(calc);
        let linked = match self.process_link_state(calc) {
            ProcessLink::MissingExplicit => return HideReason::Cascade,
            ProcessLink::Found(p) => Some(p),
            ProcessLink::None => calc
                .get("entrada")
                .and_then(|e| self.process_index.find_for_record(e)),
        };
        if let Some(p) = linked {
            let proc_reason = self.eval_linked_process(p);
            if proc_reason != HideReason::Visible {
                return proc_reason;
            }
            return HideReason::Visible;
        }
        if is_private {
            return HideReason::Visible;
        }
        if self.principal.access_mode == AccessMode::Shadow {
            return HideReason::Visible;
        }
        if self.principal.has_permission(PERM_OFFICE_MANAGE)
            || self.principal.has_permission(PERM_PROCESSES_READ_ALL)
            || self.principal.has_permission(PERM_FINANCE_READ)
        {
            return HideReason::Visible;
        }
        if let Some(creator_id) = trimmed_field(calc, "createdByUserId") {
            if self.principal.matches_identity(creator_id) {
                return HideReason::Visible;
            }
            return HideReason::Unauthorized;
        }
        if let Some(creator) = trimmed_field(calc, "createdBy") {
            let matches_display = self
                .principal
                .display_name
                .as_deref()
                .map(str::trim)
                .is_some_and(|d| !d.is_empty() && d == creator);
            if matches_display || self.principal.matches_identity(creator) {
                return HideReason::Visible;
            }
        }
        // Fail-closed: cálculo avulso sem criador exige permissão ampla.
        HideReason::Unauthorized
    }

    fn eval_term_access(&self, term: &Value) -> HideReason {
        if !term.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(term) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || self.principal.is_secretary_restricted() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(term) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(term, self.principal) {
            return reason;
        }
        let (is_private, _) = record_private_info(term);
        if is_private {
            return HideReason::Visible;
        }
        if self.principal.access_mode == AccessMode::Shadow || self.principal.is_manager() {
            HideReason::Visible
        } else {
            HideReason::Unauthorized
        }
    }

    fn eval_linked_generic_access(&self, item: &Value) -> HideReason {
        if !item.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(item) {
            return HideReason::Suppressed;
        }
        if is_alias(item) {
            return HideReason::Alias;
        }
        if self.principal.is_unknown() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(item) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(item, self.principal) {
            return reason;
        }
        if self.references_hidden_publication(item) {
            return HideReason::Cascade;
        }
        let (is_private, _) = record_private_info(item);
        match self.process_link_state(item) {
            ProcessLink::MissingExplicit => return HideReason::Cascade,
            ProcessLink::Found(p) => {
                let proc_reason = self.eval_linked_process(p);
                if proc_reason != HideReason::Visible {
                    return proc_reason;
                }
                return HideReason::Visible;
            }
            ProcessLink::None => {}
        }
        if is_private {
            return HideReason::Visible;
        }
        if self.principal.access_mode == AccessMode::Shadow || self.principal.is_manager() {
            HideReason::Visible
        } else {
            HideReason::Unauthorized
        }
    }

    fn eval_financial_entry_access(&self, entry: &Value) -> HideReason {
        if !entry.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(entry) {
            return HideReason::Suppressed;
        }
        if !self.principal.can_read_finance() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(entry) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(entry, self.principal) {
            return reason;
        }
        match self.process_link_state(entry) {
            ProcessLink::MissingExplicit => return HideReason::Cascade,
            ProcessLink::Found(p) => {
                if is_suppressed(p) {
                    return HideReason::Suppressed;
                }
                if check_private_access(p, self.principal).is_some() {
                    return HideReason::Cascade;
                }
            }
            ProcessLink::None => {}
        }
        HideReason::Visible
    }

    fn eval_audit_entry_access(&self, entry: &Value) -> HideReason {
        if !entry.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(entry) {
            return HideReason::Suppressed;
        }
        if !self.principal.can_read_audit() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(entry) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(entry, self.principal) {
            return reason;
        }
        if self.references_hidden_publication(entry) {
            return HideReason::Cascade;
        }
        match self.process_link_state(entry) {
            ProcessLink::MissingExplicit => return HideReason::Cascade,
            ProcessLink::Found(p) => {
                if is_suppressed(p) {
                    return HideReason::Suppressed;
                }
                if check_private_access(p, self.principal).is_some() {
                    return HideReason::Cascade;
                }
            }
            ProcessLink::None => {}
        }
        HideReason::Visible
    }

    fn eval_custom_item_access(&self, item: &Value) -> HideReason {
        if !item.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(item) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(item) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(item, self.principal) {
            return reason;
        }
        HideReason::Visible
    }

    fn eval_collection_item(&self, collection: &str, item: &Value) -> HideReason {
        match collection {
            "processes" => eval_process_access(item, self.principal),
            "tasks" => self.eval_task_access(item),
            "intimations" | "communications" => self.eval_publication_access(item),
            "contacts" | "leads" => self.eval_contact_access(item),
            "agenda" | "events" => self.eval_agenda_access(item),
            "documents" => self.eval_document_access(item),
            "calculations" => self.eval_calculation_access(item),
            "terms" => self.eval_term_access(item),
            "audit" => self.eval_audit_entry_access(item),
            "customPrompts" | "customLinks" => self.eval_custom_item_access(item),
            c if is_finance_collection(c) => self.eval_financial_entry_access(item),
            _ => self.eval_linked_generic_access(item),
        }
    }

    fn eval_nested_subitem(&self, item: &Value) -> HideReason {
        if !item.is_object() {
            return HideReason::Visible;
        }
        if is_suppressed(item) {
            return HideReason::Suppressed;
        }
        if is_alias(item) {
            return HideReason::Alias;
        }
        if let Some(reason) = check_private_access(item, self.principal) {
            return reason;
        }
        HideReason::Visible
    }
}

enum ProcessLink<'a> {
    None,
    MissingExplicit,
    Found(&'a Value),
}

enum ContactLink<'a> {
    None,
    MissingExplicit,
    Found(&'a Value),
}

fn eval_process_access(process: &Value, principal: &PrincipalContext) -> HideReason {
    if !process.is_object() {
        return HideReason::Unauthorized;
    }
    if is_suppressed(process) {
        return HideReason::Suppressed;
    }
    if principal.is_unknown() {
        return HideReason::Unauthorized;
    }
    if !principal.workspace_allows(process) {
        return HideReason::Unauthorized;
    }
    if let Some(reason) = check_private_access(process, principal) {
        return reason;
    }
    let (is_private, _) = record_private_info(process);
    if is_private {
        // Dono já conferido em check_private_access.
        return HideReason::Visible;
    }
    // Secretaria enxerga processos do escritório (com campos financeiros removidos),
    // nunca processos privados de terceiros nem suprimidos.
    if principal.is_secretary_restricted() || principal.access_mode == AccessMode::Shadow {
        return HideReason::Visible;
    }
    if principal.has_permission(PERM_OFFICE_MANAGE)
        || principal.has_permission(PERM_PROCESSES_READ_ALL)
    {
        return HideReason::Visible;
    }
    if let Some(pid) = trimmed_field(process, "id") {
        if principal.allowed_process_ids.contains(pid) {
            return HideReason::Visible;
        }
    }
    if process
        .get("responsibleUserIds")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .any(|id| principal.matches_identity(id))
        })
    {
        return HideReason::Visible;
    }
    if !principal.team_ids.is_empty()
        && process
            .get("assignedTeamIds")
            .and_then(Value::as_array)
            .is_some_and(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .any(|tid| principal.team_ids.contains(tid.trim()))
            })
    {
        return HideReason::Visible;
    }
    if process
        .get("accessGrants")
        .and_then(Value::as_array)
        .is_some_and(|grants| grants.iter().any(|g| grant_valid(g, principal)))
    {
        return HideReason::Visible;
    }
    HideReason::Unauthorized
}

fn is_finance_collection(name: &str) -> bool {
    FINANCE_COLLECTIONS.contains(&name) || OPTIONAL_FINANCE_COLLECTIONS.contains(&name)
}

// ---------------------------------------------------------------------------
// Sanitização/redação na projeção de leitura
// ---------------------------------------------------------------------------

fn redact_process_for_read(
    process: &Value,
    ctx: &AccessContext<'_>,
    stats: &mut ProjectionStats,
) -> Value {
    let Some(map) = process.as_object() else {
        return process.clone();
    };
    let strip_finance = !ctx.principal.can_read_finance();
    let mut out = Map::with_capacity(map.len());
    for (key, value) in map {
        if strip_finance && is_process_financial_key(key) {
            stats.redacted_financial_fields += 1;
            continue;
        }
        if NESTED_PROCESS_COLLECTIONS.contains(&key.as_str()) {
            if let Some(items) = value.as_array() {
                let mut kept = Vec::with_capacity(items.len());
                for item in items {
                    let reason = ctx.eval_nested_subitem(item);
                    if reason == HideReason::Visible {
                        kept.push(item.clone());
                    } else {
                        stats.hidden_nested_items += 1;
                        reason.record_in(stats, false);
                    }
                }
                out.insert(key.clone(), Value::Array(kept));
                continue;
            }
        }
        out.insert(key.clone(), value.clone());
    }
    Value::Object(out)
}

fn redact_contact_for_read(
    contact: &Value,
    ctx: &AccessContext<'_>,
    stats: &mut ProjectionStats,
) -> Value {
    let Some(map) = contact.as_object() else {
        return contact.clone();
    };
    let strip_finance = !ctx.principal.can_read_finance();
    let mut out = Map::with_capacity(map.len());
    for (key, value) in map {
        if strip_finance && is_contact_financial_key(key) {
            stats.redacted_financial_fields += 1;
            continue;
        }
        if matches!(key.as_str(), "relatedProcessNumbers" | "linkedProcessIds") {
            if let Some(items) = value.as_array() {
                let mut kept = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(raw) = item.as_str() {
                        if ctx.is_hidden_process_ref(raw) {
                            stats.redacted_references += 1;
                            continue;
                        }
                    }
                    kept.push(item.clone());
                }
                out.insert(key.clone(), Value::Array(kept));
                continue;
            }
        }
        out.insert(key.clone(), value.clone());
    }
    Value::Object(out)
}

fn redact_settings_for_read(
    settings: &Value,
    principal: &PrincipalContext,
    stats: &mut ProjectionStats,
) -> Value {
    let Some(map) = settings.as_object() else {
        return Value::Object(Map::new());
    };
    if principal.is_unknown() {
        stats.redacted_settings_keys += map.len();
        return Value::Object(Map::new());
    }
    let can_manage = principal.can_manage_settings();
    let mut out = Map::new();
    for (key, value) in map {
        if is_credential_secret_key(key) {
            stats.redacted_secret_keys += 1;
            continue;
        }
        if !can_manage
            && !NON_ADMIN_WRITABLE_SETTINGS_KEYS.contains(&key.as_str())
            && !NON_ADMIN_READABLE_SETTINGS_KEYS.contains(&key.as_str())
        {
            stats.redacted_settings_keys += 1;
            continue;
        }
        let (clean, stripped) = strip_credential_secrets(value, false);
        stats.redacted_secret_keys += stripped;
        out.insert(key.clone(), clean);
    }
    Value::Object(out)
}

fn redact_sources_for_read(
    sources: &Value,
    principal: &PrincipalContext,
    stats: &mut ProjectionStats,
) -> Value {
    let Some(items) = sources.as_array() else {
        return Value::Array(Vec::new());
    };
    if principal.is_unknown() {
        stats.hidden_unauthorized += items.len();
        return Value::Array(Vec::new());
    }
    let full = principal.can_manage_integrations();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(map) = item.as_object() else {
            continue;
        };
        let mut clean_map = Map::new();
        for (key, value) in map {
            if is_credential_secret_key(key) {
                stats.redacted_secret_keys += 1;
                continue;
            }
            if !full && !PUBLIC_SOURCE_KEYS.contains(&key.as_str()) {
                stats.redacted_source_fields += 1;
                continue;
            }
            let child_headers = key.eq_ignore_ascii_case("headers");
            let (clean, stripped) = strip_credential_secrets(value, child_headers);
            stats.redacted_secret_keys += stripped;
            clean_map.insert(key.clone(), clean);
        }
        out.push(Value::Object(clean_map));
    }
    Value::Array(out)
}

fn redact_insights_object(value: &Value, stats: &mut ProjectionStats) -> Value {
    let Some(map) = value.as_object() else {
        return Value::Object(Map::new());
    };
    let mut out = Map::new();
    for (key, item) in map {
        if is_insight_financial_key(key) {
            stats.redacted_financial_fields += 1;
            continue;
        }
        out.insert(key.clone(), item.clone());
    }
    Value::Object(out)
}

fn managed_collections_for_map(map: &Map<String, Value>) -> Vec<String> {
    let mut names = BTreeSet::new();
    for name in [
        "processes",
        "tasks",
        "intimations",
        "communications",
        "contacts",
        "leads",
        "agenda",
        "events",
        "documents",
        "calculations",
        "terms",
        "customPrompts",
        "customLinks",
    ] {
        if map.contains_key(name) {
            names.insert(name.to_string());
        }
    }
    for name in EXTRA_LINKED_COLLECTIONS {
        if map.contains_key(name) {
            names.insert(name.to_string());
        }
    }
    names.into_iter().collect()
}

fn finance_collections_for_map(map: &Map<String, Value>) -> Vec<String> {
    let mut names = BTreeSet::new();
    for name in FINANCE_COLLECTIONS
        .iter()
        .chain(OPTIONAL_FINANCE_COLLECTIONS.iter())
    {
        if map.contains_key(*name) {
            names.insert((*name).to_string());
        }
    }
    names.into_iter().collect()
}

// ---------------------------------------------------------------------------
// API pública: projeção de leitura
// ---------------------------------------------------------------------------

/// Projeta um estado JSON (schema 12) para o principal informado sem mutar o
/// valor de entrada.
///
/// Garante determinismo, remoção de segredos residuais, cascata consistente
/// para registros ligados a processos ocultos, `captureSuppressed`, aliases de
/// fusão (`mergedInto`), segregação financeira e conformidade com
/// [`validate_state`].
pub fn project_state_for_principal(
    state: &Value,
    principal: &PrincipalContext,
) -> Result<ProjectionResult, ProjectionError> {
    validate_state(state, None).map_err(|e| ProjectionError::InvalidState(e.to_string()))?;
    let Some(obj) = state.as_object() else {
        return Err(ProjectionError::InvalidState(
            "O estado da aplicação deve ser um objeto JSON.".into(),
        ));
    };

    let ctx = AccessContext::build(obj, principal);
    let mut stats = ProjectionStats::default();
    let mut out = Map::with_capacity(obj.len());

    let domain_collections = managed_collections_for_map(obj);
    let finance_collections = finance_collections_for_map(obj);
    let can_read_finance = principal.can_read_finance();

    for (key, value) in obj {
        // Histórico interno de fusão de contatos nunca sai na leitura (contrato Senda).
        if key == "contactMergeHistory" {
            stats.hidden_unauthorized += 1;
            continue;
        }
        if key == "settings" {
            out.insert(
                key.clone(),
                redact_settings_for_read(value, principal, &mut stats),
            );
            continue;
        }
        if key == "configuration" {
            if principal.can_manage_settings() {
                let (clean, stripped) = strip_credential_secrets(value, false);
                stats.redacted_secret_keys += stripped;
                out.insert(key.clone(), clean);
            } else {
                if let Some(cfg) = value.as_object() {
                    stats.hidden_configuration_keys += cfg.len();
                }
                out.insert(key.clone(), Value::Object(Map::new()));
            }
            continue;
        }
        if key == "sources" {
            out.insert(
                key.clone(),
                redact_sources_for_read(value, principal, &mut stats),
            );
            continue;
        }
        if key == "migrationHistory" {
            if principal.can_manage_settings() {
                out.insert(key.clone(), value.clone());
            } else {
                if let Some(arr) = value.as_array() {
                    stats.hidden_unauthorized += arr.len();
                }
                out.insert(key.clone(), Value::Array(Vec::new()));
            }
            continue;
        }
        if key == "audit" {
            let mut kept = Vec::new();
            if let Some(items) = value.as_array() {
                for item in items {
                    let reason = ctx.eval_audit_entry_access(item);
                    if reason == HideReason::Visible {
                        kept.push(item.clone());
                    } else {
                        stats.hidden_audit_entries += 1;
                        reason.record_in(&mut stats, false);
                    }
                }
            }
            out.insert(key.clone(), Value::Array(kept));
            continue;
        }
        if finance_collections.iter().any(|c| c == key) {
            if let Some(items) = value.as_array() {
                if !can_read_finance {
                    stats.hidden_financial_records += items.len();
                    out.insert(key.clone(), Value::Array(Vec::new()));
                } else {
                    let mut kept = Vec::new();
                    for item in items {
                        let reason = ctx.eval_financial_entry_access(item);
                        if reason == HideReason::Visible {
                            kept.push(item.clone());
                        } else {
                            stats.hidden_financial_records += 1;
                            reason.record_in(&mut stats, false);
                        }
                    }
                    out.insert(key.clone(), Value::Array(kept));
                }
            } else {
                out.insert(key.clone(), Value::Array(Vec::new()));
            }
            continue;
        }
        if TOP_LEVEL_FINANCIAL_BLOCKS.contains(&key.as_str()) {
            if !can_read_finance {
                stats.redacted_financial_fields += 1;
                continue;
            }
            let (clean, stripped) = strip_credential_secrets(value, false);
            stats.redacted_secret_keys += stripped;
            out.insert(key.clone(), clean);
            continue;
        }
        if matches!(key.as_str(), "insights" | "stats" | "officeStats") {
            if !can_read_finance {
                out.insert(key.clone(), redact_insights_object(value, &mut stats));
            } else {
                out.insert(key.clone(), value.clone());
            }
            continue;
        }
        if domain_collections.iter().any(|c| c == key) {
            let mut kept = Vec::new();
            if let Some(items) = value.as_array() {
                for item in items {
                    let reason = ctx.eval_collection_item(key, item);
                    if reason == HideReason::Visible {
                        let projected_item = match key.as_str() {
                            "processes" => redact_process_for_read(item, &ctx, &mut stats),
                            "contacts" | "leads" => redact_contact_for_read(item, &ctx, &mut stats),
                            _ => item.clone(),
                        };
                        kept.push(projected_item);
                    } else {
                        reason.record_in(&mut stats, key == "processes");
                    }
                }
            }
            out.insert(key.clone(), Value::Array(kept));
            continue;
        }
        if is_credential_secret_key(key) {
            stats.redacted_secret_keys += 1;
            continue;
        }
        let (clean, stripped) = strip_credential_secrets(value, false);
        stats.redacted_secret_keys += stripped;
        out.insert(key.clone(), clean);
    }

    let projected = sanitize_state(&Value::Object(out));
    validate_state(&projected, None)
        .map_err(|e| ProjectionError::InvalidState(format!("Estado projetado inválido: {e}")))?;

    Ok(ProjectionResult {
        state: projected,
        stats,
        principal_tag: principal.principal_tag(),
    })
}

// ---------------------------------------------------------------------------
// API pública: guarda de escrita e mesclagem segura
// ---------------------------------------------------------------------------

fn validate_new_record_scope_and_links(
    collection: &str,
    record: &Value,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
) -> Result<Value, ProjectionError> {
    if is_suppressed(record) {
        return Err(ProjectionError::unauthorized(
            collection,
            "não é permitido criar registro com captureSuppressed ativo.",
        ));
    }
    if is_alias(record) {
        return Err(ProjectionError::unauthorized(
            collection,
            "não é permitido criar alias de fusão (mergedInto) diretamente.",
        ));
    }
    if !ctx.principal.workspace_allows(record) {
        return Err(ProjectionError::unauthorized(
            collection,
            "não é permitido criar registro em outro workspace.",
        ));
    }

    let mut copy = record.as_object().cloned().unwrap_or_default();
    let declared_private =
        str_field(record, "scope").is_some_and(|s| s.trim().eq_ignore_ascii_case("private"));
    let declared_owner = private_owner_of(
        str_field(record, "privateOwnerUserId"),
        if declared_private {
            str_field(record, "ownerUserId")
        } else {
            None
        },
    );

    if declared_private || declared_owner.is_some() {
        if let Some(owner) = declared_owner.as_deref() {
            if !ctx.principal.matches_identity(owner) {
                return Err(ProjectionError::unauthorized(
                    collection,
                    "não é permitido criar registro privado em nome de outro usuário.",
                ));
            }
        }
        let can_create_private = if collection == "terms" {
            declared_private
                && policy.allow_private_term_creation
                && ctx.principal.can_create_private_terms()
        } else {
            declared_private
                && policy.allow_private_creation
                && ctx.principal.can_create_private()
                && policy.allowed_private_collections.contains(collection)
        };
        if !can_create_private {
            return Err(ProjectionError::unauthorized(
                collection,
                "criação de registro privado não permitida para este principal ou coleção.",
            ));
        }
        let actor_id = ctx.principal.identity().to_string();
        copy.insert("scope".into(), Value::String("private".into()));
        copy.insert("privateOwnerUserId".into(), Value::String(actor_id.clone()));
        if collection == "terms" {
            copy.insert("ownerUserId".into(), Value::String(actor_id));
        } else {
            copy.remove("ownerUserId");
        }
        copy.remove("promotedFromPrivateAt");
    } else {
        copy.insert("scope".into(), Value::String("office".into()));
        copy.remove("privateOwnerUserId");
        copy.remove("promotedFromPrivateAt");
    }

    // Impede anexar novo registro a processo, contato ou publicação ocultos.
    if ctx.references_hidden_publication(record) {
        return Err(ProjectionError::unauthorized(
            collection,
            "não é permitido vincular novo registro a publicação oculta.",
        ));
    }
    match ctx.process_link_state(record) {
        ProcessLink::MissingExplicit => {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido vincular novo registro a processo inexistente ou oculto.",
            ));
        }
        ProcessLink::Found(p) => {
            if eval_process_access(p, ctx.principal) != HideReason::Visible
                && !is_finance_collection(collection)
            {
                return Err(ProjectionError::unauthorized(
                    collection,
                    "não é permitido vincular novo registro a processo oculto.",
                ));
            }
            if is_finance_collection(collection)
                && (is_suppressed(p) || check_private_access(p, ctx.principal).is_some())
            {
                return Err(ProjectionError::unauthorized(
                    collection,
                    "não é permitido vincular lançamento financeiro a processo privado alheio ou suprimido.",
                ));
            }
        }
        ProcessLink::None => {}
    }
    if let ContactLink::Found(c) = ctx.explicit_contact_link(record) {
        if is_suppressed(c) || check_private_access(c, ctx.principal).is_some() {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido vincular novo registro a contato oculto.",
            ));
        }
    }
    if let ContactLink::MissingExplicit = ctx.explicit_contact_link(record) {
        return Err(ProjectionError::unauthorized(
            collection,
            "não é permitido vincular novo registro a contato inexistente ou oculto.",
        ));
    }

    Ok(Value::Object(copy))
}

fn check_immutable_access_fields(
    collection: &str,
    incoming: &mut Map<String, Value>,
    previous: &Map<String, Value>,
    principal: &PrincipalContext,
) -> Result<(), ProjectionError> {
    let prev_scope = previous
        .get("scope")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("office");
    if let Some(inc_scope) = incoming
        .get("scope")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !inc_scope.eq_ignore_ascii_case(prev_scope) {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido alterar o escopo (office/private) de um registro existente.",
            ));
        }
    }
    for key in [
        "privateOwnerUserId",
        "ownerUserId",
        "promotedFromPrivateAt",
        "mergedInto",
    ] {
        if let Some(inc_val) = incoming.get(key) {
            let prev_val = previous.get(key);
            if prev_val != Some(inc_val) && !(prev_val.is_none() && inc_val.is_null()) {
                return Err(ProjectionError::unauthorized(
                    collection,
                    format!("não é permitido alterar o campo protegido '{key}'."),
                ));
            }
        }
    }
    if let Some(inc_sup) = incoming.get("captureSuppressed") {
        let prev_sup = previous
            .get("captureSuppressed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if inc_sup.as_bool().unwrap_or(false) != prev_sup {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido alterar 'captureSuppressed'.",
            ));
        }
    }

    // Restaura valores oficiais de escopo/dono/supressão caso omitidos no envio.
    if let Some(v) = previous.get("scope") {
        incoming.insert("scope".into(), v.clone());
    }
    for key in [
        "privateOwnerUserId",
        "ownerUserId",
        "promotedFromPrivateAt",
        "captureSuppressed",
        "mergedInto",
    ] {
        match previous.get(key) {
            Some(v) => {
                incoming.insert(key.into(), v.clone());
            }
            None => {
                incoming.remove(key);
            }
        }
    }

    // Em processos, só quem tem processes.assign / office.manage altera atribuições.
    if collection == "processes" && !principal.can_assign_processes() {
        for key in [
            "responsibleUserIds",
            "assignedTeamIds",
            "accessGrants",
            "workspaceId",
            "assignmentStatus",
            "assignedBy",
            "assignedAt",
        ] {
            if let Some(inc_val) = incoming.get(key) {
                let prev_val = previous.get(key);
                let unchanged = match prev_val {
                    Some(p) => stable_json_string(p) == stable_json_string(inc_val),
                    None => inc_val.is_null() || inc_val.as_array().is_some_and(Vec::is_empty),
                };
                if !unchanged {
                    return Err(ProjectionError::unauthorized(
                        "processes",
                        format!(
                            "não é permitido alterar o campo de atribuição '{key}' sem permissão."
                        ),
                    ));
                }
            }
            match previous.get(key) {
                Some(v) => {
                    incoming.insert(key.into(), v.clone());
                }
                None => {
                    incoming.remove(key);
                }
            }
        }
    }

    Ok(())
}

fn preserve_and_guard_process_fields(
    incoming: &mut Map<String, Value>,
    previous: Option<&Map<String, Value>>,
    ctx: &AccessContext<'_>,
    restored: &mut ProjectionStats,
) -> Result<(), ProjectionError> {
    let can_write_finance = ctx.principal.can_write_finance();
    if !can_write_finance {
        let mut keys_to_check = BTreeSet::new();
        for key in incoming.keys() {
            if is_process_financial_key(key) {
                keys_to_check.insert(key.clone());
            }
        }
        if let Some(prev) = previous {
            for key in prev.keys() {
                if is_process_financial_key(key) {
                    keys_to_check.insert(key.clone());
                }
            }
        }
        for key in keys_to_check {
            if let Some(inc_val) = incoming.get(&key) {
                let prev_val = previous.and_then(|p| p.get(&key));
                let unchanged =
                    prev_val.is_some_and(|p| stable_json_string(p) == stable_json_string(inc_val));
                if !unchanged {
                    return Err(ProjectionError::unauthorized(
                        format!("processes.{key}"),
                        "escrita financeira no processo exige a permissão finance.write.",
                    ));
                }
            } else if let Some(prev_val) = previous.and_then(|p| p.get(&key)) {
                incoming.insert(key, prev_val.clone());
                restored.redacted_financial_fields += 1;
            }
        }
    }

    // Sub-coleções aninhadas: impede colisão com sub-itens ocultos e os restaura.
    if let Some(prev) = previous {
        for sub_name in NESTED_PROCESS_COLLECTIONS {
            let Some(prev_items) = prev.get(sub_name).and_then(Value::as_array) else {
                continue;
            };
            let hidden_sub: Vec<Value> = prev_items
                .iter()
                .filter(|item| ctx.eval_nested_subitem(item) != HideReason::Visible)
                .cloned()
                .collect();
            if hidden_sub.is_empty() {
                continue;
            }
            let hidden_ids: BTreeSet<String> =
                hidden_sub.iter().flat_map(record_lookup_keys).collect();
            let mut merged_sub = hidden_sub.clone();
            if let Some(inc_items) = incoming.get(sub_name).and_then(Value::as_array) {
                for item in inc_items {
                    for key in record_lookup_keys(item) {
                        if hidden_ids.contains(&key) {
                            return Err(ProjectionError::HiddenRecordCollision {
                                collection: format!("processes.{sub_name}"),
                                record_id: key,
                            });
                        }
                    }
                    if is_suppressed(item) || is_alias(item) {
                        return Err(ProjectionError::unauthorized(
                            format!("processes.{sub_name}"),
                            "não é permitido criar sub-item suprimido ou alias.",
                        ));
                    }
                    if item.is_object() && check_private_access(item, ctx.principal).is_some() {
                        return Err(ProjectionError::unauthorized(
                            format!("processes.{sub_name}"),
                            "não é permitido criar sub-item privado de terceiro.",
                        ));
                    }
                    merged_sub.push(item.clone());
                }
            }
            restored.hidden_nested_items += hidden_sub.len();
            incoming.insert(sub_name.into(), Value::Array(merged_sub));
        }
    }

    Ok(())
}

fn preserve_and_guard_contact_fields(
    collection: &str,
    incoming: &mut Map<String, Value>,
    previous: Option<&Map<String, Value>>,
    ctx: &AccessContext<'_>,
    restored: &mut ProjectionStats,
) -> Result<(), ProjectionError> {
    if !ctx.principal.can_write_finance() {
        let mut keys_to_check = BTreeSet::new();
        for key in incoming.keys() {
            if is_contact_financial_key(key) {
                keys_to_check.insert(key.clone());
            }
        }
        if let Some(prev) = previous {
            for key in prev.keys() {
                if is_contact_financial_key(key) {
                    keys_to_check.insert(key.clone());
                }
            }
        }
        for key in keys_to_check {
            if let Some(inc_val) = incoming.get(&key) {
                let prev_val = previous.and_then(|p| p.get(&key));
                let unchanged =
                    prev_val.is_some_and(|p| stable_json_string(p) == stable_json_string(inc_val));
                if !unchanged {
                    return Err(ProjectionError::unauthorized(
                        format!("{collection}.{key}"),
                        "escrita financeira no contato exige a permissão finance.write.",
                    ));
                }
            } else if let Some(prev_val) = previous.and_then(|p| p.get(&key)) {
                incoming.insert(key, prev_val.clone());
                restored.redacted_financial_fields += 1;
            }
        }
    }

    // Impede adicionar referência a processo oculto e restaura referências ocultas omitidas.
    for field in ["relatedProcessNumbers", "linkedProcessIds"] {
        let prev_hidden: Vec<Value> = previous
            .and_then(|p| p.get(field))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|item| {
                        item.as_str()
                            .is_some_and(|raw| ctx.is_hidden_process_ref(raw))
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let prev_hidden_strs: BTreeSet<String> = prev_hidden
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .collect();

        if let Some(inc_arr) = incoming.get(field).and_then(Value::as_array) {
            for item in inc_arr {
                if let Some(raw) = item.as_str().map(str::trim) {
                    if ctx.is_hidden_process_ref(raw) && !prev_hidden_strs.contains(raw) {
                        return Err(ProjectionError::unauthorized(
                            format!("{collection}.{field}"),
                            "não é permitido vincular referência a processo oculto.",
                        ));
                    }
                }
            }
            if !prev_hidden.is_empty() {
                let mut merged = inc_arr.clone();
                for hidden_val in &prev_hidden {
                    if !merged.iter().any(|existing| existing == hidden_val) {
                        merged.push(hidden_val.clone());
                        restored.redacted_references += 1;
                    }
                }
                incoming.insert(field.into(), Value::Array(merged));
            }
        } else if !prev_hidden.is_empty() {
            if let Some(prev_arr) = previous
                .and_then(|p| p.get(field))
                .and_then(Value::as_array)
            {
                incoming.insert(field.into(), Value::Array(prev_arr.clone()));
                restored.redacted_references += prev_hidden.len();
            }
        }
    }

    Ok(())
}

fn stable_item_map(items: &[Value]) -> (BTreeMap<String, String>, BTreeMap<String, usize>) {
    let mut by_id = BTreeMap::new();
    let mut unkeyed = BTreeMap::new();
    for item in items {
        let canon = stable_json_string(item);
        match record_primary_id(item) {
            Some(id) => {
                by_id.insert(id, canon);
            }
            None => {
                *unkeyed.entry(canon).or_insert(0) += 1;
            }
        }
    }
    (by_id, unkeyed)
}

fn merge_domain_collection(
    collection: &str,
    persisted_items: &[Value],
    incoming_val: Option<&Value>,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
    modified: &mut Vec<String>,
) -> Result<Value, ProjectionError> {
    let mut hidden: Vec<Value> = Vec::new();
    let mut visible_by_id: BTreeMap<String, &Value> = BTreeMap::new();
    let mut hidden_ids: BTreeSet<String> = BTreeSet::new();
    let mut visible_persisted: Vec<Value> = Vec::new();

    for item in persisted_items {
        let reason = ctx.eval_collection_item(collection, item);
        if reason == HideReason::Visible {
            visible_persisted.push(item.clone());
            for key in record_lookup_keys(item) {
                visible_by_id.insert(key, item);
            }
        } else {
            for key in record_lookup_keys(item) {
                hidden_ids.insert(key);
            }
            reason.record_in(restored, collection == "processes");
            hidden.push(item.clone());
        }
    }

    let Some(inc_val) = incoming_val else {
        return Ok(Value::Array(persisted_items.to_vec()));
    };
    let Some(inc_items) = inc_val.as_array() else {
        return Err(ProjectionError::InvalidState(format!(
            "Coleção '{collection}' deve ser um array JSON."
        )));
    };

    // Política de servidor autoritativo para documents/communications.
    let server_authoritative = (collection == "documents" && policy.server_authoritative_documents)
        || (collection == "communications" && policy.server_authoritative_communications);
    if server_authoritative {
        for item in inc_items {
            for key in record_lookup_keys(item) {
                if hidden_ids.contains(&key) {
                    return Err(ProjectionError::HiddenRecordCollision {
                        collection: collection.to_string(),
                        record_id: key,
                    });
                }
            }
        }
        let expected_visible: Vec<Value> = visible_persisted
            .iter()
            .map(|item| match collection {
                "contacts" | "leads" => {
                    let mut dummy = ProjectionStats::default();
                    redact_contact_for_read(item, ctx, &mut dummy)
                }
                _ => item.clone(),
            })
            .collect();
        if stable_item_map(inc_items) != stable_item_map(&expected_visible) {
            return Err(ProjectionError::unauthorized(
                collection,
                "esta coleção é gerenciada exclusivamente pelas rotas do servidor.",
            ));
        }
        return Ok(Value::Array(persisted_items.to_vec()));
    }

    // Coleções restritas para secretaria e papel desconhecido.
    let restricted_for_role = ctx.principal.is_unknown()
        || (ctx.principal.is_secretary_restricted()
            && SECRETARY_RESTRICTED_COLLECTIONS.contains(&collection));
    if restricted_for_role {
        for item in inc_items {
            for key in record_lookup_keys(item) {
                if hidden_ids.contains(&key) {
                    return Err(ProjectionError::HiddenRecordCollision {
                        collection: collection.to_string(),
                        record_id: key,
                    });
                }
            }
        }
        if !inc_items.is_empty() {
            return Err(ProjectionError::unauthorized(
                collection,
                "este papel não pode gravar registros nesta coleção.",
            ));
        }
        return Ok(Value::Array(persisted_items.to_vec()));
    }

    let mut incoming_visible: Vec<Value> = Vec::with_capacity(inc_items.len());
    let mut seen_incoming_ids: BTreeMap<String, usize> = BTreeMap::new();

    for raw_item in inc_items {
        if !raw_item.is_object() {
            return Err(ProjectionError::InvalidState(format!(
                "Registro inválido na coleção '{collection}': esperado objeto JSON."
            )));
        }
        let keys = record_lookup_keys(raw_item);
        for key in &keys {
            if hidden_ids.contains(key) {
                return Err(ProjectionError::HiddenRecordCollision {
                    collection: collection.to_string(),
                    record_id: key.clone(),
                });
            }
        }

        let previous = keys.iter().find_map(|k| visible_by_id.get(k).copied());
        let final_item = match previous {
            None => {
                // Novo registro: verifica autorização de criação por coleção.
                if collection == "terms"
                    && !str_field(raw_item, "scope")
                        .is_some_and(|s| s.trim().eq_ignore_ascii_case("private"))
                    && !ctx.principal.can_manage_office_terms()
                {
                    return Err(ProjectionError::unauthorized(
                        "terms",
                        "criar termo de monitoramento do escritório exige office.manage.",
                    ));
                }
                let mut created =
                    validate_new_record_scope_and_links(collection, raw_item, ctx, policy)?;
                if let Some(map) = created.as_object_mut() {
                    if collection == "processes" {
                        preserve_and_guard_process_fields(map, None, ctx, restored)?;
                        if !ctx.principal.can_assign_processes() {
                            let actor = ctx.principal.identity();
                            map.insert(
                                "responsibleUserIds".into(),
                                if actor.is_empty() {
                                    Value::Array(Vec::new())
                                } else {
                                    Value::Array(vec![Value::String(actor.to_string())])
                                },
                            );
                            map.insert("assignedTeamIds".into(), Value::Array(Vec::new()));
                            map.insert("accessGrants".into(), Value::Array(Vec::new()));
                        }
                    } else if matches!(collection, "contacts" | "leads") {
                        preserve_and_guard_contact_fields(collection, map, None, ctx, restored)?;
                    }
                }
                created
            }
            Some(prev_val) => {
                let prev_map = prev_val.as_object();
                let mut updated = raw_item.as_object().cloned().unwrap_or_default();
                if collection == "terms"
                    && prev_map.is_some_and(|pm| {
                        !is_private_scope(
                            pm.get("scope").and_then(Value::as_str),
                            pm.get("privateOwnerUserId").and_then(Value::as_str),
                            pm.get("ownerUserId").and_then(Value::as_str),
                        )
                    })
                    && !ctx.principal.can_manage_office_terms()
                {
                    let unchanged = stable_json_string(raw_item) == stable_json_string(prev_val);
                    if !unchanged {
                        return Err(ProjectionError::unauthorized(
                            "terms",
                            "alterar termo de monitoramento do escritório exige office.manage.",
                        ));
                    }
                }
                if let Some(pm) = prev_map {
                    check_immutable_access_fields(collection, &mut updated, pm, ctx.principal)?;
                }
                if collection == "processes" {
                    preserve_and_guard_process_fields(&mut updated, prev_map, ctx, restored)?;
                } else if matches!(collection, "contacts" | "leads") {
                    preserve_and_guard_contact_fields(
                        collection,
                        &mut updated,
                        prev_map,
                        ctx,
                        restored,
                    )?;
                }
                Value::Object(updated)
            }
        };

        if let Some(id) = record_primary_id(&final_item) {
            if let Some(&pos) = seen_incoming_ids.get(&id) {
                incoming_visible[pos] = final_item;
            } else {
                seen_incoming_ids.insert(id, incoming_visible.len());
                incoming_visible.push(final_item);
            }
        } else {
            incoming_visible.push(final_item);
        }
    }

    if stable_item_map(&incoming_visible) != stable_item_map(&visible_persisted) {
        modified.push(collection.to_string());
    }

    let mut merged = hidden;
    merged.extend(incoming_visible);
    Ok(Value::Array(merged))
}

fn merge_finance_collection(
    collection: &str,
    persisted_items: &[Value],
    incoming_val: Option<&Value>,
    ctx: &AccessContext<'_>,
    restored: &mut ProjectionStats,
    modified: &mut Vec<String>,
) -> Result<Value, ProjectionError> {
    let mut hidden: Vec<Value> = Vec::new();
    let mut visible_persisted: Vec<Value> = Vec::new();
    let mut hidden_ids: BTreeSet<String> = BTreeSet::new();
    let mut visible_by_id: BTreeMap<String, &Value> = BTreeMap::new();

    for item in persisted_items {
        let reason = ctx.eval_financial_entry_access(item);
        if reason == HideReason::Visible {
            visible_persisted.push(item.clone());
            for key in record_lookup_keys(item) {
                visible_by_id.insert(key, item);
            }
        } else {
            for key in record_lookup_keys(item) {
                hidden_ids.insert(key);
            }
            restored.hidden_financial_records += 1;
            reason.record_in(restored, false);
            hidden.push(item.clone());
        }
    }

    let Some(inc_val) = incoming_val else {
        return Ok(Value::Array(persisted_items.to_vec()));
    };
    let Some(inc_items) = inc_val.as_array() else {
        return Err(ProjectionError::unauthorized(
            collection,
            "coleção financeira inválida enviada pelo cliente.",
        ));
    };

    for item in inc_items {
        for key in record_lookup_keys(item) {
            if hidden_ids.contains(&key) {
                return Err(ProjectionError::HiddenRecordCollision {
                    collection: collection.to_string(),
                    record_id: key,
                });
            }
        }
    }

    if !ctx.principal.can_write_finance() {
        if !ctx.principal.can_read_finance() {
            if !inc_items.is_empty() {
                return Err(ProjectionError::unauthorized(
                    collection,
                    "não é permitido gravar ou fabricar registros financeiros sem finance.write.",
                ));
            }
            return Ok(Value::Array(persisted_items.to_vec()));
        }
        // Leitor financeiro (sem finance.write): pode reenviar exatamente o que leu,
        // mas não pode criar, alterar nem remover lançamentos.
        if stable_item_map(inc_items) != stable_item_map(&visible_persisted) {
            return Err(ProjectionError::unauthorized(
                collection,
                "alteração financeira exige a permissão finance.write.",
            ));
        }
        return Ok(Value::Array(persisted_items.to_vec()));
    }

    let mut incoming_visible = Vec::with_capacity(inc_items.len());
    let mut seen_ids: BTreeMap<String, usize> = BTreeMap::new();
    for raw_item in inc_items {
        if !raw_item.is_object() {
            return Err(ProjectionError::InvalidState(format!(
                "Lançamento inválido em '{collection}': esperado objeto JSON."
            )));
        }
        let keys = record_lookup_keys(raw_item);
        let previous = keys.iter().find_map(|k| visible_by_id.get(k).copied());
        let entry = match previous {
            None => {
                if is_suppressed(raw_item) || is_alias(raw_item) {
                    return Err(ProjectionError::unauthorized(
                        collection,
                        "não é permitido criar lançamento financeiro suprimido ou alias.",
                    ));
                }
                if !ctx.principal.workspace_allows(raw_item) {
                    return Err(ProjectionError::unauthorized(
                        collection,
                        "não é permitido criar lançamento financeiro em outro workspace.",
                    ));
                }
                let (declared_private, declared_owner) = record_private_info(raw_item);
                if declared_private || declared_owner.is_some() {
                    if let Some(owner) = declared_owner.as_deref() {
                        if !ctx.principal.matches_identity(owner) {
                            return Err(ProjectionError::unauthorized(
                                collection,
                                "não é permitido criar lançamento privado em nome de terceiro.",
                            ));
                        }
                    }
                    return Err(ProjectionError::unauthorized(
                        collection,
                        "criação de lançamento financeiro privado não é permitida neste fluxo.",
                    ));
                }
                if let ProcessLink::Found(p) = ctx.process_link_state(raw_item) {
                    if is_suppressed(p) || check_private_access(p, ctx.principal).is_some() {
                        return Err(ProjectionError::unauthorized(
                            collection,
                            "não é permitido vincular lançamento financeiro a processo privado alheio ou suprimido.",
                        ));
                    }
                }
                if let ProcessLink::MissingExplicit = ctx.process_link_state(raw_item) {
                    return Err(ProjectionError::unauthorized(
                        collection,
                        "processo vinculado ao lançamento financeiro não foi localizado.",
                    ));
                }
                let mut map = raw_item.as_object().cloned().unwrap_or_default();
                let actor = ctx.principal.identity();
                if !actor.is_empty() {
                    map.insert("createdByUserId".into(), Value::String(actor.to_string()));
                }
                map.insert("scope".into(), Value::String("office".into()));
                map.remove("privateOwnerUserId");
                Value::Object(map)
            }
            Some(prev_val) => {
                let mut map = raw_item.as_object().cloned().unwrap_or_default();
                if let Some(pm) = prev_val.as_object() {
                    check_immutable_access_fields(collection, &mut map, pm, ctx.principal)?;
                    match pm.get("createdByUserId") {
                        Some(author) => {
                            map.insert("createdByUserId".into(), author.clone());
                        }
                        None => {
                            map.remove("createdByUserId");
                        }
                    }
                }
                if let ProcessLink::Found(p) = ctx.process_link_state(&Value::Object(map.clone())) {
                    if is_suppressed(p) || check_private_access(p, ctx.principal).is_some() {
                        return Err(ProjectionError::unauthorized(
                            collection,
                            "não é permitido mover lançamento financeiro para processo privado alheio ou suprimido.",
                        ));
                    }
                }
                Value::Object(map)
            }
        };

        if let Some(id) = record_primary_id(&entry) {
            if let Some(&pos) = seen_ids.get(&id) {
                incoming_visible[pos] = entry;
            } else {
                seen_ids.insert(id, incoming_visible.len());
                incoming_visible.push(entry);
            }
        } else {
            incoming_visible.push(entry);
        }
    }

    if stable_item_map(&incoming_visible) != stable_item_map(&visible_persisted) {
        modified.push(collection.to_string());
    }

    let mut merged = hidden;
    merged.extend(incoming_visible);
    Ok(Value::Array(merged))
}

fn merge_audit(
    persisted_items: &[Value],
    incoming_val: Option<&Value>,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
    modified: &mut Vec<String>,
) -> Result<Value, ProjectionError> {
    let mut hidden: Vec<Value> = Vec::new();
    let mut visible: Vec<Value> = Vec::new();
    let mut hidden_ids: BTreeSet<String> = BTreeSet::new();

    for item in persisted_items {
        let reason = ctx.eval_audit_entry_access(item);
        if reason == HideReason::Visible {
            visible.push(item.clone());
        } else {
            for key in record_lookup_keys(item) {
                hidden_ids.insert(key);
            }
            restored.hidden_audit_entries += 1;
            reason.record_in(restored, false);
            hidden.push(item.clone());
        }
    }

    let Some(inc_val) = incoming_val else {
        return Ok(Value::Array(persisted_items.to_vec()));
    };
    let Some(inc_items) = inc_val.as_array() else {
        return Err(ProjectionError::unauthorized(
            "audit",
            "trilha de auditoria deve ser um array JSON.",
        ));
    };

    for item in inc_items {
        for key in record_lookup_keys(item) {
            if hidden_ids.contains(&key) {
                return Err(ProjectionError::HiddenRecordCollision {
                    collection: "audit".to_string(),
                    record_id: key,
                });
            }
        }
    }

    let (visible_by_id, visible_unkeyed) = stable_item_map(&visible);
    let (inc_by_id, inc_unkeyed) = stable_item_map(inc_items);

    // Trilha de auditoria é append-only: nenhuma entrada visível pode sumir ou mudar.
    for (id, expected_canon) in &visible_by_id {
        match inc_by_id.get(id) {
            None => {
                return Err(ProjectionError::unauthorized(
                    "audit",
                    format!("não é permitido remover a entrada de auditoria '{id}'."),
                ));
            }
            Some(actual_canon) if actual_canon != expected_canon => {
                return Err(ProjectionError::unauthorized(
                    "audit",
                    format!("não é permitido alterar a entrada de auditoria '{id}'."),
                ));
            }
            Some(_) => {}
        }
    }
    for (canon, count) in &visible_unkeyed {
        if inc_unkeyed.get(canon).copied().unwrap_or(0) < *count {
            return Err(ProjectionError::unauthorized(
                "audit",
                "não é permitido remover ou alterar entradas da trilha de auditoria.",
            ));
        }
    }

    // Identifica novas entradas anexadas.
    let mut remaining_unkeyed = visible_unkeyed;
    let mut new_entries: Vec<Value> = Vec::new();
    for item in inc_items {
        if !item.is_object() {
            return Err(ProjectionError::unauthorized(
                "audit",
                "entrada de auditoria inválida.",
            ));
        }
        if let Some(id) = record_primary_id(item) {
            if visible_by_id.contains_key(&id) {
                continue;
            }
        } else {
            let canon = stable_json_string(item);
            if let Some(left) = remaining_unkeyed.get_mut(&canon) {
                if *left > 0 {
                    *left -= 1;
                    continue;
                }
            }
        }
        if ctx.principal.is_unknown() || !policy.allow_client_audit_append {
            return Err(ProjectionError::unauthorized(
                "audit",
                "não é permitido anexar entradas de auditoria para este principal.",
            ));
        }
        if is_suppressed(item) || check_private_access(item, ctx.principal).is_some() {
            return Err(ProjectionError::unauthorized(
                "audit",
                "não é permitido anexar entrada de auditoria suprimida ou privada de terceiro.",
            ));
        }
        let mut entry = item.as_object().cloned().unwrap_or_default();
        entry.insert("actor".into(), Value::String(ctx.principal.actor_label()));
        new_entries.push(Value::Object(entry));
    }

    if !new_entries.is_empty() {
        modified.push("audit".to_string());
    }

    let mut merged = hidden;
    merged.extend(visible);
    merged.extend(new_entries);
    Ok(Value::Array(merged))
}

fn merge_settings(
    persisted_val: Option<&Value>,
    incoming_val: Option<&Value>,
    principal: &PrincipalContext,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
    stripped_secrets: &mut usize,
    modified: &mut Vec<String>,
) -> Result<Value, ProjectionError> {
    let persisted_map = persisted_val
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut base = Map::new();
    for (k, v) in &persisted_map {
        if is_credential_secret_key(k) {
            *stripped_secrets += 1;
            continue;
        }
        let (clean, count) = strip_credential_secrets(v, false);
        *stripped_secrets += count;
        base.insert(k.clone(), clean);
    }

    let Some(inc_val) = incoming_val else {
        return Ok(Value::Object(base));
    };
    let Some(inc_map) = inc_val.as_object() else {
        return Err(ProjectionError::InvalidState(
            "Configuração 'settings' deve ser um objeto JSON.".into(),
        ));
    };

    if let Some(secret_path) = find_credential_secret_key(inc_val, "settings", false) {
        return Err(ProjectionError::unauthorized(
            secret_path,
            "não é permitido gravar credenciais ou segredos residuais em settings.",
        ));
    }

    let can_admin = principal.can_manage_settings() && policy.allow_admin_settings_write;
    let mut changed = false;

    if can_admin {
        let mut next = Map::new();
        for (k, v) in inc_map {
            let prev = base.get(k);
            if prev.is_none_or(|p| stable_json_string(p) != stable_json_string(v)) {
                changed = true;
            }
            next.insert(k.clone(), v.clone());
        }
        for k in base.keys() {
            if !next.contains_key(k) {
                changed = true;
            }
        }
        if changed {
            modified.push("settings".to_string());
        }
        return Ok(Value::Object(next));
    }

    if principal.is_unknown() {
        if !inc_map.is_empty() {
            return Err(ProjectionError::unauthorized(
                "settings",
                "papel desconhecido não pode alterar configurações.",
            ));
        }
        restored.redacted_settings_keys += base.len();
        return Ok(Value::Object(base));
    }

    // Não administradores: somente chaves pessoais de interface na allowlist podem mudar.
    for (k, inc_item) in inc_map {
        if NON_ADMIN_WRITABLE_SETTINGS_KEYS.contains(&k.as_str()) {
            let prev = base.get(k);
            if prev.is_none_or(|p| stable_json_string(p) != stable_json_string(inc_item)) {
                changed = true;
            }
            base.insert(k.clone(), inc_item.clone());
        } else if NON_ADMIN_READABLE_SETTINGS_KEYS.contains(&k.as_str()) {
            let unchanged = base
                .get(k)
                .is_some_and(|p| stable_json_string(p) == stable_json_string(inc_item));
            if !unchanged {
                return Err(ProjectionError::unauthorized(
                    format!("settings.{k}"),
                    "esta configuração exige permissão administrativa.",
                ));
            }
        } else {
            return Err(ProjectionError::unauthorized(
                format!("settings.{k}"),
                "configurações administrativas não podem ser alteradas por este principal.",
            ));
        }
    }

    for k in persisted_map.keys() {
        if !is_credential_secret_key(k)
            && !NON_ADMIN_WRITABLE_SETTINGS_KEYS.contains(&k.as_str())
            && !NON_ADMIN_READABLE_SETTINGS_KEYS.contains(&k.as_str())
        {
            restored.redacted_settings_keys += 1;
        }
    }

    if changed {
        modified.push("settings".to_string());
    }
    Ok(Value::Object(base))
}

fn merge_sources(
    persisted_val: Option<&Value>,
    incoming_val: Option<&Value>,
    principal: &PrincipalContext,
    restored: &mut ProjectionStats,
    stripped_secrets: &mut usize,
    modified: &mut Vec<String>,
) -> Result<Value, ProjectionError> {
    let persisted_items = persisted_val
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut clean_persisted = Vec::with_capacity(persisted_items.len());
    for item in persisted_items {
        let (clean, count) = strip_credential_secrets(item, false);
        *stripped_secrets += count;
        clean_persisted.push(clean);
    }

    let Some(inc_val) = incoming_val else {
        return Ok(Value::Array(clean_persisted));
    };
    let Some(inc_items) = inc_val.as_array() else {
        return Err(ProjectionError::InvalidState(
            "Coleção 'sources' deve ser um array JSON.".into(),
        ));
    };

    if let Some(secret_path) = find_credential_secret_key(inc_val, "sources", false) {
        return Err(ProjectionError::unauthorized(
            secret_path,
            "não é permitido gravar credenciais ou segredos residuais em sources.",
        ));
    }

    if principal.can_manage_integrations() {
        if stable_json_string(&Value::Array(inc_items.clone()))
            != stable_json_string(&Value::Array(clean_persisted))
        {
            modified.push("sources".to_string());
        }
        return Ok(Value::Array(inc_items.clone()));
    }

    if principal.is_unknown() {
        if !inc_items.is_empty() {
            return Err(ProjectionError::unauthorized(
                "sources",
                "papel desconhecido não pode alterar fontes.",
            ));
        }
        return Ok(Value::Array(clean_persisted));
    }

    // Sem permissão de integrações: compara apenas os campos públicos projetados.
    let expected_public: Vec<Value> = clean_persisted
        .iter()
        .filter_map(Value::as_object)
        .map(|map| {
            let mut pub_map = Map::new();
            for key in PUBLIC_SOURCE_KEYS {
                if let Some(v) = map.get(key) {
                    pub_map.insert(key.to_string(), v.clone());
                }
            }
            Value::Object(pub_map)
        })
        .collect();
    if stable_item_map(inc_items) != stable_item_map(&expected_public) {
        return Err(ProjectionError::unauthorized(
            "sources",
            "alterar fontes ou integrações exige integrations.manage ou settings.manage.",
        ));
    }
    restored.redacted_source_fields += clean_persisted.len();
    Ok(Value::Array(clean_persisted))
}

/// Mescla de forma segura um estado enviado por um principal com visão projetada
/// sobre o estado persistido no servidor (simulando `POST /api/state`).
///
/// - Re-incorpora deterministicamente todos os registros ocultos (processos
///   privados, itens ligados em cascata, suprimidos, aliases, financeiro oculto,
///   configurações admin-only, `configuration`, `migrationHistory`, `sources`,
///   `contactMergeHistory` e entradas preservadas de `audit`).
/// - Recusa com erro tipado qualquer colisão com `id` oculto, mutação financeira
///   sem `finance.write`, alteração de configuração administrativa sem permissão
///   ou remoção/alteração de entradas em `audit`.
/// - Remove credenciais residuais e aplica [`sanitize_state`] + [`validate_state`]
///   no resultado final.
pub fn merge_projected_write(
    persisted: &Value,
    incoming: &Value,
    principal: &PrincipalContext,
    policy: &WriteMergePolicy,
) -> Result<WriteMergeResult, ProjectionError> {
    if let Some(path) = find_dangerous_key(incoming, "") {
        return Err(ProjectionError::InvalidState(format!(
            "Chave perigosa rejeitada no estado enviado: \"{path}\"."
        )));
    }
    validate_state(persisted, None)
        .map_err(|e| ProjectionError::InvalidState(format!("Estado persistido inválido: {e}")))?;
    let persisted_info = validate_state(incoming, None)
        .map_err(|e| ProjectionError::InvalidState(format!("Estado enviado inválido: {e}")))?;
    let expected_schema = persisted
        .get("schemaVersion")
        .and_then(Value::as_u64)
        .map(|v| v as u32)
        .unwrap_or(1);
    if persisted_info.schema_version > CURRENT_SCHEMA_VERSION {
        return Err(ProjectionError::InvalidState(
            "Schema futuro não é aceito.".into(),
        ));
    }

    let Some(persisted_obj) = persisted.as_object() else {
        return Err(ProjectionError::InvalidState(
            "O estado persistido deve ser um objeto JSON.".into(),
        ));
    };
    let Some(incoming_obj) = incoming.as_object() else {
        return Err(ProjectionError::InvalidState(
            "O estado enviado deve ser um objeto JSON.".into(),
        ));
    };

    let ctx = AccessContext::build(persisted_obj, principal);
    let mut restored = ProjectionStats::default();
    let mut modified = Vec::new();
    let mut stripped_secrets = 0usize;
    let mut out = Map::new();

    // Preserva metadados de versão do persistido se omitidos; recusa downgrade de schema.
    if let Some(inc_schema) = incoming_obj.get("schemaVersion").and_then(Value::as_u64) {
        if (inc_schema as u32) < expected_schema {
            return Err(ProjectionError::unauthorized(
                "schemaVersion",
                "não é permitido rebaixar a versão do schema do estado.",
            ));
        }
        out.insert("schemaVersion".into(), Value::from(inc_schema));
    } else if let Some(v) = persisted_obj.get("schemaVersion") {
        out.insert("schemaVersion".into(), v.clone());
    }
    for meta_key in ["dataVersion", "appVersion", "migratedAt"] {
        if let Some(v) = incoming_obj.get(meta_key) {
            out.insert(meta_key.into(), v.clone());
        } else if let Some(v) = persisted_obj.get(meta_key) {
            out.insert(meta_key.into(), v.clone());
        }
    }

    // Coleções de domínio presentes no persistido ou no enviado.
    let mut domain_names: BTreeSet<String> = managed_collections_for_map(persisted_obj)
        .into_iter()
        .collect();
    for name in managed_collections_for_map(incoming_obj) {
        domain_names.insert(name);
    }
    for name in &domain_names {
        let p_items = persisted_obj
            .get(name)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let merged = merge_domain_collection(
            name,
            p_items,
            incoming_obj.get(name),
            &ctx,
            policy,
            &mut restored,
            &mut modified,
        )?;
        out.insert(name.clone(), merged);
    }

    // Coleções financeiras presentes no persistido ou no enviado.
    let mut finance_names: BTreeSet<String> = finance_collections_for_map(persisted_obj)
        .into_iter()
        .collect();
    for name in finance_collections_for_map(incoming_obj) {
        finance_names.insert(name);
    }
    for name in &finance_names {
        let p_items = persisted_obj
            .get(name)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let merged = merge_finance_collection(
            name,
            p_items,
            incoming_obj.get(name),
            &ctx,
            &mut restored,
            &mut modified,
        )?;
        out.insert(name.clone(), merged);
    }

    // Trilha de auditoria (append-only).
    if persisted_obj.contains_key("audit") || incoming_obj.contains_key("audit") {
        let p_audit = persisted_obj
            .get("audit")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let merged_audit = merge_audit(
            p_audit,
            incoming_obj.get("audit"),
            &ctx,
            policy,
            &mut restored,
            &mut modified,
        )?;
        out.insert("audit".into(), merged_audit);
    }

    // settings, configuration, sources, migrationHistory e contactMergeHistory.
    if persisted_obj.contains_key("settings") || incoming_obj.contains_key("settings") {
        let merged_settings = merge_settings(
            persisted_obj.get("settings"),
            incoming_obj.get("settings"),
            principal,
            policy,
            &mut restored,
            &mut stripped_secrets,
            &mut modified,
        )?;
        out.insert("settings".into(), merged_settings);
    }

    if persisted_obj.contains_key("configuration") || incoming_obj.contains_key("configuration") {
        let p_cfg = persisted_obj.get("configuration").cloned();
        let clean_p_cfg = p_cfg
            .as_ref()
            .map(|v| {
                let (c, count) = strip_credential_secrets(v, false);
                stripped_secrets += count;
                c
            })
            .unwrap_or_else(|| Value::Object(Map::new()));
        if let Some(inc_cfg) = incoming_obj.get("configuration") {
            if let Some(secret_path) = find_credential_secret_key(inc_cfg, "configuration", false) {
                return Err(ProjectionError::unauthorized(
                    secret_path,
                    "não é permitido gravar credenciais residuais em configuration.",
                ));
            }
            if principal.can_manage_settings() && policy.allow_admin_settings_write {
                if stable_json_string(inc_cfg) != stable_json_string(&clean_p_cfg) {
                    modified.push("configuration".to_string());
                }
                out.insert("configuration".into(), inc_cfg.clone());
            } else {
                let is_empty_obj = inc_cfg.as_object().is_some_and(Map::is_empty);
                if !is_empty_obj {
                    return Err(ProjectionError::unauthorized(
                        "configuration",
                        "alterar 'configuration' exige office.manage ou settings.manage.",
                    ));
                }
                if let Some(pm) = clean_p_cfg.as_object() {
                    restored.hidden_configuration_keys += pm.len();
                }
                out.insert("configuration".into(), clean_p_cfg);
            }
        } else {
            if let Some(pm) = clean_p_cfg.as_object() {
                restored.hidden_configuration_keys += pm.len();
            }
            out.insert("configuration".into(), clean_p_cfg);
        }
    }

    if persisted_obj.contains_key("sources") || incoming_obj.contains_key("sources") {
        let merged_sources = merge_sources(
            persisted_obj.get("sources"),
            incoming_obj.get("sources"),
            principal,
            &mut restored,
            &mut stripped_secrets,
            &mut modified,
        )?;
        out.insert("sources".into(), merged_sources);
    }

    if persisted_obj.contains_key("migrationHistory")
        || incoming_obj.contains_key("migrationHistory")
    {
        let p_hist = persisted_obj
            .get("migrationHistory")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        if let Some(inc_hist) = incoming_obj.get("migrationHistory") {
            if principal.can_manage_settings() && policy.allow_admin_settings_write {
                if stable_json_string(inc_hist) != stable_json_string(&p_hist) {
                    modified.push("migrationHistory".to_string());
                }
                out.insert("migrationHistory".into(), inc_hist.clone());
            } else {
                let empty_or_same = inc_hist.as_array().is_some_and(Vec::is_empty)
                    || stable_json_string(inc_hist) == stable_json_string(&p_hist);
                if !empty_or_same {
                    return Err(ProjectionError::unauthorized(
                        "migrationHistory",
                        "alterar 'migrationHistory' exige permissão administrativa.",
                    ));
                }
                out.insert("migrationHistory".into(), p_hist);
            }
        } else {
            out.insert("migrationHistory".into(), p_hist);
        }
    }

    if let Some(inc_cmh) = incoming_obj.get("contactMergeHistory") {
        let unchanged = persisted_obj
            .get("contactMergeHistory")
            .is_some_and(|p| stable_json_string(p) == stable_json_string(inc_cmh));
        if !unchanged {
            return Err(ProjectionError::unauthorized(
                "contactMergeHistory",
                "histórico interno de fusão de contatos é exclusivo do servidor.",
            ));
        }
    }
    if let Some(cmh) = persisted_obj.get("contactMergeHistory") {
        out.insert("contactMergeHistory".into(), cmh.clone());
    }

    // Blocos financeiros de topo e insights/stats.
    for key in TOP_LEVEL_FINANCIAL_BLOCKS {
        let p_val = persisted_obj.get(key);
        let inc_val = incoming_obj.get(key);
        if p_val.is_none() && inc_val.is_none() {
            continue;
        }
        match inc_val {
            None => {
                if let Some(v) = p_val {
                    out.insert(key.into(), v.clone());
                    restored.redacted_financial_fields += 1;
                }
            }
            Some(iv) => {
                if principal.can_write_finance() {
                    if p_val.is_none_or(|p| stable_json_string(p) != stable_json_string(iv)) {
                        modified.push(key.to_string());
                    }
                    out.insert(key.into(), iv.clone());
                } else if !principal.can_read_finance() {
                    if !iv.is_null() {
                        return Err(ProjectionError::unauthorized(
                            key,
                            "alteração de bloco financeiro exige a permissão finance.write.",
                        ));
                    }
                    if let Some(v) = p_val {
                        out.insert(key.into(), v.clone());
                        restored.redacted_financial_fields += 1;
                    }
                } else {
                    let unchanged =
                        p_val.is_some_and(|p| stable_json_string(p) == stable_json_string(iv));
                    if !unchanged {
                        return Err(ProjectionError::unauthorized(
                            key,
                            "alteração de bloco financeiro exige a permissão finance.write.",
                        ));
                    }
                    if let Some(v) = p_val {
                        out.insert(key.into(), v.clone());
                    }
                }
            }
        }
    }

    for key in ["insights", "stats", "officeStats"] {
        let p_val = persisted_obj.get(key);
        let inc_val = incoming_obj.get(key);
        if p_val.is_none() && inc_val.is_none() {
            continue;
        }
        match (p_val, inc_val) {
            (Some(pv), None) => {
                if !principal.can_read_finance() {
                    if let Some(pm) = pv.as_object() {
                        for pk in pm.keys() {
                            if is_insight_financial_key(pk) {
                                restored.redacted_financial_fields += 1;
                            }
                        }
                    }
                }
                out.insert(key.into(), pv.clone());
            }
            (pv, Some(iv)) => {
                if principal.can_write_finance() {
                    if pv.is_none_or(|p| stable_json_string(p) != stable_json_string(iv)) {
                        modified.push(key.to_string());
                    }
                    out.insert(key.into(), iv.clone());
                } else {
                    let mut merged_obj = pv.and_then(Value::as_object).cloned().unwrap_or_default();
                    let Some(inc_map) = iv.as_object() else {
                        return Err(ProjectionError::unauthorized(
                            key,
                            "formato inválido para bloco de resumo/insights.",
                        ));
                    };
                    for (ik, iv_child) in inc_map {
                        if is_insight_financial_key(ik) {
                            let unchanged = merged_obj.get(ik).is_some_and(|p| {
                                stable_json_string(p) == stable_json_string(iv_child)
                            });
                            if !unchanged {
                                return Err(ProjectionError::unauthorized(
                                    format!("{key}.{ik}"),
                                    "alteração de métrica financeira exige finance.write.",
                                ));
                            }
                        } else if principal.is_unknown() {
                            return Err(ProjectionError::unauthorized(
                                key,
                                "papel desconhecido não pode alterar resumos.",
                            ));
                        } else {
                            merged_obj.insert(ik.clone(), iv_child.clone());
                        }
                    }
                    if !principal.can_read_finance() {
                        for pk in merged_obj.keys() {
                            if is_insight_financial_key(pk) {
                                restored.redacted_financial_fields += 1;
                            }
                        }
                    }
                    out.insert(key.into(), Value::Object(merged_obj));
                }
            }
            (None, None) => {}
        }
    }

    // Demais campos de topo não cobertos acima (extensões compatíveis com o Senda).
    let handled_keys: BTreeSet<String> = out.keys().cloned().collect();
    for (k, v) in persisted_obj {
        if handled_keys.contains(k)
            || domain_names.contains(k)
            || finance_names.contains(k)
            || TOP_LEVEL_FINANCIAL_BLOCKS.contains(&k.as_str())
            || matches!(
                k.as_str(),
                "schemaVersion"
                    | "dataVersion"
                    | "appVersion"
                    | "migratedAt"
                    | "audit"
                    | "settings"
                    | "configuration"
                    | "sources"
                    | "migrationHistory"
                    | "contactMergeHistory"
                    | "insights"
                    | "stats"
                    | "officeStats"
                    | "version"
            )
        {
            continue;
        }
        if let Some(iv) = incoming_obj.get(k) {
            if is_credential_secret_key(k) {
                return Err(ProjectionError::unauthorized(
                    k,
                    "não é permitido gravar segredo residual no estado.",
                ));
            }
            if let Some(secret_path) = find_credential_secret_key(iv, k, false) {
                return Err(ProjectionError::unauthorized(
                    secret_path,
                    "não é permitido gravar segredo residual no estado.",
                ));
            }
            if stable_json_string(iv) != stable_json_string(v) {
                if principal.is_unknown() {
                    return Err(ProjectionError::unauthorized(
                        k,
                        "papel desconhecido não pode alterar o estado.",
                    ));
                }
                modified.push(k.clone());
            }
            out.insert(k.clone(), iv.clone());
        } else if is_credential_secret_key(k) {
            stripped_secrets += 1;
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    for (k, iv) in incoming_obj {
        if out.contains_key(k) || k == "version" || k == "contactMergeHistory" {
            continue;
        }
        if is_credential_secret_key(k) {
            return Err(ProjectionError::unauthorized(
                k,
                "não é permitido gravar segredo residual no estado.",
            ));
        }
        if let Some(secret_path) = find_credential_secret_key(iv, k, false) {
            return Err(ProjectionError::unauthorized(
                secret_path,
                "não é permitido gravar segredo residual no estado.",
            ));
        }
        if principal.is_unknown() {
            return Err(ProjectionError::unauthorized(
                k,
                "papel desconhecido não pode criar campos no estado.",
            ));
        }
        modified.push(k.clone());
        out.insert(k.clone(), iv.clone());
    }

    let merged = sanitize_state(&Value::Object(out));
    validate_state(&merged, None)
        .map_err(|e| ProjectionError::InvalidState(format!("Estado mesclado inválido: {e}")))?;
    modified.sort();
    modified.dedup();

    Ok(WriteMergeResult {
        state: merged,
        restored,
        modified_collections: modified,
        stripped_secret_keys: stripped_secrets,
    })
}
