//! Projeção determinística de estado por principal, escopo privado,
//! `captureSuppressed`, segregação financeira e guarda de escrita.
//!
//! Organizado em quatro submódulos coesos com uma única fonte de verdade para
//! privacidade, supressão, vínculos e redação de segredos:
//! - [`principal`]: papéis, modo de acesso, contexto e permissões efetivas.
//! - [`access`]: índices persistidos, avaliação fail-closed de vínculos/escopo
//!   e classificação/detecção de segredos residuais.
//! - [`read`]: [`project_state_for_principal`] e redação para leitura.
//! - [`write`]: [`merge_projected_write`] e guardas contra colisão, escalada,
//!   oráculo e perda silenciosa de registros ocultos.
//!
//! O bloqueio de `unsafe` é imposto no workspace (`Cargo.toml:14`,
//! `unsafe_code = "forbid"`, herdado via `[lints] workspace = true`).
//! As permissões seguem exatamente o catálogo oficial em notação com ponto de
//! [`crate::roles::OFFICE_PERMISSIONS`]; o mascaramento visual de segredo de
//! justiça permanece delegado a [`crate::privacy::mask_secret_value`].

mod access;
mod principal;
mod read;
mod write;

pub use access::classify_visibility;
pub use principal::{AccessMode, PrincipalContext, PrincipalRole, VisibilityScope};
pub use read::project_state_for_principal;
pub use write::merge_projected_write;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt;

pub(crate) const PERM_PROCESSES_ASSIGN: &str = "processes.assign";
pub(crate) const PERM_SETTINGS_MANAGE: &str = "settings.manage";
pub(crate) const PERM_INTEGRATIONS_MANAGE: &str = "integrations.manage";
pub(crate) const PERM_PRIVATE_MONITORING_SELF: &str = "private_monitoring.self";

pub(crate) const MAX_ALIAS_HOPS: usize = 32;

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
pub const SECRETARY_REDACTED_PROCESS_FIELDS: [&str; 14] = [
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
    // Nome legado de `requisitionAmount`, preservado no processo pela migração.
    "rpvAmount",
];

/// Coleções financeiras oficiais do escritório.
pub const FINANCE_COLLECTIONS: [&str; 4] = [
    "officeExpenses",
    "financialEntries",
    "officeRecurringExpenses",
    "officeImportRules",
];

pub(crate) const OPTIONAL_FINANCE_COLLECTIONS: [&str; 4] =
    ["invoices", "accounts", "receipts", "feeInstallments"];

pub(crate) const EXTRA_LINKED_COLLECTIONS: [&str; 3] = ["movements", "notes", "deadlines"];

pub(crate) const NESTED_PROCESS_COLLECTIONS: [&str; 8] = [
    "movements",
    "notes",
    "deadlines",
    "events",
    "documents",
    "tasks",
    "publications",
    "intimations",
];

/// Lançamentos aninhados em processo ou contato. Privacidade vale item a item,
/// no mesmo critério das coleções financeiras de topo.
pub(crate) const NESTED_FINANCE_COLLECTIONS: [&str; 3] =
    ["expenses", "feeInstallments", "receipts"];

pub(crate) const EXTRA_PROCESS_FINANCIAL_KEYS: [&str; 8] = [
    "financialSummary",
    "honorarios",
    "fees",
    "billing",
    "balance",
    "accounts",
    "payments",
    "invoices",
];

pub(crate) const CONTACT_FINANCIAL_KEYS: [&str; 14] = [
    "financialSummary",
    "feeTotal",
    "feeInstallments",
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

pub(crate) const TOP_LEVEL_FINANCIAL_BLOCKS: [&str; 7] = [
    "financialSummary",
    "financePortfolio",
    "financialInsights",
    "financeTotals",
    "billingSummary",
    "revenueSummary",
    "accountsSummary",
];

pub(crate) const INSIGHT_FINANCIAL_KEYS: [&str; 12] = [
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

pub(crate) const INSIGHT_BLOCK_KEYS: [&str; 3] = ["insights", "stats", "officeStats"];

pub(crate) const VERSION_METADATA_KEYS: [&str; 4] =
    ["schemaVersion", "dataVersion", "appVersion", "migratedAt"];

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

pub(crate) const PUBLIC_SOURCE_KEYS: [&str; 7] = [
    "id",
    "name",
    "short",
    "method",
    "status",
    "lastCheck",
    "detail",
];

pub(crate) const DEFAULT_PRIVATE_ALLOWED_COLLECTIONS: [&str; 6] = [
    "processes",
    "tasks",
    "agenda",
    "contacts",
    "documents",
    "calculations",
];

/// Chaves normalizadas (minúsculas, sem `_`/`-`) consideradas credenciais,
/// tokens ou chaves de acesso residuais (inclui eproc).
pub(crate) const CREDENTIAL_SECRET_KEYS: [&str; 36] = [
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
    "chaveacesso",
    "accesskey",
    "processaccesskey",
    "chaveacessoprocesso",
    "processaccesskeys",
];

/// Contadores determinísticos do que foi ocultado ou redigido na projeção
/// (ou restaurado em `merge_projected_write`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectionStats {
    /// Processos ocultados.
    pub hidden_processes: usize,
    /// Registros ocultados por escopo privado alheio (ou sem dono).
    pub hidden_private: usize,
    /// Registros ocultados por `captureSuppressed`.
    pub hidden_suppressed: usize,
    /// Publicações ocultadas por serem aliases (`mergedInto`).
    pub hidden_aliases: usize,
    /// Registros dependentes ocultados em cascata por vínculo com registro oculto.
    pub hidden_cascade: usize,
    /// Registros ocultados por falta de permissão/papel/atribuição.
    pub hidden_unauthorized: usize,
    /// Registros financeiros ocultados ou restaurados.
    pub hidden_financial_records: usize,
    /// Campos/blocos financeiros removidos ou restaurados.
    pub redacted_financial_fields: usize,
    /// Referências a processos ocultos removidas/restauradas.
    pub redacted_references: usize,
    /// Chaves de credenciais/segredos residuais removidas.
    pub redacted_secret_keys: usize,
    /// Chaves administrativas de `settings` removidas/restauradas.
    pub redacted_settings_keys: usize,
    /// Entradas da trilha de auditoria ocultadas/restauradas.
    pub hidden_audit_entries: usize,
    /// Chaves de `configuration` ocultadas/restauradas.
    pub hidden_configuration_keys: usize,
    /// Sub-itens ocultos dentro de processos visíveis.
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
    /// Processos excluídos que só quem excluiu via: o que estava ligado a eles
    /// fora do estado também não pode passar a aparecer. Nunca sai em resposta.
    #[serde(skip)]
    pub removed_private_process_ids: BTreeSet<String>,
}

/// Erros tipados da projeção de leitura e da guarda de escrita.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ProjectionError {
    /// Estado inválido ou violação de contrato (schema 12 / chave perigosa / teto de segurança).
    InvalidState(String),
    /// Tentativa de gravar/colidir com `id`/`externalId`/`processId` ou CNJ oculto.
    HiddenRecordCollision {
        /// Nome da coleção ou bloco.
        collection: String,
        /// Identificador ou CNJ conflitante.
        record_id: String,
    },
    /// Tentativa de mutação sem permissão ou remoção/alteração de trilha protegida.
    UnauthorizedMutation {
        /// Coleção, campo ou bloco alvo.
        target: String,
        /// Motivo legível em português do Brasil.
        reason: String,
    },
    /// Item sem id, ou com id repetido, que não dá para ligar ao já gravado.
    OutdatedItems,
}

impl ProjectionError {
    /// Código HTTP sugerido para a camada de servidor.
    pub fn status_code(&self) -> u16 {
        match self {
            ProjectionError::InvalidState(_) => 400,
            ProjectionError::HiddenRecordCollision { .. } => 409,
            ProjectionError::UnauthorizedMutation { .. } => 403,
            ProjectionError::OutdatedItems => 422,
        }
    }

    pub(crate) fn unauthorized(target: impl Into<String>, reason: impl Into<String>) -> Self {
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
            ProjectionError::OutdatedItems => f.write_str("Recarregue os dados e tente de novo."),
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
