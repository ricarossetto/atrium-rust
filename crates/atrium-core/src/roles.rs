//! Catálogo de papéis e permissões do escritório (espelho reduzido).
//!
//! Port do necessário de `lib/office/role-catalog.mjs` do Senda para
//! decisões de visibilidade em [`crate::privacy`]. Este crate **não**
//! autentica usuários nem guarda sessões: recebe um [`UserAccess`] já
//! resolvido pela camada de segurança e decide acesso a registros.

use std::collections::HashSet;

/// Permissão de administração do escritório.
pub const PERM_OFFICE_MANAGE: &str = "office.manage";
/// Permissão de titularidade do escritório.
pub const PERM_OFFICE_PRINCIPAL: &str = "office.principal";
/// Ler todos os processos do escritório.
pub const PERM_PROCESSES_READ_ALL: &str = "processes.read_all";
/// Criar processos.
pub const PERM_PROCESSES_CREATE: &str = "processes.create";
/// Ler todas as publicações do escritório.
pub const PERM_PUBLICATIONS_READ_ALL: &str = "publications.read_all";
/// Tratar publicações.
pub const PERM_PUBLICATIONS_TREAT: &str = "publications.treat";
/// Ler todas as tarefas do escritório.
pub const PERM_TASKS_READ_ALL: &str = "tasks.read_all";
/// Ler todos os clientes.
pub const PERM_CLIENTS_READ_ALL: &str = "clients.read_all";
/// Ler o CRM completo.
pub const PERM_CRM_READ_ALL: &str = "crm.read_all";
/// Ler a agenda completa.
pub const PERM_AGENDA_READ_ALL: &str = "agenda.read_all";
/// Ler documentos do escritório.
pub const PERM_DOCUMENTS_READ_ALL: &str = "documents.read_all";
/// Ler o financeiro.
pub const PERM_FINANCE_READ: &str = "finance.read";
/// Ler a auditoria.
pub const PERM_AUDIT_READ: &str = "audit.read";
/// Escrever no financeiro.
pub const PERM_FINANCE_WRITE: &str = "finance.write";

/// Catálogo completo de permissões do escritório no Senda (26 itens).
pub const OFFICE_PERMISSIONS: [&str; 26] = [
    "office.manage",
    "office.principal",
    "members.invite",
    "members.manage",
    "roles.manage",
    "teams.manage",
    "processes.read_all",
    "processes.create",
    "processes.assign",
    "processes.archive",
    "publications.read_all",
    "publications.treat",
    "tasks.read_all",
    "tasks.assign",
    "clients.read_all",
    "crm.read_all",
    "agenda.read_all",
    "documents.read_all",
    "finance.read",
    "finance.write",
    "reports.read_all",
    "audit.read",
    "integrations.manage",
    "settings.manage",
    "ai.use",
    "private_monitoring.self",
];

/// Papel de fábrica do escritório (somente leitura).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfficeRole {
    /// Identificador estável do papel.
    pub id: &'static str,
    /// Nome de exibição.
    pub name: &'static str,
    /// Descrição do papel.
    pub description: &'static str,
    /// Tipos de membro admitidos (`lawyer`/`staff`).
    pub member_kinds: &'static [&'static str],
    /// Permissões padrão do papel.
    pub default_permissions: &'static [&'static str],
}

const ALL_PERMISSIONS: &[&str] = &OFFICE_PERMISSIONS;
const MANAGER_PERMISSIONS: &[&str] = &[
    "office.manage",
    "members.invite",
    "members.manage",
    "roles.manage",
    "teams.manage",
    "processes.read_all",
    "processes.create",
    "processes.assign",
    "processes.archive",
    "publications.read_all",
    "publications.treat",
    "tasks.read_all",
    "tasks.assign",
    "clients.read_all",
    "crm.read_all",
    "agenda.read_all",
    "documents.read_all",
    "finance.read",
    "finance.write",
    "reports.read_all",
    "audit.read",
    "integrations.manage",
    "settings.manage",
    "ai.use",
    "private_monitoring.self",
];

/// Papéis de fábrica do Senda (`OFFICE_ROLES`).
pub fn factory_roles() -> Vec<OfficeRole> {
    vec![
        OfficeRole {
            id: "office_principal",
            name: "Administrador principal",
            description: "Titular do escritório; único, com todas as permissões e a palavra final na governança.",
            member_kinds: &["lawyer", "staff"],
            default_permissions: ALL_PERMISSIONS,
        },
        OfficeRole {
            id: "office_manager",
            name: "Gestor do escritório",
            description: "Administra pessoas, equipes, atribuições e configurações do escritório.",
            member_kinds: &["lawyer", "staff"],
            default_permissions: MANAGER_PERMISSIONS,
        },
        OfficeRole {
            id: "partner",
            name: "Sócio",
            description: "Atua nos processos atribuídos e nas equipes; financeiro e leitura ampla dependem de concessão.",
            member_kinds: &["lawyer"],
            default_permissions: &["processes.create", "publications.treat", "tasks.assign", "ai.use", "private_monitoring.self"],
        },
        OfficeRole {
            id: "associate",
            name: "Advogado associado",
            description: "Atua nos processos e equipes atribuídos; sem financeiro e sem administração por padrão.",
            member_kinds: &["lawyer"],
            default_permissions: &["processes.create", "publications.treat", "ai.use", "private_monitoring.self"],
        },
        OfficeRole {
            id: "contractor",
            name: "Advogado contratado",
            description: "Atua apenas nos processos atribuídos; sem financeiro e sem administração.",
            member_kinds: &["lawyer"],
            default_permissions: &["processes.create", "publications.treat", "ai.use", "private_monitoring.self"],
        },
        OfficeRole {
            id: "paralegal",
            name: "Apoio / paralegal",
            description: "Apoia tarefas e processos atribuídos; tratamento de publicação é configurável.",
            member_kinds: &["staff"],
            default_permissions: &["ai.use"],
        },
        OfficeRole {
            id: "intern",
            name: "Estagiário",
            description: "Leitura e tarefas dos processos atribuídos; sem tratamento por padrão.",
            member_kinds: &["staff"],
            default_permissions: &[],
        },
        OfficeRole {
            id: "finance",
            name: "Financeiro",
            description: "Lê e escreve o financeiro, com referências mínimas de cliente/processo.",
            member_kinds: &["staff"],
            default_permissions: &["finance.read", "finance.write", "clients.read_all"],
        },
        OfficeRole {
            id: "operations",
            name: "Operações",
            description: "Administração e integrações conforme delegação; sem conteúdo jurídico ou financeiro por padrão.",
            member_kinds: &["staff"],
            default_permissions: &["audit.read", "settings.manage"],
        },
    ]
}

/// Papel de fábrica pelo identificador.
pub fn factory_role(id: &str) -> Option<OfficeRole> {
    factory_roles().into_iter().find(|r| r.id == id)
}

/// Resolve as permissões efetivas de um papel de fábrica com eventuais
/// concessões (`permissionOverrides` do Senda), filtrando pelo catálogo.
///
/// `office.principal` é exclusiva do papel `office_principal`: concessões
/// para outros papéis são ignoradas (exigem a rota oficial de transferência
/// de titularidade, fora deste crate).
pub fn resolve_office_permissions(role_id: &str, overrides: &[String]) -> Vec<String> {
    let is_principal = role_id == "office_principal";
    let role = factory_role(role_id);
    let mut resolved: Vec<String> = role
        .map(|r| {
            r.default_permissions
                .iter()
                .filter(|p| is_principal || **p != "office.principal")
                .map(|p| (*p).to_string())
                .collect()
        })
        .unwrap_or_default();
    for permission in overrides {
        if !OFFICE_PERMISSIONS.contains(&permission.as_str()) {
            continue;
        }
        if permission == "office.principal" && !is_principal {
            continue;
        }
        if !resolved.iter().any(|p| p == permission) {
            resolved.push(permission.clone());
        }
    }
    resolved
}

/// Verdadeiro quando o papel (com concessões) possui a permissão.
pub fn has_office_permission(role_id: &str, overrides: &[String], permission: &str) -> bool {
    resolve_office_permissions(role_id, overrides)
        .iter()
        .any(|p| p == permission)
}

/// Mapeia o papel legado (`master_admin`, `admin`, outros) para o papel do
/// escritório correspondente.
pub fn legacy_role_to_office_role(role: &str) -> &'static str {
    match role {
        "master_admin" => "office_principal",
        "admin" => "office_manager",
        _ => "associate",
    }
}

/// Usuário já autorizado pela camada de segurança, para decisões de
/// visibilidade do domínio. Nunca carrega senhas ou segredos.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserAccess {
    /// Identificador do usuário.
    pub user_id: String,
    /// Nome de usuário (login).
    pub username: String,
    /// Nome de exibição.
    pub display_name: Option<String>,
    /// Espaço de trabalho do usuário, quando aplicável.
    pub workspace_id: Option<String>,
    /// Permissões resolvidas do escritório.
    pub permissions: HashSet<String>,
    /// Bloqueio de escrita financeira por política/plano do workspace
    /// (`financeBlockedByPlan` do Senda).
    pub finance_blocked_by_plan: bool,
}

impl UserAccess {
    /// Identidade comparável (`id` ou nome de usuário), como no Senda.
    pub fn identity(&self) -> &str {
        if !self.user_id.trim().is_empty() {
            self.user_id.as_str()
        } else {
            self.username.as_str()
        }
    }

    /// Verdadeiro quando o usuário tem a permissão informada.
    pub fn has_permission(&self, permission: &str) -> bool {
        self.permissions.contains(permission)
    }

    /// Gestor do escritório: `office.manage` ou `processes.read_all`.
    pub fn is_manager(&self) -> bool {
        self.has_permission(PERM_OFFICE_MANAGE) || self.has_permission(PERM_PROCESSES_READ_ALL)
    }

    /// Constrói com as permissões padrão de um papel de fábrica.
    pub fn from_factory_role(
        user_id: impl Into<String>,
        username: impl Into<String>,
        role_id: &str,
    ) -> Option<Self> {
        let role = factory_role(role_id)?;
        Some(UserAccess {
            user_id: user_id.into(),
            username: username.into(),
            display_name: None,
            workspace_id: None,
            permissions: role
                .default_permissions
                .iter()
                .map(|p| p.to_string())
                .collect(),
            finance_blocked_by_plan: false,
        })
    }

    /// Constrói a partir de identidade e permissões explícitas.
    pub fn with_permissions(
        user_id: impl Into<String>,
        username: impl Into<String>,
        permissions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        UserAccess {
            user_id: user_id.into(),
            username: username.into(),
            display_name: None,
            workspace_id: None,
            permissions: permissions.into_iter().map(Into::into).collect(),
            finance_blocked_by_plan: false,
        }
    }
}

/// Equipe do escritório para resolução de atribuições.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeamRef {
    /// Identificador da equipe.
    pub id: String,
    /// Membros por identificador ou nome de usuário.
    pub member_ids: Vec<String>,
}

impl TeamRef {
    /// Verdadeiro quando o usuário é membro da equipe.
    pub fn contains(&self, user: &UserAccess) -> bool {
        let id = user.identity();
        self.member_ids
            .iter()
            .any(|m| m == id || m == &user.username)
    }
}
