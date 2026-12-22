//! RBAC do escritório, portado de `lib/office/role-catalog.mjs`.
//!
//! Contém o catálogo fixo de 26 permissões, o catálogo de risco/rótulo em
//! português, os nove papéis de fábrica, a resolução de permissões com
//! concessões individuais (`permissionOverrides`), o isolamento de papéis
//! próprios por workspace, a proteção de titularidade e o bloqueio de
//! escalonamento de privilégio (`409 ROLE_ESCALATION`). Papéis legados
//! (`master_admin`, `admin`, `collaborator`) são mapeados para papéis de
//! escritório por [`legacy_role_to_office_role`].
//!
//! Diferença de arquitetura: o registro de papéis próprios do Senda é um
//! `Map` global do módulo; aqui é um [`RoleCatalog`] explícito (sem estado
//! global mutável), seguro para testes e para múltiplos escritórios. A
//! persistência dos papéis próprios continua em `security.json` (campos
//! `officeRoles`), sob responsabilidade de `atrium-server`/`atrium-storage`.
//!
//! Também expõe o predicado legado de restrição da Secretaria
//! (`isSecretaryWorkspaceRestricted` de `lib/office/access-control.mjs`), que
//! restringe financeiro, publicações, cálculos e auditoria mesmo em `shadow`.

use crate::error::{Result, SecurityError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Catálogo de permissões do escritório, na ordem do `OFFICE_PERMISSIONS` do Senda.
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

/// Mensagem de proteção do titular, idêntica ao Senda.
pub const PRINCIPAL_PROTECTION_MESSAGE: &str = "O administrador principal (titular do escritório) não pode ser desativado, removido ou rebaixado. Faça antes a transferência de titularidade.";

/// Tipos de membro aceitos: advogado ou funcionário.
pub const MEMBER_KINDS: [(&str, &str); 2] =
    [("lawyer", "Advogado(a)"), ("staff", "Funcionário(a)")];

/// Coleções esvaziadas para o papel legado `secretary` (Secretaria).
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

/// Campos processuais removidos para o papel legado `secretary`.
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
    "rpvAmount",
];

/// Tipos de busca liberados para o papel legado `secretary`.
pub const SECRETARY_ALLOWED_SEARCH_TYPES: [&str; 6] = [
    "process",
    "contact",
    "lead",
    "task",
    "document",
    "appointment",
];

/// `true` se a permissão pertence ao catálogo oficial.
pub fn is_office_permission(permission: &str) -> bool {
    OFFICE_PERMISSIONS.contains(&permission)
}

/// Descrição legível e risco de uma permissão (catálogo exposto pela rota de papéis).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PermissionInfo {
    /// Identificador da permissão.
    pub id: &'static str,
    /// Rótulo legível em português.
    pub label: &'static str,
    /// Risco: `critico`, `alto`, `medio` ou `baixo`.
    pub risk: &'static str,
    /// Explicação do risco em português.
    #[serde(rename = "riskNote")]
    pub risk_note: &'static str,
}

const RISK_NOTE_CRITICAL: &str = "Dá controle administrativo do escritório ou permite ampliar o próprio acesso. Conceda apenas ao titular e a gestores de confiança.";
const RISK_NOTE_HIGH: &str =
    "Dá acesso a dados sensíveis ou muda o trabalho de outras pessoas. Revise antes de conceder.";
const RISK_NOTE_MEDIUM: &str =
    "Amplia a leitura ou a operação do dia a dia sem entregar controle administrativo.";
const RISK_NOTE_LOW: &str = "O efeito fica restrito ao próprio usuário.";

fn permission_label(permission: &str) -> &'static str {
    match permission {
        "office.manage" => "Administrar o escritório",
        "office.principal" => "Titularidade do escritório",
        "members.invite" => "Convidar membros",
        "members.manage" => "Administrar membros",
        "roles.manage" => "Administrar papéis",
        "teams.manage" => "Administrar equipes",
        "processes.read_all" => "Ler todos os processos",
        "processes.create" => "Criar processos",
        "processes.assign" => "Atribuir processos",
        "processes.archive" => "Arquivar processos",
        "publications.read_all" => "Ler todas as publicações",
        "publications.treat" => "Tratar publicações",
        "tasks.read_all" => "Ler todas as tarefas",
        "tasks.assign" => "Atribuir tarefas",
        "clients.read_all" => "Ler todos os clientes",
        "crm.read_all" => "Ler o CRM",
        "agenda.read_all" => "Ler a agenda completa",
        "documents.read_all" => "Ler todos os documentos",
        "finance.read" => "Ler o financeiro",
        "finance.write" => "Escrever no financeiro",
        "reports.read_all" => "Ler todos os relatórios",
        "audit.read" => "Ler a auditoria",
        "integrations.manage" => "Administrar integrações",
        "settings.manage" => "Administrar configurações",
        "ai.use" => "Usar o assistente de IA",
        "private_monitoring.self" => "Monitoramento privado do próprio acervo",
        _ => "",
    }
}

fn permission_risk(permission: &str) -> &'static str {
    match permission {
        "office.principal"
        | "office.manage"
        | "roles.manage"
        | "settings.manage"
        | "integrations.manage" => "critico",
        "members.manage" | "members.invite" | "finance.write" | "finance.read" | "audit.read"
        | "publications.treat" | "processes.assign" | "processes.archive" | "tasks.assign" => {
            "alto"
        }
        "private_monitoring.self" => "baixo",
        _ => "medio",
    }
}

fn risk_note(risk: &str) -> &'static str {
    match risk {
        "critico" => RISK_NOTE_CRITICAL,
        "alto" => RISK_NOTE_HIGH,
        "baixo" => RISK_NOTE_LOW,
        _ => RISK_NOTE_MEDIUM,
    }
}

/// Catálogo de permissões com rótulo, risco e explicação, na ordem oficial.
pub fn permission_catalog() -> Vec<PermissionInfo> {
    OFFICE_PERMISSIONS
        .iter()
        .map(|permission| {
            let risk = permission_risk(permission);
            PermissionInfo {
                id: permission,
                label: permission_label(permission),
                risk,
                risk_note: risk_note(risk),
            }
        })
        .collect()
}

/// Papel de escritório (de fábrica ou próprio do workspace).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficeRole {
    /// Identificador do papel.
    pub id: String,
    /// Workspace dono; `None` nos papéis de fábrica.
    #[serde(
        rename = "workspaceId",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub workspace_id: Option<String>,
    /// Nome exibido.
    pub name: String,
    /// Descrição.
    pub description: String,
    /// Tipos de membro compatíveis (`lawyer`, `staff`).
    #[serde(rename = "memberKinds")]
    pub member_kinds: Vec<String>,
    /// Permissões padrão, na ordem do catálogo/resolução.
    #[serde(rename = "defaultPermissions")]
    pub default_permissions: Vec<String>,
}

/// Papel próprio persistido em `security.json` (`officeRoles`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomOfficeRole {
    /// Identificador (não pode colidir com papel de fábrica).
    pub id: String,
    /// Workspace dono.
    #[serde(rename = "workspaceId", default)]
    pub workspace_id: String,
    /// Nome exibido.
    #[serde(default)]
    pub name: String,
    /// Descrição.
    #[serde(default)]
    pub description: String,
    /// Tipos de membro compatíveis.
    #[serde(rename = "memberKinds", default)]
    pub member_kinds: Vec<String>,
    /// Permissões padrão persistidas.
    #[serde(rename = "defaultPermissions", default)]
    pub default_permissions: Vec<String>,
    /// Papel desativado sai da resolução e deixa de ser atribuível.
    #[serde(default = "default_active")]
    pub active: bool,
    /// Criação ISO 8601 (opcional, preservada na persistência do servidor).
    #[serde(rename = "createdAt", skip_serializing_if = "Option::is_none", default)]
    pub created_at: Option<String>,
    /// Atualização ISO 8601 (opcional).
    #[serde(rename = "updatedAt", skip_serializing_if = "Option::is_none", default)]
    pub updated_at: Option<String>,
}

fn default_active() -> bool {
    true
}

impl CustomOfficeRole {
    /// Construtor mínimo com `active: true` e campos opcionais vazios.
    pub fn new(
        id: impl Into<String>,
        workspace_id: impl Into<String>,
        name: impl Into<String>,
        default_permissions: Vec<String>,
    ) -> Self {
        Self {
            id: id.into(),
            workspace_id: workspace_id.into(),
            name: name.into(),
            description: String::new(),
            member_kinds: Vec::new(),
            default_permissions,
            active: true,
            created_at: None,
            updated_at: None,
        }
    }
}

/// Papel devolvido nas listagens HTTP (`GET /api/office` / `/api/office/roles`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicOfficeRole {
    /// Identificador.
    pub id: String,
    /// Nome.
    pub name: String,
    /// Descrição.
    pub description: String,
    /// Tipos de membro compatíveis.
    #[serde(rename = "memberKinds")]
    pub member_kinds: Vec<String>,
    /// Permissões padrão.
    pub permissions: Vec<String>,
    /// `true` apenas em papéis próprios do escritório.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub custom: Option<bool>,
    /// Criação ISO 8601 de papel próprio.
    #[serde(rename = "createdAt", skip_serializing_if = "Option::is_none", default)]
    pub created_at: Option<String>,
    /// Atualização ISO 8601 de papel próprio.
    #[serde(rename = "updatedAt", skip_serializing_if = "Option::is_none", default)]
    pub updated_at: Option<String>,
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn manager_permissions() -> Vec<String> {
    OFFICE_PERMISSIONS
        .iter()
        .filter(|permission| **permission != "office.principal")
        .map(|permission| (*permission).to_owned())
        .collect()
}

/// Os nove papéis de fábrica, iguais aos de `OFFICE_ROLES`.
pub fn factory_roles() -> Vec<OfficeRole> {
    let principal = strings(&OFFICE_PERMISSIONS);
    let manager = manager_permissions();
    let role =
        |id: &str, name: &str, description: &str, kinds: &[&str], permissions: Vec<String>| {
            OfficeRole {
                id: id.to_owned(),
                workspace_id: None,
                name: name.to_owned(),
                description: description.to_owned(),
                member_kinds: strings(kinds),
                default_permissions: permissions,
            }
        };
    vec![
        role(
            "office_principal",
            "Administrador principal",
            "Titular do escritório; único, com todas as permissões e a palavra final na governança.",
            &["lawyer", "staff"],
            principal,
        ),
        role(
            "office_manager",
            "Gestor do escritório",
            "Administra pessoas, equipes, atribuições e configurações do escritório.",
            &["lawyer", "staff"],
            manager,
        ),
        role(
            "partner",
            "Sócio",
            "Atua nos processos atribuídos e nas equipes; financeiro e leitura ampla dependem de concessão.",
            &["lawyer"],
            strings(&[
                "processes.create",
                "publications.treat",
                "tasks.assign",
                "ai.use",
                "private_monitoring.self",
            ]),
        ),
        role(
            "associate",
            "Advogado associado",
            "Atua nos processos e equipes atribuídos; sem financeiro e sem administração por padrão.",
            &["lawyer"],
            strings(&[
                "processes.create",
                "publications.treat",
                "ai.use",
                "private_monitoring.self",
            ]),
        ),
        role(
            "contractor",
            "Advogado contratado",
            "Atua apenas nos processos atribuídos; sem financeiro e sem administração.",
            &["lawyer"],
            strings(&[
                "processes.create",
                "publications.treat",
                "ai.use",
                "private_monitoring.self",
            ]),
        ),
        role(
            "paralegal",
            "Apoio / paralegal",
            "Apoia tarefas e processos atribuídos; tratamento de publicação é configurável.",
            &["staff"],
            strings(&["ai.use"]),
        ),
        role(
            "intern",
            "Estagiário",
            "Leitura e tarefas dos processos atribuídos; sem tratamento por padrão.",
            &["staff"],
            Vec::new(),
        ),
        role(
            "finance",
            "Financeiro",
            "Lê e escreve o financeiro, com referências mínimas de cliente/processo.",
            &["staff"],
            strings(&["finance.read", "finance.write", "clients.read_all"]),
        ),
        role(
            "operations",
            "Operações",
            "Administração e integrações conforme delegação; sem conteúdo jurídico ou financeiro por padrão.",
            &["staff"],
            strings(&["audit.read", "settings.manage"]),
        ),
    ]
}

/// Papel de fábrica pelo identificador, sem consultar papéis próprios.
pub fn factory_role_by_id(role_id: &str) -> Option<OfficeRole> {
    factory_roles().into_iter().find(|role| role.id == role_id)
}

/// `true` se o identificador é um dos nove papéis fixos.
pub fn is_factory_office_role(role_id: &str) -> bool {
    factory_roles().iter().any(|role| role.id == role_id)
}

/// Catálogo público dos papéis de fábrica (formato da resposta HTTP).
pub fn public_role_catalog() -> Vec<PublicOfficeRole> {
    factory_roles()
        .into_iter()
        .map(|role| PublicOfficeRole {
            id: role.id,
            name: role.name,
            description: role.description,
            member_kinds: role.member_kinds,
            permissions: role.default_permissions,
            custom: None,
            created_at: None,
            updated_at: None,
        })
        .collect()
}

/// Mapeia o papel legado de autenticação para o papel de escritório.
pub fn legacy_role_to_office_role(role: &str) -> &'static str {
    match role {
        "master_admin" => "office_principal",
        "admin" => "office_manager",
        _ => "associate",
    }
}

/// Registro explícito de papéis de escritório: fábrica + próprios por workspace.
///
/// Resolução de papel próprio exige `workspace_id` não vazio e igual ao
/// workspace que o criou; sem escopo ou em outro escritório falha fechada
/// (`None`), como `roleById` do Senda.
#[derive(Debug, Clone, Default)]
pub struct RoleCatalog {
    custom: HashMap<(String, String), CustomOfficeRole>,
}

impl RoleCatalog {
    /// Catálogo vazio de papéis próprios (papéis de fábrica sempre disponíveis).
    pub fn new() -> Self {
        Self::default()
    }

    fn custom_key(workspace_id: &str, role_id: &str) -> (String, String) {
        (workspace_id.to_owned(), role_id.to_owned())
    }

    /// Substitui todos os papéis próprios pelos fornecidos, aplicando os
    /// filtros de registro do Senda: ignora papéis de fábrica, inativos,
    /// permissões fora do catálogo/`office.principal` e tipos inválidos.
    pub fn register_roles(&mut self, roles: &[CustomOfficeRole]) -> usize {
        self.custom.clear();
        self.add_roles(roles);
        self.custom.len()
    }

    /// Substitui somente os papéis próprios de um workspace.
    pub fn register_workspace_roles(
        &mut self,
        workspace_id: &str,
        roles: &[CustomOfficeRole],
    ) -> usize {
        self.custom.retain(|(scope, _), _| scope != workspace_id);
        self.add_roles(roles);
        self.custom
            .iter()
            .filter(|((scope, _), _)| scope == workspace_id)
            .count()
    }

    fn add_roles(&mut self, roles: &[CustomOfficeRole]) {
        for role in roles {
            if role.id.is_empty() || is_factory_office_role(&role.id) || !role.active {
                continue;
            }
            let mut permissions: Vec<String> = Vec::new();
            for permission in &role.default_permissions {
                if is_office_permission(permission)
                    && permission.as_str() != "office.principal"
                    && !permissions.contains(permission)
                {
                    permissions.push(permission.clone());
                }
            }
            let mut kinds: Vec<String> = role
                .member_kinds
                .iter()
                .filter(|kind| kind.as_str() == "lawyer" || kind.as_str() == "staff")
                .cloned()
                .collect();
            kinds.sort();
            kinds.dedup();
            if kinds.is_empty() {
                kinds = strings(&["lawyer", "staff"]);
            }
            let scope = role.workspace_id.clone();
            let mut stored = role.clone();
            stored.member_kinds = kinds;
            stored.default_permissions = permissions;
            self.custom
                .insert(Self::custom_key(&scope, &role.id), stored);
        }
    }

    /// Remove todos os papéis próprios registrados.
    pub fn clear_custom_roles(&mut self) {
        self.custom.clear();
    }

    /// Papéis próprios registrados de um workspace (inclui inativos).
    pub fn custom_roles(&self, workspace_id: &str) -> Vec<CustomOfficeRole> {
        let mut roles: Vec<CustomOfficeRole> = self
            .custom
            .iter()
            .filter(|((scope, _), _)| scope == workspace_id)
            .map(|(_, role)| role.clone())
            .collect();
        roles.sort_by(|a, b| a.id.cmp(&b.id));
        roles
    }

    fn any_custom_by_id(&self, role_id: &str) -> Option<OfficeRole> {
        self.custom
            .values()
            .find(|role| role.id == role_id && role.active)
            .map(Self::to_office_role)
    }

    fn to_office_role(role: &CustomOfficeRole) -> OfficeRole {
        OfficeRole {
            id: role.id.clone(),
            workspace_id: Some(role.workspace_id.clone()),
            name: role.name.clone(),
            description: role.description.clone(),
            member_kinds: role.member_kinds.clone(),
            default_permissions: role.default_permissions.clone(),
        }
    }

    /// Resolve papel de fábrica (em qualquer workspace) ou próprio do workspace.
    pub fn role_by_id(&self, role_id: &str, workspace_id: &str) -> Option<OfficeRole> {
        if let Some(role) = factory_role_by_id(role_id) {
            return Some(role);
        }
        if workspace_id.is_empty() {
            return None;
        }
        let role = self
            .custom
            .get(&Self::custom_key(workspace_id, role_id))
            .filter(|role| role.active)?;
        if role.workspace_id != workspace_id {
            return None;
        }
        Some(Self::to_office_role(role))
    }

    /// Papéis públicos (fábrica + próprios ativos do workspace), como
    /// `officeProfile().roles`.
    pub fn public_roles(&self, workspace_id: &str) -> Vec<PublicOfficeRole> {
        let mut roles = public_role_catalog();
        let mut custom: Vec<CustomOfficeRole> = self
            .custom
            .iter()
            .filter(|((scope, _), role)| scope == workspace_id && role.active)
            .map(|(_, role)| role.clone())
            .collect();
        custom.sort_by(|a, b| a.name.cmp(&b.name));
        for role in custom {
            roles.push(PublicOfficeRole {
                id: role.id,
                name: role.name,
                description: role.description,
                member_kinds: role.member_kinds,
                permissions: role.default_permissions,
                custom: Some(true),
                created_at: role.created_at,
                updated_at: role.updated_at,
            });
        }
        roles
    }

    /// Permissões efetivas: padrão do papel + concessões (`overrides`) válidas.
    ///
    /// Segue `resolveOfficePermissions`: `office.principal` só permanece/entra
    /// no papel `office_principal`; permissões fora do catálogo são ignoradas.
    pub fn resolve_permissions(
        &self,
        role_id: &str,
        overrides: &[String],
        workspace_id: &str,
    ) -> Vec<String> {
        let role = self.role_by_id(role_id, workspace_id);
        let is_principal_role = role_id == "office_principal";
        let is_secretary_role = role_id.trim().eq_ignore_ascii_case("secretary");
        let mut resolved: Vec<String> = Vec::new();
        for permission in role.iter().flat_map(|role| role.default_permissions.iter()) {
            if !is_office_permission(permission) {
                continue;
            }
            if permission == "office.principal" && !is_principal_role {
                continue;
            }
            if !resolved.contains(permission) {
                resolved.push(permission.clone());
            }
        }
        // Papel legado `secretary` é imune a elevação por `permission_overrides`,
        // alinhado com `PrincipalRole::Secretary` em `atrium-core`.
        if !is_secretary_role {
            for permission in overrides {
                if !is_office_permission(permission) {
                    continue;
                }
                if permission == "office.principal" && !is_principal_role {
                    continue;
                }
                if !resolved.contains(permission) {
                    resolved.push(permission.clone());
                }
            }
        }
        resolved
    }

    /// `true` se o papel + concessões incluem a permissão.
    pub fn has_permission(
        &self,
        role_id: &str,
        overrides: &[String],
        permission: &str,
        workspace_id: &str,
    ) -> bool {
        self.resolve_permissions(role_id, overrides, workspace_id)
            .iter()
            .any(|item| item == permission)
    }

    /// Decide o tipo de membro padrão, como `defaultMemberKind`.
    pub fn default_member_kind(
        &self,
        member_kind: Option<&str>,
        role_id: &str,
        oab: &str,
        workspace_id: &str,
    ) -> &'static str {
        if let Some(kind) = member_kind {
            if kind == "lawyer" {
                return "lawyer";
            }
            if kind == "staff" {
                return "staff";
            }
        }
        if let Some(role) = self.role_by_id(role_id, workspace_id) {
            let has_lawyer = role.member_kinds.iter().any(|kind| kind == "lawyer");
            let has_staff = role.member_kinds.iter().any(|kind| kind == "staff");
            if has_staff && !has_lawyer {
                return "staff";
            }
            if has_lawyer && !has_staff {
                return "lawyer";
            }
        }
        if oab.chars().any(|character| character.is_ascii_digit()) {
            "lawyer"
        } else {
            "staff"
        }
    }

    /// Valida papel + tipo de membro com as mensagens do Senda (`400`).
    pub fn assert_member_kind_matches_role(
        &self,
        role_id: &str,
        member_kind: &str,
        workspace_id: &str,
    ) -> Result<()> {
        let role = self
            .role_by_id(role_id, workspace_id)
            .ok_or_else(|| SecurityError::InvalidInput("Papel do escritório inválido.".into()))?;
        if let Some(scope) = &role.workspace_id {
            if !workspace_id.is_empty() && scope != workspace_id {
                return Err(SecurityError::InvalidInput(
                    "Papel do escritório inválido.".into(),
                ));
            }
        }
        if !role.member_kinds.iter().any(|kind| kind == member_kind) {
            return Err(SecurityError::InvalidInput(
                "Este papel não é compatível com o tipo de membro.".into(),
            ));
        }
        Ok(())
    }

    /// Recusa concessão de papel/permissão acima do ator (`409 ROLE_ESCALATION`).
    ///
    /// Regras de `assertCanGrantOfficeRole`: ator efetivo =
    /// `resolve_permissions(actor_role_id, actor_permissions, workspace_id)`;
    /// conceder `office_manager`/`office_principal` exige `office.principal`;
    /// todas as permissões padrão do papel alvo e as permissões pedidas
    /// precisam existir no ator. Permissão fora do catálogo é escalonamento.
    /// Papel inexistente com workspace informado é `400`; sem workspace é
    /// escalonamento (`409`).
    pub fn assert_can_grant_role(
        &self,
        actor_role_id: &str,
        actor_permissions: &[String],
        target_role_id: Option<&str>,
        target_permissions: &[String],
        workspace_id: &str,
    ) -> Result<()> {
        let effective: Vec<String> =
            self.resolve_permissions(actor_role_id, actor_permissions, workspace_id);
        let contains = |permission: &str| effective.iter().any(|item| item == permission);
        for permission in target_permissions {
            if !is_office_permission(permission) {
                return Err(SecurityError::RoleEscalation);
            }
        }
        if let Some(target_id) = target_role_id {
            let scoped = !workspace_id.is_empty();
            let target_role = self.role_by_id(target_id, workspace_id).or_else(|| {
                if scoped {
                    None
                } else {
                    self.any_custom_by_id(target_id)
                }
            });
            let Some(target_role) = target_role else {
                if scoped {
                    return Err(SecurityError::InvalidInput(
                        "Papel do escritório inválido.".into(),
                    ));
                }
                return Err(SecurityError::RoleEscalation);
            };
            if (target_role.id == "office_manager" || target_role.id == "office_principal")
                && !contains("office.principal")
            {
                return Err(SecurityError::RoleEscalation);
            }
            for permission in &target_role.default_permissions {
                if !contains(permission) {
                    return Err(SecurityError::RoleEscalation);
                }
            }
        }
        for permission in target_permissions {
            if !contains(permission) {
                return Err(SecurityError::RoleEscalation);
            }
        }
        Ok(())
    }
}

/// `true` se o membro é o titular do escritório (`isOfficePrincipalMember`).
pub fn is_office_principal_member(
    is_principal: bool,
    legacy_role: &str,
    office_role_id: Option<&str>,
) -> bool {
    if is_principal || legacy_role == "master_admin" {
        return true;
    }
    let role = office_role_id
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| legacy_role_to_office_role(legacy_role));
    role == "office_principal"
}

/// Recusa mutações que ferem a titularidade (status diferente de `active` ou
/// papel diferente de `office_principal`). Demais campos seguem liberados.
pub fn assert_principal_mutation_allowed(
    is_principal: bool,
    legacy_role: &str,
    office_role_id: Option<&str>,
    status: Option<&str>,
    next_office_role_id: Option<&str>,
) -> Result<()> {
    if !is_office_principal_member(is_principal, legacy_role, office_role_id) {
        return Ok(());
    }
    if next_office_role_id
        .filter(|role| !role.is_empty())
        .is_some_and(|role| role != "office_principal")
    {
        return Err(SecurityError::PrincipalProtected(
            PRINCIPAL_PROTECTION_MESSAGE,
        ));
    }
    if status
        .filter(|value| !value.is_empty())
        .is_some_and(|value| value != "active")
    {
        return Err(SecurityError::PrincipalProtected(
            PRINCIPAL_PROTECTION_MESSAGE,
        ));
    }
    Ok(())
}

/// Recusa a permissão exclusiva `office.principal` em papel/concessão que não
/// seja do titular (`409 PRINCIPAL_TRANSFER_REQUIRED` no Senda).
pub fn assert_no_exclusive_principal_permission(permissions: &[String]) -> Result<()> {
    if permissions
        .iter()
        .any(|permission| permission == "office.principal")
    {
        return Err(SecurityError::PrincipalTransferRequired);
    }
    Ok(())
}

/// Predicado legado da Secretaria (`isSecretaryWorkspaceRestricted`): restringe
/// financeiro, publicações, cálculos e auditoria mesmo em `shadow`, exceto
/// para titular, papéis legados administrativos e quem tem `office.manage`.
pub fn is_secretary_workspace_restricted(
    is_principal: bool,
    legacy_role: &str,
    office_role_id: Option<&str>,
    permissions: &[String],
) -> bool {
    if is_principal {
        return false;
    }
    let auth_role = legacy_role.trim().to_lowercase();
    if auth_role == "admin" || auth_role == "master_admin" {
        return false;
    }
    if permissions
        .iter()
        .any(|permission| permission == "office.manage")
    {
        return false;
    }
    office_role_id.unwrap_or("").trim().to_lowercase() == "secretary"
}

/// `true` se o tipo de busca é permitido à Secretaria restrita.
pub fn is_secretary_allowed_search_type(entity_type: &str) -> bool {
    let candidate = entity_type.to_lowercase();
    SECRETARY_ALLOWED_SEARCH_TYPES
        .iter()
        .any(|allowed| *allowed == candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn perms(values: &[&str]) -> Vec<String> {
        strings(values)
    }

    #[test]
    fn catalogo_de_permissoes_e_riscos() {
        assert_eq!(OFFICE_PERMISSIONS.len(), 26);
        assert_eq!(permission_catalog().len(), 26);
        let catalog = permission_catalog();
        let principal = catalog
            .iter()
            .find(|info| info.id == "office.principal")
            .unwrap();
        assert_eq!(principal.label, "Titularidade do escritório");
        assert_eq!(principal.risk, "critico");
        let ai = catalog.iter().find(|info| info.id == "ai.use").unwrap();
        assert_eq!(ai.risk, "medio");
        let private = catalog
            .iter()
            .find(|info| info.id == "private_monitoring.self")
            .unwrap();
        assert_eq!(private.risk, "baixo");
        let members = catalog
            .iter()
            .find(|info| info.id == "members.manage")
            .unwrap();
        assert_eq!(members.risk, "alto");
        assert!(members.risk_note.contains("dados sensíveis"));
        assert!(is_office_permission("finance.write"));
        assert!(!is_office_permission("finance.approve"));
    }

    #[test]
    fn nove_papeis_de_fabrica() {
        let roles = factory_roles();
        assert_eq!(roles.len(), 9);
        let ids: Vec<&str> = roles.iter().map(|role| role.id.as_str()).collect();
        for expected in [
            "office_principal",
            "office_manager",
            "partner",
            "associate",
            "contractor",
            "paralegal",
            "intern",
            "finance",
            "operations",
        ] {
            assert!(ids.contains(&expected), "falta {expected}");
        }
        let principal = factory_role_by_id("office_principal").unwrap();
        assert_eq!(principal.default_permissions.len(), 26);
        assert_eq!(principal.member_kinds, ["lawyer", "staff"]);
        let manager = factory_role_by_id("office_manager").unwrap();
        assert_eq!(manager.default_permissions.len(), 25);
        assert!(!manager
            .default_permissions
            .iter()
            .any(|p| p == "office.principal"));
        let finance = factory_role_by_id("finance").unwrap();
        assert_eq!(finance.member_kinds, ["staff"]);
        assert_eq!(
            finance.default_permissions,
            ["finance.read", "finance.write", "clients.read_all"]
        );
        assert!(factory_role_by_id("intern")
            .unwrap()
            .default_permissions
            .is_empty());
        assert!(is_factory_office_role("associate"));
        assert!(!is_factory_office_role("role-custom"));
        assert_eq!(public_role_catalog().len(), 9);
        assert!(public_role_catalog()
            .iter()
            .all(|role| role.custom.is_none()));
    }

    #[test]
    fn resolucao_de_permissoes_e_legado() {
        let catalog = RoleCatalog::new();
        assert_eq!(
            legacy_role_to_office_role("master_admin"),
            "office_principal"
        );
        assert_eq!(legacy_role_to_office_role("admin"), "office_manager");
        assert_eq!(legacy_role_to_office_role("collaborator"), "associate");
        let associate = catalog.resolve_permissions("associate", &[], "ws1");
        assert!(associate.contains(&"processes.create".to_owned()));
        assert!(!associate.contains(&"finance.read".to_owned()));
        // Concessão válida entra; fora do catálogo e office.principal são ignoradas.
        let with_overrides = catalog.resolve_permissions(
            "associate",
            &perms(&[
                "finance.read",
                "finance.approve",
                "office.principal",
                "ai.use",
            ]),
            "ws1",
        );
        assert!(with_overrides.contains(&"finance.read".to_owned()));
        assert!(!with_overrides.contains(&"finance.approve".to_owned()));
        assert!(!with_overrides.contains(&"office.principal".to_owned()));
        assert_eq!(with_overrides.iter().filter(|p| *p == "ai.use").count(), 1);
        // Só o papel office_principal carrega office.principal.
        assert!(catalog.has_permission("office_principal", &[], "office.principal", "ws1"));
        assert!(!catalog.has_permission(
            "office_manager",
            &perms(&["office.principal"]),
            "office.principal",
            "ws1"
        ));
        // Papel desconhecido: só concessões válidas (não office.principal).
        assert_eq!(
            catalog.resolve_permissions("desconhecido", &perms(&["ai.use"]), "ws1"),
            ["ai.use"]
        );
    }

    #[test]
    fn papel_proprio_isolado_por_workspace() {
        let mut catalog = RoleCatalog::new();
        let role_a = CustomOfficeRole::new(
            "role-a",
            "ws-a",
            "Papel A",
            perms(&["ai.use", "finance.approve", "office.principal"]),
        );
        let mut role_b =
            CustomOfficeRole::new("role-b", "ws-b", "Papel B", perms(&["finance.read"]));
        role_b.member_kinds = vec!["staff".into()];
        let inactive = {
            let mut role = CustomOfficeRole::new("role-off", "ws-a", "Off", perms(&["ai.use"]));
            role.active = false;
            role
        };
        let factory_spoof = CustomOfficeRole::new("associate", "ws-a", "Falso", perms(&["ai.use"]));
        let registered = catalog.register_roles(&[role_a, role_b, inactive, factory_spoof]);
        assert_eq!(registered, 2);
        // Filtro de registro: removeu office.principal e permissão desconhecida.
        let resolved = catalog.resolve_permissions("role-a", &[], "ws-a");
        assert_eq!(resolved, ["ai.use"]);
        assert!(catalog
            .role_by_id("associate", "ws-a")
            .unwrap()
            .workspace_id
            .is_none());
        assert!(catalog.role_by_id("role-a", "ws-a").is_some());
        assert!(catalog.role_by_id("role-a", "ws-b").is_none());
        assert!(catalog.role_by_id("role-a", "").is_none());
        assert!(catalog.role_by_id("role-b", "ws-b").is_some());
        assert!(catalog.role_by_id("role-off", "ws-a").is_none());
        // Papel de fábrica continua resolvendo mesmo se enviado no registro.
        assert_eq!(
            catalog
                .role_by_id("associate", "ws-a")
                .unwrap()
                .default_permissions,
            factory_role_by_id("associate").unwrap().default_permissions
        );
        // Listagem pública: fábrica + próprio ativo do workspace marcado custom.
        let public = catalog.public_roles("ws-a");
        assert_eq!(public.len(), 10);
        let custom = public.iter().find(|role| role.id == "role-a").unwrap();
        assert_eq!(custom.custom, Some(true));
        assert_eq!(custom.permissions, ["ai.use"]);
        // Registro escopado não apaga o outro workspace.
        catalog.register_workspace_roles(
            "ws-a",
            &[CustomOfficeRole::new(
                "role-a2",
                "ws-a",
                "A2",
                perms(&["settings.manage"]),
            )],
        );
        assert!(catalog.role_by_id("role-a2", "ws-a").is_some());
        assert!(catalog.role_by_id("role-a", "ws-a").is_none());
        assert!(catalog.role_by_id("role-b", "ws-b").is_some());
        catalog.clear_custom_roles();
        assert!(catalog.custom_roles("ws-b").is_empty());
        // Serialização de papel próprio preserva os campos persistidos no Senda.
        let role = CustomOfficeRole::new("role-json", "ws-a", "JSON", perms(&["ai.use"]));
        let value = serde_json::to_value(&role).unwrap();
        assert_eq!(value["workspaceId"], "ws-a");
        assert_eq!(value["defaultPermissions"][0], "ai.use");
        assert_eq!(value["active"], true);
        let parsed: CustomOfficeRole = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, role);
        let legacy_json = serde_json::json!({
            "id":"role-legado","workspaceId":"ws-a","name":"Legado",
            "defaultPermissions":["ai.use"],"memberKinds":["lawyer"]
        });
        let legacy: CustomOfficeRole = serde_json::from_value(legacy_json).unwrap();
        assert!(legacy.active);
    }

    #[test]
    fn tipo_de_membro_e_compatibilidade() {
        let catalog = RoleCatalog::new();
        assert_eq!(
            catalog.default_member_kind(None, "associate", "", "ws1"),
            "lawyer"
        );
        assert_eq!(
            catalog.default_member_kind(None, "finance", "12345", "ws1"),
            "staff"
        );
        assert_eq!(
            catalog.default_member_kind(None, "paralegal", "", "ws1"),
            "staff"
        );
        assert_eq!(
            catalog.default_member_kind(Some("staff"), "associate", "123", "ws1"),
            "staff"
        );
        // Papel de fábrica com ambos os tipos usa OAB para decidir.
        assert_eq!(
            catalog.default_member_kind(None, "office_manager", "OAB/RS 123", "ws1"),
            "lawyer"
        );
        assert_eq!(
            catalog.default_member_kind(None, "office_manager", "", "ws1"),
            "staff"
        );
        assert!(catalog
            .assert_member_kind_matches_role("associate", "lawyer", "ws1")
            .is_ok());
        let err = catalog
            .assert_member_kind_matches_role("associate", "staff", "ws1")
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert_eq!(
            err.to_string(),
            "Este papel não é compatível com o tipo de membro."
        );
        let err = catalog
            .assert_member_kind_matches_role("super_admin", "lawyer", "ws1")
            .unwrap_err();
        assert_eq!(err.to_string(), "Papel do escritório inválido.");
    }

    #[test]
    fn escalonamento_de_privilegio() {
        let catalog = RoleCatalog::new();
        // Gestor não possui office.principal: não concede gestor nem titular.
        let manager_perms = catalog.resolve_permissions("office_manager", &[], "ws1");
        for target in ["office_manager", "office_principal"] {
            let err = catalog
                .assert_can_grant_role("office_manager", &manager_perms, Some(target), &[], "ws1")
                .unwrap_err();
            assert!(matches!(err, SecurityError::RoleEscalation));
            assert_eq!(err.status_code(), 409);
            assert_eq!(err.error_code(), Some("ROLE_ESCALATION"));
        }
        // Titular concede gestor.
        let principal_perms = catalog.resolve_permissions("office_principal", &[], "ws1");
        assert!(catalog
            .assert_can_grant_role(
                "office_principal",
                &principal_perms,
                Some("office_manager"),
                &[],
                "ws1"
            )
            .is_ok());
        // Associado com members.manage não concede financeiro que não possui.
        let associate = perms(&[
            "members.manage",
            "ai.use",
            "private_monitoring.self",
            "publications.treat",
            "processes.create",
        ]);
        let err = catalog
            .assert_can_grant_role(
                "associate",
                &associate,
                None,
                &perms(&["finance.read"]),
                "ws1",
            )
            .unwrap_err();
        assert!(matches!(err, SecurityError::RoleEscalation));
        // Permissão fora do catálogo é escalonamento mesmo para o titular.
        let err = catalog
            .assert_can_grant_role(
                "office_principal",
                &principal_perms,
                None,
                &perms(&["finance.approve"]),
                "ws1",
            )
            .unwrap_err();
        assert!(matches!(err, SecurityError::RoleEscalation));
        // Papel fora do catálogo: 400 com workspace; 409 sem workspace.
        let err = catalog
            .assert_can_grant_role(
                "office_principal",
                &principal_perms,
                Some("super_admin"),
                &[],
                "ws1",
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert_eq!(err.to_string(), "Papel do escritório inválido.");
        let err = catalog
            .assert_can_grant_role(
                "office_principal",
                &principal_perms,
                Some("super_admin"),
                &[],
                "",
            )
            .unwrap_err();
        assert!(matches!(err, SecurityError::RoleEscalation));
        // Papel próprio de outro workspace não existe no escopo: 400.
        let mut scoped = RoleCatalog::new();
        scoped.register_roles(&[CustomOfficeRole::new(
            "role-a",
            "ws-a",
            "A",
            perms(&["ai.use"]),
        )]);
        assert!(scoped
            .assert_can_grant_role(
                "office_principal",
                &principal_perms,
                Some("role-a"),
                &[],
                "ws-a"
            )
            .is_ok());
        let err = scoped
            .assert_can_grant_role(
                "office_principal",
                &principal_perms,
                Some("role-a"),
                &[],
                "ws-b",
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
        // Titular concede papel próprio que exige apenas permissões que possui.
        assert!(scoped
            .assert_can_grant_role(
                "office_principal",
                &principal_perms,
                Some("role-a"),
                &[],
                "ws-a"
            )
            .is_ok());
    }

    #[test]
    fn protecao_de_titularidade() {
        assert!(is_office_principal_member(true, "collaborator", None));
        assert!(is_office_principal_member(false, "master_admin", None));
        assert!(is_office_principal_member(
            false,
            "admin",
            Some("office_principal")
        ));
        assert!(!is_office_principal_member(false, "collaborator", None));
        assert!(!is_office_principal_member(
            false,
            "collaborator",
            Some("associate")
        ));

        // Titular não pode ser desativado nem rebaixado.
        let err = assert_principal_mutation_allowed(
            false,
            "master_admin",
            Some("office_principal"),
            Some("inactive"),
            None,
        )
        .unwrap_err();
        assert_eq!(err.status_code(), 409);
        assert_eq!(err.to_string(), PRINCIPAL_PROTECTION_MESSAGE);
        assert_eq!(err.error_code(), None);
        let err = assert_principal_mutation_allowed(
            true,
            "collaborator",
            None,
            None,
            Some("office_manager"),
        )
        .unwrap_err();
        assert!(matches!(err, SecurityError::PrincipalProtected(_)));
        // Campos permitidos: status active, mesmo papel, troca de equipe/permissões.
        assert!(assert_principal_mutation_allowed(
            true,
            "master_admin",
            Some("office_principal"),
            Some("active"),
            Some("office_principal")
        )
        .is_ok());
        assert!(assert_principal_mutation_allowed(
            false,
            "collaborator",
            Some("associate"),
            Some("inactive"),
            Some("office_manager")
        )
        .is_ok());
        // Permissão exclusiva office.principal em papel/concessão.
        let err = assert_no_exclusive_principal_permission(&perms(&["ai.use", "office.principal"]))
            .unwrap_err();
        assert!(matches!(err, SecurityError::PrincipalTransferRequired));
        assert_eq!(err.status_code(), 409);
        assert_eq!(err.error_code(), Some("PRINCIPAL_TRANSFER_REQUIRED"));
        assert!(assert_no_exclusive_principal_permission(&perms(&["ai.use"])).is_ok());
    }

    #[test]
    fn restricao_legada_da_secretaria() {
        assert!(is_secretary_workspace_restricted(
            false,
            "collaborator",
            Some("secretary"),
            &perms(&["ai.use"])
        ));
        assert!(!is_secretary_workspace_restricted(
            false,
            "collaborator",
            Some("secretary"),
            &perms(&["office.manage"])
        ));
        assert!(!is_secretary_workspace_restricted(
            false,
            "admin",
            Some("secretary"),
            &[]
        ));
        assert!(!is_secretary_workspace_restricted(
            true,
            "collaborator",
            Some("secretary"),
            &[]
        ));
        assert!(!is_secretary_workspace_restricted(
            false,
            "collaborator",
            Some("associate"),
            &[]
        ));
        assert_eq!(SECRETARY_RESTRICTED_COLLECTIONS.len(), 9);
        assert_eq!(SECRETARY_REDACTED_PROCESS_FIELDS.len(), 14);
        assert!(is_secretary_allowed_search_type("Process"));
        assert!(!is_secretary_allowed_search_type("financialEntry"));
    }
}
