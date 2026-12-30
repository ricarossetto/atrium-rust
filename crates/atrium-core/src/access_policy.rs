//! Regra única de privacidade/visibilidade sobre uma visão normalizada de
//! registro + principal. Os módulos de projeção, privacidade tipada, busca,
//! servidor e interface usam este mesmo núcleo em vez de repetir listas de campos.

use crate::projection::PrincipalContext;
use crate::roles::UserAccess;
use serde_json::{Map, Value};

/// Motivo primário de visibilidade da regra de privacidade (sem RBAC de coleção).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessReason {
    Visible,
    Suppressed,
    Alias,
    Private,
    ForeignWorkspace,
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessDecision {
    pub reason: AccessReason,
}

impl AccessDecision {
    pub fn visible(self) -> bool {
        self.reason == AccessReason::Visible
    }
}

/// Visão normalizada dos campos de privacidade de um registro (JSON ou entidade).
#[derive(Debug, Clone, Copy, Default)]
pub struct RecordAccess<'a> {
    pub scope: Option<&'a str>,
    pub private_owner_user_id: Option<&'a str>,
    pub owner_user_id: Option<&'a str>,
    pub created_by_user_id: Option<&'a str>,
    pub workspace_id: Option<&'a str>,
    pub malformed_scope: bool,
    pub malformed_workspace: bool,
    pub capture_suppressed: bool,
    pub merged_into: Option<&'a str>,
}

/// Truthiness compatível com `Boolean(value)` do JavaScript.
pub fn js_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

pub(crate) fn first_non_empty<'a>(values: &[Option<&'a str>]) -> Option<&'a str> {
    values
        .iter()
        .flatten()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
}

/// Campo textual normalizado (trim + vazio => `None`).
pub fn trimmed_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn malformed_scope(map: &Map<String, Value>) -> bool {
    ["scope", "privateOwnerUserId", "ownerUserId"]
        .iter()
        .any(|key| {
            map.get(*key)
                .is_some_and(|v| !v.is_null() && !v.is_string())
        })
}

fn parse_workspace(map: &Map<String, Value>) -> (Option<&str>, bool) {
    match map.get("workspaceId") {
        None | Some(Value::Null) => (None, false),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            ((!trimmed.is_empty()).then_some(trimmed), false)
        }
        Some(_) => (None, true),
    }
}

fn has_deleted_marker(map: &Map<String, Value>) -> bool {
    match map.get("deletedAt") {
        None | Some(Value::Null) => false,
        Some(Value::String(raw)) => !raw.trim().is_empty(),
        Some(_) => true,
    }
}

impl<'a> RecordAccess<'a> {
    /// Extrai a visão normalizada de um registro JSON.
    pub fn from_value(record: &'a Value) -> Self {
        let Some(map) = record.as_object() else {
            return Self::default();
        };
        let (workspace_id, malformed_workspace) = parse_workspace(map);
        let capture_suppressed = js_truthy(map.get("captureSuppressed"))
            || js_truthy(map.get("suppressed"))
            || has_deleted_marker(map);
        Self {
            scope: trimmed_str(map, "scope"),
            private_owner_user_id: trimmed_str(map, "privateOwnerUserId"),
            owner_user_id: trimmed_str(map, "ownerUserId"),
            created_by_user_id: trimmed_str(map, "createdByUserId"),
            workspace_id,
            malformed_scope: malformed_scope(map),
            malformed_workspace,
            capture_suppressed,
            merged_into: trimmed_str(map, "mergedInto"),
        }
    }

    pub fn from_scope_owner(
        scope: Option<&'a str>,
        private_owner_user_id: Option<&'a str>,
        owner_user_id: Option<&'a str>,
    ) -> Self {
        Self {
            scope,
            private_owner_user_id,
            owner_user_id,
            ..Self::default()
        }
    }

    pub fn capture_suppressed(mut self, value: bool) -> Self {
        self.capture_suppressed = self.capture_suppressed || value;
        self
    }

    pub fn with_created_by(mut self, value: Option<&'a str>) -> Self {
        self.created_by_user_id = value;
        self
    }

    pub fn with_workspace(mut self, value: Option<&'a str>, malformed: bool) -> Self {
        self.workspace_id = value;
        self.malformed_workspace = malformed;
        self
    }

    pub fn with_alias(mut self, value: Option<&'a str>) -> Self {
        self.merged_into = value;
        self
    }

    pub fn is_private(&self) -> bool {
        is_private_scope(self.scope, self.private_owner_user_id, self.owner_user_id)
    }

    pub fn is_suppressed(&self) -> bool {
        self.capture_suppressed
    }

    pub fn is_alias(&self) -> bool {
        first_non_empty(&[self.merged_into]).is_some()
    }

    /// Dono efetivo: `privateOwnerUserId` → `ownerUserId` → `createdByUserId`
    /// (criador só entra como fallback quando o registro é particular).
    pub fn effective_owner(&self) -> Option<&'a str> {
        if !self.is_private() {
            return None;
        }
        first_non_empty(&[
            self.private_owner_user_id,
            self.owner_user_id,
            self.created_by_user_id,
        ])
    }
}

/// Principal normalizado aceito pela política (tipos de domínio ou projeção).
#[derive(Debug, Clone, Copy)]
pub enum AccessPrincipal<'a> {
    User(&'a UserAccess),
    Context(&'a PrincipalContext),
}

impl<'a> AccessPrincipal<'a> {
    pub fn identity(&self) -> &str {
        match self {
            Self::User(user) => user.identity(),
            Self::Context(principal) => principal.identity(),
        }
    }

    pub fn matches_identity(&self, candidate: &str) -> bool {
        let candidate = candidate.trim();
        if candidate.is_empty() {
            return false;
        }
        match self {
            Self::User(user) => {
                if user.user_id.trim().is_empty() && user.username.trim().is_empty() {
                    return false;
                }
                (!user.user_id.trim().is_empty() && candidate == user.user_id.trim())
                    || (!user.username.trim().is_empty() && candidate == user.username.trim())
            }
            Self::Context(principal) => principal.matches_identity(candidate),
        }
    }

    pub fn workspace_id(&self) -> Option<&str> {
        match self {
            Self::User(user) => user
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            Self::Context(principal) => principal
                .workspace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        }
    }

    pub fn is_unknown(&self) -> bool {
        match self {
            Self::User(_) => false,
            Self::Context(principal) => principal.is_unknown(),
        }
    }

    pub fn is_secretary_restricted(&self) -> bool {
        match self {
            Self::User(_) => false,
            Self::Context(principal) => principal.is_secretary_restricted(),
        }
    }

    pub fn has_permission(&self, permission: &str) -> bool {
        match self {
            Self::User(user) => user.has_permission(permission),
            Self::Context(principal) => principal.has_permission(permission),
        }
    }
}

/// Política de privacidade para um registro e principal opcional.
#[derive(Debug, Clone, Copy)]
pub struct AccessPolicy<'a> {
    record: RecordAccess<'a>,
    principal: Option<AccessPrincipal<'a>>,
}

impl<'a> AccessPolicy<'a> {
    pub fn new(record: RecordAccess<'a>, principal: Option<AccessPrincipal<'a>>) -> Self {
        Self { record, principal }
    }

    pub fn from_value(record: &'a Value, principal: Option<AccessPrincipal<'a>>) -> Self {
        Self::new(RecordAccess::from_value(record), principal)
    }

    pub fn record(&self) -> RecordAccess<'a> {
        self.record
    }

    pub fn is_private(&self) -> bool {
        self.record.is_private()
    }

    pub fn is_suppressed(&self) -> bool {
        self.record.is_suppressed()
    }

    pub fn is_alias(&self) -> bool {
        self.record.is_alias()
    }

    pub fn effective_owner(&self) -> Option<&'a str> {
        self.record.effective_owner()
    }

    pub fn owner_matches(&self) -> bool {
        let Some(principal) = self.principal else {
            return false;
        };
        self.record
            .effective_owner()
            .is_some_and(|owner| principal.matches_identity(owner))
    }

    pub fn workspace_allows(&self) -> bool {
        if self.record.malformed_workspace {
            return false;
        }
        let Some(record_ws) = self.record.workspace_id else {
            return true;
        };
        let Some(principal) = self.principal else {
            return true;
        };
        principal
            .workspace_id()
            .is_some_and(|user_ws| user_ws == record_ws)
    }

    /// Regra unificada: suprimido/malformado/outro workspace/particular alheio
    /// têm precedência sobre alias; alias particular do próprio dono continua oculto.
    pub fn decision(&self) -> AccessDecision {
        let reason = if self.record.is_suppressed() {
            AccessReason::Suppressed
        } else if self.record.malformed_scope {
            AccessReason::Malformed
        } else if !self.workspace_allows() {
            AccessReason::ForeignWorkspace
        } else if self.record.is_private() {
            let owned = matches!(
                self.principal,
                Some(principal)
                    if !principal.is_unknown()
                        && !principal.is_secretary_restricted()
                        && self
                            .record
                            .effective_owner()
                            .is_some_and(|owner| principal.matches_identity(owner))
            );
            if !owned {
                AccessReason::Private
            } else if self.record.is_alias() {
                AccessReason::Alias
            } else {
                AccessReason::Visible
            }
        } else if self.record.is_alias() {
            AccessReason::Alias
        } else {
            AccessReason::Visible
        };
        AccessDecision { reason }
    }

    pub fn visible(&self) -> bool {
        self.decision().visible()
    }
}

/// Resultado unificado da classificação de `monitoredTermIds` de um registro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitoredTermsOutcome {
    Visible,
    HiddenSuppressed,
    HiddenCrossWorkspace,
    HiddenPrivate,
}

/// Classifica os termos monitorados referenciados por um registro usando a
/// mesma `AccessPolicy` para projeção, busca e servidor.
pub fn classify_monitored_terms<'a>(
    terms: impl IntoIterator<Item = &'a Value>,
    principal: AccessPrincipal<'_>,
) -> MonitoredTermsOutcome {
    let mut saw_office = false;
    let mut saw_suppressed = false;
    let mut saw_cross_ws = false;
    let mut saw_private_other = false;
    let mut saw_private_self = false;
    for term in terms {
        let policy = AccessPolicy::new(RecordAccess::from_value(term), Some(principal));
        match policy.decision().reason {
            AccessReason::Suppressed | AccessReason::Alias => saw_suppressed = true,
            AccessReason::ForeignWorkspace => saw_cross_ws = true,
            AccessReason::Private | AccessReason::Malformed => saw_private_other = true,
            AccessReason::Visible if policy.is_private() => saw_private_self = true,
            AccessReason::Visible => saw_office = true,
        }
    }
    if saw_office {
        MonitoredTermsOutcome::Visible
    } else if saw_suppressed {
        MonitoredTermsOutcome::HiddenSuppressed
    } else if saw_cross_ws {
        MonitoredTermsOutcome::HiddenCrossWorkspace
    } else if saw_private_other && !saw_private_self {
        MonitoredTermsOutcome::HiddenPrivate
    } else {
        MonitoredTermsOutcome::Visible
    }
}

/// Verdadeiro quando o registro é particular (escopo `private` declarado ou
/// dono não vazio em `privateOwnerUserId`/`ownerUserId`).
pub fn is_private_scope(
    scope: Option<&str>,
    private_owner: Option<&str>,
    owner: Option<&str>,
) -> bool {
    scope
        .map(|s| s.trim().eq_ignore_ascii_case("private"))
        .unwrap_or(false)
        || first_non_empty(&[private_owner, owner]).is_some()
}

/// Dono efetivo declarado (`privateOwnerUserId` → `ownerUserId`).
pub fn private_owner_of(private_owner: Option<&str>, owner: Option<&str>) -> Option<String> {
    first_non_empty(&[private_owner, owner]).map(str::to_string)
}

/// O dono informado corresponde ao usuário (por id ou nome de usuário)?
pub fn owner_matches(owner: Option<&str>, user: &UserAccess) -> bool {
    let Some(owner) = owner.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    AccessPrincipal::User(user).matches_identity(owner)
}

/// Verdadeiro quando o escopo particular pertence ao usuário.
pub fn is_owned_by(
    scope: Option<&str>,
    private_owner: Option<&str>,
    owner: Option<&str>,
    user: &UserAccess,
) -> bool {
    let policy = AccessPolicy::new(
        RecordAccess::from_scope_owner(scope, private_owner, owner),
        Some(AccessPrincipal::User(user)),
    );
    policy.is_private() && policy.visible()
}
