//! Registro e isolamento multi-workspace em `<data_dir>/workspaces-registry.json`.
//!
//! Complementa [`crate::workspace::WorkspacePaths`] permitindo cadastrar,
//! listar, consultar, arquivar, reativar, remover metadados e resolver
//! múltiplos workspaces além de `ws-default` (por exemplo, `ws-filial-sul`),
//! mantendo `ws-default` imutável (nunca arquivado nem removido) e respeitando
//! o teto [`MAX_WORKSPACES`].
//!
//! A validação [`validate_registry_workspace_id`] é estrita: aceita apenas
//! ASCII `[a-z0-9_-]`, começando com `[a-z0-9]`, tamanho entre
//! [`MIN_WORKSPACE_ID_CHARS`] e [`MAX_WORKSPACE_ID_CHARS`], recusando espaços,
//! maiúsculas, `.`, `..`, `/`, `\`, `%`, null bytes e qualquer travessia de
//! diretório. A função legada [`crate::workspace::validate_workspace_id`] e
//! [`WorkspacePaths::resolve`] permanecem intactas para compatibilidade com o
//! Senda.

use crate::atomic::{
    atomic_write_bytes, is_windows_reserved_name, read_bytes_limited_no_symlink,
    with_shared_path_lock,
};
use crate::error::{Result, StorageError};
use crate::time::format_iso8601_ms;
use crate::workspace::{WorkspacePaths, DEFAULT_WORKSPACE_ID};
use atrium_security::lexical_absolute_path;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Nome do arquivo de registro na raiz do diretório de dados.
pub const WORKSPACES_REGISTRY_FILE_NAME: &str = "workspaces-registry.json";
/// Versão do formato do registro.
pub const WORKSPACES_REGISTRY_VERSION: u32 = 1;
/// Teto total de workspaces no registro (incluindo `ws-default`).
pub const MAX_WORKSPACES: usize = 64;
/// Comprimento mínimo de um identificador de workspace no registro.
pub const MIN_WORKSPACE_ID_CHARS: usize = 3;
/// Comprimento máximo de um identificador de workspace no registro.
pub const MAX_WORKSPACE_ID_CHARS: usize = 64;
/// Comprimento máximo do nome de exibição de um workspace (caracteres).
pub const MAX_WORKSPACE_LABEL_CHARS: usize = 120;
/// Teto em bytes do arquivo `workspaces-registry.json` (antes de ler e gravar).
pub const MAX_REGISTRY_FILE_BYTES: usize = 256 * 1024;
/// Nome padrão atribuído ao workspace `ws-default`.
pub const DEFAULT_WORKSPACE_DISPLAY_NAME: &str = "Escritório Principal";

/// Situação operacional de um workspace no registro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceStatus {
    /// Workspace ativo e apto para operações.
    Active,
    /// Workspace arquivado (somente leitura/consulta histórica até reativar).
    Archived,
}

/// Metadados persistidos de um workspace no registro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceRecord {
    /// Identificador validado (`ws-default` ou slug `[a-z0-9][a-z0-9_-]*`).
    pub workspace_id: String,
    /// Rótulo sanitizado para exibição.
    pub display_name: String,
    /// Situação atual (`active` ou `archived`).
    pub status: WorkspaceStatus,
    /// `true` exclusivamente para `ws-default`.
    pub is_default: bool,
    /// Instante ISO 8601 UTC de criação.
    pub created_at: String,
    /// Instante ISO 8601 UTC da última alteração.
    pub updated_at: String,
    /// Instante ISO 8601 UTC do arquivamento, quando arquivado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistryFile {
    version: u32,
    updated_at: String,
    workspaces: Vec<WorkspaceRecord>,
}

/// Valida estritamente um identificador de workspace multi-tenant:
/// somente ASCII `[a-z0-9_-]`, iniciando em `[a-z0-9]`, tamanho em
/// `MIN_WORKSPACE_ID_CHARS..=MAX_WORKSPACE_ID_CHARS`, sem espaços, `.`, `..`,
/// `/`, `\`, `%`, null bytes ou qualquer caractere fora do conjunto permitido.
pub fn validate_registry_workspace_id(workspace_id: &str) -> Result<String> {
    let bytes = workspace_id.as_bytes();
    if bytes.len() < MIN_WORKSPACE_ID_CHARS || bytes.len() > MAX_WORKSPACE_ID_CHARS {
        return Err(StorageError::InvalidWorkspaceId(workspace_id.to_string()));
    }
    let Some(&first) = bytes.first() else {
        return Err(StorageError::InvalidWorkspaceId(workspace_id.to_string()));
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(StorageError::InvalidWorkspaceId(workspace_id.to_string()));
    }
    if !bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-' || *byte == b'_'
    }) {
        return Err(StorageError::InvalidWorkspaceId(workspace_id.to_string()));
    }
    if is_windows_reserved_name(workspace_id) {
        return Err(StorageError::InvalidWorkspaceId(workspace_id.to_string()));
    }
    Ok(workspace_id.to_string())
}

/// Caminho absoluto lexical de `<data_dir>/workspaces-registry.json`.
pub fn workspaces_registry_file(data_directory: impl AsRef<Path>) -> PathBuf {
    lexical_absolute_path(data_directory.as_ref()).join(WORKSPACES_REGISTRY_FILE_NAME)
}

fn sanitize_display_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageError::InvalidState(
            "Nome de exibição do escritório não pode ser vazio.".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(StorageError::InvalidState(
            "Nome de exibição do escritório contém caracteres de controle inválidos.".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_WORKSPACE_LABEL_CHARS {
        return Err(StorageError::InvalidState(format!(
            "Nome de exibição do escritório excede o limite de {MAX_WORKSPACE_LABEL_CHARS} caracteres."
        )));
    }
    Ok(trimmed.to_string())
}

fn default_record(now_iso: &str) -> WorkspaceRecord {
    WorkspaceRecord {
        workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
        display_name: DEFAULT_WORKSPACE_DISPLAY_NAME.to_string(),
        status: WorkspaceStatus::Active,
        is_default: true,
        created_at: now_iso.to_string(),
        updated_at: now_iso.to_string(),
        archived_at: None,
    }
}

fn sort_records(records: &mut [WorkspaceRecord]) {
    records.sort_by(|left, right| {
        if left.is_default != right.is_default {
            return right.is_default.cmp(&left.is_default);
        }
        left.workspace_id.cmp(&right.workspace_id)
    });
}

fn validate_registry_file(file: &RegistryFile) -> Result<()> {
    if file.version != WORKSPACES_REGISTRY_VERSION {
        return Err(StorageError::corrupted(
            "Versão de workspaces-registry.json não suportada.",
        ));
    }
    if file.workspaces.len() > MAX_WORKSPACES {
        return Err(StorageError::corrupted(
            "Registro de workspaces excede o limite máximo permitido.",
        ));
    }
    let mut seen = HashSet::with_capacity(file.workspaces.len());
    for record in &file.workspaces {
        validate_registry_workspace_id(&record.workspace_id)
            .map_err(|_| StorageError::corrupted("Registro contém workspaceId inválido."))?;
        if !seen.insert(record.workspace_id.as_str()) {
            return Err(StorageError::corrupted(
                "Registro contém identificador de workspace duplicado.",
            ));
        }
        if record.workspace_id == DEFAULT_WORKSPACE_ID {
            if !record.is_default
                || record.status != WorkspaceStatus::Active
                || record.archived_at.is_some()
            {
                return Err(StorageError::corrupted(
                    "Entrada ws-default no registro está inconsistente ou desativada.",
                ));
            }
        } else if record.is_default {
            return Err(StorageError::corrupted(
                "Somente ws-default pode ser marcado como workspace padrão.",
            ));
        } else if record.status == WorkspaceStatus::Active && record.archived_at.is_some() {
            return Err(StorageError::corrupted(
                "Workspace ativo no registro não pode possuir archivedAt.",
            ));
        } else if record.status == WorkspaceStatus::Archived && record.archived_at.is_none() {
            return Err(StorageError::corrupted(
                "Workspace arquivado no registro exige archivedAt.",
            ));
        }
        sanitize_display_name(&record.display_name)
            .map_err(|_| StorageError::corrupted("Registro contém nome de workspace inválido."))?;
    }
    Ok(())
}

/// Gerenciador de registro multi-workspace com escrita atômica `0600`.
pub struct WorkspaceRegistry {
    data_directory: PathBuf,
    registry_path: PathBuf,
}

impl std::fmt::Debug for WorkspaceRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkspaceRegistry")
            .field("data_directory", &self.data_directory)
            .field("registry_path", &self.registry_path)
            .finish()
    }
}

impl WorkspaceRegistry {
    /// Cria um registro associado ao diretório raiz de dados informado.
    pub fn new(data_directory: impl AsRef<Path>) -> Self {
        let root = lexical_absolute_path(data_directory.as_ref());
        let registry_path = root.join(WORKSPACES_REGISTRY_FILE_NAME);
        Self {
            data_directory: root,
            registry_path,
        }
    }

    /// Diretório raiz de dados gerenciado por este registro.
    pub fn data_directory(&self) -> &Path {
        &self.data_directory
    }

    /// Caminho completo do arquivo `workspaces-registry.json`.
    pub fn registry_path(&self) -> &Path {
        &self.registry_path
    }

    fn load_locked(&self, fallback_iso: &str) -> Result<(Vec<WorkspaceRecord>, bool)> {
        let Some(bytes) =
            read_bytes_limited_no_symlink(&self.registry_path, MAX_REGISTRY_FILE_BYTES)?
        else {
            return Ok((vec![default_record(fallback_iso)], true));
        };
        if bytes.is_empty() {
            return Err(StorageError::corrupted(
                "Arquivo workspaces-registry.json vazio.",
            ));
        }
        let file: RegistryFile = serde_json::from_slice(&bytes)
            .map_err(|_| StorageError::corrupted("Arquivo workspaces-registry.json inválido."))?;
        validate_registry_file(&file)?;
        let mut records = file.workspaces;
        let mut repaired = false;
        if !records
            .iter()
            .any(|record| record.workspace_id == DEFAULT_WORKSPACE_ID)
        {
            if records.len() >= MAX_WORKSPACES {
                return Err(StorageError::corrupted(
                    "Registro de workspaces excede o limite ao incluir ws-default.",
                ));
            }
            records.push(default_record(&file.updated_at));
            repaired = true;
        }
        sort_records(&mut records);
        Ok((records, repaired))
    }

    fn save_locked(&self, records: &mut [WorkspaceRecord], now_iso: &str) -> Result<()> {
        if records.len() > MAX_WORKSPACES {
            return Err(StorageError::InvalidState(format!(
                "Limite máximo de {MAX_WORKSPACES} workspaces atingido."
            )));
        }
        sort_records(records);
        let file = RegistryFile {
            version: WORKSPACES_REGISTRY_VERSION,
            updated_at: now_iso.to_string(),
            workspaces: records.to_vec(),
        };
        validate_registry_file(&file)?;
        let encoded = serde_json::to_vec_pretty(&file).map_err(|error| {
            StorageError::InvalidState(format!(
                "Falha ao serializar workspaces-registry.json: {error}"
            ))
        })?;
        if encoded.len() > MAX_REGISTRY_FILE_BYTES {
            return Err(StorageError::PayloadTooLarge {
                limit_bytes: MAX_REGISTRY_FILE_BYTES,
            });
        }
        atomic_write_bytes(&self.registry_path, &encoded)
    }

    /// Garante a existência de `workspaces-registry.json` com `ws-default`
    /// ativo e retorna os registros atuais.
    pub fn ensure_initialized(&self, now_ms: i64) -> Result<Vec<WorkspaceRecord>> {
        with_shared_path_lock(&self.registry_path, || {
            let now_iso = format_iso8601_ms(now_ms);
            let (mut records, needs_save) = self.load_locked(&now_iso)?;
            if needs_save {
                self.save_locked(&mut records, &now_iso)?;
            }
            Ok(records)
        })
    }

    /// Cadastra um novo workspace adicional ativo no registro e verifica seu
    /// confinamento de caminho dentro de `<data_dir>/workspaces/<workspace_id>`.
    pub fn register(
        &self,
        workspace_id: &str,
        display_name: &str,
        now_ms: i64,
    ) -> Result<WorkspaceRecord> {
        let id = validate_registry_workspace_id(workspace_id)?;
        if id == DEFAULT_WORKSPACE_ID {
            return Err(StorageError::InvalidState(
                "O workspace padrão (ws-default) já existe e não pode ser recadastrado."
                    .to_string(),
            ));
        }
        let clean_name = sanitize_display_name(display_name)?;

        with_shared_path_lock(&self.registry_path, || {
            let _paths = WorkspacePaths::for_workspace(&self.data_directory, &id)?;
            let now_iso = format_iso8601_ms(now_ms);
            let (mut records, _) = self.load_locked(&now_iso)?;
            if records.iter().any(|record| record.workspace_id == id) {
                return Err(StorageError::InvalidState(
                    "Já existe um workspace cadastrado com este identificador.".to_string(),
                ));
            }
            if records.len() >= MAX_WORKSPACES {
                return Err(StorageError::InvalidState(format!(
                    "Limite máximo de {MAX_WORKSPACES} workspaces atingido."
                )));
            }
            let record = WorkspaceRecord {
                workspace_id: id,
                display_name: clean_name,
                status: WorkspaceStatus::Active,
                is_default: false,
                created_at: now_iso.clone(),
                updated_at: now_iso.clone(),
                archived_at: None,
            };
            records.push(record.clone());
            self.save_locked(&mut records, &now_iso)?;
            Ok(record)
        })
    }

    /// Consulta um workspace pelo identificador estrito.
    pub fn get(&self, workspace_id: &str) -> Result<Option<WorkspaceRecord>> {
        let id = validate_registry_workspace_id(workspace_id)?;
        with_shared_path_lock(&self.registry_path, || {
            let (records, _) = self.load_locked("1970-01-01T00:00:00.000Z")?;
            Ok(records.into_iter().find(|record| record.workspace_id == id))
        })
    }

    /// Lista workspaces do registro (`ws-default` sempre em primeiro lugar,
    /// seguidos pelos demais em ordem alfabética).
    pub fn list(&self, include_archived: bool) -> Result<Vec<WorkspaceRecord>> {
        with_shared_path_lock(&self.registry_path, || {
            let (records, _) = self.load_locked("1970-01-01T00:00:00.000Z")?;
            Ok(records
                .into_iter()
                .filter(|record| include_archived || record.status == WorkspaceStatus::Active)
                .collect())
        })
    }

    /// Arquiva (desativa logicamente) um workspace adicional. `ws-default`
    /// nunca pode ser arquivado ou desativado.
    pub fn archive(&self, workspace_id: &str, now_ms: i64) -> Result<WorkspaceRecord> {
        let id = validate_registry_workspace_id(workspace_id)?;
        if id == DEFAULT_WORKSPACE_ID {
            return Err(StorageError::InvalidState(
                "O workspace padrão (ws-default) não pode ser arquivado ou desativado.".to_string(),
            ));
        }
        with_shared_path_lock(&self.registry_path, || {
            let now_iso = format_iso8601_ms(now_ms);
            let (mut records, _) = self.load_locked(&now_iso)?;
            let Some(index) = records.iter().position(|record| record.workspace_id == id) else {
                return Err(StorageError::InvalidState(
                    "Workspace não encontrado no registro.".to_string(),
                ));
            };
            let Some(entry) = records.get_mut(index) else {
                return Err(StorageError::InvalidState(
                    "Workspace não encontrado no registro.".to_string(),
                ));
            };
            entry.status = WorkspaceStatus::Archived;
            entry.archived_at = Some(now_iso.clone());
            entry.updated_at = now_iso.clone();
            let updated = entry.clone();
            self.save_locked(&mut records, &now_iso)?;
            Ok(updated)
        })
    }

    /// Ativa ou reativa um workspace cadastrado (`ws-default` permanece ativo).
    pub fn activate(&self, workspace_id: &str, now_ms: i64) -> Result<WorkspaceRecord> {
        let id = validate_registry_workspace_id(workspace_id)?;
        with_shared_path_lock(&self.registry_path, || {
            let now_iso = format_iso8601_ms(now_ms);
            let (mut records, _) = self.load_locked(&now_iso)?;
            let Some(index) = records.iter().position(|record| record.workspace_id == id) else {
                return Err(StorageError::InvalidState(
                    "Workspace não encontrado no registro.".to_string(),
                ));
            };
            let Some(entry) = records.get_mut(index) else {
                return Err(StorageError::InvalidState(
                    "Workspace não encontrado no registro.".to_string(),
                ));
            };
            if id != DEFAULT_WORKSPACE_ID {
                entry.status = WorkspaceStatus::Active;
                entry.archived_at = None;
                entry.updated_at = now_iso.clone();
            }
            let updated = entry.clone();
            self.save_locked(&mut records, &now_iso)?;
            Ok(updated)
        })
    }

    /// Remove a entrada de metadados de um workspace adicional do registro sem
    /// apagar arquivos do disco. `ws-default` nunca pode ser removido.
    pub fn remove(&self, workspace_id: &str, now_ms: i64) -> Result<bool> {
        let id = validate_registry_workspace_id(workspace_id)?;
        if id == DEFAULT_WORKSPACE_ID {
            return Err(StorageError::InvalidState(
                "O workspace padrão (ws-default) não pode ser removido.".to_string(),
            ));
        }
        with_shared_path_lock(&self.registry_path, || {
            let now_iso = format_iso8601_ms(now_ms);
            let (mut records, _) = self.load_locked(&now_iso)?;
            let before = records.len();
            records.retain(|record| record.workspace_id != id);
            if records.len() == before {
                return Ok(false);
            }
            self.save_locked(&mut records, &now_iso)?;
            Ok(true)
        })
    }

    /// Resolve os caminhos de um workspace registrado aplicando validação
    /// estrita e confinamento em `<data_dir>/workspaces/<workspace_id>`.
    /// Quando `require_active` é `true`, workspaces arquivados são recusados.
    pub fn resolve_paths(
        &self,
        workspace_id: &str,
        require_active: bool,
    ) -> Result<WorkspacePaths> {
        let id = validate_registry_workspace_id(workspace_id)?;
        with_shared_path_lock(&self.registry_path, || {
            let (records, _) = self.load_locked("1970-01-01T00:00:00.000Z")?;
            let Some(record) = records.iter().find(|record| record.workspace_id == id) else {
                return Err(StorageError::InvalidState(
                    "Workspace não encontrado no registro.".to_string(),
                ));
            };
            if require_active && record.status != WorkspaceStatus::Active {
                return Err(StorageError::InvalidState(
                    "Workspace arquivado não pode ser usado nesta operação.".to_string(),
                ));
            }
            WorkspacePaths::for_workspace(&self.data_directory, &record.workspace_id)
        })
    }
}
