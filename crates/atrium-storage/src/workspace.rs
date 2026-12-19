//! Layout de dados por workspace compatível com o Senda.
//!
//! # Layout
//!
//! O diretório raiz de dados (`DATA_DIR`) contém o workspace padrão
//! (`ws-default`) diretamente na raiz. Workspaces adicionais ficam em
//! `DATA_DIR/workspaces/<workspaceId>`:
//!
//! ```text
//! <DATA_DIR>/                                  # workspace ws-default
//!   app-state.json                             # StateEnvelope cifrado (0600)
//!   runtime.json
//!   backups/
//!     atrium-backup-<timestamp>.atrium-backup
//!     safety-snapshot-pre-restore-<timestamp>-<sufixo>.atrium-backup
//!   migrations/pre-migration/
//!     pre-migration-<timestamp>.atrium-backup
//!   recovery/
//!     app-state-corrupt-<timestamp>.json
//!   workspaces/<workspaceId>/                  # demais workspaces (mesmo layout)
//! ```
//!
//! O identificador aceito segue o Senda:
//! `^ws-(?:default|[0-9a-f]{8}-[0-9a-f-]{27,})$` (sensível apenas a
//! maiúsculas/minúsculas nos hexadecimais). Qualquer outro valor é recusado
//! com `Identificador de escritório inválido.` (400), e o caminho resolvido
//! precisa permanecer dentro de `DATA_DIR/workspaces/`.

use crate::error::{Result, StorageError};
use atrium_security::lexical_absolute_path;
use std::path::{Path, PathBuf};

/// Identificador do workspace padrão do escritório.
pub const DEFAULT_WORKSPACE_ID: &str = "ws-default";
/// Nome do arquivo do estado cifrado dentro do workspace.
pub const APP_STATE_FILE_NAME: &str = "app-state.json";
/// Nome do arquivo de runtime dentro do workspace.
pub const RUNTIME_FILE_NAME: &str = "runtime.json";
/// Subdiretório de backups manuais e snapshots pré-restauração.
pub const BACKUPS_DIR_NAME: &str = "backups";
/// Subdiretório raiz de migrações (contém `pre-migration/`).
pub const MIGRATIONS_DIR_NAME: &str = "migrations";
/// Subdiretório de backups automáticos anteriores à migração.
pub const PRE_MIGRATION_DIR_NAME: &str = "pre-migration";
/// Subdiretório de arquivos preservados em quarentena.
pub const RECOVERY_DIR_NAME: &str = "recovery";
/// Nome do arquivo da fila durável de coletores judiciais cifrada.
pub const COLLECTOR_QUEUE_FILE_NAME: &str = "collector-queue.enc.json";
/// Nome do arquivo de comunicações judiciais cifradas.
pub const COMMUNICATIONS_FILE_NAME: &str = "communications.enc.json";
/// Nome do diretório de documentos cifrados fora do estado.
pub const DOCUMENTS_DIR_NAME: &str = "documents";
/// Nome do índice cifrado de metadados de documentos.
pub const DOCUMENTS_INDEX_FILE_NAME: &str = "documents-index.enc.json";
/// Subdiretório de workspaces adicionais.
pub const WORKSPACES_DIR_NAME: &str = "workspaces";

/// Valida o identificador de workspace conforme a regra do Senda.
pub fn validate_workspace_id(workspace_id: &str) -> Result<String> {
    let trimmed = workspace_id.trim();
    if trimmed == DEFAULT_WORKSPACE_ID {
        return Ok(trimmed.to_string());
    }
    let Some(rest) = trimmed.strip_prefix("ws-") else {
        return Err(StorageError::InvalidWorkspaceId(trimmed.to_string()));
    };
    let bytes = rest.as_bytes();
    // `ws-` + 8 hex + `-` + 27 ou mais caracteres hexadecimais/hífen.
    if bytes.len() < 36
        || !bytes[..8].iter().all(|byte| byte.is_ascii_hexdigit())
        || bytes[8] != b'-'
        || !bytes[9..]
            .iter()
            .all(|byte| byte.is_ascii_hexdigit() || *byte == b'-')
    {
        return Err(StorageError::InvalidWorkspaceId(trimmed.to_string()));
    }
    Ok(trimmed.to_string())
}

fn is_hex_like_workspace_id(id: &str) -> bool {
    id != DEFAULT_WORKSPACE_ID && validate_workspace_id(id).is_ok()
}

/// Caminhos de um workspace resolvidos a partir do diretório raiz de dados.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePaths {
    data_directory: PathBuf,
    workspace_id: String,
    workspace_directory: PathBuf,
}

impl WorkspacePaths {
    /// Resolve o diretório de dados/workspace de forma compatível com o Senda.
    ///
    /// O diretório é normalizado lexicalmente (como `path.resolve` do Node) e
    /// não toca no sistema de arquivos.
    pub fn resolve(data_directory: impl AsRef<Path>, workspace_id: &str) -> Result<Self> {
        let root = lexical_absolute_path(data_directory.as_ref());
        let id = validate_workspace_id(workspace_id)?;
        if id == DEFAULT_WORKSPACE_ID {
            return Ok(Self {
                data_directory: root.clone(),
                workspace_id: id,
                workspace_directory: root,
            });
        }
        let workspaces_root = root.join(WORKSPACES_DIR_NAME);
        let target = workspaces_root.join(&id);
        let boundary_ok = target
            .strip_prefix(&workspaces_root)
            .map(|relative| {
                let mut components = relative.components();
                matches!(components.next(), Some(std::path::Component::Normal(_)))
                    && components.next().is_none()
            })
            .unwrap_or(false);
        if !boundary_ok {
            return Err(StorageError::InvalidWorkspacePath(id));
        }
        Ok(Self {
            data_directory: root,
            workspace_id: id,
            workspace_directory: target,
        })
    }

    /// Resolve o diretório de um workspace registrado (incluindo slugs
    /// `ws-<slug>` e `ws-default`), aplicando validação estrita ASCII
    /// `[a-z0-9_-]` e confinamento lexical e anti-symlink dentro de
    /// `<data_directory>/workspaces/<workspace_id>` (exceto `ws-default`, que
    /// permanece na raiz `<data_directory>`).
    pub fn for_workspace(data_directory: impl AsRef<Path>, workspace_id: &str) -> Result<Self> {
        let root = lexical_absolute_path(data_directory.as_ref());
        let id = crate::workspace_registry::validate_registry_workspace_id(workspace_id)?;
        if id == DEFAULT_WORKSPACE_ID {
            return Ok(Self {
                data_directory: root.clone(),
                workspace_id: id,
                workspace_directory: root,
            });
        }
        let workspaces_root = root.join(WORKSPACES_DIR_NAME);
        let target = workspaces_root.join(&id);
        let boundary_ok = target
            .strip_prefix(&workspaces_root)
            .map(|relative| {
                let mut components = relative.components();
                matches!(
                    components.next(),
                    Some(std::path::Component::Normal(name)) if name == std::ffi::OsStr::new(&id)
                ) && components.next().is_none()
            })
            .unwrap_or(false);
        if !boundary_ok {
            return Err(StorageError::InvalidWorkspacePath(id));
        }
        ensure_not_symlink_dir_if_exists(&workspaces_root, &id)?;
        ensure_not_symlink_dir_if_exists(&target, &id)?;
        Ok(Self {
            data_directory: root,
            workspace_id: id,
            workspace_directory: target,
        })
    }

    /// Conveniência para o workspace padrão (`ws-default`).
    pub fn default_workspace(data_directory: impl AsRef<Path>) -> Result<Self> {
        Self::resolve(data_directory, DEFAULT_WORKSPACE_ID)
    }

    /// Diretório raiz de dados (onde vive o lock de instância).
    pub fn data_directory(&self) -> &Path {
        &self.data_directory
    }

    /// Identificador validado do workspace.
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// `true` quando este é o workspace padrão (raiz de dados).
    pub fn is_default(&self) -> bool {
        self.workspace_id == DEFAULT_WORKSPACE_ID && self.workspace_directory == self.data_directory
    }

    /// Diretório efetivo do workspace.
    pub fn workspace_directory(&self) -> &Path {
        &self.workspace_directory
    }

    /// `app-state.json` cifrado.
    pub fn app_state_file(&self) -> PathBuf {
        self.workspace_directory.join(APP_STATE_FILE_NAME)
    }

    /// `runtime.json` (envelope versionado do runtime).
    pub fn runtime_file(&self) -> PathBuf {
        self.workspace_directory.join(RUNTIME_FILE_NAME)
    }

    /// Diretório `backups/`.
    pub fn backups_dir(&self) -> PathBuf {
        self.workspace_directory.join(BACKUPS_DIR_NAME)
    }

    /// Diretório raiz `migrations/`.
    pub fn migrations_root_dir(&self) -> PathBuf {
        self.workspace_directory.join(MIGRATIONS_DIR_NAME)
    }

    /// Diretório `migrations/pre-migration/` dos backups pré-migração.
    pub fn pre_migration_dir(&self) -> PathBuf {
        self.migrations_root_dir().join(PRE_MIGRATION_DIR_NAME)
    }

    /// Diretório `recovery/` de arquivos corrompidos em quarentena.
    pub fn recovery_dir(&self) -> PathBuf {
        self.workspace_directory.join(RECOVERY_DIR_NAME)
    }

    /// Diretório `documents/` (documentos cifrados fora do estado).
    pub fn documents_dir(&self) -> PathBuf {
        self.workspace_directory.join(DOCUMENTS_DIR_NAME)
    }

    /// Arquivo `documents/documents-index.enc.json` (índice cifrado de metadados).
    pub fn documents_index_file(&self) -> PathBuf {
        self.documents_dir().join(DOCUMENTS_INDEX_FILE_NAME)
    }

    /// Arquivo `collector-queue.enc.json` (fila e janelas de coleta cifradas).
    pub fn collector_queue_file(&self) -> PathBuf {
        self.workspace_directory.join(COLLECTOR_QUEUE_FILE_NAME)
    }

    /// Arquivo `communications.enc.json` (comunicações judiciais cifradas).
    pub fn communications_file(&self) -> PathBuf {
        self.workspace_directory.join(COMMUNICATIONS_FILE_NAME)
    }

    /// Diretório `feedback/` (feedback beta cifrado).
    pub fn feedback_dir(&self) -> PathBuf {
        self.workspace_directory.join("feedback")
    }

    /// Verifica de forma fail-closed que `workspaces/` e
    /// `workspaces/<workspace_id>/` (para workspaces adicionais) não são links
    /// simbólicos nem objetos não-diretório, propagando erros != `NotFound`.
    pub fn verify_workspace_dirs_no_symlink(&self) -> Result<()> {
        if !self.is_default() {
            ensure_not_symlink_dir_if_exists(
                &self.data_directory.join(WORKSPACES_DIR_NAME),
                &self.workspace_id,
            )?;
            ensure_not_symlink_dir_if_exists(&self.workspace_directory, &self.workspace_id)?;
        }
        Ok(())
    }

    /// Garante o diretório do workspace com permissão privada (0700 no Unix),
    /// garantindo `0700` também em `data_directory` quando criado e recusando
    /// links simbólicos em workspaces adicionais.
    pub fn ensure_workspace_dir(&self) -> Result<()> {
        if !self.is_default() {
            crate::atomic::ensure_private_dir(&self.data_directory)?;
            crate::atomic::ensure_private_dir_no_symlink(
                &self.data_directory.join(WORKSPACES_DIR_NAME),
            )?;
            crate::atomic::ensure_private_dir_no_symlink(&self.workspace_directory)?;
            return Ok(());
        }
        crate::atomic::ensure_private_dir(&self.workspace_directory)
    }

    /// Garante `documents/` com permissão privada (0700 no Unix), recusando
    /// links simbólicos.
    pub fn ensure_documents_dir(&self) -> Result<PathBuf> {
        self.ensure_workspace_dir()?;
        let dir = self.documents_dir();
        crate::atomic::ensure_private_dir_no_symlink(&dir)?;
        Ok(dir)
    }

    /// Garante `backups/` com permissão privada, recusando links simbólicos.
    pub fn ensure_backups_dir(&self) -> Result<PathBuf> {
        self.ensure_workspace_dir()?;
        let dir = self.backups_dir();
        crate::atomic::ensure_private_dir_no_symlink(&dir)?;
        Ok(dir)
    }

    /// Garante `migrations/pre-migration/` com permissão privada, recusando links simbólicos.
    pub fn ensure_pre_migration_dir(&self) -> Result<PathBuf> {
        self.ensure_workspace_dir()?;
        crate::atomic::ensure_private_dir_no_symlink(&self.migrations_root_dir())?;
        let dir = self.pre_migration_dir();
        crate::atomic::ensure_private_dir_no_symlink(&dir)?;
        Ok(dir)
    }

    /// Garante `recovery/` com permissão privada, recusando links simbólicos.
    pub fn ensure_recovery_dir(&self) -> Result<PathBuf> {
        self.ensure_workspace_dir()?;
        let dir = self.recovery_dir();
        crate::atomic::ensure_private_dir_no_symlink(&dir)?;
        Ok(dir)
    }
}

/// Valida um nome simples de arquivo (sem separadores nem travessia).
fn ensure_not_symlink_dir_if_exists(path: &Path, workspace_id: &str) -> Result<()> {
    crate::atomic::check_dir_not_symlink_if_exists(path, workspace_id)
}

/// Valida um nome simples de arquivo (sem separadores nem travessia).
pub fn validate_file_name(name: &str) -> Result<()> {
    let invalid = name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0');
    if invalid {
        return Err(StorageError::InvalidFileName(name.to_string()));
    }
    Ok(())
}

/// Resolve um arquivo dentro de `dir` garantindo que o resultado é filho
/// direto do diretório (sem escapar por `..`/separadores).
pub fn resolve_child_file(dir: &Path, name: &str) -> Result<PathBuf> {
    validate_file_name(name)?;
    Ok(dir.join(name))
}

/// Caminho para um arquivo de backup manual dentro de `backups/`.
pub fn backup_file_path(paths: &WorkspacePaths, file_name: &str) -> Result<PathBuf> {
    validate_file_name(file_name)?;
    if !file_name.ends_with(".atrium-backup") {
        return Err(StorageError::InvalidFileName(file_name.to_string()));
    }
    Ok(paths.backups_dir().join(file_name))
}

/// Caminho para um backup pré-migração dentro de `migrations/pre-migration/`.
pub fn pre_migration_file_path(paths: &WorkspacePaths, file_name: &str) -> Result<PathBuf> {
    validate_file_name(file_name)?;
    if !file_name.ends_with(".atrium-backup") {
        return Err(StorageError::InvalidFileName(file_name.to_string()));
    }
    Ok(paths.pre_migration_dir().join(file_name))
}

/// Caminho para um arquivo de quarentena dentro de `recovery/`.
pub fn recovery_file_path(paths: &WorkspacePaths, file_name: &str) -> Result<PathBuf> {
    validate_file_name(file_name)?;
    Ok(paths.recovery_dir().join(file_name))
}

/// `true` para um workspace adicional (não padrão) no layout do Senda.
pub fn is_additional_workspace_id(workspace_id: &str) -> bool {
    is_hex_like_workspace_id(workspace_id.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identificadores_validos_e_invalidos() {
        assert_eq!(
            validate_workspace_id(" ws-default ").expect("default"),
            "ws-default"
        );
        let uuid_like = "ws-12345678-1234-1234-1234-123456789012";
        assert_eq!(validate_workspace_id(uuid_like).expect("uuid"), uuid_like);
        assert_eq!(
            validate_workspace_id("ws-ABCDEF12-aaaa-bbbb-cccc-123456789012").expect("maiúsculas"),
            "ws-ABCDEF12-aaaa-bbbb-cccc-123456789012"
        );
        for invalid in [
            "",
            "ws-outro",
            "ws-12345678-curto",
            "ws-zzzzzzzz-123456789012345678901234567",
            "../ws-default",
            "ws-12345678-1234-1234-1234-123456789012/../../x",
            "default",
        ] {
            assert!(
                matches!(
                    validate_workspace_id(invalid),
                    Err(StorageError::InvalidWorkspaceId(_))
                ),
                "id inválido aceito: {invalid:?}"
            );
        }
        assert_eq!(
            StorageError::InvalidWorkspaceId(String::new()).to_string(),
            "Identificador de escritório inválido."
        );
    }

    #[test]
    fn layout_do_workspace_padrao_e_adicional() {
        let root = Path::new("/tmp/atrium-dados");
        let default = WorkspacePaths::resolve(root.join("."), "ws-default").expect("default");
        assert!(default.is_default());
        assert_eq!(
            default.workspace_directory(),
            Path::new("/tmp/atrium-dados")
        );
        assert_eq!(
            default.app_state_file(),
            Path::new("/tmp/atrium-dados/app-state.json")
        );
        assert_eq!(
            default.pre_migration_dir(),
            Path::new("/tmp/atrium-dados/migrations/pre-migration")
        );
        assert_eq!(
            default.recovery_dir(),
            Path::new("/tmp/atrium-dados/recovery")
        );
        assert_eq!(
            default.backups_dir(),
            Path::new("/tmp/atrium-dados/backups")
        );

        let extra_id = "ws-12345678-1234-1234-1234-123456789012";
        let extra = WorkspacePaths::resolve(root, extra_id).expect("extra");
        assert!(!extra.is_default());
        assert_eq!(
            extra.workspace_directory(),
            Path::new("/tmp/atrium-dados/workspaces").join(extra_id)
        );
        assert_eq!(
            extra.app_state_file(),
            Path::new("/tmp/atrium-dados/workspaces")
                .join(extra_id)
                .join("app-state.json")
        );
        assert!(is_additional_workspace_id(extra_id));
        assert!(!is_additional_workspace_id("ws-default"));
    }

    #[test]
    fn nomes_de_arquivo_rejeitam_travessia() {
        for invalid in ["", ".", "..", "../x.atrium-backup", "a/b", "a\\b", "a\0b"] {
            assert!(
                matches!(
                    validate_file_name(invalid),
                    Err(StorageError::InvalidFileName(_))
                ),
                "{invalid:?}"
            );
        }
        assert!(validate_file_name("atrium-backup-2026.atrium-backup").is_ok());
    }
}
