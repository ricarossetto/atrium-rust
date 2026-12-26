//! Subcomando `atrium key rotate` — rotação atômica segura da
//! `ATRIUM_ENCRYPTION_KEY` sob [`WorkspaceLock`], cobrindo integralmente todos
//! os workspaces presentes no `data_dir` em uma única transação (impedindo
//! estado *split-key*), com verificação prévia (`--dry-run`), proteção estrita
//! anti-symlink (inclusive `data_dir`, `workspaces/`, `documents/` e `backups/`),
//! backup de segurança do estado (`StateStore::create_backup`) e rollback
//! automático em falha parcial de gravação.
//!
//! Nenhum byte de chave é aceito em argumentos posicionais ou ecoado em
//! stdout/stderr/logs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atrium_security::{
    constant_time_eq_str, decrypt_bytes, encrypt_bytes, open_credential_record,
    reencrypt_credential_envelope, sha256_hex, AesGcmPayload, EncryptionKey,
    JudicialCredentialEnvelope, JudicialCredentialVault, LegacyTenantStateEnvelope, SecretBytes,
    SessionsSnapshotEnvelope, StateEnvelope, ENVELOPE_ALGORITHM, MAX_ENVELOPE_BYTES,
    MAX_SNAPSHOT_BYTES, SESSIONS_SNAPSHOT_SCHEMA,
};
use atrium_server::{default_data_dir, vault_file_path, APP_STATE_FILE_NAME, DEFAULT_WORKSPACE_ID};
use atrium_storage::atomic::{
    atomic_write_bytes, check_dir_not_symlink_if_exists, check_file_not_symlink_if_exists,
    ensure_private_dir_no_symlink, read_bytes_limited_no_symlink,
    validate_and_normalize_dir_no_symlink,
};
use atrium_storage::{
    state_with_item_ids, validate_workspace_id, StateStore, StorageError, WorkspacePaths,
    WorkspaceRegistry, COLLECTOR_QUEUE_SCHEMA, COMMUNICATIONS_SCHEMA, DOCUMENTS_INDEX_SCHEMA,
    DOCUMENT_BLOB_SCHEMA, DOCUMENT_FILE_SUFFIX, MAX_COMMUNICATIONS_ENVELOPE_BYTES,
    MAX_COMMUNICATIONS_PLAINTEXT_BYTES, MAX_DOCUMENTS_INDEX_ENVELOPE_BYTES,
    MAX_DOCUMENTS_INDEX_PLAINTEXT_BYTES, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_ENVELOPE_BYTES,
    MAX_QUEUE_ENVELOPE_BYTES, MAX_QUEUE_PLAINTEXT_BYTES, WORKSPACES_DIR_NAME,
    WORKSPACES_REGISTRY_FILE_NAME,
};
use clap::{Args, Subcommand};
use serde_json::{json, Value};

use crate::common::{
    acquire_lock_existing, encryption_key_from_secret, now_iso8601_ms, parse_encryption_key_bytes,
    print_json, reject_data_dir_symlink, require_key_bytes_from_env, resolve_optional_secret,
    secret_bytes_equal, MAX_SECRET_FILE_BYTES,
};

pub(crate) const KEY_ROTATE_JOURNAL_DIR_NAME: &str = "key-rotate-journal";
const LEGACY_SENDA_FILE_NAMES: &[&str] = &["runtime.json", "ai-secrets.json"];
const LEGACY_SENDA_DIR_NAME: &str = "feedback";
const MAX_APP_STATE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SECURITY_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOB_HEADER_BYTES: usize = 1024;
const MAX_DOCUMENT_BLOB_PLAINTEXT_BYTES: usize = MAX_DOCUMENT_BYTES + 4 + MAX_BLOB_HEADER_BYTES;
const ROTATE_REMINDER: &str =
    "Atualize ATRIUM_ENCRYPTION_KEY no ambiente ou runtime.env com a nova chave antes de iniciar o servidor.";
const BACKUP_KEY_NOTE: &str =
    "Os backups .atrium-backup pré-rotação permanecem cifrados com a chave anterior.";

#[derive(Debug, Subcommand)]
pub(crate) enum KeyCommands {
    #[command(about = "Rotaciona atomicamente a chave AES-256-GCM de todos os dados persistidos")]
    Rotate(KeyRotateArgs),
}

#[derive(Debug, Args)]
pub(crate) struct KeyRotateArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "WORKSPACE",
        default_value = DEFAULT_WORKSPACE_ID,
        help = "Workspace confirmado na varredura completa (todos os workspaces presentes no diretório são rotacionados atomicamente)"
    )]
    workspace: String,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["new_key_env", "new_key_stdin"],
        help = "Lê a nova chave de 32 bytes (hex/base64/base64url) a partir de arquivo"
    )]
    new_key_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["new_key_file", "new_key_stdin"],
        help = "Lê a nova chave de 32 bytes a partir de uma variável de ambiente"
    )]
    new_key_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["new_key_file", "new_key_env"],
        help = "Lê a nova chave de 32 bytes da entrada padrão (stdin)"
    )]
    new_key_stdin: bool,
    #[arg(
        long,
        help = "Apenas verifica se todos os artefatos abrem com a chave atual sem alterar disco"
    )]
    dry_run: bool,
    #[arg(
        long,
        help = "Permite prosseguir mesmo quando artefatos legados cifrados do Senda (runtime.json, ai-secrets.json, feedback/) estiverem presentes"
    )]
    ignore_legacy_artifacts: bool,
    #[arg(long, help = "Emite o resumo em JSON (zero bytes de chave)")]
    json: bool,
}

struct PlannedArtifact {
    kind: &'static str,
    workspace_id: Option<String>,
    path: PathBuf,
    fields: Option<usize>,
    original_bytes: Vec<u8>,
    rotated_bytes: Option<Vec<u8>>,
    needs_write: bool,
}

struct BackupTarget {
    workspace_id: String,
    paths: WorkspacePaths,
}

pub(crate) fn run(command: KeyCommands) -> ExitCode {
    match command {
        KeyCommands::Rotate(args) => run_rotate(args),
    }
}

fn read_new_key_bytes(args: &KeyRotateArgs) -> Result<Option<SecretBytes>, String> {
    let has_source =
        args.new_key_file.is_some() || args.new_key_env.is_some() || args.new_key_stdin;
    if !has_source {
        if args.dry_run {
            return Ok(None);
        }
        if std::io::stdin().is_terminal() {
            let mut stdin_used = false;
            let raw = resolve_optional_secret(
                None,
                None,
                true,
                "Nova chave ATRIUM_ENCRYPTION_KEY (32 bytes hex/base64/base64url): ",
                "nova chave",
                &mut stdin_used,
                MAX_SECRET_FILE_BYTES,
            )?;
            let Some(secret) = raw else {
                return Err(
                    "Informe a nova chave via --new-key-file, --new-key-env ou --new-key-stdin."
                        .to_string(),
                );
            };
            return parse_encryption_key_bytes(secret.expose_secret())
                .map(Some)
                .map_err(|msg| msg.to_string());
        }
        return Err(
            "Informe a nova chave via --new-key-file, --new-key-env ou --new-key-stdin."
                .to_string(),
        );
    }

    let mut stdin_used = false;
    let raw = resolve_optional_secret(
        args.new_key_file.as_deref(),
        args.new_key_env.as_deref(),
        args.new_key_stdin,
        "Nova chave ATRIUM_ENCRYPTION_KEY (32 bytes hex/base64/base64url): ",
        "nova chave",
        &mut stdin_used,
        MAX_SECRET_FILE_BYTES,
    )?;
    let Some(secret) = raw else {
        return Err(
            "Informe a nova chave via --new-key-file, --new-key-env ou --new-key-stdin."
                .to_string(),
        );
    };
    parse_encryption_key_bytes(secret.expose_secret())
        .map(Some)
        .map_err(|msg| msg.to_string())
}

fn resolve_workspace_paths_any(data_dir: &Path, ws_id: &str) -> Result<WorkspacePaths, String> {
    if let Ok(paths) = WorkspacePaths::for_workspace(data_dir, ws_id) {
        return Ok(paths);
    }
    if validate_workspace_id(ws_id).is_ok() {
        let paths = WorkspacePaths::resolve(data_dir, ws_id)
            .map_err(|error| format!("Workspace inválido '{ws_id}': {error}"))?;
        paths
            .verify_workspace_dirs_no_symlink()
            .map_err(|error| format!("Diretório do workspace '{ws_id}' inválido: {error}"))?;
        return Ok(paths);
    }
    Err(format!("Identificador de workspace inválido: '{ws_id}'."))
}

fn verify_dirs_no_symlink(dirs: &[PathBuf]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for dir in dirs {
        let normalized =
            validate_and_normalize_dir_no_symlink(dir, "diretório recusado por segurança")
                .map_err(|_| {
                    format!(
                        "Diretório inválido ou link simbólico recusado: {}",
                        dir.display()
                    )
                })?;
        let _ = seen.insert(normalized);
    }
    Ok(())
}

fn discover_workspaces(
    data_dir: &Path,
    requested_ws: &str,
) -> Result<BTreeMap<String, WorkspacePaths>, String> {
    let mut map: BTreeMap<String, WorkspacePaths> = BTreeMap::new();
    let default_paths = WorkspacePaths::default_workspace(data_dir)
        .map_err(|error| format!("Diretório de dados inválido: {error}"))?;
    map.insert(DEFAULT_WORKSPACE_ID.to_string(), default_paths);

    let requested_paths = resolve_workspace_paths_any(data_dir, requested_ws)?;
    map.insert(requested_paths.workspace_id().to_string(), requested_paths);

    let registry_path = data_dir.join(WORKSPACES_REGISTRY_FILE_NAME);
    if check_file_not_symlink_if_exists(&registry_path).map_err(|_| {
        format!(
            "Arquivo de registro inválido ou link simbólico recusado: {}",
            registry_path.display()
        )
    })? {
        let registry = WorkspaceRegistry::new(data_dir);
        let records = registry.list(true).map_err(|error| {
            format!("Não foi possível ler {}: {error}", registry_path.display())
        })?;
        for record in records {
            let paths = resolve_workspace_paths_any(data_dir, &record.workspace_id)?;
            map.insert(paths.workspace_id().to_string(), paths);
        }
    }

    let workspaces_root = data_dir.join(WORKSPACES_DIR_NAME);
    check_dir_not_symlink_if_exists(&workspaces_root, WORKSPACES_DIR_NAME).map_err(|_| {
        format!(
            "Diretório workspaces inválido ou link simbólico recusado: {}",
            workspaces_root.display()
        )
    })?;
    match fs::read_dir(&workspaces_root) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|_| {
                    format!(
                        "Não foi possível listar entradas em {}.",
                        workspaces_root.display()
                    )
                })?;
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let meta = fs::symlink_metadata(&path)
                    .map_err(|_| format!("Não foi possível inspecionar {}.", path.display()))?;
                if meta.file_type().is_symlink() {
                    return Err(format!("Link simbólico recusado em {}.", path.display()));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "Entrada inesperada (não-diretório) em {}.",
                        path.display()
                    ));
                }
                let paths = resolve_workspace_paths_any(data_dir, &name)?;
                map.insert(paths.workspace_id().to_string(), paths);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(format!(
                "Não foi possível listar o diretório {}.",
                workspaces_root.display()
            ));
        }
    }

    // Valida contra symlink todos os diretórios relevantes (incluindo backups/ e documents/).
    let mut dirs_to_check = vec![data_dir.to_path_buf(), workspaces_root.clone()];
    for (ws_id, ws_paths) in &map {
        dirs_to_check.push(ws_paths.workspace_directory().to_path_buf());
        dirs_to_check.push(workspaces_root.join(ws_id));
        dirs_to_check.push(ws_paths.documents_dir());
        dirs_to_check.push(ws_paths.backups_dir());
    }
    verify_dirs_no_symlink(&dirs_to_check)?;

    // Garante que workspaces/ws-default não contenha cópias fora da raiz que ficariam split-key.
    let default_ws_subdir = workspaces_root.join(DEFAULT_WORKSPACE_ID);
    for stray in [
        APP_STATE_FILE_NAME,
        "collector-queue.enc.json",
        "communications.enc.json",
        "documents",
    ] {
        let candidate = default_ws_subdir.join(stray);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                return Err(format!(
                    "Artefato inesperado de ws-default encontrado fora da raiz ({}); resolva antes de rotacionar.",
                    candidate.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(format!(
                    "Não foi possível inspecionar {}.",
                    candidate.display()
                ));
            }
        }
    }

    Ok(map)
}

fn plan_app_state(
    workspace_id: &str,
    path: &Path,
    old_key: &EncryptionKey,
    new_key: Option<&EncryptionKey>,
) -> Result<Option<PlannedArtifact>, String> {
    let Some(original_bytes) = read_bytes_limited_no_symlink(path, MAX_APP_STATE_BYTES)
        .map_err(|error| format!("Não foi possível ler {}: {error}", path.display()))?
    else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&original_bytes)
        .map_err(|_| format!("Arquivo {} não está em UTF-8 válido.", path.display()))?;
    let value: Value = serde_json::from_str(text)
        .map_err(|_| format!("Envelope inválido em {}.", path.display()))?;
    let Some(obj) = value.as_object() else {
        return Err(format!(
            "Envelope em {} deve ser um objeto JSON.",
            path.display()
        ));
    };

    let is_modern = obj.contains_key("schemaVersion")
        || obj.contains_key("algorithm")
        || obj.contains_key("appVersion");

    let rotated_bytes = if is_modern {
        let mut envelope: StateEnvelope = serde_json::from_value(value)
            .map_err(|_| format!("Envelope moderno inválido em {}.", path.display()))?;
        let plaintext = SecretBytes::new(envelope.decrypt(old_key).map_err(|_| {
            format!(
                "Não foi possível abrir {} com a chave atual.",
                path.display()
            )
        })?);
        let _: Value = serde_json::from_slice(plaintext.expose_secret())
            .map_err(|_| format!("Conteúdo decifrado inválido em {}.", path.display()))?;
        if let Some(nk) = new_key {
            // Os ids dados na leitura dependem da chave: ficam gravados antes da troca.
            let revision = envelope.revision_or_updated_at();
            let plaintext = state_with_item_ids(plaintext.expose_secret(), old_key, revision)
                .map_or(plaintext, SecretBytes::new);
            envelope.encrypted = encrypt_bytes(nk, plaintext.expose_secret())
                .map_err(|_| format!("Falha ao recifrar {} com a nova chave.", path.display()))?;
            let encoded = serde_json::to_vec_pretty(&envelope)
                .map_err(|_| format!("Falha ao serializar {}.", path.display()))?;
            let check: StateEnvelope = serde_json::from_slice(&encoded)
                .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
            let _ = check
                .decrypt(nk)
                .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
            Some(encoded)
        } else {
            None
        }
    } else {
        for key_name in obj.keys() {
            if !matches!(
                key_name.as_str(),
                "version" | "encrypted" | "updatedAt" | "revision"
            ) {
                return Err(format!(
                    "Envelope legado em {} possui campo inesperado.",
                    path.display()
                ));
            }
        }
        let mut legacy: LegacyTenantStateEnvelope = serde_json::from_value(value)
            .map_err(|_| format!("Envelope legado inválido em {}.", path.display()))?;
        let plaintext = SecretBytes::new(legacy.decrypt(old_key).map_err(|_| {
            format!(
                "Não foi possível abrir envelope legado {} com a chave atual.",
                path.display()
            )
        })?);
        let _: Value = serde_json::from_slice(plaintext.expose_secret())
            .map_err(|_| format!("Conteúdo decifrado inválido em {}.", path.display()))?;
        if let Some(nk) = new_key {
            // Os ids dados na leitura dependem da chave: ficam gravados antes da troca.
            let revision = legacy.revision_or_updated_at();
            let plaintext = state_with_item_ids(plaintext.expose_secret(), old_key, revision)
                .map_or(plaintext, SecretBytes::new);
            legacy.encrypted = encrypt_bytes(nk, plaintext.expose_secret())
                .map_err(|_| format!("Falha ao recifrar {} com a nova chave.", path.display()))?;
            let encoded = serde_json::to_vec_pretty(&legacy)
                .map_err(|_| format!("Falha ao serializar {}.", path.display()))?;
            let check: LegacyTenantStateEnvelope = serde_json::from_slice(&encoded)
                .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
            let _ = check
                .decrypt(nk)
                .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
            Some(encoded)
        } else {
            None
        }
    };

    Ok(Some(PlannedArtifact {
        kind: "app_state",
        workspace_id: Some(workspace_id.to_string()),
        path: path.to_path_buf(),
        fields: None,
        original_bytes,
        needs_write: rotated_bytes.is_some(),
        rotated_bytes,
    }))
}

fn rotate_totp_field(
    slot: &mut Value,
    label: &str,
    old_key: &EncryptionKey,
    new_key: Option<&EncryptionKey>,
) -> Result<bool, String> {
    if slot.is_null() {
        return Ok(false);
    }
    let payload: AesGcmPayload = serde_json::from_value(slot.clone())
        .map_err(|_| format!("Campo {label} em security.json possui envelope inválido."))?;
    let plaintext = SecretBytes::new(decrypt_bytes(old_key, &payload).map_err(|_| {
        format!("Não foi possível abrir {label} em security.json com a chave atual.")
    })?);
    if let Some(nk) = new_key {
        let reencrypted = encrypt_bytes(nk, plaintext.expose_secret())
            .map_err(|_| format!("Falha ao recifrar {label} em security.json."))?;
        let verify = decrypt_bytes(nk, &reencrypted)
            .map_err(|_| format!("Autoverificação falhou em {label} de security.json."))?;
        let _ = SecretBytes::new(verify);
        *slot = serde_json::to_value(reencrypted)
            .map_err(|_| format!("Falha ao serializar {label} em security.json."))?;
    }
    Ok(true)
}

fn plan_security_json(
    path: &Path,
    old_key: &EncryptionKey,
    new_key: Option<&EncryptionKey>,
) -> Result<Option<PlannedArtifact>, String> {
    let Some(original_bytes) = read_bytes_limited_no_symlink(path, MAX_SECURITY_FILE_BYTES)
        .map_err(|error| format!("Não foi possível ler {}: {error}", path.display()))?
    else {
        return Ok(None);
    };
    let mut value: Value = serde_json::from_slice(&original_bytes)
        .map_err(|_| format!("Arquivo {} inválido ou corrompido.", path.display()))?;
    let Some(root) = value.as_object_mut() else {
        return Err(format!(
            "Arquivo {} deve conter um objeto JSON.",
            path.display()
        ));
    };

    let mut rotated_fields = 0usize;
    if let Some(slot) = root.get_mut("encryptedTotp") {
        if rotate_totp_field(slot, "encryptedTotp", old_key, new_key)? {
            rotated_fields = rotated_fields.saturating_add(1);
        }
    }
    if let Some(pending_value) = root.get_mut("pending") {
        if !pending_value.is_null() {
            let Some(pending) = pending_value.as_object_mut() else {
                return Err("Campo pending em security.json deve ser um objeto JSON.".to_string());
            };
            if let Some(slot) = pending.get_mut("encryptedTotp") {
                if rotate_totp_field(slot, "pending.encryptedTotp", old_key, new_key)? {
                    rotated_fields = rotated_fields.saturating_add(1);
                }
            }
        }
    }
    if let Some(users_value) = root.get_mut("users") {
        if !users_value.is_null() {
            let Some(users) = users_value.as_array_mut() else {
                return Err("Campo users em security.json deve ser um array JSON.".to_string());
            };
            for (idx, user) in users.iter_mut().enumerate() {
                let Some(user_obj) = user.as_object_mut() else {
                    return Err(format!(
                        "Registro users[{idx}] em security.json deve ser um objeto JSON."
                    ));
                };
                if let Some(slot) = user_obj.get_mut("encryptedTotp") {
                    let label = format!("users[{idx}].encryptedTotp");
                    if rotate_totp_field(slot, &label, old_key, new_key)? {
                        rotated_fields = rotated_fields.saturating_add(1);
                    }
                }
                if let Some(enroll_value) = user_obj.get_mut("pendingMfaEnroll") {
                    if !enroll_value.is_null() {
                        let Some(enroll) = enroll_value.as_object_mut() else {
                            return Err(format!(
                                "Campo users[{idx}].pendingMfaEnroll em security.json deve ser um objeto JSON."
                            ));
                        };
                        if let Some(slot) = enroll.get_mut("encryptedTotp") {
                            let label = format!("users[{idx}].pendingMfaEnroll.encryptedTotp");
                            if rotate_totp_field(slot, &label, old_key, new_key)? {
                                rotated_fields = rotated_fields.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }
    }

    let (rotated_bytes, needs_write) = if rotated_fields > 0 && new_key.is_some() {
        let encoded = serde_json::to_vec_pretty(&value)
            .map_err(|_| format!("Falha ao serializar {}.", path.display()))?;
        (Some(encoded), true)
    } else {
        (None, false)
    };

    Ok(Some(PlannedArtifact {
        kind: "security_totp",
        workspace_id: None,
        path: path.to_path_buf(),
        fields: Some(rotated_fields),
        original_bytes,
        rotated_bytes,
        needs_write,
    }))
}

fn validate_sessions_plaintext(
    envelope: &SessionsSnapshotEnvelope,
    plaintext: &[u8],
) -> Result<(), String> {
    let payload: Value = serde_json::from_slice(plaintext)
        .map_err(|_| "Conteúdo decifrado de sessions.enc.json é inválido.".to_string())?;
    let Some(obj) = payload.as_object() else {
        return Err("Conteúdo decifrado de sessions.enc.json não é um objeto JSON.".to_string());
    };
    let schema = obj.get("schema").and_then(Value::as_str).unwrap_or("");
    if schema != SESSIONS_SNAPSHOT_SCHEMA {
        return Err("Schema interno de sessions.enc.json inválido.".to_string());
    }
    let workspace_id = obj.get("workspaceId").and_then(Value::as_str).unwrap_or("");
    if !constant_time_eq_str(workspace_id, &envelope.workspace_id) {
        return Err("sessions.enc.json possui divergência de workspace.".to_string());
    }
    let created_at_ms = obj.get("createdAtMs").and_then(Value::as_u64);
    if created_at_ms != Some(envelope.created_at_ms) {
        return Err("Timestamp interno de sessions.enc.json diverge do cabeçalho.".to_string());
    }
    let sessions_len = obj.get("sessions").and_then(Value::as_array).map(Vec::len);
    let devices_len = obj
        .get("trustedDevices")
        .and_then(Value::as_array)
        .map(Vec::len);
    if sessions_len != Some(envelope.session_count)
        || devices_len != Some(envelope.trusted_device_count)
    {
        return Err("Contagem interna de sessions.enc.json diverge do cabeçalho.".to_string());
    }
    Ok(())
}

fn plan_sessions_snapshot(
    path: &Path,
    old_key: &EncryptionKey,
    new_key: Option<&EncryptionKey>,
) -> Result<Option<PlannedArtifact>, String> {
    let Some(original_bytes) = read_bytes_limited_no_symlink(path, MAX_SNAPSHOT_BYTES)
        .map_err(|error| format!("Não foi possível ler {}: {error}", path.display()))?
    else {
        return Ok(None);
    };
    let mut envelope: SessionsSnapshotEnvelope = serde_json::from_slice(&original_bytes)
        .map_err(|_| format!("Envelope inválido em {}.", path.display()))?;
    envelope
        .validate_header()
        .map_err(|_| format!("Cabeçalho inválido em {}.", path.display()))?;
    let plaintext =
        SecretBytes::new(decrypt_bytes(old_key, &envelope.encrypted).map_err(|_| {
            format!(
                "Não foi possível abrir {} com a chave atual.",
                path.display()
            )
        })?);
    validate_sessions_plaintext(&envelope, plaintext.expose_secret())?;

    let rotated_bytes = if let Some(nk) = new_key {
        envelope.encrypted = encrypt_bytes(nk, plaintext.expose_secret())
            .map_err(|_| format!("Falha ao recifrar {} com a nova chave.", path.display()))?;
        let encoded = serde_json::to_vec(&envelope)
            .map_err(|_| format!("Falha ao serializar {}.", path.display()))?;
        if encoded.len() > MAX_SNAPSHOT_BYTES {
            return Err(format!(
                "Envelope rotacionado de {} excedeu o limite seguro.",
                path.display()
            ));
        }
        let check: SessionsSnapshotEnvelope = serde_json::from_slice(&encoded)
            .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
        let check_plain = SecretBytes::new(
            decrypt_bytes(nk, &check.encrypted)
                .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?,
        );
        validate_sessions_plaintext(&check, check_plain.expose_secret())?;
        Some(encoded)
    } else {
        None
    };

    Ok(Some(PlannedArtifact {
        kind: "sessions_snapshot",
        workspace_id: None,
        path: path.to_path_buf(),
        fields: None,
        original_bytes,
        needs_write: rotated_bytes.is_some(),
        rotated_bytes,
    }))
}

fn plan_judicial_vault(
    path: &Path,
    workspace_id: &str,
    old_key: &EncryptionKey,
    new_key: Option<&EncryptionKey>,
    now_iso: &str,
) -> Result<Option<PlannedArtifact>, String> {
    let Some(original_bytes) = read_bytes_limited_no_symlink(path, MAX_ENVELOPE_BYTES)
        .map_err(|error| format!("Não foi possível ler {}: {error}", path.display()))?
    else {
        return Ok(None);
    };
    let envelope = JudicialCredentialEnvelope::from_json_bytes(&original_bytes)
        .map_err(|_| format!("Envelope inválido em {}.", path.display()))?;

    let rotated_bytes = if let Some(nk) = new_key {
        let reencrypted =
            reencrypt_credential_envelope(&envelope, old_key, nk, workspace_id, now_iso).map_err(
                |_| {
                    format!(
                        "Não foi possível rotacionar {} com as chaves fornecidas.",
                        path.display()
                    )
                },
            )?;
        let encoded = reencrypted
            .to_json_bytes()
            .map_err(|_| format!("Falha ao serializar {}.", path.display()))?;
        if encoded.len() > MAX_ENVELOPE_BYTES {
            return Err(format!(
                "Envelope rotacionado de {} excedeu o limite seguro.",
                path.display()
            ));
        }
        let check = JudicialCredentialEnvelope::from_json_bytes(&encoded)
            .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
        if check.record_id.is_some() {
            let _ = open_credential_record(&check, nk, workspace_id)
                .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
        } else {
            let _ = JudicialCredentialVault::open(&check, nk, workspace_id)
                .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
        }
        Some(encoded)
    } else {
        if envelope.record_id.is_some() {
            let _ = open_credential_record(&envelope, old_key, workspace_id).map_err(|_| {
                format!(
                    "Não foi possível abrir {} com a chave atual.",
                    path.display()
                )
            })?;
        } else {
            let _ =
                JudicialCredentialVault::open(&envelope, old_key, workspace_id).map_err(|_| {
                    format!(
                        "Não foi possível abrir {} com a chave atual.",
                        path.display()
                    )
                })?;
        }
        None
    };

    Ok(Some(PlannedArtifact {
        kind: "judicial_vault",
        workspace_id: Some(workspace_id.to_string()),
        path: path.to_path_buf(),
        fields: None,
        original_bytes,
        needs_write: rotated_bytes.is_some(),
        rotated_bytes,
    }))
}

struct WorkspaceEnvelopeSpec<'a> {
    kind: &'static str,
    expected_workspace_id: &'a str,
    expected_schema: &'a str,
    max_plaintext_bytes: usize,
    max_envelope_bytes: usize,
    is_doc_blob: bool,
}

fn validate_and_open_workspace_envelope(
    encoded: &[u8],
    path: &Path,
    spec: &WorkspaceEnvelopeSpec<'_>,
    key: &EncryptionKey,
) -> Result<(Value, SecretBytes), String> {
    let expected_workspace_id = spec.expected_workspace_id;
    let expected_schema = spec.expected_schema;
    let max_plaintext_bytes = spec.max_plaintext_bytes;
    let max_envelope_bytes = spec.max_envelope_bytes;
    let is_doc_blob = spec.is_doc_blob;
    if encoded.len() > max_envelope_bytes {
        return Err(format!(
            "Envelope em {} excedeu o limite seguro.",
            path.display()
        ));
    }
    let envelope_value: Value = serde_json::from_slice(encoded)
        .map_err(|_| format!("Envelope inválido em {}.", path.display()))?;
    let Some(obj) = envelope_value.as_object() else {
        return Err(format!(
            "Envelope em {} deve ser um objeto.",
            path.display()
        ));
    };
    for key_name in obj.keys() {
        if !matches!(
            key_name.as_str(),
            "version" | "schema" | "algorithm" | "workspaceId" | "updatedAt" | "encrypted"
        ) {
            return Err(format!(
                "Envelope em {} possui campo inesperado.",
                path.display()
            ));
        }
    }
    let workspace_id = obj
        .get("workspaceId")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Envelope em {} sem workspaceId.", path.display()))?;
    if !constant_time_eq_str(workspace_id, expected_workspace_id) {
        return Err(format!(
            "Envelope em {} pertence a outro workspace.",
            path.display()
        ));
    }
    if obj.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(format!(
            "Versão de envelope não suportada em {}.",
            path.display()
        ));
    }
    if obj.get("algorithm").and_then(Value::as_str) != Some(ENVELOPE_ALGORITHM) {
        return Err(format!(
            "Algoritmo de envelope não suportado em {}.",
            path.display()
        ));
    }
    if obj.get("schema").and_then(Value::as_str) != Some(expected_schema) {
        return Err(format!(
            "Schema de envelope inesperado em {}.",
            path.display()
        ));
    }
    if obj
        .get("updatedAt")
        .and_then(Value::as_str)
        .is_none_or(|ts| ts.trim().is_empty())
    {
        return Err(format!(
            "Envelope em {} sem timestamp updatedAt.",
            path.display()
        ));
    }
    let encrypted_value = obj
        .get("encrypted")
        .cloned()
        .ok_or_else(|| format!("Envelope em {} sem payload cifrado.", path.display()))?;
    let payload: AesGcmPayload = serde_json::from_value(encrypted_value)
        .map_err(|_| format!("Payload cifrado inválido em {}.", path.display()))?;
    let plaintext = SecretBytes::new(decrypt_bytes(key, &payload).map_err(|_| {
        format!(
            "Não foi possível abrir {} com a chave atual.",
            path.display()
        )
    })?);
    if plaintext.len() > max_plaintext_bytes {
        return Err(format!(
            "Conteúdo decifrado de {} excede o limite permitido.",
            path.display()
        ));
    }
    if is_doc_blob {
        validate_document_blob_workspace(plaintext.expose_secret(), expected_workspace_id, path)?;
    } else {
        let inner: Value = serde_json::from_slice(plaintext.expose_secret())
            .map_err(|_| format!("Conteúdo decifrado inválido em {}.", path.display()))?;
        let Some(inner_obj) = inner.as_object() else {
            return Err(format!(
                "Conteúdo decifrado de {} não é um objeto JSON.",
                path.display()
            ));
        };
        if let Some(inner_ws) = inner_obj.get("workspaceId").and_then(Value::as_str) {
            if !constant_time_eq_str(inner_ws, expected_workspace_id) {
                return Err(format!(
                    "Payload interno de {} diverge do workspace.",
                    path.display()
                ));
            }
        }
    }
    Ok((envelope_value, plaintext))
}

fn plan_workspace_envelope(
    path: &Path,
    spec: &WorkspaceEnvelopeSpec<'_>,
    old_key: &EncryptionKey,
    new_key: Option<&EncryptionKey>,
) -> Result<Option<PlannedArtifact>, String> {
    let Some(original_bytes) = read_bytes_limited_no_symlink(path, spec.max_envelope_bytes)
        .map_err(|error| format!("Não foi possível ler {}: {error}", path.display()))?
    else {
        return Ok(None);
    };
    let (mut envelope_value, plaintext) =
        validate_and_open_workspace_envelope(&original_bytes, path, spec, old_key)?;

    let rotated_bytes = if let Some(nk) = new_key {
        let reencrypted = encrypt_bytes(nk, plaintext.expose_secret())
            .map_err(|_| format!("Falha ao recifrar {} com a nova chave.", path.display()))?;
        let reencrypted_value = serde_json::to_value(&reencrypted)
            .map_err(|_| format!("Falha ao serializar {}.", path.display()))?;
        let Some(obj) = envelope_value.as_object_mut() else {
            return Err(format!(
                "Envelope em {} deve ser um objeto.",
                path.display()
            ));
        };
        obj.insert("encrypted".to_string(), reencrypted_value);
        let encoded = serde_json::to_vec(&envelope_value)
            .map_err(|_| format!("Falha ao serializar {}.", path.display()))?;
        let (_, _) = validate_and_open_workspace_envelope(&encoded, path, spec, nk)
            .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
        Some(encoded)
    } else {
        None
    };

    Ok(Some(PlannedArtifact {
        kind: spec.kind,
        workspace_id: Some(spec.expected_workspace_id.to_string()),
        path: path.to_path_buf(),
        fields: None,
        original_bytes,
        needs_write: rotated_bytes.is_some(),
        rotated_bytes,
    }))
}

fn validate_document_blob_workspace(
    plaintext: &[u8],
    expected_workspace_id: &str,
    path: &Path,
) -> Result<(), String> {
    if plaintext.len() < 4 {
        return Err(format!("Blob cifrado truncado em {}.", path.display()));
    }
    let header_len =
        u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
    if header_len == 0
        || header_len > MAX_BLOB_HEADER_BYTES
        || 4usize.saturating_add(header_len) > plaintext.len()
    {
        return Err(format!("Cabeçalho interno inválido em {}.", path.display()));
    }
    let header: Value = serde_json::from_slice(&plaintext[4..4 + header_len])
        .map_err(|_| format!("Cabeçalho JSON inválido em {}.", path.display()))?;
    let header_ws = header
        .get("workspaceId")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Cabeçalho de {} sem workspaceId.", path.display()))?;
    if !constant_time_eq_str(header_ws, expected_workspace_id) {
        return Err(format!(
            "Blob {} pertence a outro workspace.",
            path.display()
        ));
    }
    Ok(())
}

fn collect_document_blob_paths(documents_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let normalized_dir = validate_and_normalize_dir_no_symlink(documents_dir, "documents")
        .map_err(|error| format!("Diretório documents inválido: {error}"))?;
    let entries = match fs::read_dir(&normalized_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => {
            return Err(format!(
                "Não foi possível listar o diretório {}.",
                documents_dir.display()
            ))
        }
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| {
            format!(
                "Não foi possível ler entrada em {}.",
                documents_dir.display()
            )
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(DOCUMENT_FILE_SUFFIX) {
            files.push((name, entry.path()));
        }
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(files.into_iter().map(|(_, path)| path).collect())
}

fn rollback_written_with_writer<F>(
    plans: &[PlannedArtifact],
    written_indices: &[usize],
    writer: &mut F,
) -> Vec<String>
where
    F: FnMut(&Path, &[u8]) -> Result<(), String>,
{
    let mut rollback_errors = Vec::new();
    for &idx in written_indices.iter().rev() {
        let plan = &plans[idx];
        if let Err(error) = writer(&plan.path, &plan.original_bytes) {
            rollback_errors.push(format!(
                "Falha no rollback de {}: {error}",
                plan.path.display()
            ));
        }
    }
    rollback_errors
}

fn commit_plans_with_writer<F>(
    plans: &[PlannedArtifact],
    mut writer: F,
) -> Result<Vec<usize>, (PathBuf, String, Vec<String>)>
where
    F: FnMut(&Path, &[u8]) -> Result<(), String>,
{
    let mut written_indices: Vec<usize> = Vec::new();
    for (idx, plan) in plans.iter().enumerate() {
        if !plan.needs_write {
            continue;
        }
        let Some(ref next_bytes) = plan.rotated_bytes else {
            continue;
        };
        if let Err(error) = writer(&plan.path, next_bytes) {
            let rollback_errors =
                rollback_written_with_writer(plans, &written_indices, &mut writer);
            return Err((plan.path.clone(), error, rollback_errors));
        }
        written_indices.push(idx);
    }
    Ok(written_indices)
}

fn format_commit_failure_header(failed_path: &Path, error: &str, rollback_ok: bool) -> String {
    if rollback_ok {
        format!(
            "[falha] Erro ao gravar {}: {error}. Rollback concluído; estado anterior restaurado.",
            failed_path.display()
        )
    } else {
        format!(
            "[falha] Erro ao gravar {}: {error}. ATENÇÃO: rollback parcial falhou; revise os arquivos abaixo.",
            failed_path.display()
        )
    }
}

struct RotationPlanState<'a> {
    data_dir: &'a Path,
    old_key: &'a EncryptionKey,
    new_key: Option<&'a EncryptionKey>,
    now_iso: &'a str,
    plans: Vec<PlannedArtifact>,
    backup_targets: Vec<BackupTarget>,
}

fn plan_workspace_artifacts(
    ctx: &mut RotationPlanState<'_>,
    workspace_id: &str,
    ws_paths: &WorkspacePaths,
) -> Result<(), String> {
    let data_dir = ctx.data_dir;
    let old_key = ctx.old_key;
    let new_key = ctx.new_key;
    let now_iso = ctx.now_iso;
    let state_path = ws_paths.app_state_file();
    if let Some(plan) = plan_app_state(workspace_id, &state_path, old_key, new_key)? {
        ctx.plans.push(plan);
        ctx.backup_targets.push(BackupTarget {
            workspace_id: workspace_id.to_string(),
            paths: ws_paths.clone(),
        });
    }

    let workspaces_root = data_dir.join(WORKSPACES_DIR_NAME);
    if validate_workspace_id(workspace_id).is_ok() {
        check_dir_not_symlink_if_exists(&workspaces_root, WORKSPACES_DIR_NAME)
            .map_err(|error| format!("Diretório workspaces inválido: {error}"))?;
        check_dir_not_symlink_if_exists(&workspaces_root.join(workspace_id), workspace_id)
            .map_err(|error| format!("Diretório do workspace inválido: {error}"))?;
        let vault_path = vault_file_path(data_dir, workspace_id)
            .map_err(|error| format!("Caminho do cofre judicial inválido: {error}"))?;
        if let Some(plan) =
            plan_judicial_vault(&vault_path, workspace_id, old_key, new_key, now_iso)?
        {
            ctx.plans.push(plan);
        }
    } else {
        check_dir_not_symlink_if_exists(&workspaces_root, WORKSPACES_DIR_NAME)
            .map_err(|error| format!("Diretório workspaces inválido: {error}"))?;
        check_dir_not_symlink_if_exists(&workspaces_root.join(workspace_id), workspace_id)
            .map_err(|error| format!("Diretório do workspace inválido: {error}"))?;
        let fallback_vault = workspaces_root
            .join(workspace_id)
            .join(atrium_server::VAULT_FILE_NAME);
        if check_file_not_symlink_if_exists(&fallback_vault).map_err(|_| {
            format!(
                "Cofre judicial inválido ou link simbólico recusado: {}",
                fallback_vault.display()
            )
        })? {
            return Err(format!(
                "Cofre judicial encontrado em {} para workspace fora do padrão de identificador.",
                fallback_vault.display()
            ));
        }
    }

    let queue_spec = WorkspaceEnvelopeSpec {
        kind: "collector_queue",
        expected_workspace_id: workspace_id,
        expected_schema: COLLECTOR_QUEUE_SCHEMA,
        max_plaintext_bytes: MAX_QUEUE_PLAINTEXT_BYTES,
        max_envelope_bytes: MAX_QUEUE_ENVELOPE_BYTES,
        is_doc_blob: false,
    };
    if let Some(plan) = plan_workspace_envelope(
        &ws_paths.collector_queue_file(),
        &queue_spec,
        old_key,
        new_key,
    )? {
        ctx.plans.push(plan);
    }
    let comm_spec = WorkspaceEnvelopeSpec {
        kind: "communications",
        expected_workspace_id: workspace_id,
        expected_schema: COMMUNICATIONS_SCHEMA,
        max_plaintext_bytes: MAX_COMMUNICATIONS_PLAINTEXT_BYTES,
        max_envelope_bytes: MAX_COMMUNICATIONS_ENVELOPE_BYTES,
        is_doc_blob: false,
    };
    if let Some(plan) = plan_workspace_envelope(
        &ws_paths.communications_file(),
        &comm_spec,
        old_key,
        new_key,
    )? {
        ctx.plans.push(plan);
    }

    let documents_dir = ws_paths.documents_dir();
    let blob_paths = collect_document_blob_paths(&documents_dir)?;
    let idx_spec = WorkspaceEnvelopeSpec {
        kind: "documents_index",
        expected_workspace_id: workspace_id,
        expected_schema: DOCUMENTS_INDEX_SCHEMA,
        max_plaintext_bytes: MAX_DOCUMENTS_INDEX_PLAINTEXT_BYTES,
        max_envelope_bytes: MAX_DOCUMENTS_INDEX_ENVELOPE_BYTES,
        is_doc_blob: false,
    };
    if let Some(plan) = plan_workspace_envelope(
        &ws_paths.documents_index_file(),
        &idx_spec,
        old_key,
        new_key,
    )? {
        ctx.plans.push(plan);
    }
    let blob_spec = WorkspaceEnvelopeSpec {
        kind: "document_blob",
        expected_workspace_id: workspace_id,
        expected_schema: DOCUMENT_BLOB_SCHEMA,
        max_plaintext_bytes: MAX_DOCUMENT_BLOB_PLAINTEXT_BYTES,
        max_envelope_bytes: MAX_DOCUMENT_ENVELOPE_BYTES,
        is_doc_blob: true,
    };
    for blob_path in blob_paths {
        if let Some(plan) = plan_workspace_envelope(&blob_path, &blob_spec, old_key, new_key)? {
            ctx.plans.push(plan);
        }
    }
    Ok(())
}

fn detect_legacy_senda_artifacts(
    data_dir: &Path,
    workspaces: &BTreeMap<String, WorkspacePaths>,
) -> Result<Vec<PathBuf>, String> {
    let mut roots: BTreeSet<PathBuf> = BTreeSet::new();
    roots.insert(data_dir.to_path_buf());
    for ws in workspaces.values() {
        roots.insert(ws.workspace_directory().to_path_buf());
    }
    let mut found = Vec::new();
    for root in roots {
        for name in LEGACY_SENDA_FILE_NAMES {
            let candidate = root.join(name);
            if candidate.exists() || fs::symlink_metadata(&candidate).is_ok() {
                found.push(candidate);
            }
        }
        let feedback_dir = root.join(LEGACY_SENDA_DIR_NAME);
        if let Ok(meta) = fs::symlink_metadata(&feedback_dir) {
            if meta.file_type().is_symlink() {
                found.push(feedback_dir);
            } else if meta.is_dir() {
                let has_entries = fs::read_dir(&feedback_dir)
                    .map_err(|_| {
                        format!(
                            "Não foi possível inspecionar diretório legado {}.",
                            feedback_dir.display()
                        )
                    })?
                    .next()
                    .is_some();
                if has_entries {
                    found.push(feedback_dir);
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

fn rollback_journal_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("recovery").join(KEY_ROTATE_JOURNAL_DIR_NAME)
}

fn write_rollback_journal(
    data_dir: &Path,
    plans: &[PlannedArtifact],
    now_iso: &str,
) -> Result<PathBuf, String> {
    let recovery_dir = data_dir.join("recovery");
    ensure_private_dir_no_symlink(&recovery_dir)
        .map_err(|error| format!("Não foi possível preparar diretório de recuperação: {error}"))?;
    let journal_dir = rollback_journal_dir(data_dir);
    if fs::symlink_metadata(&journal_dir).is_ok() {
        return Err(format!(
            "Journal de rotação anterior detectado em {}; conclua a recuperação antes de tentar nova rotação.",
            journal_dir.display()
        ));
    }
    ensure_private_dir_no_symlink(&journal_dir)
        .map_err(|error| format!("Não foi possível criar journal de rotação: {error}"))?;

    let mut entries = Vec::new();
    for (idx, plan) in plans.iter().enumerate() {
        if !plan.needs_write {
            continue;
        }
        let backup_name = format!("{idx:04}.orig");
        let backup_path = journal_dir.join(&backup_name);
        atomic_write_bytes(&backup_path, &plan.original_bytes)
            .map_err(|error| format!("Falha ao gravar cópia no journal de rotação: {error}"))?;
        entries.push(json!({
            "index": idx,
            "kind": plan.kind,
            "workspace": plan.workspace_id,
            "targetPath": plan.path.display().to_string(),
            "backupFile": backup_name,
            "originalSha256": sha256_hex(&plan.original_bytes),
        }));
    }
    let manifest = json!({
        "version": 1,
        "startedAt": now_iso,
        "status": "in_progress",
        "entries": entries,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|_| "Falha ao serializar manifesto do journal de rotação.".to_string())?;
    atomic_write_bytes(&journal_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| format!("Falha ao gravar manifesto do journal de rotação: {error}"))?;
    Ok(journal_dir)
}

fn remove_rollback_journal(journal_dir: &Path) {
    if let Ok(entries) = fs::read_dir(journal_dir) {
        for entry in entries.flatten() {
            let _ = fs::remove_file(entry.path());
        }
    }
    let _ = fs::remove_dir(journal_dir);
}

enum RotationCommitOutcome {
    Success(Vec<usize>),
    JournalFailed(String),
    Failed {
        failed_path: PathBuf,
        error: String,
        rollback_errors: Vec<String>,
        journal_dir: PathBuf,
    },
}

/// Executa a fase de commit da rotação criando o journal durável antes da
/// primeira escrita e só o removendo após sucesso ou rollback integral.
fn execute_rotation_commit<F>(
    data_dir: &Path,
    plans: &[PlannedArtifact],
    now_iso: &str,
    writer: F,
) -> RotationCommitOutcome
where
    F: FnMut(&Path, &[u8]) -> Result<(), String>,
{
    let journal_dir = match write_rollback_journal(data_dir, plans, now_iso) {
        Ok(dir) => dir,
        Err(message) => return RotationCommitOutcome::JournalFailed(message),
    };
    match commit_plans_with_writer(plans, writer) {
        Ok(indices) => {
            remove_rollback_journal(&journal_dir);
            RotationCommitOutcome::Success(indices)
        }
        Err((failed_path, error, rollback_errors)) => {
            if rollback_errors.is_empty() {
                remove_rollback_journal(&journal_dir);
            }
            RotationCommitOutcome::Failed {
                failed_path,
                error,
                rollback_errors,
                journal_dir,
            }
        }
    }
}

fn create_raw_pre_rotation_backup(target: &BackupTarget, now_iso: &str) -> Result<String, String> {
    let app_state_path = target.paths.app_state_file();
    let raw = read_bytes_limited_no_symlink(&app_state_path, MAX_APP_STATE_BYTES)
        .map_err(|error| {
            format!("Não foi possível ler estado original para backup bruto: {error}")
        })?
        .ok_or_else(|| "Arquivo app-state.json ausente durante backup bruto.".to_string())?;
    let backups_dir = target
        .paths
        .ensure_backups_dir()
        .map_err(|error| format!("Não foi possível preparar diretório backups/: {error}"))?;
    let stamp: String = now_iso
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect();
    let file_name = format!("pre-rotate-raw-{}-{stamp}.json", target.workspace_id);
    let dest = backups_dir.join(&file_name);
    atomic_write_bytes(&dest, &raw)
        .map_err(|error| format!("Não foi possível gravar backup bruto pré-rotação: {error}"))?;
    Ok(file_name)
}

fn artifact_to_json(plan: &PlannedArtifact, status: &str) -> Value {
    let mut item = json!({
        "kind": plan.kind,
        "path": plan.path.display().to_string(),
        "status": status,
    });
    if let Some(map) = item.as_object_mut() {
        if let Some(ref ws_id) = plan.workspace_id {
            map.insert("workspace".to_string(), json!(ws_id));
        }
        if let Some(fields) = plan.fields {
            map.insert("fields".to_string(), json!(fields));
        }
    }
    item
}

fn run_rotate(args: KeyRotateArgs) -> ExitCode {
    let raw_data_dir = args.data_dir.clone().unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let old_key_bytes = match require_key_bytes_from_env("rotacionar a chave de criptografia") {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };
    let new_key_bytes = match read_new_key_bytes(&args) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    if let Some(ref nk) = new_key_bytes {
        if secret_bytes_equal(&old_key_bytes, nk) {
            eprintln!("[falha] A nova chave deve ser diferente da chave atual.");
            return ExitCode::from(1);
        }
    }
    let old_key = match encryption_key_from_secret(&old_key_bytes) {
        Ok(key) => key,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    let new_key = match new_key_bytes
        .as_ref()
        .map(encryption_key_from_secret)
        .transpose()
    {
        Ok(key) => key,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };

    // Adquire WorkspaceLock antes de inspecionar subdiretórios (fecha janela pré-lock).
    let _lock = match acquire_lock_existing(&data_dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };

    let existing_journal = rollback_journal_dir(&data_dir);
    if fs::symlink_metadata(&existing_journal).is_ok() {
        eprintln!(
            "[falha] Rotação de chave anterior foi interrompida abruptamente (journal presente em {}). \
             Restaure ou remova o journal após validar os arquivos antes de executar nova rotação.",
            existing_journal.display()
        );
        return ExitCode::from(1);
    }

    let workspaces = match discover_workspaces(&data_dir, &args.workspace) {
        Ok(found) => found,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    let workspace_ids: Vec<String> = workspaces.keys().cloned().collect();
    let requested_ws = args.workspace.trim().to_string();

    let mut warnings: Vec<String> = Vec::new();
    let legacy_artifacts = match detect_legacy_senda_artifacts(&data_dir, &workspaces) {
        Ok(found) => found,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    if !legacy_artifacts.is_empty() {
        let listed: Vec<String> = legacy_artifacts
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        if !args.ignore_legacy_artifacts {
            eprintln!(
                "[falha] Artefato(s) legado(s) cifrado(s) do Senda detectado(s) e não rotacionados por esta ferramenta: {}. \
                 Migre/remova esses artefatos antes da rotação ou informe --ignore-legacy-artifacts para prosseguir ciente.",
                listed.join(", ")
            );
            return ExitCode::from(1);
        }
        let warn_msg = format!(
            "Artefato(s) legado(s) do Senda ignorado(s) (--ignore-legacy-artifacts) permanecem na chave anterior: {}",
            listed.join(", ")
        );
        if !args.json {
            eprintln!("[aviso] {warn_msg}");
        }
        warnings.push(warn_msg);
    }

    let now_iso = now_iso8601_ms();
    let mut plan_state = RotationPlanState {
        data_dir: &data_dir,
        old_key: &old_key,
        new_key: new_key.as_ref(),
        now_iso: &now_iso,
        plans: Vec::new(),
        backup_targets: Vec::new(),
    };

    if let Err(message) = (|| -> Result<(), String> {
        let security_path = data_dir.join("security.json");
        if let Some(plan) = plan_security_json(&security_path, &old_key, new_key.as_ref())? {
            plan_state.plans.push(plan);
        }
        let sessions_path = data_dir.join(atrium_server::SESSIONS_SNAPSHOT_FILE_NAME);
        if let Some(plan) = plan_sessions_snapshot(&sessions_path, &old_key, new_key.as_ref())? {
            plan_state.plans.push(plan);
        }
        for (ws_id, ws_paths) in &workspaces {
            plan_workspace_artifacts(&mut plan_state, ws_id, ws_paths)?;
        }
        Ok(())
    })() {
        eprintln!("[falha] {message}");
        return ExitCode::from(1);
    }
    let plans = plan_state.plans;
    let backup_targets = plan_state.backup_targets;

    if args.dry_run {
        let artifacts: Vec<Value> = plans
            .iter()
            .map(|plan| {
                let status = if plan.kind == "security_totp" && plan.fields == Some(0) {
                    "verified_no_encrypted_fields"
                } else {
                    "would_rotate"
                };
                artifact_to_json(plan, status)
            })
            .collect();
        if args.json {
            print_json(&json!({
                "ok": true,
                "dryRun": true,
                "workspace": requested_ws,
                "workspaces": workspace_ids,
                "backups": [],
                "artifacts": artifacts,
                "warnings": warnings,
            }));
        } else {
            println!("Simulação de rotação concluída (nenhum arquivo alterado).");
            println!("Workspaces verificados: {}", workspace_ids.join(", "));
            if plans.is_empty() {
                println!("Nenhum artefato cifrado encontrado.");
            } else {
                for plan in &plans {
                    let detail = match (plan.kind, plan.fields) {
                        ("security_totp", Some(0)) => {
                            "verificado (0 campos TOTP cifrados)".to_string()
                        }
                        ("security_totp", Some(n)) => {
                            format!("seria rotacionado ({n} campo(s) TOTP)")
                        }
                        _ => "seria rotacionado".to_string(),
                    };
                    println!("  [ok] {} ({}): {detail}", plan.path.display(), plan.kind);
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    // Revalida diretórios críticos (incluindo backups/) antes de criar backups.
    let mut pre_backup_dirs = vec![data_dir.clone(), data_dir.join(WORKSPACES_DIR_NAME)];
    for target in &backup_targets {
        pre_backup_dirs.push(target.paths.workspace_directory().to_path_buf());
        pre_backup_dirs.push(target.paths.backups_dir());
    }
    if let Err(message) = verify_dirs_no_symlink(&pre_backup_dirs) {
        eprintln!("[falha] {message}");
        return ExitCode::from(1);
    }

    let mut created_backups = Vec::new();
    for target in &backup_targets {
        let backup_key = match encryption_key_from_secret(&old_key_bytes) {
            Ok(key) => key,
            Err(message) => {
                eprintln!("[falha] {message}");
                return ExitCode::from(1);
            }
        };
        let store =
            match StateStore::new(target.paths.clone(), backup_key, env!("CARGO_PKG_VERSION")) {
                Ok(store) => store,
                Err(error) => {
                    eprintln!(
                        "[falha] Não foi possível preparar backup de segurança ({}): {error}",
                        target.workspace_id
                    );
                    return ExitCode::from(1);
                }
            };
        match store.create_backup("atrium-cli-key-rotate") {
            Ok(record) => created_backups.push(record.file_name),
            Err(
                StorageError::BackupInvalid(_)
                | StorageError::Security(atrium_security::SecurityError::InvalidInput(_)),
            ) => {
                // Fallback controlado: se o estado atual for válido em Rust mas
                // contiver números fora do subconjunto estrito do Senda (ex.: 1.0,
                // 1e-7 ou inteiros > 2^53-1), preserva um snapshot bruto do
                // envelope cifrado original em backups/ sem bloquear a rotação.
                match create_raw_pre_rotation_backup(target, &now_iso) {
                    Ok(file_name) => {
                        let warn_msg = format!(
                            "Backup padrão Senda incompatível em {}; snapshot bruto pré-rotação gravado em backups/{file_name}.",
                            target.workspace_id
                        );
                        if !args.json {
                            eprintln!("[aviso] {warn_msg}");
                        }
                        warnings.push(warn_msg);
                        created_backups.push(file_name);
                    }
                    Err(message) => {
                        eprintln!(
                            "[falha] Não foi possível criar backup de segurança prévio ({}): {message}",
                            target.workspace_id
                        );
                        return ExitCode::from(1);
                    }
                }
            }
            Err(error) => {
                eprintln!(
                    "[falha] Não foi possível criar backup de segurança prévio ({}): {error}",
                    target.workspace_id
                );
                return ExitCode::from(1);
            }
        }
    }

    // Revalida todos os diretórios pais contra symlink imediatamente antes do loop de escrita.
    let mut parent_dirs = vec![data_dir.clone(), data_dir.join(WORKSPACES_DIR_NAME)];
    for ws_paths in workspaces.values() {
        parent_dirs.push(ws_paths.workspace_directory().to_path_buf());
        parent_dirs.push(ws_paths.documents_dir());
    }
    for plan in &plans {
        if let Some(parent) = plan.path.parent() {
            parent_dirs.push(parent.to_path_buf());
        }
    }
    if let Err(message) = verify_dirs_no_symlink(&parent_dirs) {
        eprintln!("[falha] {message}");
        return ExitCode::from(1);
    }

    let written_indices =
        match execute_rotation_commit(&data_dir, &plans, &now_iso, |path, bytes| {
            atomic_write_bytes(path, bytes).map_err(|error| error.to_string())
        }) {
            RotationCommitOutcome::Success(indices) => indices,
            RotationCommitOutcome::JournalFailed(message) => {
                eprintln!("[falha] {message}");
                return ExitCode::from(1);
            }
            RotationCommitOutcome::Failed {
                failed_path,
                error,
                rollback_errors,
                journal_dir,
            } => {
                eprintln!(
                    "{}",
                    format_commit_failure_header(&failed_path, &error, rollback_errors.is_empty())
                );
                if !rollback_errors.is_empty() {
                    eprintln!(
                        "[falha] Journal de recuperação preservado em {}.",
                        journal_dir.display()
                    );
                }
                for rollback_error in rollback_errors {
                    eprintln!("[falha] {rollback_error}");
                }
                return ExitCode::from(1);
            }
        };

    let artifacts: Vec<Value> = plans
        .iter()
        .map(|plan| {
            let status = if plan.needs_write {
                "rotated"
            } else {
                "unchanged"
            };
            artifact_to_json(plan, status)
        })
        .collect();

    if args.json {
        print_json(&json!({
            "ok": true,
            "dryRun": false,
            "workspace": requested_ws,
            "workspaces": workspace_ids,
            "backups": created_backups,
            "backupNote": BACKUP_KEY_NOTE,
            "artifacts": artifacts,
            "warnings": warnings,
            "reminder": ROTATE_REMINDER,
        }));
    } else {
        println!("Rotação de chave concluída com sucesso.");
        println!("Workspaces rotacionados: {}", workspace_ids.join(", "));
        if !created_backups.is_empty() {
            println!(
                "Backup(s) de segurança prévio(s): {}",
                created_backups.join(", ")
            );
            println!("Nota: {BACKUP_KEY_NOTE}");
        }
        let rotated_count = written_indices.len();
        println!("Artefato(s) rotacionado(s): {rotated_count}");
        for plan in &plans {
            if !plan.needs_write {
                continue;
            }
            match plan.fields {
                Some(n) => println!(
                    "  [rotacionado] {} ({}, {n} campo(s))",
                    plan.path.display(),
                    plan.kind
                ),
                None => println!("  [rotacionado] {} ({})", plan.path.display(), plan.kind),
            }
        }
        println!("Lembrete: {ROTATE_REMINDER}");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_plan(path: PathBuf, kind: &'static str, orig: &[u8], next: &[u8]) -> PlannedArtifact {
        PlannedArtifact {
            kind,
            workspace_id: Some(DEFAULT_WORKSPACE_ID.to_string()),
            path,
            fields: None,
            original_bytes: orig.to_vec(),
            rotated_bytes: Some(next.to_vec()),
            needs_write: true,
        }
    }

    #[test]
    fn rollback_parcial_restaura_tres_primeiros_arquivos_em_falha_no_quarto() -> Result<(), String>
    {
        let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
        let old_key = EncryptionKey::from_bytes([0x11; 32]);
        let new_key = EncryptionKey::from_bytes([0x22; 32]);
        let now_u64 = 1_760_000_000_000u64;
        let now_i64 = now_u64 as i64;

        let p1 = dir.path().join("app-state.json");
        let p2 = dir.path().join("security.json");
        let p3 = dir.path().join("sessions.enc.json");
        let p4 = dir.path().join("collector-queue.enc.json");

        let state_env = StateEnvelope::encrypt(
            &old_key,
            br#"{"schemaVersion":12,"marker":"antes-rollback"}"#,
            12,
            "0.1.0",
            atrium_security::Revision::generate(),
            "2026-01-01T00:00:00.000Z",
        )
        .map_err(|error| error.to_string())?;
        atomic_write_bytes(
            &p1,
            &serde_json::to_vec_pretty(&state_env).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;

        let enc_totp =
            atrium_security::encrypt_text(&old_key, "ROLLBACKSECRET").map_err(|e| e.to_string())?;
        let security_json = json!({
            "configured": true,
            "users": [{ "id": "u1", "username": "alice", "encryptedTotp": enc_totp }]
        });
        atomic_write_bytes(
            &p2,
            &serde_json::to_vec_pretty(&security_json).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;

        let sessions = atrium_security::SessionStore::new();
        let sessions_bytes = atrium_security::seal_sessions_snapshot_bytes(
            &old_key,
            DEFAULT_WORKSPACE_ID,
            &sessions,
            &[],
            now_u64,
        )
        .map_err(|error| error.to_string())?;
        atomic_write_bytes(&p3, &sessions_bytes).map_err(|error| error.to_string())?;

        let queue_store = atrium_storage::CollectorQueueStore::for_workspace(
            dir.path(),
            DEFAULT_WORKSPACE_ID,
            EncryptionKey::from_bytes([0x11; 32]),
        )
        .map_err(|error| error.to_string())?;
        queue_store
            .enqueue_job(
                &atrium_storage::EnqueueJobRequest::for_portal(
                    atrium_storage::CollectorPortal::Djen,
                ),
                now_i64,
            )
            .map_err(|error| error.to_string())?;

        let orig1 = fs::read(&p1).map_err(|error| error.to_string())?;
        let orig2 = fs::read(&p2).map_err(|error| error.to_string())?;
        let orig3 = fs::read(&p3).map_err(|error| error.to_string())?;
        let orig4 = fs::read(&p4).map_err(|error| error.to_string())?;

        let plans = vec![
            plan_app_state(DEFAULT_WORKSPACE_ID, &p1, &old_key, Some(&new_key))?
                .ok_or_else(|| "plano app-state ausente".to_string())?,
            plan_security_json(&p2, &old_key, Some(&new_key))?
                .ok_or_else(|| "plano security ausente".to_string())?,
            plan_sessions_snapshot(&p3, &old_key, Some(&new_key))?
                .ok_or_else(|| "plano sessions ausente".to_string())?,
            plan_workspace_envelope(
                &p4,
                &WorkspaceEnvelopeSpec {
                    kind: "collector_queue",
                    expected_workspace_id: DEFAULT_WORKSPACE_ID,
                    expected_schema: COLLECTOR_QUEUE_SCHEMA,
                    max_plaintext_bytes: MAX_QUEUE_PLAINTEXT_BYTES,
                    max_envelope_bytes: MAX_QUEUE_ENVELOPE_BYTES,
                    is_doc_blob: false,
                },
                &old_key,
                Some(&new_key),
            )?
            .ok_or_else(|| "plano queue ausente".to_string())?,
        ];

        let mut writes = 0usize;
        let outcome = commit_plans_with_writer(&plans, |path, bytes| {
            writes += 1;
            if writes == 4 {
                return Err("falha simulada de E/S no quarto arquivo".to_string());
            }
            atomic_write_bytes(path, bytes).map_err(|error| error.to_string())
        });

        let Err((failed_path, _err, rollback_errors)) = outcome else {
            return Err("esperava falha na quarta escrita".to_string());
        };
        assert_eq!(failed_path, p4);
        assert!(rollback_errors.is_empty());
        assert!(format_commit_failure_header(&failed_path, "E/S", true)
            .contains("Rollback concluído; estado anterior restaurado."));

        for (path, expected) in [(&p1, &orig1), (&p2, &orig2), (&p3, &orig3), (&p4, &orig4)] {
            let actual = fs::read(path).map_err(|error| error.to_string())?;
            assert_eq!(&actual, expected);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(path)
                    .map_err(|error| error.to_string())?
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }
        }

        // Confirma reabertura de todos os 4 artefatos com OLD_KEY após o rollback.
        let reopened_state: StateEnvelope =
            serde_json::from_slice(&orig1).map_err(|error| error.to_string())?;
        assert!(reopened_state.decrypt(&old_key).is_ok());
        assert!(reopened_state.decrypt(&new_key).is_err());

        let reopened_sec: Value =
            serde_json::from_slice(&orig2).map_err(|error| error.to_string())?;
        let sec_payload: AesGcmPayload =
            serde_json::from_value(reopened_sec["users"][0]["encryptedTotp"].clone())
                .map_err(|error| error.to_string())?;
        assert_eq!(
            decrypt_bytes(&old_key, &sec_payload).map_err(|e| e.to_string())?,
            b"ROLLBACKSECRET"
        );
        assert!(decrypt_bytes(&new_key, &sec_payload).is_err());

        assert!(atrium_security::open_sessions_snapshot_bytes(
            &orig3,
            &old_key,
            DEFAULT_WORKSPACE_ID,
            now_u64
        )
        .is_ok());
        assert!(atrium_security::open_sessions_snapshot_bytes(
            &orig3,
            &new_key,
            DEFAULT_WORKSPACE_ID,
            now_u64
        )
        .is_err());

        assert!(queue_store.list_jobs(None, None).is_ok());
        Ok(())
    }

    #[test]
    fn mensagem_de_falha_distingue_rollback_incompleto() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
        let p1 = dir.path().join("a.json");
        let p2 = dir.path().join("b.json");
        let plans = vec![
            mk_plan(p1.clone(), "app_state", b"orig-a", b"novo-a"),
            mk_plan(p2.clone(), "security_totp", b"orig-b", b"novo-b"),
        ];
        let mut calls = 0usize;
        let outcome = commit_plans_with_writer(&plans, |_path, _bytes| {
            calls += 1;
            if calls == 1 {
                Ok(())
            } else {
                Err("erro simulado".to_string())
            }
        });
        let Err((failed_path, error, rollback_errors)) = outcome else {
            return Err("esperava erro de escrita e rollback".to_string());
        };
        assert_eq!(failed_path, p2);
        assert_eq!(rollback_errors.len(), 1);
        let header = format_commit_failure_header(&failed_path, &error, rollback_errors.is_empty());
        assert!(header.contains("ATENÇÃO: rollback parcial falhou"));
        assert!(!header.contains("Rollback concluído"));
        Ok(())
    }

    fn rotation_plans_fixture(
        dir: &Path,
        old_key: &EncryptionKey,
        new_key: &EncryptionKey,
        now_u64: u64,
    ) -> Result<Vec<PlannedArtifact>, String> {
        let p1 = dir.join("app-state.json");
        let p2 = dir.join("security.json");
        let p3 = dir.join("sessions.enc.json");

        let state_env = StateEnvelope::encrypt(
            old_key,
            br#"{"schemaVersion":12,"marker":"origem-journal"}"#,
            12,
            "0.1.0",
            atrium_security::Revision::generate(),
            "2026-01-01T00:00:00.000Z",
        )
        .map_err(|error| error.to_string())?;
        atomic_write_bytes(
            &p1,
            &serde_json::to_vec_pretty(&state_env).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;

        let enc_totp = atrium_security::encrypt_text(old_key, "SEGREDO-JOURNAL")
            .map_err(|error| error.to_string())?;
        let security_json = json!({
            "configured": true,
            "defaultWorkspaceId": DEFAULT_WORKSPACE_ID,
            "users": [{ "id": "u1", "username": "alice", "encryptedTotp": enc_totp }]
        });
        atomic_write_bytes(
            &p2,
            &serde_json::to_vec_pretty(&security_json).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;

        let sessions = atrium_security::SessionStore::new();
        let sessions_bytes = atrium_security::seal_sessions_snapshot_bytes(
            old_key,
            DEFAULT_WORKSPACE_ID,
            &sessions,
            &[],
            now_u64,
        )
        .map_err(|error| error.to_string())?;
        atomic_write_bytes(&p3, &sessions_bytes).map_err(|error| error.to_string())?;

        Ok(vec![
            plan_app_state(DEFAULT_WORKSPACE_ID, &p1, old_key, Some(new_key))?
                .ok_or_else(|| "plano app-state ausente".to_string())?,
            plan_security_json(&p2, old_key, Some(new_key))?
                .ok_or_else(|| "plano security ausente".to_string())?,
            plan_sessions_snapshot(&p3, old_key, Some(new_key))?
                .ok_or_else(|| "plano sessions ausente".to_string())?,
        ])
    }

    fn verify_rollback_journal(
        journal_dir: &Path,
        plans: &[PlannedArtifact],
    ) -> Result<(), String> {
        let manifest_bytes = fs::read(journal_dir.join("manifest.json"))
            .map_err(|error| format!("manifesto ausente: {error}"))?;
        let manifest: Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|error| format!("manifesto inválido: {error}"))?;
        if manifest["version"] != json!(1) || manifest["status"] != json!("in_progress") {
            return Err(format!("cabeçalho de manifesto inesperado: {manifest}"));
        }
        let entries = manifest["entries"]
            .as_array()
            .ok_or_else(|| "manifesto sem entries".to_string())?;
        let expected: Vec<&PlannedArtifact> =
            plans.iter().filter(|plan| plan.needs_write).collect();
        if entries.len() != expected.len() {
            return Err(format!(
                "entries={} esperado={}",
                entries.len(),
                expected.len()
            ));
        }
        for plan in expected {
            let target = plan.path.display().to_string();
            let entry = entries
                .iter()
                .find(|entry| entry["targetPath"] == json!(target))
                .ok_or_else(|| format!("entry ausente para {target}"))?;
            let backup_file = entry["backupFile"]
                .as_str()
                .ok_or_else(|| format!("backupFile ausente para {target}"))?;
            if !backup_file.ends_with(".orig") || backup_file.len() != 9 {
                return Err(format!("backupFile inesperado: {backup_file}"));
            }
            let expected_sha = sha256_hex(&plan.original_bytes);
            if entry["originalSha256"] != json!(expected_sha) {
                return Err(format!("SHA-256 divergente para {target}"));
            }
            let copy_path = journal_dir.join(backup_file);
            let copy = fs::read(&copy_path)
                .map_err(|error| format!("cópia {backup_file} ilegível: {error}"))?;
            if copy != plan.original_bytes {
                return Err(format!("cópia {backup_file} diverge do original"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&copy_path)
                    .map_err(|error| error.to_string())?
                    .permissions()
                    .mode()
                    & 0o777;
                if mode != 0o600 {
                    return Err(format!("cópia {backup_file} com modo {mode:o}"));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn i7_rotacao_real_cria_journal_observavel_com_manifesto_e_copias() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
        let old_key = EncryptionKey::from_bytes([0x11; 32]);
        let new_key = EncryptionKey::from_bytes([0x22; 32]);
        let plans = rotation_plans_fixture(dir.path(), &old_key, &new_key, 1_760_000_000_000)?;
        assert_eq!(plans.len(), 3);
        let journal_dir = rollback_journal_dir(dir.path());
        assert!(!journal_dir.exists());

        let mut observed_before_write = false;
        let mut journal_problem: Option<String> = None;
        let mut calls = 0usize;
        let outcome = execute_rotation_commit(
            dir.path(),
            &plans,
            "2026-01-01T00:00:00.000Z",
            |path, bytes| {
                calls += 1;
                if !observed_before_write {
                    observed_before_write = true;
                    if let Err(message) = verify_rollback_journal(&journal_dir, &plans) {
                        journal_problem = Some(message.clone());
                        return Err(format!("journal inválido: {message}"));
                    }
                }
                atomic_write_bytes(path, bytes).map_err(|error| error.to_string())
            },
        );
        assert!(
            journal_problem.is_none(),
            "journal observado inválido: {journal_problem:?}"
        );
        assert!(
            observed_before_write,
            "writer deveria ter sido chamado após criar o journal"
        );
        assert_eq!(calls, 3);
        match outcome {
            RotationCommitOutcome::Success(indices) => {
                assert_eq!(indices, vec![0, 1, 2]);
            }
            _ => return Err("esperava sucesso na transação de rotação".to_string()),
        }
        assert!(
            !journal_dir.exists(),
            "journal deve ser removido após sucesso integral"
        );
        Ok(())
    }

    #[test]
    fn i7_falha_no_commit_com_rollback_incompleto_preserva_journal() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
        let old_key = EncryptionKey::from_bytes([0x11; 32]);
        let new_key = EncryptionKey::from_bytes([0x22; 32]);
        let plans = rotation_plans_fixture(dir.path(), &old_key, &new_key, 1_760_000_000_000)?;
        let journal_dir = rollback_journal_dir(dir.path());

        let mut calls = 0usize;
        let outcome = execute_rotation_commit(
            dir.path(),
            &plans,
            "2026-01-01T00:00:00.000Z",
            |path, bytes| {
                calls += 1;
                match calls {
                    1 => atomic_write_bytes(path, bytes).map_err(|error| error.to_string()),
                    2 => Err("falha simulada no segundo arquivo".to_string()),
                    _ => Err("falha simulada no rollback".to_string()),
                }
            },
        );
        match outcome {
            RotationCommitOutcome::Failed {
                failed_path,
                error,
                rollback_errors,
                journal_dir: returned,
            } => {
                assert_eq!(failed_path, plans[1].path);
                assert!(error.contains("falha simulada"));
                assert_eq!(rollback_errors.len(), 1);
                assert!(rollback_errors[0].contains("rollback"));
                assert_eq!(returned, journal_dir);
            }
            _ => return Err("esperava falha com rollback incompleto".to_string()),
        }
        assert_eq!(calls, 3);
        assert!(
            journal_dir.exists(),
            "journal deve ser preservado quando o rollback falha"
        );
        verify_rollback_journal(&journal_dir, &plans)?;
        remove_rollback_journal(&journal_dir);
        assert!(!journal_dir.exists());
        Ok(())
    }

    /// O diário que uma queda deixa, com ou sem o manifesto, é reconhecido pelo
    /// `--purge-data` do instalador.
    #[test]
    fn diario_interrompido_e_reconhecido_pelo_instalador() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
        let old_key = EncryptionKey::from_bytes([0x11; 32]);
        let new_key = EncryptionKey::from_bytes([0x22; 32]);
        let plans = rotation_plans_fixture(dir.path(), &old_key, &new_key, 1_760_000_000_000)?;
        let journal = write_rollback_journal(dir.path(), &plans, "2026-01-01T00:00:00.000Z")?;
        let unrecognized = || {
            atrium_installer::unrecognized_data_files(dir.path()).map_err(|error| error.to_string())
        };
        assert_eq!(unrecognized()?, Vec::<PathBuf>::new());
        fs::remove_file(journal.join("manifest.json")).map_err(|error| error.to_string())?;
        assert_eq!(
            fs::read_dir(&journal).map_err(|e| e.to_string())?.count(),
            3
        );
        assert_eq!(unrecognized()?, Vec::<PathBuf>::new());
        Ok(())
    }

    /// Processo com itens sem id, como a beta.2 os gravava.
    fn write_state_without_ids(dir: &Path, legacy: bool) {
        let state = br#"{"schemaVersion":12,"processes":[{"id":7,"client":"Cliente",
            "notes":"Texto","tasks":[{"title":"Sem id"}]}],"tasks":[{"title":"Sem id"}]}"#;
        let envelope = StateEnvelope::encrypt(
            &EncryptionKey::from_bytes([0x11; 32]),
            state,
            12,
            "0.1.0-beta.2",
            atrium_security::Revision::generate(),
            "2026-12-20T12:00:00.000Z",
        );
        let mut envelope = serde_json::to_value(envelope.expect("envelope")).expect("json");
        if legacy {
            envelope.as_object_mut().expect("objeto").remove("revision");
        }
        let bytes = serde_json::to_vec(&envelope).expect("json");
        atomic_write_bytes(&dir.join("app-state.json"), &bytes).expect("gravar");
    }

    #[test]
    fn trocar_a_chave_nao_muda_ids_nem_se_parar_no_meio() {
        let (old_byte, new_byte) = (0x11, 0x22);
        let old_key = EncryptionKey::from_bytes([old_byte; 32]);
        let new_key = EncryptionKey::from_bytes([new_byte; 32]);
        for legacy in [false, true] {
            let dir = tempfile::tempdir().expect("pasta");
            let file = dir.path().join("app-state.json");
            let load = |byte: u8| {
                let paths = WorkspacePaths::default_workspace(dir.path()).expect("pasta");
                let key = EncryptionKey::from_bytes([byte; 32]);
                let store = StateStore::new(paths, key, "0.1.0-beta.3").expect("cofre");
                store.load().expect("abrir").expect("estado")
            };
            write_state_without_ids(dir.path(), legacy);
            let before = load(old_byte);
            let plan = plan_app_state(DEFAULT_WORKSPACE_ID, &file, &old_key, Some(&new_key))
                .expect("plano")
                .expect("arquivo");
            let other = dir.path().join("security.json");
            fs::write(&other, b"antes").expect("gravar");
            let plans = [plan, mk_plan(other, "security", b"antes", b"depois")];
            let now = "2026-12-25T00:00:00.000Z";

            // A segunda escrita falha: tudo volta, com a chave antiga.
            let mut calls = 0;
            let outcome = execute_rotation_commit(dir.path(), &plans, now, |path, bytes| {
                calls += 1;
                if calls == 2 {
                    return Err("falha sintética".to_string());
                }
                atomic_write_bytes(path, bytes).map_err(|error| error.to_string())
            });
            assert!(!matches!(outcome, RotationCommitOutcome::Success(_)));
            assert_eq!(load(old_byte).state, before.state);

            // Parada depois do primeiro arquivo: ele já abre com a chave nova.
            let rotated = plans[0].rotated_bytes.as_deref().expect("bytes");
            atomic_write_bytes(&file, rotated).expect("gravar");
            let after = load(new_byte);
            assert_eq!(after.state, before.state);
            assert_eq!(after.revision, before.revision, "a revisão não muda");
        }
    }
}
