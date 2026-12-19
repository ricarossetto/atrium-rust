//! Subcomando `atrium key rotate` — rotação atômica segura da
//! `ATRIUM_ENCRYPTION_KEY` sob [`WorkspaceLock`], com verificação prévia
//! (`--dry-run`), backup de segurança do estado (`StateStore::create_backup`) e
//! rollback automático se qualquer escrita falhar.
//!
//! Nenhum byte de chave é aceito em argumentos posicionais ou ecoado em
//! stdout/stderr/logs.

use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atrium_security::{
    constant_time_eq_str, decrypt_bytes, encrypt_bytes, open_credential_record,
    reencrypt_credential_envelope, AesGcmPayload, EncryptionKey, JudicialCredentialEnvelope,
    JudicialCredentialVault, LegacyTenantStateEnvelope, SecretBytes, SessionsSnapshotEnvelope,
    StateEnvelope, ENVELOPE_ALGORITHM, MAX_ENVELOPE_BYTES, MAX_SNAPSHOT_BYTES,
    SESSIONS_SNAPSHOT_SCHEMA,
};
use atrium_server::{default_data_dir, vault_file_path, APP_STATE_FILE_NAME, DEFAULT_WORKSPACE_ID};
use atrium_storage::atomic::{
    atomic_write_bytes, check_dir_not_symlink_if_exists, read_bytes_limited_no_symlink,
};
use atrium_storage::{
    validate_workspace_id, StateStore, WorkspacePaths, COLLECTOR_QUEUE_SCHEMA,
    COMMUNICATIONS_SCHEMA, DOCUMENTS_INDEX_SCHEMA, DOCUMENT_BLOB_SCHEMA, DOCUMENT_FILE_SUFFIX,
    MAX_COMMUNICATIONS_ENVELOPE_BYTES, MAX_COMMUNICATIONS_PLAINTEXT_BYTES,
    MAX_DOCUMENTS_INDEX_ENVELOPE_BYTES, MAX_DOCUMENTS_INDEX_PLAINTEXT_BYTES, MAX_DOCUMENT_BYTES,
    MAX_DOCUMENT_ENVELOPE_BYTES, MAX_QUEUE_ENVELOPE_BYTES, MAX_QUEUE_PLAINTEXT_BYTES,
    WORKSPACES_DIR_NAME,
};
use clap::{Args, Subcommand};
use serde_json::{json, Value};

use crate::common::{
    acquire_lock_existing, encryption_key_from_secret, now_iso8601_ms, parse_encryption_key_bytes,
    print_json, require_key_bytes_from_env, resolve_optional_secret, secret_bytes_equal,
    MAX_SECRET_FILE_BYTES,
};

const MAX_APP_STATE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SECURITY_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOB_HEADER_BYTES: usize = 1024;
const MAX_DOCUMENT_BLOB_PLAINTEXT_BYTES: usize = MAX_DOCUMENT_BYTES + 4 + MAX_BLOB_HEADER_BYTES;
const ROTATE_REMINDER: &str =
    "Atualize ATRIUM_ENCRYPTION_KEY no ambiente ou runtime.env com a nova chave antes de iniciar o servidor.";

#[derive(Debug, Subcommand)]
pub(crate) enum KeyCommands {
    #[command(about = "Rotaciona atomicamente a chave AES-256-GCM dos dados persistidos")]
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
        help = "Identificador do workspace cujos stores dedicados serão rotacionados"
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
    #[arg(long, help = "Emite o resumo em JSON (zero bytes de chave)")]
    json: bool,
}

struct PlannedArtifact {
    kind: &'static str,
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

fn plan_app_state(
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

    let rotated_bytes = if let Ok(mut envelope) =
        serde_json::from_value::<StateEnvelope>(value.clone())
    {
        let plaintext = SecretBytes::new(envelope.decrypt(old_key).map_err(|_| {
            format!(
                "Não foi possível abrir {} com a chave atual.",
                path.display()
            )
        })?);
        let _: Value = serde_json::from_slice(plaintext.expose_secret())
            .map_err(|_| format!("Conteúdo decifrado inválido em {}.", path.display()))?;
        if let Some(nk) = new_key {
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
    } else if let Ok(mut legacy) = serde_json::from_value::<LegacyTenantStateEnvelope>(value) {
        let plaintext = SecretBytes::new(legacy.decrypt(old_key).map_err(|_| {
            format!(
                "Não foi possível abrir envelope legado {} com a chave atual.",
                path.display()
            )
        })?);
        let _: Value = serde_json::from_slice(plaintext.expose_secret())
            .map_err(|_| format!("Conteúdo decifrado inválido em {}.", path.display()))?;
        if let Some(nk) = new_key {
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
    } else {
        return Err(format!(
            "Formato de envelope inválido em {}.",
            path.display()
        ));
    };

    Ok(Some(PlannedArtifact {
        kind: "app_state",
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
    if let Some(pending) = root.get_mut("pending").and_then(Value::as_object_mut) {
        if let Some(slot) = pending.get_mut("encryptedTotp") {
            if rotate_totp_field(slot, "pending.encryptedTotp", old_key, new_key)? {
                rotated_fields = rotated_fields.saturating_add(1);
            }
        }
    }
    if let Some(users) = root.get_mut("users").and_then(Value::as_array_mut) {
        for (idx, user) in users.iter_mut().enumerate() {
            let Some(user_obj) = user.as_object_mut() else {
                continue;
            };
            if let Some(slot) = user_obj.get_mut("encryptedTotp") {
                let label = format!("users[{idx}].encryptedTotp");
                if rotate_totp_field(slot, &label, old_key, new_key)? {
                    rotated_fields = rotated_fields.saturating_add(1);
                }
            }
            if let Some(enroll) = user_obj
                .get_mut("pendingMfaEnroll")
                .and_then(Value::as_object_mut)
            {
                if let Some(slot) = enroll.get_mut("encryptedTotp") {
                    let label = format!("users[{idx}].pendingMfaEnroll.encryptedTotp");
                    if rotate_totp_field(slot, &label, old_key, new_key)? {
                        rotated_fields = rotated_fields.saturating_add(1);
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
        path: path.to_path_buf(),
        fields: None,
        original_bytes,
        needs_write: rotated_bytes.is_some(),
        rotated_bytes,
    }))
}

#[allow(clippy::too_many_arguments)]
fn plan_workspace_envelope(
    kind: &'static str,
    path: &Path,
    expected_workspace_id: &str,
    expected_schema: &str,
    max_plaintext_bytes: usize,
    max_envelope_bytes: usize,
    is_doc_blob: bool,
    old_key: &EncryptionKey,
    new_key: Option<&EncryptionKey>,
) -> Result<Option<PlannedArtifact>, String> {
    let Some(original_bytes) = read_bytes_limited_no_symlink(path, max_envelope_bytes)
        .map_err(|error| format!("Não foi possível ler {}: {error}", path.display()))?
    else {
        return Ok(None);
    };
    let mut envelope_value: Value = serde_json::from_slice(&original_bytes)
        .map_err(|_| format!("Envelope inválido em {}.", path.display()))?;
    let Some(obj) = envelope_value.as_object_mut() else {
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
    let plaintext = SecretBytes::new(decrypt_bytes(old_key, &payload).map_err(|_| {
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

    let rotated_bytes = if let Some(nk) = new_key {
        let reencrypted = encrypt_bytes(nk, plaintext.expose_secret())
            .map_err(|_| format!("Falha ao recifrar {} com a nova chave.", path.display()))?;
        let reencrypted_value = serde_json::to_value(&reencrypted)
            .map_err(|_| format!("Falha ao serializar {}.", path.display()))?;
        obj.insert("encrypted".to_string(), reencrypted_value);
        let encoded = serde_json::to_vec(&envelope_value)
            .map_err(|_| format!("Falha ao serializar {}.", path.display()))?;
        if encoded.len() > max_envelope_bytes {
            return Err(format!(
                "Envelope rotacionado de {} excedeu o limite seguro.",
                path.display()
            ));
        }
        let check = decrypt_bytes(nk, &reencrypted)
            .map_err(|_| format!("Autoverificação falhou para {}.", path.display()))?;
        let _ = SecretBytes::new(check);
        Some(encoded)
    } else {
        None
    };

    Ok(Some(PlannedArtifact {
        kind,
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

fn detect_other_workspaces(data_dir: &Path, selected_ws: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    let workspaces_root = data_dir.join(WORKSPACES_DIR_NAME);
    if check_dir_not_symlink_if_exists(&workspaces_root, WORKSPACES_DIR_NAME).is_err() {
        return warnings;
    }
    let Ok(entries) = fs::read_dir(&workspaces_root) else {
        return warnings;
    };
    let mut others = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == selected_ws {
            continue;
        }
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let has_encrypted = [
            APP_STATE_FILE_NAME,
            "judicial-credentials.json",
            "collector-queue.enc.json",
            "communications.enc.json",
            "documents",
        ]
        .iter()
        .any(|item| dir.join(item).exists());
        if has_encrypted {
            others.push(name);
        }
    }
    others.sort();
    for other in others {
        warnings.push(format!(
            "Outro workspace '{other}' possui arquivos cifrados e não foi incluído nesta rotação (--workspace {selected_ws})."
        ));
    }
    warnings
}

fn collect_document_blob_paths(documents_dir: &Path) -> Result<Vec<PathBuf>, String> {
    check_dir_not_symlink_if_exists(documents_dir, "documents")
        .map_err(|error| format!("Diretório documents inválido: {error}"))?;
    let entries = match fs::read_dir(documents_dir) {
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

fn rollback_written(plans: &[PlannedArtifact], written_indices: &[usize]) -> Vec<String> {
    let mut rollback_errors = Vec::new();
    for &idx in written_indices.iter().rev() {
        let plan = &plans[idx];
        if let Err(error) = atomic_write_bytes(&plan.path, &plan.original_bytes) {
            rollback_errors.push(format!(
                "Falha no rollback de {}: {error}",
                plan.path.display()
            ));
        }
    }
    rollback_errors
}

fn run_rotate(args: KeyRotateArgs) -> ExitCode {
    let data_dir = args.data_dir.clone().unwrap_or_else(default_data_dir);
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
    let ws_paths = match WorkspacePaths::for_workspace(&data_dir, &args.workspace) {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("[falha] Workspace inválido: {error}");
            return ExitCode::from(1);
        }
    };
    let workspace_id = ws_paths.workspace_id().to_string();

    let _lock = match acquire_lock_existing(&data_dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };

    let now_iso = now_iso8601_ms();
    let mut plans: Vec<PlannedArtifact> = Vec::new();
    let mut backup_targets: Vec<BackupTarget> = Vec::new();

    let default_paths = match WorkspacePaths::default_workspace(&data_dir) {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("[falha] Diretório de dados inválido: {error}");
            return ExitCode::from(1);
        }
    };

    if let Err(message) = (|| -> Result<(), String> {
        let root_state_path = default_paths.app_state_file();
        if let Some(plan) = plan_app_state(&root_state_path, &old_key, new_key.as_ref())? {
            plans.push(plan);
            backup_targets.push(BackupTarget {
                workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
                paths: default_paths.clone(),
            });
        }
        if !ws_paths.is_default() {
            let ws_state_path = ws_paths.app_state_file();
            if let Some(plan) = plan_app_state(&ws_state_path, &old_key, new_key.as_ref())? {
                plans.push(plan);
                backup_targets.push(BackupTarget {
                    workspace_id: workspace_id.clone(),
                    paths: ws_paths.clone(),
                });
            }
        }
        let security_path = data_dir.join("security.json");
        if let Some(plan) = plan_security_json(&security_path, &old_key, new_key.as_ref())? {
            plans.push(plan);
        }
        let sessions_path = data_dir.join(atrium_server::SESSIONS_SNAPSHOT_FILE_NAME);
        if let Some(plan) = plan_sessions_snapshot(&sessions_path, &old_key, new_key.as_ref())? {
            plans.push(plan);
        }
        if validate_workspace_id(&workspace_id).is_ok() {
            let workspaces_root = data_dir.join(WORKSPACES_DIR_NAME);
            check_dir_not_symlink_if_exists(&workspaces_root, WORKSPACES_DIR_NAME)
                .map_err(|error| format!("Diretório workspaces inválido: {error}"))?;
            check_dir_not_symlink_if_exists(&workspaces_root.join(&workspace_id), &workspace_id)
                .map_err(|error| format!("Diretório do workspace inválido: {error}"))?;
            let vault_path = vault_file_path(&data_dir, &workspace_id)
                .map_err(|error| format!("Caminho do cofre judicial inválido: {error}"))?;
            if let Some(plan) = plan_judicial_vault(
                &vault_path,
                &workspace_id,
                &old_key,
                new_key.as_ref(),
                &now_iso,
            )? {
                plans.push(plan);
            }
        } else {
            let fallback_vault = data_dir
                .join(WORKSPACES_DIR_NAME)
                .join(&workspace_id)
                .join(atrium_server::VAULT_FILE_NAME);
            if fallback_vault.exists() {
                return Err(format!(
                    "Cofre judicial encontrado em {} para workspace fora do padrão de identificador.",
                    fallback_vault.display()
                ));
            }
        }
        if let Some(plan) = plan_workspace_envelope(
            "collector_queue",
            &ws_paths.collector_queue_file(),
            &workspace_id,
            COLLECTOR_QUEUE_SCHEMA,
            MAX_QUEUE_PLAINTEXT_BYTES,
            MAX_QUEUE_ENVELOPE_BYTES,
            false,
            &old_key,
            new_key.as_ref(),
        )? {
            plans.push(plan);
        }
        if let Some(plan) = plan_workspace_envelope(
            "communications",
            &ws_paths.communications_file(),
            &workspace_id,
            COMMUNICATIONS_SCHEMA,
            MAX_COMMUNICATIONS_PLAINTEXT_BYTES,
            MAX_COMMUNICATIONS_ENVELOPE_BYTES,
            false,
            &old_key,
            new_key.as_ref(),
        )? {
            plans.push(plan);
        }
        let documents_dir = ws_paths.documents_dir();
        let blob_paths = collect_document_blob_paths(&documents_dir)?;
        if let Some(plan) = plan_workspace_envelope(
            "documents_index",
            &ws_paths.documents_index_file(),
            &workspace_id,
            DOCUMENTS_INDEX_SCHEMA,
            MAX_DOCUMENTS_INDEX_PLAINTEXT_BYTES,
            MAX_DOCUMENTS_INDEX_ENVELOPE_BYTES,
            false,
            &old_key,
            new_key.as_ref(),
        )? {
            plans.push(plan);
        }
        for blob_path in blob_paths {
            if let Some(plan) = plan_workspace_envelope(
                "document_blob",
                &blob_path,
                &workspace_id,
                DOCUMENT_BLOB_SCHEMA,
                MAX_DOCUMENT_BLOB_PLAINTEXT_BYTES,
                MAX_DOCUMENT_ENVELOPE_BYTES,
                true,
                &old_key,
                new_key.as_ref(),
            )? {
                plans.push(plan);
            }
        }
        Ok(())
    })() {
        eprintln!("[falha] {message}");
        return ExitCode::from(1);
    }

    let warnings = detect_other_workspaces(&data_dir, &workspace_id);
    for warning in &warnings {
        eprintln!("[aviso] {warning}");
    }

    if args.dry_run {
        let artifacts: Vec<Value> = plans
            .iter()
            .map(|plan| {
                let status = if plan.kind == "security_totp" && plan.fields == Some(0) {
                    "verified_no_encrypted_fields"
                } else {
                    "would_rotate"
                };
                let mut item = json!({
                    "kind": plan.kind,
                    "path": plan.path.display().to_string(),
                    "status": status,
                });
                if let Some(fields) = plan.fields {
                    if let Some(map) = item.as_object_mut() {
                        map.insert("fields".to_string(), json!(fields));
                    }
                }
                item
            })
            .collect();
        if args.json {
            print_json(&json!({
                "ok": true,
                "dryRun": true,
                "workspace": workspace_id,
                "backups": [],
                "artifacts": artifacts,
                "warnings": warnings,
            }));
        } else {
            println!("Simulação de rotação concluída (nenhum arquivo alterado).");
            println!("Workspace: {workspace_id}");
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
            Err(error) => {
                eprintln!(
                    "[falha] Não foi possível criar backup de segurança prévio ({}): {error}",
                    target.workspace_id
                );
                return ExitCode::from(1);
            }
        }
    }

    let mut written_indices: Vec<usize> = Vec::new();
    for (idx, plan) in plans.iter().enumerate() {
        if !plan.needs_write {
            continue;
        }
        let Some(ref next_bytes) = plan.rotated_bytes else {
            continue;
        };
        if let Err(error) = atomic_write_bytes(&plan.path, next_bytes) {
            let rollback_errors = rollback_written(&plans, &written_indices);
            eprintln!(
                "[falha] Erro ao gravar {}: {error}. Rollback executado.",
                plan.path.display()
            );
            for rollback_error in rollback_errors {
                eprintln!("[falha] {rollback_error}");
            }
            return ExitCode::from(1);
        }
        written_indices.push(idx);
    }

    let artifacts: Vec<Value> = plans
        .iter()
        .map(|plan| {
            let status = if plan.needs_write {
                "rotated"
            } else {
                "unchanged"
            };
            let mut item = json!({
                "kind": plan.kind,
                "path": plan.path.display().to_string(),
                "status": status,
            });
            if let Some(fields) = plan.fields {
                if let Some(map) = item.as_object_mut() {
                    map.insert("fields".to_string(), json!(fields));
                }
            }
            item
        })
        .collect();

    if args.json {
        print_json(&json!({
            "ok": true,
            "dryRun": false,
            "workspace": workspace_id,
            "backups": created_backups,
            "artifacts": artifacts,
            "warnings": warnings,
            "reminder": ROTATE_REMINDER,
        }));
    } else {
        println!("Rotação de chave concluída com sucesso.");
        println!("Workspace: {workspace_id}");
        if !created_backups.is_empty() {
            println!(
                "Backup(s) de segurança prévio(s): {}",
                created_backups.join(", ")
            );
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
