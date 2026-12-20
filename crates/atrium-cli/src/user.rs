//! Subcomandos `atrium user` para inspeção e recuperação local de contas sob
//! [`WorkspaceLock`]. Nunca imprime hashes, salts, segredos TOTP ou códigos de
//! recuperação em stdout/stderr/logs.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atrium_security::{
    normalized_username, open_sessions_snapshot_bytes, seal_sessions_snapshot_bytes, LoginAttempts,
    SessionStore, MAX_SNAPSHOT_BYTES,
};
use atrium_server::{default_data_dir, SESSIONS_SNAPSHOT_FILE_NAME};
use atrium_storage::atomic::{atomic_write_bytes, read_bytes_limited_no_symlink};
use clap::{Args, Subcommand};
use serde_json::{json, Value};

use crate::common::{
    acquire_lock_existing, now_iso8601_ms, now_unix_ms_u64, print_json, reject_data_dir_symlink,
    require_key,
};

const SECURITY_FILE_NAME: &str = "security.json";
const MAX_SECURITY_FILE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_WORKSPACE_ID: &str = "ws-default";

#[derive(Debug, Subcommand)]
pub(crate) enum UserCommands {
    #[command(about = "Lista apenas metadados públicos das contas em security.json")]
    List(UserListArgs),
    #[command(about = "Remove bloqueios de loginAttempts de uma conta (e opcionalmente reativa)")]
    Unlock(UserUnlockArgs),
    #[command(about = "Desativa MFA e revoga sessões e dispositivos confiáveis da conta")]
    ResetMfa(UserResetMfaArgs),
}

#[derive(Debug, Args)]
pub(crate) struct UserListArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
    #[arg(long, help = "Emite a saída em JSON (apenas metadados públicos)")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct UserUnlockArgs {
    #[arg(
        long,
        value_name = "USUARIO",
        help = "Nome de usuário da conta a desbloquear"
    )]
    username: String,
    #[arg(
        long,
        help = "Reativa a conta caso o status atual seja 'suspended' -> 'active'"
    )]
    reactivate: bool,
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
    #[arg(long, help = "Emite a saída em JSON")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct UserResetMfaArgs {
    #[arg(
        long,
        value_name = "USUARIO",
        help = "Nome de usuário da conta cujo MFA será redefinido"
    )]
    username: String,
    #[arg(
        long,
        help = "Confirmação explícita para desativar MFA e revogar todas as sessões/dispositivos"
    )]
    confirm: bool,
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
    #[arg(long, help = "Emite a saída em JSON")]
    json: bool,
}

struct PublicUserView {
    id: String,
    username: String,
    role: String,
    office_role_id: String,
    status: String,
    mfa_enabled: bool,
    is_principal: bool,
}

pub(crate) fn run(command: UserCommands) -> ExitCode {
    match command {
        UserCommands::List(args) => run_list(args),
        UserCommands::Unlock(args) => run_unlock(args),
        UserCommands::ResetMfa(args) => run_reset_mfa(args),
    }
}

fn strict_legacy_office_role(role: &str) -> &'static str {
    match role.trim().to_ascii_lowercase().as_str() {
        "master_admin" => "office_principal",
        "admin" => "office_manager",
        "collaborator" => "associate",
        "office_principal" => "office_principal",
        "office_manager" => "office_manager",
        "partner" => "partner",
        "associate" => "associate",
        "contractor" => "contractor",
        "paralegal" => "paralegal",
        "intern" => "intern",
        "secretary" => "secretary",
        "finance" => "finance",
        "operations" => "operations",
        _ => "unknown",
    }
}

fn read_security_json(path: &Path) -> Result<Option<(Vec<u8>, Value)>, String> {
    let Some(bytes) = read_bytes_limited_no_symlink(path, MAX_SECURITY_FILE_BYTES)
        .map_err(|error| format!("Não foi possível ler {}: {error}", path.display()))?
    else {
        return Ok(None);
    };
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| format!("Arquivo {} inválido ou corrompido.", path.display()))?;
    if !value.is_object() {
        return Err(format!(
            "Arquivo {} deve conter um objeto JSON.",
            path.display()
        ));
    }
    Ok(Some((bytes, value)))
}

fn extract_mfa_enabled(obj: &serde_json::Map<String, Value>) -> bool {
    match obj.get("mfaEnabled").and_then(Value::as_bool) {
        Some(value) => value,
        None => obj
            .get("encryptedTotp")
            .is_some_and(|value| !value.is_null()),
    }
}

fn project_user_entry(obj: &serde_json::Map<String, Value>) -> PublicUserView {
    let username = obj
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("user-{username}"));
    let role = obj
        .get("role")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("collaborator")
        .to_string();
    let office_role_id = obj
        .get("officeRoleId")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| strict_legacy_office_role(&role).to_string());
    let status = obj
        .get("status")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("active")
        .to_string();
    let mfa_enabled = extract_mfa_enabled(obj);
    let is_principal = obj
        .get("isPrincipal")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || role == "master_admin"
        || office_role_id == "office_principal";

    PublicUserView {
        id,
        username,
        role,
        office_role_id,
        status,
        mfa_enabled,
        is_principal,
    }
}

fn list_public_users(root: &serde_json::Map<String, Value>) -> Vec<PublicUserView> {
    if let Some(users) = root.get("users").and_then(Value::as_array) {
        if !users.is_empty() {
            return users
                .iter()
                .filter_map(Value::as_object)
                .map(project_user_entry)
                .collect();
        }
    }
    let configured = root
        .get("configured")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let legacy_username = root
        .get("username")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if configured && !legacy_username.is_empty() {
        return vec![PublicUserView {
            id: "usr-master-1".to_string(),
            username: legacy_username.to_string(),
            role: "master_admin".to_string(),
            office_role_id: "office_principal".to_string(),
            status: "active".to_string(),
            mfa_enabled: extract_mfa_enabled(root),
            is_principal: true,
        }];
    }
    Vec::new()
}

fn is_throttle_key_for_user(key: &str, target_norm: &str) -> bool {
    let suffix = format!(":{target_norm}");
    if let Some(account) = key.strip_prefix("account:") {
        return normalized_username(account) == target_norm;
    }
    if key.starts_with("attempt:") && key.to_lowercase().ends_with(&suffix) {
        return true;
    }
    if key.starts_with("reauth:") && key.to_lowercase().ends_with(&suffix) {
        return true;
    }
    for prefix in ["mfa:", "factoryReset:", "passwordChange:"] {
        if let Some(rest) = key.strip_prefix(prefix) {
            if let Some((user_part, _addr)) = rest.split_once(':') {
                if normalized_username(user_part) == target_norm {
                    return true;
                }
            }
        }
    }
    false
}

fn default_workspace_id_from_security(root: &serde_json::Map<String, Value>) -> String {
    root.get("defaultWorkspaceId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_WORKSPACE_ID)
        .to_string()
}

fn run_list(args: UserListArgs) -> ExitCode {
    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let security_path = data_dir.join(SECURITY_FILE_NAME);
    let users = match read_security_json(&security_path) {
        Ok(Some((_, value))) => match value.as_object() {
            Some(root) => list_public_users(root),
            None => Vec::new(),
        },
        Ok(None) => Vec::new(),
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };

    if args.json {
        let items: Vec<Value> = users
            .iter()
            .map(|user| {
                json!({
                    "id": user.id,
                    "username": user.username,
                    "role": user.role,
                    "officeRoleId": user.office_role_id,
                    "status": user.status,
                    "mfaEnabled": user.mfa_enabled,
                    "isPrincipal": user.is_principal,
                })
            })
            .collect();
        print_json(&json!({ "ok": true, "users": items }));
    } else if users.is_empty() {
        println!("Nenhum usuário cadastrado.");
    } else {
        for user in users {
            println!(
                "id={}  username={}  role={}  officeRoleId={}  status={}  mfaEnabled={}  isPrincipal={}",
                user.id,
                user.username,
                user.role,
                user.office_role_id,
                user.status,
                if user.mfa_enabled { "sim" } else { "nao" },
                if user.is_principal { "sim" } else { "nao" },
            );
        }
    }
    ExitCode::SUCCESS
}

fn find_user_index(users: &[Value], target_norm: &str) -> Option<usize> {
    users.iter().position(|entry| {
        entry
            .get("username")
            .and_then(Value::as_str)
            .is_some_and(|name| normalized_username(name) == target_norm)
    })
}

fn run_unlock(args: UserUnlockArgs) -> ExitCode {
    let target_norm = normalized_username(&args.username);
    if target_norm.is_empty() {
        eprintln!("[falha] Informe um nome de usuário válido em --username.");
        return ExitCode::from(1);
    }
    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let _lock = match acquire_lock_existing(&data_dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };

    let security_path = data_dir.join(SECURITY_FILE_NAME);
    let Some((_, mut value)) = (match read_security_json(&security_path) {
        Ok(loaded) => loaded,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    }) else {
        eprintln!(
            "[falha] Arquivo {} não encontrado.",
            security_path.display()
        );
        return ExitCode::from(1);
    };

    let now_ms = now_unix_ms_u64();
    let now_iso = now_iso8601_ms();
    let (mut attempts, _) = LoginAttempts::hydrate_from_security_state(&value, now_ms);

    let Some(root) = value.as_object_mut() else {
        eprintln!("[falha] Arquivo security.json inválido.");
        return ExitCode::from(1);
    };

    let mut reactivated = false;
    let final_status: String;
    let resolved_username: String;

    let legacy_match = root
        .get("username")
        .and_then(Value::as_str)
        .is_some_and(|name| normalized_username(name) == target_norm);
    let users_empty = root
        .get("users")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);

    if let Some(users) = root.get_mut("users").and_then(Value::as_array_mut) {
        if let Some(idx) = find_user_index(users, &target_norm) {
            let Some(user_obj) = users[idx].as_object_mut() else {
                eprintln!("[falha] Registro de usuário inválido em security.json.");
                return ExitCode::from(1);
            };
            resolved_username = user_obj
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or(&target_norm)
                .to_string();
            let current_status_raw = user_obj
                .get("status")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("active");
            let current_status_norm = current_status_raw.trim().to_ascii_lowercase();
            if args.reactivate {
                if current_status_norm == "suspended" {
                    user_obj.insert("status".to_string(), json!("active"));
                    user_obj.insert("updatedAt".to_string(), json!(now_iso));
                    reactivated = true;
                    final_status = "active".to_string();
                } else if current_status_norm == "active" {
                    final_status = "active".to_string();
                } else {
                    eprintln!(
                        "[falha] Não é possível reativar automaticamente conta com status '{current_status_raw}' (apenas 'suspended' -> 'active')."
                    );
                    return ExitCode::from(1);
                }
            } else {
                final_status = current_status_raw.trim().to_string();
            }
        } else if users_empty && legacy_match {
            resolved_username = root
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or(&target_norm)
                .to_string();
            final_status = "active".to_string();
        } else {
            eprintln!("[falha] Usuário '{target_norm}' não encontrado em security.json.");
            return ExitCode::from(1);
        }
    } else if legacy_match {
        resolved_username = root
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or(&target_norm)
            .to_string();
        final_status = "active".to_string();
    } else {
        eprintln!("[falha] Usuário '{target_norm}' não encontrado em security.json.");
        return ExitCode::from(1);
    }

    let keys_to_clear: Vec<String> = attempts
        .records()
        .keys()
        .filter(|key| is_throttle_key_for_user(key, &target_norm))
        .cloned()
        .collect();
    let cleared_attempts = keys_to_clear.len();
    for key in &keys_to_clear {
        let _ = attempts.clear(key);
    }
    if reactivated {
        root.insert("updatedAt".to_string(), json!(now_iso));
    }
    if let Err(error) = attempts.write_to_security_state(&mut value) {
        eprintln!("[falha] Não foi possível atualizar loginAttempts: {error}");
        return ExitCode::from(1);
    }
    let encoded = match serde_json::to_vec_pretty(&value) {
        Ok(bytes) => bytes,
        Err(_) => {
            eprintln!("[falha] Não foi possível serializar security.json.");
            return ExitCode::from(1);
        }
    };
    if let Err(error) = atomic_write_bytes(&security_path, &encoded) {
        eprintln!("[falha] Não foi possível gravar security.json: {error}");
        return ExitCode::from(1);
    }

    if args.json {
        print_json(&json!({
            "ok": true,
            "username": resolved_username,
            "clearedAttempts": cleared_attempts,
            "reactivated": reactivated,
            "status": final_status,
        }));
    } else {
        println!(
            "Conta '{resolved_username}' desbloqueada: bloqueios_removidos={cleared_attempts} reativada={} status={final_status}",
            if reactivated { "sim" } else { "nao" },
        );
    }
    ExitCode::SUCCESS
}

fn clear_mfa_fields(obj: &mut serde_json::Map<String, Value>) {
    obj.insert("mfaEnabled".to_string(), json!(false));
    obj.insert("encryptedTotp".to_string(), Value::Null);
    obj.insert("recoverySalt".to_string(), Value::Null);
    obj.insert("recoveryHashes".to_string(), json!([]));
    obj.insert("totpLastUsedStep".to_string(), Value::Null);
    obj.remove("pendingMfaEnroll");
    obj.remove("stepUpMfaGrant");
}

fn run_reset_mfa(args: UserResetMfaArgs) -> ExitCode {
    if !args.confirm {
        eprintln!(
            "[falha] Operação sensível: informe --confirm para desativar MFA e revogar todas as sessões e dispositivos confiáveis."
        );
        return ExitCode::from(1);
    }
    let target_norm = normalized_username(&args.username);
    if target_norm.is_empty() {
        eprintln!("[falha] Informe um nome de usuário válido em --username.");
        return ExitCode::from(1);
    }

    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let _lock = match acquire_lock_existing(&data_dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };

    let security_path = data_dir.join(SECURITY_FILE_NAME);
    let Some((_, mut value)) = (match read_security_json(&security_path) {
        Ok(loaded) => loaded,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    }) else {
        eprintln!(
            "[falha] Arquivo {} não encontrado.",
            security_path.display()
        );
        return ExitCode::from(1);
    };

    let Some(root) = value.as_object() else {
        eprintln!("[falha] Arquivo security.json inválido.");
        return ExitCode::from(1);
    };
    let default_ws = default_workspace_id_from_security(root);

    let (target_user_id, target_username, is_master_legacy) = {
        let legacy_match = root
            .get("username")
            .and_then(Value::as_str)
            .is_some_and(|name| normalized_username(name) == target_norm);
        if let Some(users) = root.get("users").and_then(Value::as_array) {
            if let Some(idx) = find_user_index(users, &target_norm) {
                let Some(user_obj) = users[idx].as_object() else {
                    eprintln!("[falha] Registro de usuário inválido em security.json.");
                    return ExitCode::from(1);
                };
                let uid = user_obj
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let uname = user_obj
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or(&target_norm)
                    .to_string();
                let role = user_obj.get("role").and_then(Value::as_str).unwrap_or("");
                let is_master = role == "master_admin" || legacy_match;
                (uid, uname, is_master)
            } else if users.is_empty() && legacy_match {
                let uname = root
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or(&target_norm)
                    .to_string();
                ("usr-master-1".to_string(), uname, true)
            } else {
                eprintln!("[falha] Usuário '{target_norm}' não encontrado em security.json.");
                return ExitCode::from(1);
            }
        } else if legacy_match {
            let uname = root
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or(&target_norm)
                .to_string();
            ("usr-master-1".to_string(), uname, true)
        } else {
            eprintln!("[falha] Usuário '{target_norm}' não encontrado em security.json.");
            return ExitCode::from(1);
        }
    };

    let now_ms = now_unix_ms_u64();
    let now_iso = now_iso8601_ms();
    let sessions_path = data_dir.join(SESSIONS_SNAPSHOT_FILE_NAME);
    let sessions_bytes_opt = match read_bytes_limited_no_symlink(&sessions_path, MAX_SNAPSHOT_BYTES)
    {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!(
                "[falha] Não foi possível inspecionar {}: {error}",
                sessions_path.display()
            );
            return ExitCode::from(1);
        }
    };

    let mut revoked_sessions = 0usize;
    let mut revoked_devices_snapshot = 0usize;
    let mut next_sessions_bytes: Option<Vec<u8>> = None;
    let previous_sessions_bytes = sessions_bytes_opt.clone();

    if let Some(sessions_bytes) = sessions_bytes_opt {
        let key =
            match require_key("revogar sessões e dispositivos confiáveis em sessions.enc.json") {
                Ok(key) => key,
                Err(code) => return code,
            };
        let opened = match open_sessions_snapshot_bytes(&sessions_bytes, &key, &default_ws, now_ms)
        {
            Ok(snapshot) => snapshot,
            Err(error) => {
                eprintln!(
                    "[falha] Não foi possível abrir {} para revogar sessões: {error}",
                    sessions_path.display()
                );
                return ExitCode::from(1);
            }
        };
        let all_sessions = opened.sessions.snapshot();
        let before_sessions = all_sessions.len();
        let kept_sessions: Vec<_> = all_sessions
            .into_iter()
            .filter(|(_, session)| {
                let user_match = normalized_username(&session.username) == target_norm
                    || (!target_user_id.is_empty() && session.user_id == target_user_id);
                !user_match
            })
            .collect();
        revoked_sessions = before_sessions.saturating_sub(kept_sessions.len());
        let mut next_store = SessionStore::new();
        let _ = next_store.restore_snapshot(kept_sessions, now_ms);

        let before_devices = opened.trusted_devices.len();
        let kept_devices: Vec<_> = opened
            .trusted_devices
            .into_iter()
            .filter(|device| normalized_username(&device.username) != target_norm)
            .collect();
        revoked_devices_snapshot = before_devices.saturating_sub(kept_devices.len());

        match seal_sessions_snapshot_bytes(&key, &default_ws, &next_store, &kept_devices, now_ms) {
            Ok(encoded) => next_sessions_bytes = Some(encoded),
            Err(error) => {
                eprintln!("[falha] Não foi possível regravar sessions.enc.json: {error}");
                return ExitCode::from(1);
            }
        }
    }

    let Some(root_mut) = value.as_object_mut() else {
        eprintln!("[falha] Arquivo security.json inválido.");
        return ExitCode::from(1);
    };
    if let Some(users) = root_mut.get_mut("users").and_then(Value::as_array_mut) {
        if let Some(idx) = find_user_index(users, &target_norm) {
            if let Some(user_obj) = users[idx].as_object_mut() {
                clear_mfa_fields(user_obj);
                user_obj.insert("updatedAt".to_string(), json!(now_iso));
            }
        }
    }
    if is_master_legacy {
        clear_mfa_fields(root_mut);
    }
    let remove_pending = root_mut
        .get("pending")
        .and_then(Value::as_object)
        .and_then(|pending| pending.get("username"))
        .and_then(Value::as_str)
        .is_some_and(|name| normalized_username(name) == target_norm);
    if remove_pending {
        root_mut.remove("pending");
    }
    let mut revoked_devices_security = 0usize;
    if let Some(devices) = root_mut
        .get_mut("trustedDevices")
        .and_then(Value::as_array_mut)
    {
        let before = devices.len();
        devices.retain(|entry| {
            entry
                .get("username")
                .and_then(Value::as_str)
                .is_none_or(|name| normalized_username(name) != target_norm)
        });
        revoked_devices_security = before.saturating_sub(devices.len());
    }
    root_mut.insert("updatedAt".to_string(), json!(now_iso));

    let security_bytes = match serde_json::to_vec_pretty(&value) {
        Ok(bytes) => bytes,
        Err(_) => {
            eprintln!("[falha] Não foi possível serializar security.json.");
            return ExitCode::from(1);
        }
    };
    let sessions_updated = if let Some(ref encoded_sessions) = next_sessions_bytes {
        if let Err(error) = atomic_write_bytes(&sessions_path, encoded_sessions) {
            eprintln!("[falha] Não foi possível gravar sessions.enc.json: {error}");
            return ExitCode::from(1);
        }
        true
    } else {
        false
    };
    if let Err(error) = atomic_write_bytes(&security_path, &security_bytes) {
        if let Some(ref prev_sessions) = previous_sessions_bytes {
            if let Err(rollback_error) = atomic_write_bytes(&sessions_path, prev_sessions) {
                eprintln!(
                    "[falha] Não foi possível gravar security.json ({error}) e o rollback de sessions.enc.json falhou ({rollback_error})."
                );
            } else {
                eprintln!(
                    "[falha] Não foi possível gravar security.json ({error}); sessions.enc.json restaurado."
                );
            }
        } else {
            eprintln!("[falha] Não foi possível gravar security.json: {error}");
        }
        return ExitCode::from(1);
    }

    let total_revoked_devices = revoked_devices_security.max(revoked_devices_snapshot);
    if args.json {
        print_json(&json!({
            "ok": true,
            "username": target_username,
            "mfaDisabled": true,
            "pendingSetupCleared": remove_pending,
            "revokedSessions": revoked_sessions,
            "revokedTrustedDevices": total_revoked_devices,
            "sessionsSnapshotUpdated": sessions_updated,
        }));
    } else {
        println!(
            "MFA redefinido para '{target_username}': sessoes_revogadas={revoked_sessions} dispositivos_revogados={total_revoked_devices} snapshot_atualizado={}",
            if sessions_updated { "sim" } else { "nao" },
        );
    }
    ExitCode::SUCCESS
}
