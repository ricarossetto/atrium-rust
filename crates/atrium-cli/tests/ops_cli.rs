use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use atrium_security::{
    base32_encode, base64_decode, base64_encode, create_trusted_device, decrypt_bytes,
    encrypt_text, open_sessions_snapshot_bytes, seal_sessions_snapshot_bytes, AesGcmPayload,
    EncryptionKey, NewSession, SessionStore,
};
use atrium_server::{
    vault_file_path, JudicialVaultService, SystemClock, UpsertCredentialInput,
    SESSIONS_SNAPSHOT_FILE_NAME,
};
use atrium_storage::atomic::atomic_write_bytes;
use atrium_storage::{
    CollectorPortal, CollectorQueueStore, CommunicationSource, CommunicationsStore, DocumentsStore,
    EnqueueJobRequest, NewCommunication, PutDocumentInput, StateStore, VisibilityScope,
    WorkspaceLock, WorkspacePaths, DEFAULT_WORKSPACE_ID,
};
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_atrium");
const OLD_KEY_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const OLD_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const NEW_KEY_B64: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
const NEW_KEY_HEX: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const EXTRA_WS_ID: &str = "ws-11111111-1111-1111-1111-111111111111";
const OTHER_WS_ID: &str = "ws-22222222-2222-2222-2222-222222222222";

const SYNTH_SECRET_0: &[u8] = b"0123456789abcdefghij";
const SYNTH_SECRET_1: &[u8] = b"ABCDEFGHIJ0123456789";

fn clean_command() -> Command {
    let mut command = Command::new(BIN);
    for key in [
        "ATRIUM_HOST",
        "ATRIUM_PORT",
        "PORT",
        "ATRIUM_DATA_DIR",
        "JURISFLOW_DATA_DIR",
        "KELLER_DATA_DIR",
        "ATRIUM_STATIC_DIR",
        "ATRIUM_UI_DIR",
        "ATRIUM_SECURE_COOKIE",
        "ATRIUM_MAX_STATE_BYTES",
        "ATRIUM_COMMIT_SHA",
        "COMMIT_SHA",
        "GIT_SHA",
        "ATRIUM_ENV",
        "ATRIUM_ENCRYPTION_KEY",
        "AUTH_ENCRYPTION_KEY",
        "ATRIUM_SESSION_SECRET",
        "AUTH_SESSION_SECRET",
        "ATRIUM_BOOT_TOKEN",
        "SETUP_BOOTSTRAP_TOKEN",
        "ATRIUM_SETUP_BOOTSTRAP_TOKEN",
    ] {
        command.env_remove(key);
    }
    command
}

fn combined(output: &std::process::Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn make_key(b64: &str) -> EncryptionKey {
    let bytes = base64_decode(b64).expect("decodifica chave base64 sintética");
    EncryptionKey::from_slice(&bytes).expect("cria chave sintética de 32 bytes")
}

fn now_ms_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relogio valido")
        .as_millis() as u64
}

fn now_ms_i64() -> i64 {
    now_ms_u64() as i64
}

fn write_secret_file(path: &Path, content: &str, mode: u32) {
    fs::write(path, content).expect("grava arquivo sintetico");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("ajusta permissao");
    }
    #[cfg(not(unix))]
    let _ = mode;
}

fn push_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_len_field(buf: &mut Vec<u8>, field_number: u64, data: &[u8]) {
    push_varint(buf, (field_number << 3) | 2);
    push_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn push_varint_field(buf: &mut Vec<u8>, field_number: u64, value: u64) {
    push_varint(buf, field_number << 3);
    push_varint(buf, value);
}

fn build_otp_params(
    secret: &[u8],
    name: &str,
    issuer: &str,
    algorithm: u64,
    digits: u64,
    otp_type: u64,
) -> Vec<u8> {
    let mut buf = Vec::new();
    push_len_field(&mut buf, 1, secret);
    push_len_field(&mut buf, 2, name.as_bytes());
    push_len_field(&mut buf, 3, issuer.as_bytes());
    push_varint_field(&mut buf, 4, algorithm);
    push_varint_field(&mut buf, 5, digits);
    push_varint_field(&mut buf, 6, otp_type);
    buf
}

fn encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn build_migration_uri(entries: &[Vec<u8>]) -> String {
    let mut payload = Vec::new();
    for entry in entries {
        push_len_field(&mut payload, 1, entry);
    }
    push_varint_field(&mut payload, 2, 1);
    push_varint_field(&mut payload, 3, 1);
    push_varint_field(&mut payload, 4, 0);
    format!(
        "otpauth-migration://offline?data={}",
        encode_query_component(&base64_encode(&payload))
    )
}

fn seed_full_data_dir(data_dir: &Path, ws_id: &str, key_b64: &str) -> Value {
    let key = make_key(key_b64);
    let now_u64 = now_ms_u64();
    let now_i64 = now_u64 as i64;

    // 1. app-state.json na raiz (ws-default)
    let root_paths = WorkspacePaths::default_workspace(data_dir).expect("paths default");
    let root_store = StateStore::new(root_paths, make_key(key_b64), "0.1.0").expect("root store");
    root_store
        .save(
            &json!({"schemaVersion": 12, "marker": "estado-raiz-sintetico"}),
            None,
        )
        .expect("salva estado raiz");

    // 2. app-state.json do workspace selecionado (se diferente de ws-default)
    if ws_id != DEFAULT_WORKSPACE_ID {
        let ws_paths = WorkspacePaths::for_workspace(data_dir, ws_id).expect("ws paths");
        let ws_store = StateStore::new(ws_paths, make_key(key_b64), "0.1.0").expect("ws store");
        ws_store
            .save(
                &json!({"schemaVersion": 12, "marker": "estado-extra-sintetico"}),
                None,
            )
            .expect("salva estado extra");
    }

    // 3. security.json com os 4 campos encryptedTotp (legado, pending, users[0], pendingMfaEnroll)
    let totp_legacy = encrypt_text(&key, "LEGACYSECRETBASE32").expect("cifra totp legado");
    let totp_pending = encrypt_text(&key, "PENDINGSECRETBASE32").expect("cifra totp pending");
    let totp_alice = encrypt_text(&key, "ALICESECRETBASE32").expect("cifra totp alice");
    let totp_enroll = encrypt_text(&key, "ENROLLSECRETBASE32").expect("cifra totp enroll");

    let (_, alice_device) =
        create_trusted_device("alice", DEFAULT_WORKSPACE_ID, "ATRIUM-Test/1.0", now_u64)
            .expect("device alice");
    let (_, bob_device) =
        create_trusted_device("bob", DEFAULT_WORKSPACE_ID, "ATRIUM-Test/1.0", now_u64)
            .expect("device bob");

    let security_value = json!({
        "configured": true,
        "defaultWorkspaceId": DEFAULT_WORKSPACE_ID,
        "username": "alice",
        "mfaEnabled": true,
        "encryptedTotp": totp_legacy,
        "recoverySalt": "c2FsdC1sZWdhZG8tc2ludGV0aWNv",
        "recoveryHashes": ["hash-legado-1"],
        "totpLastUsedStep": 42,
        "pending": {
            "username": "pendente",
            "encryptedTotp": totp_pending,
            "nonce": "nonce-sintetico",
            "expiresAt": now_u64 + 60_000,
        },
        "users": [
            {
                "id": "usr-alice",
                "username": "alice",
                "email": "alice@escritorio.invalid",
                "role": "master_admin",
                "officeRoleId": "office_principal",
                "status": "active",
                "mfaEnabled": true,
                "isPrincipal": true,
                "salt": "c2FsdC1hbGljZS1zaW50ZXRpY28=",
                "passwordHash": "hash-senha-alice-nao-vazar",
                "encryptedTotp": totp_alice,
                "recoverySalt": "c2FsdC1yZWNvdmVyeS1hbGljZQ==",
                "recoveryHashes": ["recovery-hash-alice-nao-vazar"],
                "totpLastUsedStep": 99,
                "pendingMfaEnroll": {
                    "purpose": "rotate",
                    "userId": "usr-alice",
                    "workspaceId": DEFAULT_WORKSPACE_ID,
                    "encryptedTotp": totp_enroll,
                    "nonceHash": "nonce-hash-sintetico",
                    "issuedAt": now_u64,
                    "expiresAt": now_u64 + 60_000,
                    "verificationAttempts": 0
                },
                "stepUpMfaGrant": {
                    "grantHash": "grant-hash-alice",
                    "expiresAt": now_u64 + 60_000
                }
            },
            {
                "id": "usr-bob",
                "username": "bob",
                "email": "bob@escritorio.invalid",
                "role": "collaborator",
                "officeRoleId": "associate",
                "status": "suspended",
                "mfaEnabled": false,
                "isPrincipal": false,
                "salt": "c2FsdC1ib2Itc2ludGV0aWNv",
                "passwordHash": "hash-senha-bob-nao-vazar",
                "recoveryHashes": []
            }
        ],
        "trustedDevices": [
            {
                "id": alice_device.id,
                "tokenHash": alice_device.token_hash,
                "userAgentHash": alice_device.user_agent_hash,
                "username": "alice",
                "workspaceId": DEFAULT_WORKSPACE_ID,
                "createdAt": "2026-01-01T00:00:00.000Z",
                "expiresAt": alice_device.expires_at_ms
            },
            {
                "id": bob_device.id,
                "tokenHash": bob_device.token_hash,
                "userAgentHash": bob_device.user_agent_hash,
                "username": "bob",
                "workspaceId": DEFAULT_WORKSPACE_ID,
                "createdAt": "2026-01-01T00:00:00.000Z",
                "expiresAt": bob_device.expires_at_ms
            }
        ],
        "loginAttempts": {
            "account:bob": { "count": 10, "resetAt": now_u64 + 900_000, "blockedUntil": now_u64 + 900_000, "strikes": 1 },
            "attempt:127.0.0.1:bob": { "count": 5, "resetAt": now_u64 + 900_000, "blockedUntil": now_u64 + 900_000, "strikes": 1 },
            "mfa:bob:127.0.0.1": { "count": 5, "resetAt": now_u64 + 900_000, "blockedUntil": now_u64 + 900_000, "strikes": 1 },
            "reauth:127.0.0.1:bob": { "count": 5, "resetAt": now_u64 + 900_000, "blockedUntil": now_u64 + 900_000, "strikes": 1 },
            "passwordChange:bob:127.0.0.1": { "count": 5, "resetAt": now_u64 + 900_000, "blockedUntil": now_u64 + 900_000, "strikes": 1 },
            "account:alice": { "count": 2, "resetAt": now_u64 + 900_000, "blockedUntil": 0, "strikes": 0 },
            "address:127.0.0.1": { "count": 4, "resetAt": now_u64 + 900_000, "blockedUntil": 0, "strikes": 0 }
        }
    });
    atomic_write_bytes(
        &data_dir.join("security.json"),
        &serde_json::to_vec_pretty(&security_value).expect("serializa security.json"),
    )
    .expect("grava security.json");

    // 4. sessions.enc.json com sessões e dispositivos de alice e bob
    let mut store = SessionStore::new();
    store
        .create(
            NewSession {
                user_id: "usr-alice".to_string(),
                username: "alice".to_string(),
                role: "master_admin".to_string(),
                office_role_id: "office_principal".to_string(),
                workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
                is_principal: true,
                mfa_verified: true,
                ..Default::default()
            },
            now_u64,
        )
        .expect("sessao alice");
    store
        .create(
            NewSession {
                user_id: "usr-bob".to_string(),
                username: "bob".to_string(),
                role: "collaborator".to_string(),
                office_role_id: "associate".to_string(),
                workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
                mfa_verified: true,
                ..Default::default()
            },
            now_u64,
        )
        .expect("sessao bob");
    let sessions_bytes = seal_sessions_snapshot_bytes(
        &key,
        DEFAULT_WORKSPACE_ID,
        &store,
        &[alice_device, bob_device],
        now_u64,
    )
    .expect("sela sessions.enc.json");
    atomic_write_bytes(&data_dir.join(SESSIONS_SNAPSHOT_FILE_NAME), &sessions_bytes)
        .expect("grava sessions.enc.json");

    // 5. cofre judicial em workspaces/<ws>/judicial-credentials.json
    let vault = JudicialVaultService::new(data_dir, make_key(key_b64), Arc::new(SystemClock));
    let upsert_input = UpsertCredentialInput {
        id: Some("cred-rotate-1".to_string()),
        label: "TJRS Rotacao".to_string(),
        portal: "tjrs".to_string(),
        oab: String::new(),
        oab_uf: String::new(),
        holder_name: None,
        pfx_base64: None,
        pfx_file_name: None,
        certificate_password: None,
        totp_secret: Some(base32_encode(SYNTH_SECRET_0)),
        totp_uri: None,
        qr_payload: None,
        totp_code: None,
        metadata: None,
    };
    vault
        .upsert(ws_id, upsert_input, "test-setup")
        .expect("salva credencial judicial");

    // 6. CollectorQueueStore
    let queue_store = CollectorQueueStore::for_workspace(data_dir, ws_id, make_key(key_b64))
        .expect("abre queue store");
    let mut enqueue_req = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
    enqueue_req.term_id = Some("oab-rs-99999".to_string());
    queue_store
        .enqueue_job(&enqueue_req, now_i64)
        .expect("enfileira job");

    // 7. CommunicationsStore
    let comm_store = CommunicationsStore::for_workspace(data_dir, ws_id, make_key(key_b64))
        .expect("abre comm store");
    comm_store
        .upsert_batch(
            &[NewCommunication {
                source: CommunicationSource::Djen,
                external_id: Some("ext-1".to_string()),
                process_number: Some("5001234-56.2026.8.21.0001".to_string()),
                organ: Some("1a Vara Civel".to_string()),
                published_at: Some("2026-01-01T12:00:00.000Z".to_string()),
                summary: "Intimacao sintetica".to_string(),
                body: Some("Corpo sintetico".to_string()),
                deadline_ref: None,
            }],
            now_i64,
        )
        .expect("grava comunicacao");

    // 8. DocumentsStore (documents-index.enc.json + *.doc.enc.json)
    let docs_store =
        DocumentsStore::for_workspace(data_dir, ws_id, make_key(key_b64)).expect("abre docs store");
    docs_store
        .put(
            PutDocumentInput {
                id: "doc-sintetico-1",
                process_id: Some("proc-1"),
                title: "Peticao Sintetica",
                mime_type: "application/pdf",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: Some("usr-alice"),
                bytes: b"%PDF-1.4 conteudo sintetico de teste",
            },
            now_i64,
        )
        .expect("grava documento");

    security_value
}

#[test]
fn ajuda_em_portugues_dos_novos_subcomandos() {
    for args in [
        vec!["--help"],
        vec!["key", "--help"],
        vec!["key", "rotate", "--help"],
        vec!["user", "--help"],
        vec!["user", "list", "--help"],
        vec!["user", "unlock", "--help"],
        vec!["user", "reset-mfa", "--help"],
        vec!["judicial", "--help"],
        vec!["judicial", "credentials", "inspect-qr", "--help"],
        vec!["judicial", "credentials", "add", "--help"],
        vec!["judicial", "queue", "--help"],
        vec!["judicial", "queue", "list", "--help"],
        vec!["judicial", "queue", "enqueue", "--help"],
    ] {
        let output = clean_command().args(&args).output().expect("executa help");
        assert!(output.status.success(), "help falhou para {args:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Uso:"), "sem 'Uso:' em {args:?}: {stdout}");
        assert!(!stdout.contains("Usage:"), "vazou ingles em {args:?}");
        assert!(!stdout.contains("Commands:"), "vazou ingles em {args:?}");
        assert!(!stdout.contains("Options:"), "vazou ingles em {args:?}");
        assert!(
            !stdout.contains("Print this message"),
            "vazou ingles em {args:?}"
        );
        if args == vec!["--help"] {
            assert!(stdout.contains("key"));
            assert!(stdout.contains("user"));
            assert!(stdout.contains("judicial"));
        }
        if args == vec!["judicial", "credentials", "add", "--help"] {
            assert!(stdout.contains("--qr-account-index"));
        }
    }
}

#[test]
fn inspect_qr_e_add_por_indice_sem_vazar_segredos() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret0_b32 = base32_encode(SYNTH_SECRET_0);
    let secret1_b32 = base32_encode(SYNTH_SECRET_1);

    let entry0 = build_otp_params(
        SYNTH_SECRET_0,
        "TJRS:advogado.sintetico@escritorio.invalid",
        "TJRS",
        1, // SHA1
        1, // 6 digitos
        2, // TOTP
    );
    let entry1 = build_otp_params(
        SYNTH_SECRET_1,
        "EPROC:suporte.sintetico@escritorio.invalid",
        "EPROC",
        1, // SHA1
        1, // 6 digitos
        2, // TOTP
    );
    let migration_uri = build_migration_uri(&[entry0.clone(), entry1]);

    // 1. inspect-qr via arquivo 0644 (emite aviso de permissão frouxa, zero segredo)
    let qr_file = dir.path().join("migration.txt");
    write_secret_file(&qr_file, &migration_uri, 0o644);
    let inspect_file = clean_command()
        .args([
            "judicial",
            "credentials",
            "inspect-qr",
            "--qr-payload-file",
            qr_file.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("executa inspect-qr");
    assert!(
        inspect_file.status.success(),
        "inspect-qr falhou: {}",
        combined(&inspect_file)
    );
    let stderr_file = String::from_utf8_lossy(&inspect_file.stderr);
    assert!(stderr_file.contains("chmod 600"));
    let out_all = combined(&inspect_file);
    assert!(!out_all.contains(&secret0_b32));
    assert!(!out_all.contains(&secret1_b32));
    assert!(!out_all.contains("advogado.sintetico@escritorio.invalid"));
    assert!(!out_all.contains("suporte.sintetico@escritorio.invalid"));
    assert!(!out_all.contains("data="));
    let parsed: Value = serde_json::from_slice(&inspect_file.stdout).expect("json valido");
    assert_eq!(parsed["count"], 2);
    assert_eq!(parsed["accounts"][0]["index"], 0);
    assert_eq!(parsed["accounts"][0]["issuer"], "TJRS");
    assert_eq!(parsed["accounts"][0]["algorithm"], "SHA1");
    assert_eq!(parsed["accounts"][0]["digits"], 6);
    assert_eq!(parsed["accounts"][0]["otpType"], "TOTP");
    assert_eq!(parsed["accounts"][0]["totpCompatible"], true);
    assert!(parsed["accounts"][0]["accountMasked"].is_string());
    assert!(parsed["accounts"][0].get("secret").is_none());
    assert_eq!(parsed["accounts"][1]["index"], 1);
    assert_eq!(parsed["accounts"][1]["issuer"], "EPROC");
    assert_eq!(parsed["accounts"][1]["totpCompatible"], true);

    // 2. inspect-qr via env e stdin (texto)
    let inspect_env = clean_command()
        .env("QR_MIG_TEST", &migration_uri)
        .args([
            "judicial",
            "credentials",
            "inspect-qr",
            "--qr-payload-env",
            "QR_MIG_TEST",
        ])
        .output()
        .expect("executa inspect-qr env");
    assert!(inspect_env.status.success());
    let env_all = combined(&inspect_env);
    assert!(env_all.contains("[0]"));
    assert!(env_all.contains("[1]"));
    assert!(!env_all.contains(&secret0_b32));
    assert!(!env_all.contains(&secret1_b32));

    let mut child = clean_command()
        .args([
            "judicial",
            "credentials",
            "inspect-qr",
            "--qr-payload-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn inspect-qr stdin");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(migration_uri.as_bytes())
        .expect("escreve stdin");
    let inspect_stdin = child.wait_with_output().expect("espera stdin");
    assert!(inspect_stdin.status.success());
    assert!(!combined(&inspect_stdin).contains(&secret1_b32));

    // 3. add --qr-account-index 1 salva exatamente o segredo da conta 1
    let data_dir = dir.path().join("dados");
    let add_ok = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("QR_ADD_TEST", &migration_uri)
        .args([
            "judicial",
            "credentials",
            "add",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--id",
            "cred-mig-1",
            "--portal",
            "eproc",
            "--label",
            "EPROC Conta 1",
            "--qr-payload-env",
            "QR_ADD_TEST",
            "--qr-account-index",
            "1",
            "--json",
        ])
        .output()
        .expect("executa add --qr-account-index 1");
    assert!(add_ok.status.success(), "add falhou: {}", combined(&add_ok));
    let add_all = combined(&add_ok);
    assert!(!add_all.contains(&secret0_b32));
    assert!(!add_all.contains(&secret1_b32));
    let vault = JudicialVaultService::new(&data_dir, make_key(OLD_KEY_B64), Arc::new(SystemClock));
    let stored = vault
        .get_credential(DEFAULT_WORKSPACE_ID, "cred-mig-1")
        .expect("consulta cofre")
        .expect("credencial salva");
    assert_eq!(
        stored.totp.expect("totp presente").secret_base32(),
        secret1_b32
    );

    // 4. Índice fora do intervalo e conta incompatível (SHA256 / 8 dígitos)
    let out_of_range = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("QR_ADD_TEST", &migration_uri)
        .args([
            "judicial",
            "credentials",
            "add",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--portal",
            "eproc",
            "--label",
            "EPROC Invalida",
            "--qr-payload-env",
            "QR_ADD_TEST",
            "--qr-account-index",
            "9",
        ])
        .output()
        .expect("executa indice invalido");
    assert!(!out_of_range.status.success());
    assert!(!combined(&out_of_range).contains(&secret0_b32));
    assert!(!combined(&out_of_range).contains(&secret1_b32));

    let incompatible_entry = build_otp_params(
        SYNTH_SECRET_1,
        "DOMICILIO:operador@escritorio.invalid",
        "DOMICILIO",
        2, // SHA256
        2, // 8 digitos
        2, // TOTP
    );
    let incompatible_uri = build_migration_uri(&[entry0, incompatible_entry]);
    let inspect_incompat = clean_command()
        .env("QR_INCOMPAT", &incompatible_uri)
        .args([
            "judicial",
            "credentials",
            "inspect-qr",
            "--qr-payload-env",
            "QR_INCOMPAT",
            "--json",
        ])
        .output()
        .expect("inspect incompat");
    assert!(inspect_incompat.status.success());
    let incompat_json: Value = serde_json::from_slice(&inspect_incompat.stdout).expect("json");
    assert_eq!(incompat_json["accounts"][1]["algorithm"], "SHA256");
    assert_eq!(incompat_json["accounts"][1]["digits"], 8);
    assert_eq!(incompat_json["accounts"][1]["totpCompatible"], false);

    let add_incompat = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("QR_INCOMPAT", &incompatible_uri)
        .args([
            "judicial",
            "credentials",
            "add",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--portal",
            "domicilio",
            "--label",
            "Domicilio Incompativel",
            "--qr-payload-env",
            "QR_INCOMPAT",
            "--qr-account-index",
            "1",
        ])
        .output()
        .expect("add incompat");
    assert!(!add_incompat.status.success());
    assert!(!combined(&add_incompat).contains(&secret1_b32));

    // 5. --qr-account-index sem --qr-payload-* e com URI otpauth:// simples
    let missing_qr = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "judicial",
            "credentials",
            "add",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--portal",
            "tjrs",
            "--label",
            "Sem QR",
            "--qr-account-index",
            "0",
        ])
        .output()
        .expect("add sem qr");
    assert!(!missing_qr.status.success());

    let single_uri = format!("otpauth://totp/TJRS:cli?secret={secret0_b32}&issuer=TJRS");
    let non_mig = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("SINGLE_URI", &single_uri)
        .args([
            "judicial",
            "credentials",
            "add",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--portal",
            "tjrs",
            "--label",
            "Nao migracao",
            "--totp-uri-env",
            "SINGLE_URI",
            "--qr-payload-env",
            "SINGLE_URI",
            "--qr-account-index",
            "0",
        ])
        .output()
        .expect("add nao migracao");
    assert!(!non_mig.status.success());
    assert!(!combined(&non_mig).contains(&secret0_b32));
}

#[test]
fn key_rotate_dry_run_real_rollback_validacoes_e_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("dados");
    let _security = seed_full_data_dir(&data_dir, DEFAULT_WORKSPACE_ID, OLD_KEY_B64);

    let key_file = dir.path().join("nova-chave.txt");
    write_secret_file(&key_file, NEW_KEY_HEX, 0o644);

    // 1. Rejeita chave igual à atual (mesmo em codificação diferente: hex vs base64)
    let same_key = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("SAME_KEY_HEX", OLD_KEY_HEX)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--new-key-env",
            "SAME_KEY_HEX",
        ])
        .output()
        .expect("executa chave igual");
    assert!(!same_key.status.success());
    assert!(!combined(&same_key).contains(OLD_KEY_HEX));

    // 2. Rejeita chave inválida sem ecoar o valor
    let bad_sentinel = "chave-invalida-secreta-xyz-123";
    let bad_key = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("BAD_KEY", bad_sentinel)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--new-key-env",
            "BAD_KEY",
        ])
        .output()
        .expect("executa chave invalida");
    assert!(!bad_key.status.success());
    assert!(!combined(&bad_key).contains(bad_sentinel));

    // 3. Respeita WorkspaceLock
    let lock = WorkspaceLock::acquire(&data_dir).expect("segura lock");
    let locked_out = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--new-key-file",
            key_file.to_str().expect("utf8"),
        ])
        .output()
        .expect("executa sob lock");
    assert!(!locked_out.status.success());
    assert!(combined(&locked_out).contains("[ATRIUM_INSTANCE_LOCKED]"));
    drop(lock);

    // 4. --dry-run verifica todos os artefatos sem alterar nenhum byte em disco
    let ws_paths = WorkspacePaths::default_workspace(&data_dir).expect("paths");
    let docs_store_before =
        DocumentsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(OLD_KEY_B64))
            .expect("docs");
    let doc_blob_path = fs::read_dir(docs_store_before.documents_dir())
        .expect("lista documents")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".doc.enc.json"))
        })
        .expect("blob cifrado de documento presente");
    let watched_paths = vec![
        ws_paths.app_state_file(),
        data_dir.join("security.json"),
        data_dir.join(SESSIONS_SNAPSHOT_FILE_NAME),
        vault_file_path(&data_dir, DEFAULT_WORKSPACE_ID).expect("vault path"),
        ws_paths.collector_queue_file(),
        ws_paths.communications_file(),
        ws_paths.documents_index_file(),
        doc_blob_path.clone(),
    ];
    let snapshot_before: Vec<Vec<u8>> = watched_paths
        .iter()
        .map(|p| fs::read(p).expect("le antes"))
        .collect();

    let dry_run = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("executa dry-run");
    assert!(
        dry_run.status.success(),
        "dry-run falhou: {}",
        combined(&dry_run)
    );
    let dry_json: Value = serde_json::from_slice(&dry_run.stdout).expect("json dry-run");
    assert_eq!(dry_json["dryRun"], true);
    let kinds: Vec<&str> = dry_json["artifacts"]
        .as_array()
        .expect("artifacts array")
        .iter()
        .filter_map(|v| v["kind"].as_str())
        .collect();
    for expected_kind in [
        "app_state",
        "security_totp",
        "sessions_snapshot",
        "judicial_vault",
        "collector_queue",
        "communications",
        "documents_index",
        "document_blob",
    ] {
        assert!(
            kinds.contains(&expected_kind),
            "faltou artefato {expected_kind} em {kinds:?}"
        );
    }
    let sec_entry = dry_json["artifacts"]
        .as_array()
        .expect("array")
        .iter()
        .find(|v| v["kind"] == "security_totp")
        .expect("security_totp");
    assert_eq!(sec_entry["fields"], 4);
    for (path, before) in watched_paths.iter().zip(snapshot_before.iter()) {
        assert_eq!(
            &fs::read(path).expect("le depois dry-run"),
            before,
            "dry-run alterou {}",
            path.display()
        );
    }

    // 5. Rotação real via --new-key-file (0644 avisa chmod 600, zero eco de chave)
    let rotate = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--new-key-file",
            key_file.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("executa rotate real");
    assert!(
        rotate.status.success(),
        "rotate falhou: {}",
        combined(&rotate)
    );
    let rotate_all = combined(&rotate);
    assert!(String::from_utf8_lossy(&rotate.stderr).contains("chmod 600"));
    for forbidden in [OLD_KEY_B64, OLD_KEY_HEX, NEW_KEY_B64, NEW_KEY_HEX] {
        assert!(
            !rotate_all.contains(forbidden),
            "chave vazou na saída da rotação"
        );
    }
    let rotate_json: Value = serde_json::from_slice(&rotate.stdout).expect("json rotate");
    assert_eq!(rotate_json["ok"], true);
    assert_eq!(rotate_json["dryRun"], false);
    let backups = rotate_json["backups"].as_array().expect("backups array");
    assert!(!backups.is_empty(), "backup prévio deveria ter sido criado");
    assert!(rotate_json["reminder"]
        .as_str()
        .expect("reminder")
        .contains("ATRIUM_ENCRYPTION_KEY"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in &watched_paths {
            let mode = fs::metadata(path).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "permissao incorreta em {}", path.display());
        }
    }

    // 6. Chave antiga FALHA em TODOS os artefatos
    let old_state = StateStore::new(
        WorkspacePaths::default_workspace(&data_dir).expect("paths"),
        make_key(OLD_KEY_B64),
        "0.1.0",
    )
    .expect("old state store");
    assert!(old_state.load().is_err());

    let sec_after: Value =
        serde_json::from_slice(&fs::read(data_dir.join("security.json")).expect("le security"))
            .expect("json security");
    let old_key = make_key(OLD_KEY_B64);
    let new_key = make_key(NEW_KEY_B64);
    for (slot, expected_plain) in [
        (&sec_after["encryptedTotp"], "LEGACYSECRETBASE32"),
        (
            &sec_after["pending"]["encryptedTotp"],
            "PENDINGSECRETBASE32",
        ),
        (&sec_after["users"][0]["encryptedTotp"], "ALICESECRETBASE32"),
        (
            &sec_after["users"][0]["pendingMfaEnroll"]["encryptedTotp"],
            "ENROLLSECRETBASE32",
        ),
    ] {
        let payload: AesGcmPayload = serde_json::from_value(slot.clone()).expect("payload totp");
        assert!(decrypt_bytes(&old_key, &payload).is_err());
        let plain = decrypt_bytes(&new_key, &payload).expect("abre com nova chave");
        assert_eq!(String::from_utf8(plain).expect("utf8"), expected_plain);
    }

    let sessions_raw = fs::read(data_dir.join(SESSIONS_SNAPSHOT_FILE_NAME)).expect("le sessions");
    assert!(open_sessions_snapshot_bytes(
        &sessions_raw,
        &old_key,
        DEFAULT_WORKSPACE_ID,
        now_ms_u64()
    )
    .is_err());
    let opened_sessions =
        open_sessions_snapshot_bytes(&sessions_raw, &new_key, DEFAULT_WORKSPACE_ID, now_ms_u64())
            .expect("abre sessions com nova chave");
    assert_eq!(opened_sessions.sessions.len(), 2);
    assert_eq!(opened_sessions.trusted_devices.len(), 2);

    let old_vault =
        JudicialVaultService::new(&data_dir, make_key(OLD_KEY_B64), Arc::new(SystemClock));
    assert!(old_vault.list(DEFAULT_WORKSPACE_ID).is_err());
    let new_vault =
        JudicialVaultService::new(&data_dir, make_key(NEW_KEY_B64), Arc::new(SystemClock));
    let cred = new_vault
        .get_credential(DEFAULT_WORKSPACE_ID, "cred-rotate-1")
        .expect("le cofre")
        .expect("credencial");
    assert_eq!(
        cred.totp.expect("totp").secret_base32(),
        base32_encode(SYNTH_SECRET_0)
    );

    let old_queue =
        CollectorQueueStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(OLD_KEY_B64))
            .expect("old queue");
    assert!(old_queue.list_jobs(None, None).is_err());
    let new_queue =
        CollectorQueueStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(NEW_KEY_B64))
            .expect("new queue");
    assert_eq!(new_queue.list_jobs(None, None).expect("jobs").len(), 1);

    let old_comm =
        CommunicationsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(OLD_KEY_B64))
            .expect("old comm");
    assert!(old_comm.count().is_err());
    let new_comm =
        CommunicationsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(NEW_KEY_B64))
            .expect("new comm");
    assert_eq!(new_comm.count().expect("count"), 1);

    let old_docs =
        DocumentsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(OLD_KEY_B64))
            .expect("old docs");
    assert!(old_docs.list(None).is_err());
    assert!(old_docs.get("doc-sintetico-1").is_err());
    let new_docs =
        DocumentsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(NEW_KEY_B64))
            .expect("new docs");
    assert_eq!(new_docs.list(None).expect("list docs").len(), 1);
    let loaded_doc = new_docs
        .get("doc-sintetico-1")
        .expect("get doc")
        .expect("doc presente");
    assert_eq!(loaded_doc.bytes, b"%PDF-1.4 conteudo sintetico de teste");

    // 7. Chave nova abre app-state.json com marcador preservado
    let new_state = StateStore::new(
        WorkspacePaths::default_workspace(&data_dir).expect("paths"),
        make_key(NEW_KEY_B64),
        "0.1.0",
    )
    .expect("new state store");
    let loaded_state = new_state.load().expect("load ok").expect("estado presente");
    assert_eq!(loaded_state.state["marker"], "estado-raiz-sintetico");
}

#[test]
fn key_rotate_multi_workspace_rotaciona_todos_atomicamente_e_falha_fechada() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("dados");
    let _ = seed_full_data_dir(&data_dir, EXTRA_WS_ID, OLD_KEY_B64);

    // Popula também os stores dedicados de ws-default na raiz e cofre em workspaces/ws-default/.
    let root_queue =
        CollectorQueueStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(OLD_KEY_B64))
            .expect("root queue");
    root_queue
        .enqueue_job(
            &EnqueueJobRequest::for_portal(CollectorPortal::Datajud),
            now_ms_i64(),
        )
        .expect("enfileira root queue");
    let root_comm =
        CommunicationsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(OLD_KEY_B64))
            .expect("root comm");
    root_comm
        .upsert_batch(
            &[NewCommunication {
                source: CommunicationSource::Djen,
                external_id: Some("root-ext-1".to_string()),
                process_number: Some("5009999-11.2026.8.21.0001".to_string()),
                organ: Some("2a Vara".to_string()),
                published_at: Some("2026-01-02T10:00:00.000Z".to_string()),
                summary: "Intimacao raiz".to_string(),
                body: Some("Corpo raiz".to_string()),
                deadline_ref: None,
            }],
            now_ms_i64(),
        )
        .expect("grava comm raiz");
    let root_docs =
        DocumentsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(OLD_KEY_B64))
            .expect("root docs");
    root_docs
        .put(
            PutDocumentInput {
                id: "doc-raiz-1",
                process_id: Some("proc-raiz"),
                title: "Doc Raiz",
                mime_type: "application/pdf",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: Some("usr-alice"),
                bytes: b"%PDF-1.4 raiz",
            },
            now_ms_i64(),
        )
        .expect("grava doc raiz");
    let root_vault =
        JudicialVaultService::new(&data_dir, make_key(OLD_KEY_B64), Arc::new(SystemClock));
    root_vault
        .upsert(
            DEFAULT_WORKSPACE_ID,
            UpsertCredentialInput {
                id: Some("cred-root-1".to_string()),
                label: "TJRS Raiz".to_string(),
                portal: "tjrs".to_string(),
                oab: String::new(),
                oab_uf: String::new(),
                holder_name: None,
                pfx_base64: None,
                pfx_file_name: None,
                certificate_password: None,
                totp_secret: Some(base32_encode(SYNTH_SECRET_1)),
                totp_uri: None,
                qr_payload: None,
                totp_code: None,
                metadata: None,
            },
            "test-setup",
        )
        .expect("salva cofre raiz");

    // Outro workspace adicional (com fila e estado) + registro em workspaces-registry.json.
    let other_paths = WorkspacePaths::for_workspace(&data_dir, OTHER_WS_ID).expect("other paths");
    let other_state =
        StateStore::new(other_paths, make_key(OLD_KEY_B64), "0.1.0").expect("other state");
    other_state
        .save(
            &json!({"schemaVersion": 12, "marker": "estado-other-sintetico"}),
            None,
        )
        .expect("salva estado other");
    let other_queue =
        CollectorQueueStore::for_workspace(&data_dir, OTHER_WS_ID, make_key(OLD_KEY_B64))
            .expect("other queue");
    other_queue
        .enqueue_job(
            &EnqueueJobRequest::for_portal(CollectorPortal::Pje),
            now_ms_i64(),
        )
        .expect("enfileira em outro ws");
    let registry = atrium_storage::WorkspaceRegistry::new(&data_dir);
    let _ = registry.ensure_initialized(now_ms_i64()).expect("init reg");
    let _ = registry
        .register(EXTRA_WS_ID, "Filial Extra", now_ms_i64())
        .expect("reg extra");
    let _ = registry
        .register(OTHER_WS_ID, "Filial Outra", now_ms_i64())
        .expect("reg other");

    // 1. Falha fechada se um arquivo estiver corrompido (zero alterações nos demais)
    let bad_file = data_dir
        .join("workspaces")
        .join(EXTRA_WS_ID)
        .join("communications.enc.json");
    let orig_comm = fs::read(&bad_file).expect("le comm");
    let orig_root_state = fs::read(data_dir.join("app-state.json")).expect("le root state");
    fs::write(&bad_file, b"{corrompido").expect("corrompe comm");

    let fail_rotate = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("NEXT_KEY_ENV", NEW_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--workspace",
            EXTRA_WS_ID,
            "--new-key-env",
            "NEXT_KEY_ENV",
        ])
        .output()
        .expect("rotate com falha");
    assert!(!fail_rotate.status.success());
    assert_eq!(
        fs::read(data_dir.join("app-state.json")).expect("le"),
        orig_root_state
    );
    fs::write(&bad_file, orig_comm).expect("restaura comm");

    // 2. Rotação única via --new-key-stdin rotaciona TODOS os workspaces atomicamente
    let mut child = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--workspace",
            EXTRA_WS_ID,
            "--new-key-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rotate stdin");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(NEW_KEY_B64.as_bytes())
        .expect("escreve chave stdin");
    let ok_rotate = child.wait_with_output().expect("espera rotate");
    assert!(
        ok_rotate.status.success(),
        "rotate multi-ws falhou: {}",
        combined(&ok_rotate)
    );
    let parsed: Value = serde_json::from_slice(&ok_rotate.stdout).expect("json");
    assert_eq!(parsed["workspace"], EXTRA_WS_ID);
    assert_eq!(parsed["warnings"], json!([]));
    assert!(parsed["backupNote"]
        .as_str()
        .unwrap_or("")
        .contains("chave anterior"));
    let rotated_ws: Vec<&str> = parsed["workspaces"]
        .as_array()
        .expect("workspaces array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in [DEFAULT_WORKSPACE_ID, EXTRA_WS_ID, OTHER_WS_ID] {
        assert!(
            rotated_ws.contains(&expected),
            "workspace {expected} ausente em {rotated_ws:?}"
        );
    }

    // 3. OLD_KEY falha e NEW_KEY abre TODOS os workspaces (ws-default + EXTRA_WS + OTHER_WS)
    assert!(CollectorQueueStore::for_workspace(
        &data_dir,
        DEFAULT_WORKSPACE_ID,
        make_key(OLD_KEY_B64)
    )
    .expect("q")
    .list_jobs(None, None)
    .is_err());
    assert_eq!(
        CollectorQueueStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(NEW_KEY_B64))
            .expect("q")
            .list_jobs(None, None)
            .expect("jobs raiz")
            .len(),
        1
    );
    assert!(CommunicationsStore::for_workspace(
        &data_dir,
        DEFAULT_WORKSPACE_ID,
        make_key(OLD_KEY_B64)
    )
    .expect("c")
    .count()
    .is_err());
    assert_eq!(
        CommunicationsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(NEW_KEY_B64))
            .expect("c")
            .count()
            .expect("count raiz"),
        1
    );
    assert!(
        DocumentsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(OLD_KEY_B64))
            .expect("d")
            .get("doc-raiz-1")
            .is_err()
    );
    assert_eq!(
        DocumentsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, make_key(NEW_KEY_B64))
            .expect("d")
            .get("doc-raiz-1")
            .expect("doc raiz")
            .expect("presente")
            .bytes,
        b"%PDF-1.4 raiz"
    );
    assert!(
        JudicialVaultService::new(&data_dir, make_key(OLD_KEY_B64), Arc::new(SystemClock))
            .list(DEFAULT_WORKSPACE_ID)
            .is_err()
    );
    assert!(
        JudicialVaultService::new(&data_dir, make_key(NEW_KEY_B64), Arc::new(SystemClock))
            .get_credential(DEFAULT_WORKSPACE_ID, "cred-root-1")
            .expect("cofre raiz")
            .is_some()
    );

    let extra_store = StateStore::new(
        WorkspacePaths::for_workspace(&data_dir, EXTRA_WS_ID).expect("ws paths"),
        make_key(NEW_KEY_B64),
        "0.1.0",
    )
    .expect("extra store");
    assert_eq!(
        extra_store.load().expect("load").expect("present").state["marker"],
        "estado-extra-sintetico"
    );
    assert!(
        DocumentsStore::for_workspace(&data_dir, EXTRA_WS_ID, make_key(OLD_KEY_B64))
            .expect("d")
            .list(None)
            .is_err()
    );
    assert_eq!(
        DocumentsStore::for_workspace(&data_dir, EXTRA_WS_ID, make_key(NEW_KEY_B64))
            .expect("extra docs")
            .list(None)
            .expect("list")
            .len(),
        1
    );

    let other_store_old = StateStore::new(
        WorkspacePaths::for_workspace(&data_dir, OTHER_WS_ID).expect("other paths"),
        make_key(OLD_KEY_B64),
        "0.1.0",
    )
    .expect("other old");
    assert!(other_store_old.load().is_err());
    let other_store_new = StateStore::new(
        WorkspacePaths::for_workspace(&data_dir, OTHER_WS_ID).expect("other paths"),
        make_key(NEW_KEY_B64),
        "0.1.0",
    )
    .expect("other new");
    assert_eq!(
        other_store_new
            .load()
            .expect("load")
            .expect("present")
            .state["marker"],
        "estado-other-sintetico"
    );
    assert!(
        CollectorQueueStore::for_workspace(&data_dir, OTHER_WS_ID, make_key(OLD_KEY_B64))
            .expect("q")
            .list_jobs(None, None)
            .is_err()
    );
    assert_eq!(
        CollectorQueueStore::for_workspace(&data_dir, OTHER_WS_ID, make_key(NEW_KEY_B64))
            .expect("q")
            .list_jobs(None, None)
            .expect("jobs other")
            .len(),
        1
    );
}

#[test]
fn user_list_unlock_e_reset_mfa_com_revogacao_completa() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("dados");
    let _ = seed_full_data_dir(&data_dir, DEFAULT_WORKSPACE_ID, OLD_KEY_B64);

    // 1. user list não expõe hashes, salts, segredos, recovery codes ou email
    let list = clean_command()
        .args([
            "user",
            "list",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("user list");
    assert!(list.status.success(), "list falhou: {}", combined(&list));
    let list_text = combined(&list);
    for forbidden in [
        "passwordHash",
        "hash-senha-alice-nao-vazar",
        "hash-senha-bob-nao-vazar",
        "recovery-hash-alice-nao-vazar",
        "recoverySalt",
        "recoveryHashes",
        "encryptedTotp",
        "salt",
        "alice@escritorio.invalid",
        "bob@escritorio.invalid",
    ] {
        assert!(!list_text.contains(forbidden), "vazou {forbidden}");
    }
    let list_json: Value = serde_json::from_slice(&list.stdout).expect("json");
    let users = list_json["users"].as_array().expect("users");
    assert_eq!(users.len(), 2);
    assert_eq!(users[0]["username"], "alice");
    assert_eq!(users[0]["mfaEnabled"], true);
    assert_eq!(users[0]["isPrincipal"], true);
    assert_eq!(users[1]["username"], "bob");
    assert_eq!(users[1]["status"], "suspended");
    assert_eq!(users[1]["mfaEnabled"], false);

    // 2. user unlock respeita lock, limpa throttle de bob e reativa suspended -> active
    let lock = WorkspaceLock::acquire(&data_dir).expect("segura lock");
    let locked_unlock = clean_command()
        .args([
            "user",
            "unlock",
            "--username",
            "bob",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("unlock sob lock");
    assert!(!locked_unlock.status.success());
    assert!(combined(&locked_unlock).contains("[ATRIUM_INSTANCE_LOCKED]"));
    drop(lock);

    let unlock = clean_command()
        .args([
            "user",
            "unlock",
            "--username",
            "bob",
            "--reactivate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("user unlock");
    assert!(
        unlock.status.success(),
        "unlock falhou: {}",
        combined(&unlock)
    );
    let unlock_json: Value = serde_json::from_slice(&unlock.stdout).expect("json");
    assert_eq!(unlock_json["clearedAttempts"], 5);
    assert_eq!(unlock_json["reactivated"], true);
    assert_eq!(unlock_json["status"], "active");

    let sec_after_unlock: Value =
        serde_json::from_slice(&fs::read(data_dir.join("security.json")).expect("le security"))
            .expect("json");
    assert_eq!(sec_after_unlock["users"][1]["status"], "active");
    let attempts = sec_after_unlock["loginAttempts"]
        .as_object()
        .expect("loginAttempts");
    assert!(!attempts.contains_key("account:bob"));
    assert!(!attempts.contains_key("attempt:127.0.0.1:bob"));
    assert!(!attempts.contains_key("mfa:bob:127.0.0.1"));
    assert!(attempts.contains_key("account:alice"));
    assert!(attempts.contains_key("address:127.0.0.1"));

    // 3. user reset-mfa falha sem --confirm
    let no_confirm = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "user",
            "reset-mfa",
            "--username",
            "alice",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("reset-mfa sem confirm");
    assert!(!no_confirm.status.success());

    // 4. user reset-mfa falha fechado sem chave enquanto sessions.enc.json existir
    let no_key = clean_command()
        .args([
            "user",
            "reset-mfa",
            "--username",
            "alice",
            "--confirm",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("reset-mfa sem chave");
    assert!(!no_key.status.success());

    // 5. user reset-mfa --confirm desativa MFA, limpa legado/enroll/stepUp e revoga sessões/devices de alice
    let reset = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "user",
            "reset-mfa",
            "--username",
            "alice",
            "--confirm",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("user reset-mfa");
    assert!(
        reset.status.success(),
        "reset-mfa falhou: {}",
        combined(&reset)
    );
    let reset_text = combined(&reset);
    assert!(!reset_text.contains("hash-senha-alice-nao-vazar"));
    assert!(!reset_text.contains("recovery-hash-alice-nao-vazar"));
    let reset_json: Value = serde_json::from_slice(&reset.stdout).expect("json");
    assert_eq!(reset_json["mfaDisabled"], true);
    assert_eq!(reset_json["revokedSessions"], 1);
    assert_eq!(reset_json["revokedTrustedDevices"], 1);
    assert_eq!(reset_json["sessionsSnapshotUpdated"], true);

    let sec_after_reset: Value =
        serde_json::from_slice(&fs::read(data_dir.join("security.json")).expect("le security"))
            .expect("json");
    let alice = &sec_after_reset["users"][0];
    assert_eq!(alice["mfaEnabled"], false);
    assert!(alice["encryptedTotp"].is_null());
    assert!(alice["recoverySalt"].is_null());
    assert_eq!(alice["recoveryHashes"], json!([]));
    assert!(alice["totpLastUsedStep"].is_null());
    assert!(alice.get("pendingMfaEnroll").is_none());
    assert!(alice.get("stepUpMfaGrant").is_none());
    // Espelho legado do master também limpo
    assert_eq!(sec_after_reset["mfaEnabled"], false);
    assert!(sec_after_reset["encryptedTotp"].is_null());
    assert_eq!(sec_after_reset["recoveryHashes"], json!([]));
    let sec_devices = sec_after_reset["trustedDevices"]
        .as_array()
        .expect("trustedDevices");
    assert_eq!(sec_devices.len(), 1);
    assert_eq!(sec_devices[0]["username"], "bob");

    let sessions_raw = fs::read(data_dir.join(SESSIONS_SNAPSHOT_FILE_NAME)).expect("le sessions");
    let opened = open_sessions_snapshot_bytes(
        &sessions_raw,
        &make_key(OLD_KEY_B64),
        DEFAULT_WORKSPACE_ID,
        now_ms_u64(),
    )
    .expect("abre sessions");
    assert_eq!(opened.sessions.len(), 1);
    assert_eq!(opened.sessions.snapshot()[0].1.username, "bob");
    assert_eq!(opened.trusted_devices.len(), 1);
    assert_eq!(opened.trusted_devices[0].username, "bob");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(data_dir.join("security.json"))
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(data_dir.join(SESSIONS_SNAPSHOT_FILE_NAME))
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // 6. Sem sessions.enc.json, reset-mfa funciona sem chave
    fs::remove_file(data_dir.join(SESSIONS_SNAPSHOT_FILE_NAME)).expect("remove sessions");
    let reset_no_sessions = clean_command()
        .args([
            "user",
            "reset-mfa",
            "--username",
            "bob",
            "--confirm",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("reset sem sessions");
    assert!(reset_no_sessions.status.success());
    let no_sess_json: Value = serde_json::from_slice(&reset_no_sessions.stdout).expect("json");
    assert_eq!(no_sess_json["sessionsSnapshotUpdated"], false);
}

#[test]
fn judicial_queue_enqueue_dedup_list_e_permissao_0600() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("dados");

    // 1. Rejeita portal inválido
    let invalid = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "judicial",
            "queue",
            "enqueue",
            "--portal",
            "invalido",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("enqueue invalido");
    assert!(!invalid.status.success());

    // 2. Enfileira djen com term-id e valida dedup
    let enq1 = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "judicial",
            "queue",
            "enqueue",
            "--portal",
            "djen",
            "--term-id",
            "oab-rs-12345",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("enqueue 1");
    assert!(
        enq1.status.success(),
        "enqueue 1 falhou: {}",
        combined(&enq1)
    );
    let j1: Value = serde_json::from_slice(&enq1.stdout).expect("json 1");
    let job_id_1 = j1["job"]["jobId"].as_str().expect("jobId").to_string();
    assert_eq!(j1["job"]["portal"], "djen");
    assert_eq!(j1["job"]["status"], "pending");
    assert_eq!(j1["job"]["termId"], "oab-rs-12345");
    assert_eq!(j1["job"]["attempts"], 0);

    let enq_dup = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "judicial",
            "queue",
            "enqueue",
            "--portal",
            "djen",
            "--term-id",
            "oab-rs-12345",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("enqueue dup");
    assert!(enq_dup.status.success());
    let j_dup: Value = serde_json::from_slice(&enq_dup.stdout).expect("json dup");
    assert_eq!(j_dup["job"]["jobId"], job_id_1);

    // 3. Respeita WorkspaceLock em enqueue
    let lock = WorkspaceLock::acquire(&data_dir).expect("segura lock");
    let locked = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "judicial",
            "queue",
            "enqueue",
            "--portal",
            "datajud",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("enqueue lock");
    assert!(!locked.status.success());
    assert!(combined(&locked).contains("[ATRIUM_INSTANCE_LOCKED]"));
    drop(lock);

    // 4. Enfileira datajud e verifica list em JSON e texto + arquivo cifrado 0600
    let enq2 = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "judicial",
            "queue",
            "enqueue",
            "--portal",
            "datajud",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("enqueue 2");
    assert!(enq2.status.success());

    let list_json_out = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "judicial",
            "queue",
            "list",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("queue list json");
    assert!(list_json_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_json_out.stdout).expect("json list");
    assert_eq!(list_json["jobs"].as_array().expect("jobs").len(), 2);

    let list_text = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "judicial",
            "queue",
            "list",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("queue list text");
    assert!(list_text.status.success());
    let stdout = String::from_utf8_lossy(&list_text.stdout);
    assert!(stdout.contains("portal=djen"));
    assert!(stdout.contains("portal=datajud"));
    assert!(stdout.contains("status=pending"));

    let queue_file = data_dir.join("collector-queue.enc.json");
    let raw = fs::read_to_string(&queue_file).expect("le queue cifrada");
    assert!(
        !raw.contains("oab-rs-12345"),
        "term_id vazou em claro no disco"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&queue_file)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[cfg(unix)]
#[test]
fn symlinks_recusados_em_data_dir_backups_e_cofre_slug() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempfile::tempdir().expect("tempdir");
    let real_dir = dir.path().join("real");
    let link_dir = dir.path().join("link-dados");
    let outside = dir.path().join("externo");
    fs::create_dir_all(&outside).expect("mkdir externo");
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    let _ = seed_full_data_dir(&real_dir, DEFAULT_WORKSPACE_ID, OLD_KEY_B64);
    symlink(&real_dir, &link_dir).expect("cria symlink data_dir");

    // 1. --data-dir symlink (sem barra, com barra final `/`, com `/.` e `//./`) é recusado com lock ativo no diretório real
    let _lock = WorkspaceLock::acquire(&real_dir).expect("segura lock real");
    let link_base = link_dir.to_str().expect("utf8").to_string();
    let link_variants = [
        link_base.clone(),
        format!("{link_base}/"),
        format!("{link_base}/."),
        format!("{link_base}//./"),
    ];
    for variant in &link_variants {
        for args in [
            vec!["user", "list", "--data-dir", variant.as_str()],
            vec![
                "user",
                "unlock",
                "--username",
                "bob",
                "--data-dir",
                variant.as_str(),
            ],
            vec![
                "user",
                "reset-mfa",
                "--username",
                "alice",
                "--confirm",
                "--data-dir",
                variant.as_str(),
            ],
            vec!["judicial", "queue", "list", "--data-dir", variant.as_str()],
            vec![
                "judicial",
                "queue",
                "enqueue",
                "--portal",
                "djen",
                "--data-dir",
                variant.as_str(),
            ],
            vec![
                "judicial",
                "credentials",
                "list",
                "--data-dir",
                variant.as_str(),
            ],
            vec![
                "key",
                "rotate",
                "--data-dir",
                variant.as_str(),
                "--new-key-env",
                "NEXT_KEY_ENV",
            ],
        ] {
            let out = clean_command()
                .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
                .env("NEXT_KEY_ENV", NEW_KEY_B64)
                .args(&args)
                .output()
                .expect("executa com symlink data_dir");
            assert!(
                !out.status.success(),
                "comando {args:?} aceitou --data-dir symlink ({variant})!"
            );
        }
    }
    let env_slash = clean_command()
        .env("ATRIUM_DATA_DIR", format!("{link_base}/"))
        .args(["user", "unlock", "--username", "bob"])
        .output()
        .expect("unlock com ATRIUM_DATA_DIR symlink/");
    assert!(
        !env_slash.status.success(),
        "ATRIUM_DATA_DIR symlink/ não deveria ter sido aceito!"
    );
    drop(_lock);

    // 2. backups/ symlink impede escape e não altera diretório externo
    let backups_path = real_dir.join("backups");
    let _ = fs::remove_dir_all(&backups_path);
    symlink(&outside, &backups_path).expect("cria symlink backups");
    let rot_backups = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("NEXT_KEY_ENV", NEW_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            real_dir.to_str().expect("utf8"),
            "--new-key-env",
            "NEXT_KEY_ENV",
        ])
        .output()
        .expect("rotate com backups symlink");
    assert!(!rot_backups.status.success());
    assert!(
        fs::read_dir(&outside)
            .expect("lista externo")
            .next()
            .is_none(),
        "backup foi gravado fora de data_dir"
    );
    assert_eq!(
        fs::metadata(&outside).expect("stat").permissions().mode() & 0o777,
        0o755,
        "permissão do diretório externo foi alterada"
    );
    fs::remove_file(&backups_path).expect("remove symlink backups");

    // 3. Slug workspace com symlink quebrado e symlink ativo em judicial-credentials.json são recusados
    let slug_ws = real_dir.join("workspaces").join("ws-filial-sul");
    fs::create_dir_all(&slug_ws).expect("mkdir slug");
    symlink(
        outside.join("inexistente.json"),
        slug_ws.join("judicial-credentials.json"),
    )
    .expect("symlink quebrado cofre");
    let rot_slug = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("NEXT_KEY_ENV", NEW_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            real_dir.to_str().expect("utf8"),
            "--workspace",
            "ws-filial-sul",
            "--new-key-env",
            "NEXT_KEY_ENV",
        ])
        .output()
        .expect("rotate com cofre symlink quebrado");
    assert!(!rot_slug.status.success());
    fs::remove_file(slug_ws.join("judicial-credentials.json")).expect("remove symlink quebrado");

    let target_vault = outside.join("vault-externo.json");
    fs::write(&target_vault, b"{}").expect("cria arquivo externo");
    symlink(&target_vault, slug_ws.join("judicial-credentials.json")).expect("symlink ativo cofre");
    let rot_slug_active = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("NEXT_KEY_ENV", NEW_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            real_dir.to_str().expect("utf8"),
            "--workspace",
            "ws-filial-sul",
            "--new-key-env",
            "NEXT_KEY_ENV",
        ])
        .output()
        .expect("rotate com cofre symlink ativo");
    assert!(!rot_slug_active.status.success());
    fs::remove_file(slug_ws.join("judicial-credentials.json")).expect("remove symlink ativo");

    // 4. Diretório symlink dentro de workspaces/ é recusado
    symlink(&outside, real_dir.join("workspaces").join("ws-evil-link")).expect("symlink ws");
    let rot_ws_link = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .env("NEXT_KEY_ENV", NEW_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            real_dir.to_str().expect("utf8"),
            "--new-key-env",
            "NEXT_KEY_ENV",
        ])
        .output()
        .expect("rotate com ws symlink");
    assert!(!rot_ws_link.status.success());
}

#[test]
fn key_rotate_rejeita_state_envelope_moderno_malformado_e_security_invalido() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("dados");
    let _ = seed_full_data_dir(&data_dir, DEFAULT_WORKSPACE_ID, OLD_KEY_B64);

    // I-2: StateEnvelope moderno com algorithm inválido e appVersion ausente (não pode sofrer downgrade)
    let state_path = data_dir.join("app-state.json");
    let orig_state: Value =
        serde_json::from_slice(&fs::read(&state_path).expect("le state")).expect("json");
    let corrupted_modern = json!({
        "version": 1,
        "schemaVersion": 12,
        "algorithm": "chacha20-invalido",
        "encrypted": orig_state["encrypted"],
        "updatedAt": orig_state["updatedAt"],
    });
    fs::write(
        &state_path,
        serde_json::to_vec_pretty(&corrupted_modern).expect("ser"),
    )
    .expect("grava state corrompido");
    let dry_modern = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--dry-run",
        ])
        .output()
        .expect("dry-run moderno malformado");
    assert!(
        !dry_modern.status.success(),
        "StateEnvelope moderno malformado deveria ser recusado"
    );

    // Envelope legado com campo desconhecido também deve ser recusado
    let corrupted_legacy = json!({
        "version": 12,
        "encrypted": orig_state["encrypted"],
        "updatedAt": orig_state["updatedAt"],
        "campoDesconhecido": true,
    });
    fs::write(
        &state_path,
        serde_json::to_vec_pretty(&corrupted_legacy).expect("ser"),
    )
    .expect("grava legado invalido");
    let dry_legacy = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--dry-run",
        ])
        .output()
        .expect("dry-run legado malformado");
    assert!(!dry_legacy.status.success());

    // Restaura app-state.json e testa S-3 (tipos inesperados em security.json)
    fs::write(
        &state_path,
        serde_json::to_vec_pretty(&orig_state).expect("ser"),
    )
    .expect("restaura state");
    let sec_path = data_dir.join("security.json");
    let mut bad_sec: Value =
        serde_json::from_slice(&fs::read(&sec_path).expect("le sec")).expect("json");
    bad_sec["pending"] = json!("nao-eh-objeto");
    fs::write(&sec_path, serde_json::to_vec_pretty(&bad_sec).expect("ser")).expect("grava bad sec");
    let dry_bad_sec = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--dry-run",
        ])
        .output()
        .expect("dry-run bad sec");
    assert!(!dry_bad_sec.status.success());
}

#[test]
fn user_reset_mfa_limpa_root_pending_e_unlock_case_insensitive() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("dados");
    let _ = seed_full_data_dir(&data_dir, DEFAULT_WORKSPACE_ID, OLD_KEY_B64);

    let sec_path = data_dir.join("security.json");
    let mut sec: Value =
        serde_json::from_slice(&fs::read(&sec_path).expect("le sec")).expect("json");
    sec["pending"]["username"] = json!("ALICE");
    sec["users"][1]["status"] = json!("SUSPENDED");
    fs::write(&sec_path, serde_json::to_vec_pretty(&sec).expect("ser")).expect("grava sec");

    // I-3a: unlock --reactivate aceita "SUSPENDED" em caixa alta
    let unlock = clean_command()
        .args([
            "user",
            "unlock",
            "--username",
            "bob",
            "--reactivate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("unlock SUSPENDED");
    assert!(
        unlock.status.success(),
        "unlock falhou: {}",
        combined(&unlock)
    );
    let u_json: Value = serde_json::from_slice(&unlock.stdout).expect("json");
    assert_eq!(u_json["reactivated"], true);
    assert_eq!(u_json["status"], "active");

    // I-3b: reset-mfa remove root["pending"] quando username coincide (case-insensitive)
    let reset = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "user",
            "reset-mfa",
            "--username",
            "alice",
            "--confirm",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("reset alice");
    assert!(reset.status.success(), "reset falhou: {}", combined(&reset));
    let r_json: Value = serde_json::from_slice(&reset.stdout).expect("json");
    assert_eq!(r_json["pendingSetupCleared"], true);

    let sec_after: Value =
        serde_json::from_slice(&fs::read(&sec_path).expect("le sec after")).expect("json");
    assert!(sec_after.get("pending").is_none());
    assert_eq!(sec_after["users"][1]["status"], "active");
}

#[test]
fn queue_valida_workspace_antes_de_mkdir_e_env_vazia_nao_faz_fallback() {
    let dir = tempfile::tempdir().expect("tempdir");

    // S-1: workspace inválido não cria data_dir
    let nonexistent = dir.path().join("nao-deve-ser-criado");
    let bad_ws = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "judicial",
            "queue",
            "enqueue",
            "--portal",
            "djen",
            "--workspace",
            "../evil",
            "--data-dir",
            nonexistent.to_str().expect("utf8"),
        ])
        .output()
        .expect("enqueue ws invalido");
    assert!(!bad_ws.status.success());
    assert!(
        !nonexistent.exists(),
        "data_dir não deveria ter sido criado para workspace inválido"
    );

    // S-5: ATRIUM_ENCRYPTION_KEY="" não faz fallback para AUTH_ENCRYPTION_KEY
    let data_dir = dir.path().join("dados");
    let _ = seed_full_data_dir(&data_dir, DEFAULT_WORKSPACE_ID, OLD_KEY_B64);
    let empty_env = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", "")
        .env("AUTH_ENCRYPTION_KEY", OLD_KEY_B64)
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--dry-run",
        ])
        .output()
        .expect("dry-run com ATRIUM_ENCRYPTION_KEY vazia");
    assert!(!empty_env.status.success());
    assert!(combined(&empty_env).contains("ATRIUM_ENCRYPTION_KEY ausente"));
}
