//! Adaptadores de referência das portas de [`crate::ports`].
//!
//! - [`FileStateRepository`]: JSON simples em arquivo, escrita temporária +
//!   rename e serialização por mutex. **Não cifra** o estado e não faz
//!   migrações: serve somente a testes e ao desenvolvimento isolado. A
//!   persistência oficial (envelope cifrado, migrações, backup) virá de
//!   `atrium-storage`.
//! - [`InMemoryStateRepository`]: mesmo contrato, sem disco ( testes rápidos).
//! - [`ReferenceAuthService`]: usuários em arquivo JSON no diretório de dados
//!   com sal aleatório e hash iterado SHA-256; sessões somente em memória.
//!   Senhas nunca são gravadas em claro. Hash e sessão definitivos virão de
//!   `atrium-security` (scrypt/TOTP/RBAC/throttle persistido).

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::ports::{
    AuthError, AuthService, AuthStatus, AuthUser, Clock, LoginOutcome, SessionInfo, SetupInput,
    StateEnvelope, StateRepository, StateRepositoryError, SystemClock, SCHEMA_VERSION,
};
use crate::timefmt::format_iso8601_utc;

/// Duração da sessão de referência: 8 horas, como no Senda.
pub const SESSION_TTL_SECONDS: i64 = 8 * 3600;
/// Iterações do hash de senha da referência (o definitivo será scrypt).
const PASSWORD_ITERATIONS: u32 = 50_000;

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

fn random_bytes<const N: usize>() -> [u8; N] {
    rand::random()
}

fn b64_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn b64_decode(text: &str) -> Result<Vec<u8>, AuthError> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| AuthError::Internal)
}

fn hex_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

/// Hash iterado com sal (referência). Determinístico para um sal dado.
fn derive_password_hash(salt: &[u8], password: &str, iterations: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(password.as_bytes());
    let mut state: [u8; 32] = hasher.finalize().into();
    let mut round = 1;
    while round < iterations {
        let mut next = Sha256::new();
        next.update(state);
        next.update(salt);
        state = next.finalize().into();
        round += 1;
    }
    state
}

/// Escreve JSON de forma atômica: arquivo temporário no mesmo diretório,
/// `sync_all` e rename. Busca espelhar o temp+rename do Senda.
fn atomic_write_json(path: &Path, value: &Value) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "atrium.json".to_string());
    let tmp_path = path.with_file_name(format!(
        ".{file_name}.tmp-{}",
        hex_lower(&random_bytes::<6>())
    ));
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let result = (|| -> io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp_path)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            if let Ok(directory) = std::fs::File::open(parent) {
                let _ = directory.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

fn new_revision() -> String {
    b64_encode(&random_bytes::<18>())
}

fn new_token() -> String {
    b64_encode(&random_bytes::<32>())
}

// ---------------------------------------------------------------------------
// Repositório de estado em arquivo (referência)
// ---------------------------------------------------------------------------

/// Repositório JSON em arquivo, com serialização de mutações por mutex.
///
/// Formato gravado (somente referência, **sem cifragem**):
/// `{ format, version, schemaVersion, revision, updatedAt, state }`.
pub struct FileStateRepository {
    path: PathBuf,
    clock: Arc<dyn Clock>,
    lock: Mutex<()>,
}

impl FileStateRepository {
    /// Cria o repositório para o arquivo informado (o diretório pode não existir).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            clock: Arc::new(SystemClock),
            lock: Mutex::new(()),
        }
    }

    /// Cria o repositório com relógio substituível (testes).
    pub fn with_clock(path: impl Into<PathBuf>, clock: Arc<dyn Clock>) -> Self {
        Self {
            path: path.into(),
            clock,
            lock: Mutex::new(()),
        }
    }

    /// Caminho do arquivo de estado.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_envelope(&self) -> Result<Option<StateEnvelope>, StateRepositoryError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StateRepositoryError::Io),
        };
        let value: Value =
            serde_json::from_str(&text).map_err(|_| StateRepositoryError::Corrupt)?;
        let revision = value
            .get("revision")
            .and_then(Value::as_str)
            .filter(|revision| !revision.is_empty())
            .ok_or(StateRepositoryError::Corrupt)?
            .to_string();
        let state = value
            .get("state")
            .filter(|state| !state.is_null())
            .cloned()
            .ok_or(StateRepositoryError::Corrupt)?;
        if !state.is_object() {
            return Err(StateRepositoryError::Corrupt);
        }
        Ok(Some(StateEnvelope {
            revision: Some(revision),
            schema_version: value
                .get("schemaVersion")
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(SCHEMA_VERSION)) as u32,
            updated_at: value
                .get("updatedAt")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            state: Some(state),
        }))
    }
}

impl StateRepository for FileStateRepository {
    fn load(&self) -> Result<Option<StateEnvelope>, StateRepositoryError> {
        self.read_envelope()
    }

    fn save(
        &self,
        expected_revision: Option<&str>,
        next_state: Value,
    ) -> Result<StateEnvelope, StateRepositoryError> {
        let _guard = self.lock.lock().map_err(|_| StateRepositoryError::Io)?;
        let current = self.read_envelope()?;
        let current_revision = current.as_ref().and_then(|env| env.revision.clone());
        if current_revision.as_deref() != expected_revision {
            return Err(StateRepositoryError::Conflict { current_revision });
        }
        let envelope = StateEnvelope {
            revision: Some(new_revision()),
            schema_version: SCHEMA_VERSION,
            updated_at: format_iso8601_utc(self.clock.now_unix()),
            state: Some(next_state),
        };
        let persisted = json!({
            "format": "atrium-rust-reference-state-v1",
            "version": 1,
            "schemaVersion": envelope.schema_version,
            "revision": envelope.revision,
            "updatedAt": envelope.updated_at,
            "state": envelope.state,
        });
        atomic_write_json(&self.path, &persisted).map_err(|_| StateRepositoryError::Io)?;
        Ok(envelope)
    }
}

// ---------------------------------------------------------------------------
// Repositório de estado em memória (testes)
// ---------------------------------------------------------------------------

/// Repositório em memória com o mesmo contrato de revisão do de arquivo.
pub struct InMemoryStateRepository {
    clock: Arc<dyn Clock>,
    inner: Mutex<Option<StateEnvelope>>,
}

impl InMemoryStateRepository {
    /// Cria um repositório vazio.
    pub fn new() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            inner: Mutex::new(None),
        }
    }

    /// Cria um repositório vazio com relógio substituível.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            inner: Mutex::new(None),
        }
    }
}

impl Default for InMemoryStateRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl StateRepository for InMemoryStateRepository {
    fn load(&self) -> Result<Option<StateEnvelope>, StateRepositoryError> {
        let inner = self.inner.lock().map_err(|_| StateRepositoryError::Io)?;
        Ok(inner.clone())
    }

    fn save(
        &self,
        expected_revision: Option<&str>,
        next_state: Value,
    ) -> Result<StateEnvelope, StateRepositoryError> {
        let mut inner = self.inner.lock().map_err(|_| StateRepositoryError::Io)?;
        let current_revision = inner.as_ref().and_then(|env| env.revision.clone());
        if current_revision.as_deref() != expected_revision {
            return Err(StateRepositoryError::Conflict { current_revision });
        }
        let envelope = StateEnvelope {
            revision: Some(new_revision()),
            schema_version: SCHEMA_VERSION,
            updated_at: format_iso8601_utc(self.clock.now_unix()),
            state: Some(next_state),
        };
        *inner = Some(envelope.clone());
        Ok(envelope)
    }
}

// ---------------------------------------------------------------------------
// Inspeção de metadados do arquivo de estado (CLI `atrium state inspect`)
// ---------------------------------------------------------------------------

/// Metadados públicos do arquivo de estado-de-referência. Nunca carrega o
/// conteúdo do estado, apenas revisão, schema, timestamp e tamanho.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateFileSummary {
    /// Caminho do arquivo inspecionado.
    pub path: PathBuf,
    /// `true` quando o arquivo existe no disco.
    pub exists: bool,
    /// Tamanho do arquivo em bytes (`0` quando ausente).
    pub file_bytes: u64,
    /// Versão do schema persistido, quando houver estado.
    pub schema_version: Option<u32>,
    /// Revisão opaca corrente, quando houver estado.
    pub revision: Option<String>,
    /// Instante da última gravação, quando houver estado.
    pub updated_at: Option<String>,
    /// `true` quando há um objeto de estado persistido.
    pub state_present: bool,
}

/// Lê somente os metadados do arquivo de estado no diretório informado.
///
/// A integração futura deverá ler os metadados pelo envelope de
/// `atrium-storage`; este helper existe apenas para o adaptador de referência.
/// O conteúdo do estado não é devolvido nem formatado.
pub fn inspect_state_file(data_dir: &Path) -> Result<StateFileSummary, StateRepositoryError> {
    let path = data_dir.join(crate::ports::STATE_FILE_NAME);
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(StateFileSummary {
                path,
                exists: false,
                file_bytes: 0,
                schema_version: None,
                revision: None,
                updated_at: None,
                state_present: false,
            });
        }
        Err(_) => return Err(StateRepositoryError::Io),
    };
    if !metadata.is_file() {
        return Err(StateRepositoryError::Corrupt);
    }
    let repository = FileStateRepository::new(&path);
    let envelope = repository.load()?;
    Ok(StateFileSummary {
        path,
        exists: true,
        file_bytes: metadata.len(),
        schema_version: envelope.as_ref().map(|item| item.schema_version),
        revision: envelope.as_ref().and_then(|item| item.revision.clone()),
        updated_at: envelope
            .as_ref()
            .map(|item| item.updated_at.clone())
            .filter(|value| !value.is_empty()),
        state_present: envelope.as_ref().is_some_and(|item| item.state.is_some()),
    })
}

// ---------------------------------------------------------------------------
// Autenticação de referência
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredUser {
    id: String,
    username: String,
    display_name: String,
    email: String,
    role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oab_uf: Option<String>,
    #[serde(default)]
    judicial_monitoring_enabled: bool,
    salt_b64: String,
    iterations: u32,
    password_hash_b64: String,
}

impl StoredUser {
    fn office_role_id(&self) -> String {
        atrium_security::legacy_role_to_office_role(&self.role).to_string()
    }

    fn permissions(&self) -> Vec<String> {
        let role_id = self.office_role_id();
        atrium_security::factory_role_by_id(&role_id)
            .map(|role| role.default_permissions)
            .unwrap_or_default()
    }

    fn is_principal(&self) -> bool {
        self.role == "master_admin" || self.office_role_id() == "office_principal"
    }

    fn public_profile(&self) -> AuthUser {
        AuthUser {
            id: self.id.clone(),
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            email: self.email.clone(),
            role: self.role.clone(),
            oab: self.oab.clone(),
            oab_uf: self.oab_uf.clone(),
            judicial_monitoring_enabled: self.judicial_monitoring_enabled,
            workspace_id: "ws-default".to_string(),
            office_role_id: self.office_role_id(),
            permissions: self.permissions(),
            is_principal: self.is_principal(),
            team_ids: Vec::new(),
            mfa_enabled: false,
        }
    }
}

#[derive(Debug)]
struct AuthInner {
    users: Vec<StoredUser>,
    sessions: HashMap<String, SessionInfo>,
}

/// Serviço de autenticação de referência: usuários persistidos em JSON no
/// diretório de dados informado, sessões apenas em memória.
///
/// Com `path = None` (variante [`Self::in_memory`]), nada é gravado em disco.
pub struct ReferenceAuthService {
    path: Option<PathBuf>,
    clock: Arc<dyn Clock>,
    inner: Mutex<AuthInner>,
}

impl ReferenceAuthService {
    /// Serviço com usuários em arquivo JSON (criado na primeira gravação).
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        let users = load_users(&path)?;
        Ok(Self {
            path: Some(path),
            clock: Arc::new(SystemClock),
            inner: Mutex::new(AuthInner {
                users,
                sessions: HashMap::new(),
            }),
        })
    }

    /// Serviço com relógio substituível (testes).
    pub fn with_clock(path: impl Into<PathBuf>, clock: Arc<dyn Clock>) -> Result<Self, AuthError> {
        let path = path.into();
        let users = load_users(&path)?;
        Ok(Self {
            path: Some(path),
            clock,
            inner: Mutex::new(AuthInner {
                users,
                sessions: HashMap::new(),
            }),
        })
    }

    /// Serviço em memória: nenhum usuário é persistido (útil em testes).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            clock: Arc::new(SystemClock),
            inner: Mutex::new(AuthInner {
                users: Vec::new(),
                sessions: HashMap::new(),
            }),
        }
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, AuthInner>, AuthError> {
        self.inner.lock().map_err(|_| AuthError::Internal)
    }

    fn persist_users(&self, users: &[StoredUser]) -> Result<(), AuthError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let value = json!({
            "format": "atrium-rust-reference-auth-v1",
            "version": 1,
            "users": users,
        });
        atomic_write_json(path, &value).map_err(|_| AuthError::Internal)
    }

    fn create_session(&self, inner: &mut AuthInner, user: StoredUser) -> LoginOutcome {
        let token = new_token();
        let csrf_token = b64_encode(&random_bytes::<24>());
        let profile = user.public_profile();
        let session = SessionInfo {
            user: profile.clone(),
            csrf_token: csrf_token.clone(),
            expires_at_unix: self.clock.now_unix() + SESSION_TTL_SECONDS,
            workspace_id: profile.workspace_id.clone(),
            access_mode: "shadow".to_string(),
            office_role_id: profile.office_role_id.clone(),
            permissions: profile.permissions.clone(),
            is_principal: profile.is_principal,
            team_ids: profile.team_ids.clone(),
        };
        inner.sessions.insert(sha256_hex(token.as_bytes()), session);
        LoginOutcome {
            token,
            csrf_token,
            user: profile,
            recovery_codes: Vec::new(),
            trusted_token: None,
        }
    }

    fn resolve_locked(&self, inner: &mut AuthInner, token: &str) -> Option<SessionInfo> {
        let key = sha256_hex(token.as_bytes());
        let session = inner.sessions.get(&key)?.clone();
        if session.expires_at_unix <= self.clock.now_unix() {
            inner.sessions.remove(&key);
            return None;
        }
        Some(session)
    }
}

fn load_users(path: &Path) -> Result<Vec<StoredUser>, AuthError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(AuthError::Internal),
    };
    #[derive(Deserialize)]
    struct AuthFile {
        #[serde(default)]
        users: Vec<StoredUser>,
    }
    let parsed: AuthFile = serde_json::from_str(&text).map_err(|_| AuthError::Internal)?;
    Ok(parsed.users)
}

fn valid_username(username: &str) -> bool {
    (3..=32).contains(&username.chars().count())
        && username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn valid_email(email: &str) -> bool {
    if email.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

/// Regra de senha equivalente à do Senda: 10 a 128 caracteres e ao menos três
/// grupos entre minúsculas, maiúsculas, números e símbolos.
fn validate_password(password: &str) -> Result<(), AuthError> {
    let length = password.chars().count();
    if !(10..=128).contains(&length) {
        return Err(AuthError::Validation(
            "A senha deve ter entre 10 e 128 caracteres.".to_string(),
        ));
    }
    let groups = [
        password.chars().any(|c| c.is_ascii_lowercase()),
        password.chars().any(|c| c.is_ascii_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .into_iter()
    .filter(|present| *present)
    .count();
    if groups < 3 {
        return Err(AuthError::Validation(
            "Combine ao menos três grupos: minúsculas, maiúsculas, números e símbolos.".to_string(),
        ));
    }
    Ok(())
}

fn valid_oab_number(oab: &str) -> bool {
    (3..=20).contains(&oab.chars().count())
        && oab
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '-'))
}

impl AuthService for ReferenceAuthService {
    fn status(&self, session_token: Option<&str>) -> AuthStatus {
        let Ok(mut inner) = self.lock_inner() else {
            return AuthStatus {
                configured: false,
                authenticated: false,
                user: None,
                csrf_token: None,
                mfa_required: false,
                trusted_device: false,
            };
        };
        let configured = !inner.users.is_empty();
        let session = session_token.and_then(|token| self.resolve_locked(&mut inner, token));
        AuthStatus {
            configured,
            authenticated: session.is_some(),
            user: session.as_ref().map(|session| session.user.clone()),
            csrf_token: session.map(|session| session.csrf_token),
            mfa_required: false,
            trusted_device: false,
        }
    }

    fn setup(&self, input: SetupInput) -> Result<LoginOutcome, AuthError> {
        let mut inner = self.lock_inner()?;
        if !inner.users.is_empty() {
            return Err(AuthError::AlreadyConfigured);
        }
        let username = input.username.trim().to_ascii_lowercase();
        if !valid_username(&username) {
            return Err(AuthError::Validation(
                "Informe um nome de usuário válido (3 a 32 caracteres: letras, números, \
                 ponto, hífen ou sublinhado)."
                    .to_string(),
            ));
        }
        let display_name = input.display_name.trim().to_string();
        if !(3..=100).contains(&display_name.chars().count()) {
            return Err(AuthError::Validation(
                "Informe o nome completo do responsável (3 a 100 caracteres).".to_string(),
            ));
        }
        let email = input.email.trim().to_ascii_lowercase();
        if !email.is_empty() && !valid_email(&email) {
            return Err(AuthError::Validation(
                "Informe um endereço de e-mail válido.".to_string(),
            ));
        }
        validate_password(&input.password)?;
        let oab = input
            .oab
            .as_deref()
            .map(|value| value.trim().to_ascii_uppercase())
            .filter(|value| !value.is_empty());
        let oab_uf = input
            .oab_uf
            .as_deref()
            .map(|v| v.trim().to_ascii_uppercase())
            .filter(|v| !v.is_empty());
        if let Some(number) = &oab {
            if !valid_oab_number(number) {
                return Err(AuthError::Validation(
                    "Informe um número de OAB válido.".to_string(),
                ));
            }
        }
        let (oab, oab_uf) = match (oab, oab_uf) {
            (Some(oab), Some(oab_uf)) => {
                if oab_uf.len() != 2 || !oab_uf.chars().all(|c| c.is_ascii_alphabetic()) {
                    return Err(AuthError::Validation(
                        "Informe a UF da OAB com duas letras (por exemplo, RS).".to_string(),
                    ));
                }
                (Some(oab), Some(oab_uf))
            }
            (None, None) => (None, None),
            (Some(_), None) => {
                return Err(AuthError::Validation(
                    "Informe a UF da OAB ou remova o número da OAB.".to_string(),
                ))
            }
            (None, Some(_)) => {
                return Err(AuthError::Validation(
                    "Informe o número da OAB ou remova a UF.".to_string(),
                ))
            }
        };

        let salt = random_bytes::<16>();
        let hash = derive_password_hash(&salt, &input.password, PASSWORD_ITERATIONS);
        let user = StoredUser {
            id: format!("user-{}", b64_encode(&random_bytes::<12>())),
            username,
            display_name,
            email,
            role: "master_admin".to_string(),
            oab,
            oab_uf,
            judicial_monitoring_enabled: input.enable_monitoring,
            salt_b64: b64_encode(&salt),
            iterations: PASSWORD_ITERATIONS,
            password_hash_b64: b64_encode(&hash),
        };
        let mut next_users = inner.users.clone();
        next_users.push(user.clone());
        self.persist_users(&next_users)?;
        inner.users = next_users;
        Ok(self.create_session(&mut inner, user))
    }

    fn login(&self, username: &str, password: &str) -> Result<LoginOutcome, AuthError> {
        let mut inner = self.lock_inner()?;
        let normalized = username.trim().to_ascii_lowercase();
        let Some(user) = inner
            .users
            .iter()
            .find(|user| user.username == normalized)
            .cloned()
        else {
            // Custo equivalente ao de uma senha real, sem revelar se a conta existe.
            let _ = derive_password_hash(&[0u8; 16], password, PASSWORD_ITERATIONS);
            return Err(AuthError::InvalidCredentials);
        };
        let salt = b64_decode(&user.salt_b64)?;
        let expected = b64_decode(&user.password_hash_b64)?;
        let derived = derive_password_hash(&salt, password, user.iterations.max(1));
        if !crate::ports::constant_time_eq(&derived, &expected) {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(self.create_session(&mut inner, user))
    }

    fn resolve(&self, session_token: &str) -> Option<SessionInfo> {
        let mut inner = self.inner.lock().ok()?;
        self.resolve_locked(&mut inner, session_token)
    }

    fn logout(&self, session_token: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.sessions.remove(&sha256_hex(session_token.as_bytes()));
        }
    }
}
