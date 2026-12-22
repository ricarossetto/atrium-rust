//! Snapshot cifrado persistente de sessões ativas e dispositivos confiáveis
//! em envelope AES-256-GCM vinculado a `workspaceId`.
//!
//! Projetado para permitir que o `atrium-server` preserve sessões e
//! dispositivos confiáveis entre reinícios sem gravar tokens em claro em disco,
//! `Debug` ou logs:
//! - teto rígido de bytes ([`MAX_SNAPSHOT_BYTES`]) conferido ANTES de parsear
//!   JSON ou decifrar o envelope;
//! - teto rígido de sessões ([`MAX_SNAPSHOT_SESSIONS`]) e dispositivos
//!   ([`MAX_SNAPSHOT_TRUSTED_DEVICES`]) conferido no cabeçalho E durante a
//!   desserialização (via visitor limitado);
//! - vínculo de `workspaceId` conferido com precedência estrita antes de erros
//!   de formato (no cabeçalho pré-decifragem, no payload pós-decifragem e em
//!   todas as entradas);
//! - sessões expiradas/ociosas/corrompidas/duplicadas e dispositivos
//!   vencidos/corrompidos/duplicados descartados seletivamente na hidratação
//!   (mantendo `WorkspaceMismatch`, AEAD e cabeçalho fail-closed), com
//!   retenção por conta e teto global de [`TRUSTED_DEVICES_MAX`] dispositivos;
//! - texto puro JSON e campos intermediários sensíveis zerados em memória.

use crate::crypto::{
    decrypt_bytes, encrypt_bytes, AesGcmPayload, EncryptionKey, ENVELOPE_ALGORITHM,
};
use crate::domain_token::{
    is_exact_base64url_len, validate_now_ms, validate_workspace_id, MAX_SAFE_MS,
};
use crate::error::{Result, SecurityError};
use crate::session::{
    retain_trusted_devices, Session, SessionStore, TrustedDevice, SESSION_MAX_AGE_MS,
    TRUSTED_DEVICES_MAX, TRUSTED_DEVICE_MAX_AGE_MS,
};
use crate::tokens::constant_time_eq_str;
use serde::de::{self, DeserializeSeed, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::marker::PhantomData;
use zeroize::{Zeroize, Zeroizing};

/// Versão atual do envelope de snapshot de sessões.
pub const SESSIONS_SNAPSHOT_VERSION: u32 = 1;
/// Schema do envelope e do payload decifrado de snapshot de sessões.
pub const SESSIONS_SNAPSHOT_SCHEMA: &str = "atrium-sessions-snapshot-v1";
/// Limite máximo do JSON do envelope (4 MiB).
pub const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
/// Reserva máxima para o cabeçalho JSON externo, `iv` e `tag`.
const MAX_SNAPSHOT_HEADER_OVERHEAD_BYTES: usize = 1024;
/// Limite máximo do `ciphertext` em base64 (alinhado para múltiplo de 4),
/// garantindo que o envelope JSON serializado nunca ultrapasse
/// [`MAX_SNAPSHOT_BYTES`].
pub const MAX_SNAPSHOT_CIPHERTEXT_BASE64_BYTES: usize =
    (MAX_SNAPSHOT_BYTES - MAX_SNAPSHOT_HEADER_OVERHEAD_BYTES) & !3;
/// Limite máximo do plaintext JSON antes da cifra e expansão base64 (~3 MiB),
/// garantindo que toda saída `Ok` de [`seal_sessions_snapshot`] caiba em
/// [`MAX_SNAPSHOT_BYTES`] após serialização JSON.
pub const MAX_SNAPSHOT_PLAINTEXT_BYTES: usize = (MAX_SNAPSHOT_CIPHERTEXT_BASE64_BYTES / 4) * 3;
/// Limite máximo de sessões permitidas em um snapshot.
pub const MAX_SNAPSHOT_SESSIONS: usize = 1024;
/// Limite máximo de dispositivos confiáveis em um snapshot (o teto global). Era
/// 64; snapshots antigos, sempre menores, continuam legíveis.
pub const MAX_SNAPSHOT_TRUSTED_DEVICES: usize = TRUSTED_DEVICES_MAX;
const MAX_CSRF_TOKEN_CHARS: usize = 128;

/// Envelope versionado AES-256-GCM de sessões e dispositivos confiáveis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionsSnapshotEnvelope {
    /// Sempre [`SESSIONS_SNAPSHOT_VERSION`].
    pub version: u32,
    /// Sempre [`SESSIONS_SNAPSHOT_SCHEMA`].
    pub schema: String,
    /// Sempre `"aes-256-gcm"`.
    pub algorithm: String,
    /// Workspace dono do snapshot (conferido no cabeçalho e no payload).
    pub workspace_id: String,
    /// Instante de geração do snapshot (ms Unix).
    pub created_at_ms: u64,
    /// Quantidade de sessões cifradas no payload (conferida antes e depois).
    pub session_count: usize,
    /// Quantidade de dispositivos cifrados no payload (conferida antes e depois).
    pub trusted_device_count: usize,
    /// Payload interno AES-256-GCM `{iv, tag, ciphertext}`.
    pub encrypted: AesGcmPayload,
}

impl fmt::Display for SessionsSnapshotEnvelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SessionsSnapshotEnvelope(version={}, workspace_id={}, sessions={}, trusted_devices={})",
            self.version, self.workspace_id, self.session_count, self.trusted_device_count
        )
    }
}

impl SessionsSnapshotEnvelope {
    /// Valida versão, schema, algoritmo, workspace, timestamp, tetos de
    /// contagem e teto de tamanho do ciphertext ANTES de chamar a decifragem.
    pub fn validate_header(&self) -> Result<()> {
        if self.version != SESSIONS_SNAPSHOT_VERSION {
            return Err(SecurityError::UnsupportedEnvelopeVersion);
        }
        if self.schema != SESSIONS_SNAPSHOT_SCHEMA {
            return Err(SecurityError::InvalidEnvelope);
        }
        if self.algorithm != ENVELOPE_ALGORITHM {
            return Err(SecurityError::UnsupportedAlgorithm);
        }
        validate_workspace_id(&self.workspace_id)?;
        validate_now_ms(self.created_at_ms)?;
        if self.session_count > MAX_SNAPSHOT_SESSIONS
            || self.trusted_device_count > MAX_SNAPSHOT_TRUSTED_DEVICES
        {
            return Err(SecurityError::InvalidEnvelope);
        }
        if self.encrypted.iv.is_empty()
            || self.encrypted.tag.is_empty()
            || self.encrypted.ciphertext.is_empty()
        {
            return Err(SecurityError::InvalidEnvelope);
        }
        if self.encrypted.ciphertext.len() > MAX_SNAPSHOT_CIPHERTEXT_BASE64_BYTES
            || self.encrypted.iv.len() > 32
            || self.encrypted.tag.len() > 32
        {
            return Err(SecurityError::InvalidEnvelope);
        }
        Ok(())
    }

    /// Serializa o envelope validando cabeçalho e teto de bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        self.validate_header()?;
        let bytes = serde_json::to_vec(self).map_err(|_| SecurityError::InvalidEnvelope)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(SecurityError::InvalidEnvelope);
        }
        Ok(bytes)
    }

    /// Desserializa o envelope aplicando o teto de bytes ANTES do parse JSON
    /// e validando todo o cabeçalho antes da decifragem.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(SecurityError::InvalidEnvelope);
        }
        let envelope: Self =
            serde_json::from_slice(bytes).map_err(|_| SecurityError::InvalidEnvelope)?;
        envelope.validate_header()?;
        Ok(envelope)
    }
}

/// Resultado da abertura de um snapshot, já filtrado contra `now_ms`.
///
/// `Debug` e `Display` exibem apenas contagens, nunca tokens/CSRF/hashes.
pub struct OpenedSessionsSnapshot {
    /// Workspace confirmado do snapshot.
    pub workspace_id: String,
    /// Instante de geração do snapshot (ms Unix).
    pub created_at_ms: u64,
    /// Loja de sessões hidratada apenas com entradas válidas.
    pub sessions: SessionStore,
    /// Dispositivos confiáveis válidos (limitados a [`TRUSTED_DEVICES_MAX`]).
    pub trusted_devices: Vec<TrustedDevice>,
    /// Sessões descartadas (expiradas, ociosas, corrompidas ou duplicadas).
    pub discarded_sessions: usize,
    /// Dispositivos descartados (expirados, corrompidos, duplicados ou além da cota global).
    pub discarded_trusted_devices: usize,
}

impl fmt::Debug for OpenedSessionsSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedSessionsSnapshot")
            .field("workspace_id", &self.workspace_id)
            .field("created_at_ms", &self.created_at_ms)
            .field("restored_sessions", &self.sessions.len())
            .field("discarded_sessions", &self.discarded_sessions)
            .field("restored_trusted_devices", &self.trusted_devices.len())
            .field("discarded_trusted_devices", &self.discarded_trusted_devices)
            .finish()
    }
}

impl fmt::Display for OpenedSessionsSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "OpenedSessionsSnapshot(workspace_id={}, sessions={}, trusted_devices={})",
            self.workspace_id,
            self.sessions.len(),
            self.trusted_devices.len()
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSessionEntry {
    key_hash: String,
    session: WireSession,
}

impl Drop for WireSessionEntry {
    fn drop(&mut self) {
        self.key_hash.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSession {
    #[serde(rename = "id", default)]
    user_id: String,
    username: String,
    role: String,
    office_role_id: String,
    workspace_id: String,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    is_principal: bool,
    #[serde(default)]
    team_ids: Vec<String>,
    csrf_token: String,
    created_at: u64,
    last_seen_at: u64,
    expires_at: u64,
    #[serde(default)]
    mfa_verified: bool,
    #[serde(default)]
    trusted_device: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    step_up_at: Option<u64>,
}

impl Drop for WireSession {
    fn drop(&mut self) {
        self.csrf_token.zeroize();
    }
}

impl WireSession {
    fn from_session(session: &Session) -> Self {
        Self {
            user_id: session.user_id.clone(),
            username: session.username.clone(),
            role: session.role.clone(),
            office_role_id: session.office_role_id.clone(),
            workspace_id: session.workspace_id.clone(),
            permissions: session.permissions.clone(),
            is_principal: session.is_principal,
            team_ids: session.team_ids.clone(),
            csrf_token: session.csrf_token.clone(),
            created_at: session.created_at_ms,
            last_seen_at: session.last_seen_at_ms,
            expires_at: session.expires_at_ms,
            mfa_verified: session.mfa_verified,
            trusted_device: session.trusted_device,
            step_up_at: session.step_up_at_ms,
        }
    }

    fn take_into_session(&mut self) -> Session {
        Session {
            user_id: std::mem::take(&mut self.user_id),
            username: std::mem::take(&mut self.username),
            role: std::mem::take(&mut self.role),
            office_role_id: std::mem::take(&mut self.office_role_id),
            workspace_id: std::mem::take(&mut self.workspace_id),
            permissions: std::mem::take(&mut self.permissions),
            is_principal: self.is_principal,
            team_ids: std::mem::take(&mut self.team_ids),
            csrf_token: std::mem::take(&mut self.csrf_token),
            created_at_ms: self.created_at,
            last_seen_at_ms: self.last_seen_at,
            expires_at_ms: self.expires_at,
            mfa_verified: self.mfa_verified,
            trusted_device: self.trusted_device,
            step_up_at_ms: self.step_up_at,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireTrustedDevice {
    id: String,
    token_hash: String,
    user_agent_hash: String,
    username: String,
    workspace_id: String,
    created_at: u64,
    expires_at: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_at: Option<u64>,
}

impl Drop for WireTrustedDevice {
    fn drop(&mut self) {
        self.token_hash.zeroize();
        self.user_agent_hash.zeroize();
    }
}

impl WireTrustedDevice {
    fn from_device(device: &TrustedDevice) -> Self {
        Self {
            id: device.id.clone(),
            token_hash: device.token_hash.clone(),
            user_agent_hash: device.user_agent_hash.clone(),
            username: device.username.clone(),
            workspace_id: device.workspace_id.clone(),
            created_at: device.created_at_ms,
            expires_at: device.expires_at_ms,
            label: device.label.clone(),
            last_used_at: device.last_used_at_ms,
        }
    }

    fn take_into_device(&mut self) -> TrustedDevice {
        TrustedDevice {
            id: std::mem::take(&mut self.id),
            token_hash: std::mem::take(&mut self.token_hash),
            user_agent_hash: std::mem::take(&mut self.user_agent_hash),
            username: std::mem::take(&mut self.username),
            workspace_id: std::mem::take(&mut self.workspace_id),
            created_at_ms: self.created_at,
            expires_at_ms: self.expires_at,
            label: std::mem::take(&mut self.label),
            last_used_at_ms: self.last_used_at,
        }
    }
}

struct BoundedVecSeed<T, const MAX: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> DeserializeSeed<'de> for BoundedVecSeed<T, MAX> {
    type Value = Vec<T>;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct BoundedVisitor<T, const MAX: usize>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for BoundedVisitor<T, MAX> {
            type Value = Vec<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "uma lista com no máximo {MAX} itens")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<T>()? {
                    if items.len() >= MAX {
                        return Err(de::Error::custom("quantidade de itens excede o teto"));
                    }
                    items.push(item);
                }
                Ok(items)
            }
        }

        deserializer.deserialize_seq(BoundedVisitor::<T, MAX>(PhantomData))
    }
}

fn deserialize_bounded_sessions<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<WireSessionEntry>, D::Error> {
    BoundedVecSeed::<WireSessionEntry, MAX_SNAPSHOT_SESSIONS>(PhantomData).deserialize(deserializer)
}

fn deserialize_bounded_devices<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<WireTrustedDevice>, D::Error> {
    BoundedVecSeed::<WireTrustedDevice, MAX_SNAPSHOT_TRUSTED_DEVICES>(PhantomData)
        .deserialize(deserializer)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSnapshotPayload {
    schema: String,
    workspace_id: String,
    created_at_ms: u64,
    #[serde(deserialize_with = "deserialize_bounded_sessions")]
    sessions: Vec<WireSessionEntry>,
    #[serde(deserialize_with = "deserialize_bounded_devices")]
    trusted_devices: Vec<WireTrustedDevice>,
}

fn validate_session_entry(
    key_hash: &str,
    session: &Session,
    expected_workspace_id: &str,
    now_ms: u64,
) -> Result<()> {
    if !constant_time_eq_str(&session.workspace_id, expected_workspace_id) {
        return Err(SecurityError::WorkspaceMismatch);
    }
    if !is_exact_base64url_len(key_hash, 32) {
        return Err(SecurityError::InvalidEnvelope);
    }
    if session.username.is_empty()
        || session.csrf_token.is_empty()
        || session.csrf_token.len() > MAX_CSRF_TOKEN_CHARS
    {
        return Err(SecurityError::InvalidEnvelope);
    }
    if session.created_at_ms == 0
        || session.created_at_ms > now_ms
        || session.last_seen_at_ms < session.created_at_ms
        || session.last_seen_at_ms > now_ms
        || session.expires_at_ms <= session.created_at_ms
        || session.expires_at_ms > MAX_SAFE_MS
        || session.expires_at_ms.saturating_sub(session.created_at_ms) > SESSION_MAX_AGE_MS
    {
        return Err(SecurityError::InvalidEnvelope);
    }
    if let Some(step_up_at) = session.step_up_at_ms {
        if step_up_at < session.created_at_ms || step_up_at > now_ms || step_up_at > MAX_SAFE_MS {
            return Err(SecurityError::InvalidEnvelope);
        }
    }
    Ok(())
}

fn validate_trusted_device(
    device: &TrustedDevice,
    expected_workspace_id: &str,
    now_ms: u64,
) -> Result<()> {
    if !constant_time_eq_str(&device.workspace_id, expected_workspace_id) {
        return Err(SecurityError::WorkspaceMismatch);
    }
    if !is_exact_base64url_len(&device.token_hash, 32)
        || !is_exact_base64url_len(&device.user_agent_hash, 32)
        || device.id.is_empty()
        || device.username.is_empty()
    {
        return Err(SecurityError::InvalidEnvelope);
    }
    if device.created_at_ms == 0
        || device.created_at_ms > now_ms
        || device.expires_at_ms <= device.created_at_ms
        || device.expires_at_ms > MAX_SAFE_MS
        || device.expires_at_ms.saturating_sub(device.created_at_ms) > TRUSTED_DEVICE_MAX_AGE_MS
    {
        return Err(SecurityError::InvalidEnvelope);
    }
    Ok(())
}

fn seal_sessions_snapshot_inner(
    key: &EncryptionKey,
    workspace_id: &str,
    sessions: &SessionStore,
    trusted_devices: &[TrustedDevice],
    now_ms: u64,
) -> Result<(SessionsSnapshotEnvelope, Vec<u8>)> {
    let workspace_id = validate_workspace_id(workspace_id)?;
    validate_now_ms(now_ms)?;

    if trusted_devices.len() > MAX_SNAPSHOT_TRUSTED_DEVICES {
        return Err(SecurityError::InvalidEnvelope);
    }

    // Precedência estrita de WorkspaceMismatch antes de erros de formato,
    // sem clonar sessões expiradas.
    for (_, session) in sessions.iter() {
        if !constant_time_eq_str(&session.workspace_id, &workspace_id) {
            return Err(SecurityError::WorkspaceMismatch);
        }
    }
    for device in trusted_devices {
        if !constant_time_eq_str(&device.workspace_id, &workspace_id) {
            return Err(SecurityError::WorkspaceMismatch);
        }
    }

    // Filtra sessões expiradas/ociosas ANTES de impor o teto de snapshot.
    let mut wire_sessions = Vec::new();
    let mut seen_keys = HashSet::new();
    for (key_hash, session) in sessions.iter() {
        if !session.is_valid_at(now_ms) {
            continue;
        }
        validate_session_entry(key_hash, session, &workspace_id, now_ms)?;
        if !seen_keys.insert(key_hash.clone()) {
            return Err(SecurityError::InvalidEnvelope);
        }
        if wire_sessions.len() >= MAX_SNAPSHOT_SESSIONS {
            return Err(SecurityError::InvalidEnvelope);
        }
        wire_sessions.push(WireSessionEntry {
            key_hash: key_hash.clone(),
            session: WireSession::from_session(session),
        });
    }

    let mut active_devices = Vec::new();
    let mut seen_device_hashes = HashSet::new();
    for device in trusted_devices {
        validate_trusted_device(device, &workspace_id, now_ms)?;
        if !seen_device_hashes.insert(device.token_hash.clone()) {
            return Err(SecurityError::InvalidEnvelope);
        }
        if device.expires_at_ms > now_ms {
            active_devices.push(device.clone());
        }
    }
    retain_trusted_devices(&mut active_devices, now_ms);
    let wire_devices: Vec<WireTrustedDevice> = active_devices
        .iter()
        .map(WireTrustedDevice::from_device)
        .collect();

    let session_count = wire_sessions.len();
    let trusted_device_count = wire_devices.len();
    let payload = WireSnapshotPayload {
        schema: SESSIONS_SNAPSHOT_SCHEMA.to_owned(),
        workspace_id: workspace_id.clone(),
        created_at_ms: now_ms,
        sessions: wire_sessions,
        trusted_devices: wire_devices,
    };
    let plaintext =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| SecurityError::InvalidEnvelope)?);
    if plaintext.len() > MAX_SNAPSHOT_PLAINTEXT_BYTES {
        return Err(SecurityError::InvalidEnvelope);
    }

    let encrypted = encrypt_bytes(key, &plaintext)?;
    let envelope = SessionsSnapshotEnvelope {
        version: SESSIONS_SNAPSHOT_VERSION,
        schema: SESSIONS_SNAPSHOT_SCHEMA.to_owned(),
        algorithm: ENVELOPE_ALGORITHM.to_owned(),
        workspace_id,
        created_at_ms: now_ms,
        session_count,
        trusted_device_count,
        encrypted,
    };
    let encoded = envelope.to_json_bytes()?;
    Ok((envelope, encoded))
}

/// Sela sessões ativas e dispositivos confiáveis em envelope AES-256-GCM
/// vinculado a `workspace_id`.
///
/// Sessões expiradas/ociosas e dispositivos vencidos são descartados antes de
/// selar; qualquer entrada pertencente a outro workspace, estruturalmente
/// inválida ou acima dos tetos (incluindo [`MAX_SNAPSHOT_BYTES`] após
/// serialização JSON) falha fechado.
pub fn seal_sessions_snapshot(
    key: &EncryptionKey,
    workspace_id: &str,
    sessions: &SessionStore,
    trusted_devices: &[TrustedDevice],
    now_ms: u64,
) -> Result<SessionsSnapshotEnvelope> {
    let (envelope, _encoded) =
        seal_sessions_snapshot_inner(key, workspace_id, sessions, trusted_devices, now_ms)?;
    Ok(envelope)
}

/// Atalho que sela e serializa o envelope em bytes JSON respeitando
/// [`MAX_SNAPSHOT_BYTES`].
pub fn seal_sessions_snapshot_bytes(
    key: &EncryptionKey,
    workspace_id: &str,
    sessions: &SessionStore,
    trusted_devices: &[TrustedDevice],
    now_ms: u64,
) -> Result<Vec<u8>> {
    let (_envelope, encoded) =
        seal_sessions_snapshot_inner(key, workspace_id, sessions, trusted_devices, now_ms)?;
    Ok(encoded)
}

/// Abre um envelope de snapshot validando `workspaceId` com precedência
/// estrita (cabeçalho, payload e todas as entradas), cabeçalho, tetos e
/// integridade AES-256-GCM.
///
/// Sessões expiradas/ociosas/corrompidas/duplicadas e dispositivos
/// vencidos/corrompidos/duplicados são descartados seletivamente sem derrubar
/// as entradas válidas do mesmo workspace.
pub fn open_sessions_snapshot(
    envelope: &SessionsSnapshotEnvelope,
    key: &EncryptionKey,
    expected_workspace_id: &str,
    now_ms: u64,
) -> Result<OpenedSessionsSnapshot> {
    let expected_workspace = validate_workspace_id(expected_workspace_id)?;
    validate_now_ms(now_ms)?;

    // Precedência estrita de WorkspaceMismatch antes de erros de formato do cabeçalho.
    if !constant_time_eq_str(&envelope.workspace_id, &expected_workspace) {
        return Err(SecurityError::WorkspaceMismatch);
    }
    envelope.validate_header()?;
    if envelope.created_at_ms > now_ms {
        return Err(SecurityError::InvalidEnvelope);
    }

    let plaintext = Zeroizing::new(decrypt_bytes(key, &envelope.encrypted)?);
    if plaintext.len() > MAX_SNAPSHOT_PLAINTEXT_BYTES {
        return Err(SecurityError::InvalidEnvelope);
    }

    let payload: WireSnapshotPayload =
        serde_json::from_slice(&plaintext).map_err(|_| SecurityError::InvalidEnvelope)?;
    // Precedência estrita de WorkspaceMismatch no payload e em todas as entradas
    // antes de schema, contagens ou erros estruturais individuais.
    if !constant_time_eq_str(&payload.workspace_id, &expected_workspace) {
        return Err(SecurityError::WorkspaceMismatch);
    }
    for entry in &payload.sessions {
        if !constant_time_eq_str(&entry.session.workspace_id, &expected_workspace) {
            return Err(SecurityError::WorkspaceMismatch);
        }
    }
    for wire_device in &payload.trusted_devices {
        if !constant_time_eq_str(&wire_device.workspace_id, &expected_workspace) {
            return Err(SecurityError::WorkspaceMismatch);
        }
    }

    if payload.schema != SESSIONS_SNAPSHOT_SCHEMA {
        return Err(SecurityError::InvalidEnvelope);
    }
    if payload.created_at_ms != envelope.created_at_ms
        || payload.sessions.len() != envelope.session_count
        || payload.trusted_devices.len() != envelope.trusted_device_count
    {
        return Err(SecurityError::InvalidEnvelope);
    }

    let mut seen_session_keys = HashSet::new();
    let mut valid_sessions = Vec::new();
    let mut discarded_sessions = 0usize;
    for mut entry in payload.sessions {
        let key_hash = std::mem::take(&mut entry.key_hash);
        let session = entry.session.take_into_session();
        if validate_session_entry(&key_hash, &session, &expected_workspace, now_ms).is_err()
            || !seen_session_keys.insert(key_hash.clone())
            || !session.is_valid_at(now_ms)
        {
            discarded_sessions = discarded_sessions.saturating_add(1);
            continue;
        }
        valid_sessions.push((key_hash, session));
    }
    let mut store = SessionStore::new();
    let _restored = store.restore_snapshot(valid_sessions, now_ms);

    let mut seen_device_hashes = HashSet::new();
    let raw_devices_count = payload.trusted_devices.len();
    let mut devices = Vec::new();
    for mut wire_device in payload.trusted_devices {
        let device = wire_device.take_into_device();
        if validate_trusted_device(&device, &expected_workspace, now_ms).is_err()
            || !seen_device_hashes.insert(device.token_hash.clone())
        {
            continue;
        }
        devices.push(device);
    }
    retain_trusted_devices(&mut devices, now_ms);
    let discarded_trusted_devices = raw_devices_count.saturating_sub(devices.len());
    debug_assert!(devices.len() <= TRUSTED_DEVICES_MAX);

    Ok(OpenedSessionsSnapshot {
        workspace_id: expected_workspace,
        created_at_ms: envelope.created_at_ms,
        sessions: store,
        trusted_devices: devices,
        discarded_sessions,
        discarded_trusted_devices,
    })
}

/// Abre o snapshot diretamente dos bytes JSON, aplicando [`MAX_SNAPSHOT_BYTES`]
/// antes do parse JSON e preservando a precedência de
/// [`SecurityError::WorkspaceMismatch`] antes de erros de formato do cabeçalho.
pub fn open_sessions_snapshot_bytes(
    bytes: &[u8],
    key: &EncryptionKey,
    expected_workspace_id: &str,
    now_ms: u64,
) -> Result<OpenedSessionsSnapshot> {
    let expected_workspace = validate_workspace_id(expected_workspace_id)?;
    validate_now_ms(now_ms)?;
    if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(SecurityError::InvalidEnvelope);
    }
    let envelope: SessionsSnapshotEnvelope =
        serde_json::from_slice(bytes).map_err(|_| SecurityError::InvalidEnvelope)?;
    open_sessions_snapshot(&envelope, key, &expected_workspace, now_ms)
}
