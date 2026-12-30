//! Provas de step-up (reautenticação recente) vinculadas a sessão, usuário,
//! workspace e escopo da ação sensível.
//!
//! As provas usam token HMAC-SHA256 com separação de domínio
//! (`atrium-step-up-v1`), nonce aleatório de 24 bytes, TTL estrito (máximo
//! [`STEP_UP_MAX_TTL_MS`], 10 min) e relógio injetado (`now_ms`). O consumo
//! registra apenas `sha256(nonce)` em [`StepUpReplayCache`] com teto rígido
//! (fail-closed quando cheio: nunca descarta nonce ainda válido para abrir
//! brecha de replay).

use crate::domain_token::{
    compute_expires_at, ensure_hmac_secret, is_exact_base64url_len, is_valid_timestamp_pair,
    sign_domain_token, validate_identifier, validate_now_ms, validate_session_id,
    validate_workspace_id, verify_domain_token, MAX_SAFE_MS, REDACTED,
};
use crate::error::{Result, SecurityError};
use crate::judicial_credentials::SecretString;
use crate::session::STEP_UP_TTL_MS;
use crate::tokens::{constant_time_eq_str, random_token_base64url, sha256_base64url};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::HashMap;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// TTL máximo aceito para provas de step-up (10 minutos, alinhado a `session`).
pub const STEP_UP_MAX_TTL_MS: u64 = STEP_UP_TTL_MS;
/// TTL recomendado para ações sensíveis (5 minutos).
pub const STEP_UP_RECOMMENDED_TTL_MS: u64 = 5 * 60 * 1000;
/// Tamanho do nonce aleatório da prova (24 bytes → 32 caracteres base64url).
pub const STEP_UP_NONCE_BYTES: usize = 24;
/// Limite de bytes do token verificado antes de decodificar/parsear.
pub const MAX_STEP_UP_TOKEN_BYTES: usize = 2048;
/// Teto de nonces não expirados mantidos no cache anti-replay.
pub const MAX_STEP_UP_CONSUMED_ENTRIES: usize = 4096;
/// Prefixo de domínio HMAC das provas de step-up.
pub const STEP_UP_TOKEN_DOMAIN: &str = "atrium-step-up-v1";

/// Escopo fechado das ações sensíveis protegidas por step-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StepUpScope {
    /// Gravação/rotação/revogação no cofre de credenciais judiciais.
    #[serde(rename = "vault:write")]
    VaultWrite,
    /// Gestão de MFA da conta (ativar, desativar, rotacionar, regenerar códigos).
    #[serde(rename = "account:mfa")]
    AccountMfa,
    /// Troca de senha autenticada ou gestão crítica de credenciais da conta.
    #[serde(rename = "account:password")]
    AccountPassword,
    /// Transferência de titularidade do escritório (`office_principal`/`master_admin`).
    #[serde(rename = "office:ownership")]
    OfficeOwnership,
    /// Restauração de backup criptografado.
    #[serde(rename = "backup:restore")]
    BackupRestore,
    /// Gestão administrativa de usuários, papéis e convites do escritório.
    #[serde(rename = "admin:users")]
    AdminUsers,
    /// Criação de backup/snapshot criptografado do estado do escritório.
    #[serde(rename = "backup:create")]
    BackupCreate,
    /// Aplicação, rollback e configuração de atualização do aplicativo.
    #[serde(rename = "updates:manage")]
    UpdatesManage,
}

impl StepUpScope {
    /// Representação textual estável do escopo.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultWrite => "vault:write",
            Self::AccountMfa => "account:mfa",
            Self::AccountPassword => "account:password",
            Self::OfficeOwnership => "office:ownership",
            Self::BackupRestore => "backup:restore",
            Self::AdminUsers => "admin:users",
            Self::BackupCreate => "backup:create",
            Self::UpdatesManage => "updates:manage",
        }
    }

    /// Converte texto em escopo da allowlist (recusa valores desconhecidos).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "vault:write" => Ok(Self::VaultWrite),
            "account:mfa" => Ok(Self::AccountMfa),
            "account:password" => Ok(Self::AccountPassword),
            "office:ownership" => Ok(Self::OfficeOwnership),
            "backup:restore" => Ok(Self::BackupRestore),
            "admin:users" => Ok(Self::AdminUsers),
            "backup:create" => Ok(Self::BackupCreate),
            "updates:manage" => Ok(Self::UpdatesManage),
            _ => Err(SecurityError::InvalidInput(
                "Escopo de step-up inválido.".into(),
            )),
        }
    }
}

impl fmt::Display for StepUpScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Vínculo obrigatório de emissão e validação de step-up.
///
/// `Debug` redige `session_id`.
#[derive(Clone, Copy)]
pub struct StepUpContext<'a> {
    /// Identificador da sessão (ex.: `SessionStore::key_for_token(token)`).
    pub session_id: &'a str,
    /// Identificador do usuário autenticado.
    pub user_id: &'a str,
    /// Identificador do workspace da sessão.
    pub workspace_id: &'a str,
    /// Escopo exato da ação sensível.
    pub scope: StepUpScope,
}

impl fmt::Debug for StepUpContext<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StepUpContext")
            .field("session_id", &REDACTED)
            .field("user_id", &self.user_id)
            .field("workspace_id", &self.workspace_id)
            .field("scope", &self.scope)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StepUpTokenPayload {
    session_id: String,
    user_id: String,
    workspace_id: String,
    scope: StepUpScope,
    nonce: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl Drop for StepUpTokenPayload {
    fn drop(&mut self) {
        self.session_id.zeroize();
        self.user_id.zeroize();
        self.workspace_id.zeroize();
        self.nonce.zeroize();
    }
}

/// Prova de step-up emitida para uma sessão/usuário/workspace/escopo.
///
/// `Debug`, `Display` e `Serialize` sempre redigem o token assinado. Use
/// [`StepUpProof::expose_token`] apenas no ponto de entrega ao cliente ou
/// verificação.
#[derive(Clone)]
pub struct StepUpProof {
    token: SecretString,
    scope: StepUpScope,
    workspace_id: String,
    user_id: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl StepUpProof {
    /// Expõe o token assinado somente na fronteira autorizada.
    pub fn expose_token(&self) -> &str {
        self.token.expose_secret()
    }

    /// Escopo vinculado à prova.
    pub fn scope(&self) -> StepUpScope {
        self.scope
    }

    /// Workspace vinculado à prova.
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Usuário vinculado à prova.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Instante de emissão (ms Unix).
    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }

    /// Instante de expiração (ms Unix).
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for StepUpProof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StepUpProof")
            .field("token", &REDACTED)
            .field("scope", &self.scope)
            .field("workspace_id", &self.workspace_id)
            .field("user_id", &self.user_id)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl fmt::Display for StepUpProof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "StepUpProof({REDACTED}, scope={})", self.scope)
    }
}

impl Serialize for StepUpProof {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("StepUpProof", 6)?;
        state.serialize_field("token", REDACTED)?;
        state.serialize_field("scope", &self.scope)?;
        state.serialize_field("workspaceId", &self.workspace_id)?;
        state.serialize_field("userId", &self.user_id)?;
        state.serialize_field("issuedAt", &self.issued_at_ms)?;
        state.serialize_field("expiresAt", &self.expires_at_ms)?;
        state.end()
    }
}

/// Metadados seguros devolvidos após validar/consumir uma prova de step-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedStepUp {
    /// Escopo confirmado.
    pub scope: StepUpScope,
    /// Workspace confirmado.
    pub workspace_id: String,
    /// Usuário confirmado.
    pub user_id: String,
    /// Instante de emissão (ms Unix).
    pub issued_at_ms: u64,
    /// Instante de expiração (ms Unix).
    pub expires_at_ms: u64,
}

/// Cache anti-replay de provas de step-up consumidas.
///
/// Armazena somente `sha256_base64url(nonce) -> expires_at_ms`, nunca o nonce
/// nem o token em claro. `Debug`, `Display` e `Serialize` expõem somente a
/// contagem de entradas.
#[derive(Clone, Default)]
pub struct StepUpReplayCache {
    consumed: HashMap<String, u64>,
}

impl StepUpReplayCache {
    /// Cache vazio.
    pub fn new() -> Self {
        Self::default()
    }

    /// Quantidade de nonces registrados (inclui ainda não podados).
    pub fn len(&self) -> usize {
        self.consumed.len()
    }

    /// Cache vazio?
    pub fn is_empty(&self) -> bool {
        self.consumed.is_empty()
    }

    /// Remove entradas vencidas em `now_ms` e devolve quantas saíram.
    pub fn prune(&mut self, now_ms: u64) -> usize {
        let before = self.consumed.len();
        self.consumed.retain(|_, expires_at| *expires_at > now_ms);
        before - self.consumed.len()
    }

    /// Hidrata entradas persistidas (`nonce_hash -> expires_at_ms`),
    /// descartando vencidas e falhando fechado acima do teto.
    pub fn hydrate(entries: Vec<(String, u64)>, now_ms: u64) -> Result<Self> {
        validate_now_ms(now_ms)?;
        let mut consumed: HashMap<String, u64> = HashMap::new();
        for (nonce_hash, expires_at_ms) in entries {
            if !is_exact_base64url_len(&nonce_hash, 32) {
                return Err(SecurityError::InvalidInput(
                    "Hash de nonce de step-up inválido.".into(),
                ));
            }
            if expires_at_ms <= now_ms {
                continue;
            }
            if expires_at_ms > MAX_SAFE_MS
                || expires_at_ms.saturating_sub(now_ms) > STEP_UP_MAX_TTL_MS
            {
                return Err(SecurityError::InvalidInput(
                    "Expiração de nonce de step-up fora do intervalo permitido.".into(),
                ));
            }
            if consumed.len() >= MAX_STEP_UP_CONSUMED_ENTRIES && !consumed.contains_key(&nonce_hash)
            {
                return Err(SecurityError::InvalidInput(
                    "Cache anti-replay de step-up excede o limite permitido.".into(),
                ));
            }
            consumed
                .entry(nonce_hash)
                .and_modify(|existing| *existing = (*existing).max(expires_at_ms))
                .or_insert(expires_at_ms);
        }
        Ok(Self { consumed })
    }

    /// Exporta os hashes não expirados para persistência externa pelo servidor.
    pub fn active_entries(&self, now_ms: u64) -> Vec<(String, u64)> {
        self.consumed
            .iter()
            .filter(|(_, expires_at)| **expires_at > now_ms)
            .map(|(hash, expires_at)| (hash.clone(), *expires_at))
            .collect()
    }
}

impl fmt::Debug for StepUpReplayCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StepUpReplayCache")
            .field("consumed_count", &self.consumed.len())
            .finish()
    }
}

impl fmt::Display for StepUpReplayCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "StepUpReplayCache(consumed_count={})",
            self.consumed.len()
        )
    }
}

impl Serialize for StepUpReplayCache {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("StepUpReplayCache", 1)?;
        state.serialize_field("consumedCount", &self.consumed.len())?;
        state.end()
    }
}

/// Emite uma prova de step-up assinada com HMAC-SHA256 e nonce de 24 bytes.
pub fn issue_step_up_proof(
    session_secret: &[u8],
    ctx: StepUpContext<'_>,
    ttl_ms: u64,
    now_ms: u64,
) -> Result<StepUpProof> {
    ensure_hmac_secret(session_secret)?;
    let mut session_id = Zeroizing::new(validate_session_id(ctx.session_id)?);
    let user_id = validate_identifier(ctx.user_id, "Identificador de usuário")?;
    let workspace_id = validate_workspace_id(ctx.workspace_id)?;
    let expires_at_ms = compute_expires_at(now_ms, ttl_ms, STEP_UP_MAX_TTL_MS)?;
    let mut nonce = Zeroizing::new(random_token_base64url(STEP_UP_NONCE_BYTES)?);
    let payload = StepUpTokenPayload {
        session_id: std::mem::take(&mut *session_id),
        user_id: user_id.clone(),
        workspace_id: workspace_id.clone(),
        scope: ctx.scope,
        nonce: std::mem::take(&mut *nonce),
        issued_at_ms: now_ms,
        expires_at_ms,
    };
    let token = sign_domain_token(session_secret, STEP_UP_TOKEN_DOMAIN, &payload)?;
    Ok(StepUpProof {
        token,
        scope: ctx.scope,
        workspace_id,
        user_id,
        issued_at_ms: now_ms,
        expires_at_ms,
    })
}

fn validate_step_up_token(
    session_secret: &[u8],
    token: &str,
    ctx: StepUpContext<'_>,
    now_ms: u64,
) -> Result<(VerifiedStepUp, Zeroizing<String>)> {
    ensure_hmac_secret(session_secret)?;
    if now_ms == 0 {
        return Err(SecurityError::StepUpRequired);
    }
    let payload: StepUpTokenPayload = verify_domain_token(
        session_secret,
        STEP_UP_TOKEN_DOMAIN,
        token,
        MAX_STEP_UP_TOKEN_BYTES,
    )
    .ok_or(SecurityError::StepUpRequired)?;

    let session_matches = constant_time_eq_str(&payload.session_id, ctx.session_id);
    let user_matches = constant_time_eq_str(&payload.user_id, ctx.user_id);
    let workspace_matches = constant_time_eq_str(&payload.workspace_id, ctx.workspace_id);
    let scope_matches = payload.scope == ctx.scope;
    let time_valid = is_valid_timestamp_pair(
        payload.issued_at_ms,
        payload.expires_at_ms,
        STEP_UP_MAX_TTL_MS,
        now_ms,
    );
    let nonce_valid = is_exact_base64url_len(&payload.nonce, STEP_UP_NONCE_BYTES);

    if !(session_matches
        && user_matches
        && workspace_matches
        && scope_matches
        && time_valid
        && nonce_valid)
    {
        return Err(SecurityError::StepUpRequired);
    }

    let nonce_hash = Zeroizing::new(sha256_base64url(payload.nonce.as_bytes()));
    let verified = VerifiedStepUp {
        scope: payload.scope,
        workspace_id: payload.workspace_id.clone(),
        user_id: payload.user_id.clone(),
        issued_at_ms: payload.issued_at_ms,
        expires_at_ms: payload.expires_at_ms,
    };
    Ok((verified, nonce_hash))
}

/// Verifica assinatura, vínculo (`session_id`, `user_id`, `workspace_id`,
/// `scope`), TTL e expiração sem consumir o nonce.
pub fn verify_step_up_proof(
    session_secret: &[u8],
    token: &str,
    ctx: StepUpContext<'_>,
    now_ms: u64,
) -> Result<VerifiedStepUp> {
    let (verified, _nonce_hash) = validate_step_up_token(session_secret, token, ctx, now_ms)?;
    Ok(verified)
}

/// Verifica a prova e também garante que o nonce ainda não foi consumido no
/// cache (sem inseri-lo).
pub fn verify_step_up_proof_with_cache(
    cache: &StepUpReplayCache,
    session_secret: &[u8],
    token: &str,
    ctx: StepUpContext<'_>,
    now_ms: u64,
) -> Result<VerifiedStepUp> {
    let (verified, nonce_hash) = validate_step_up_token(session_secret, token, ctx, now_ms)?;
    if cache
        .consumed
        .get(nonce_hash.as_str())
        .is_some_and(|expires_at| *expires_at > now_ms)
    {
        return Err(SecurityError::StepUpRequired);
    }
    Ok(verified)
}

/// Verifica e consome atomicamente uma prova de step-up (uso único).
///
/// Requisições inválidas não alteram o cache. Quando o cache atinge
/// [`MAX_STEP_UP_CONSUMED_ENTRIES`] após poda, falha fechado com
/// [`SecurityError::Throttled`] sem descartar nonces ainda vigentes.
pub fn consume_step_up_proof(
    cache: &mut StepUpReplayCache,
    session_secret: &[u8],
    token: &str,
    ctx: StepUpContext<'_>,
    now_ms: u64,
) -> Result<VerifiedStepUp> {
    let (verified, nonce_hash) = validate_step_up_token(session_secret, token, ctx, now_ms)?;
    cache.prune(now_ms);
    if cache.consumed.contains_key(nonce_hash.as_str()) {
        return Err(SecurityError::StepUpRequired);
    }
    if cache.consumed.len() >= MAX_STEP_UP_CONSUMED_ENTRIES {
        return Err(SecurityError::Throttled {
            retry_after_secs: 60,
        });
    }
    cache
        .consumed
        .insert(nonce_hash.to_string(), verified.expires_at_ms);
    Ok(verified)
}
