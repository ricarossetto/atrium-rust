//! Gestão completa de MFA da conta: ativação em duas etapas, desativação
//! verificada, rotação do segredo TOTP e regeneração de códigos de
//! recuperação.
//!
//! Reaproveita integralmente `crypto`, `totp`, `recovery`, `password` e
//! `judicial_credentials::{build_otpauth_uri, render_totp_qr_svg, SecretString}`
//! sem duplicar primitivas criptográficas. Segredos TOTP em repouso ficam
//! cifrados em AES-256-GCM; códigos de recuperação existem apenas como hashes
//! HMAC-SHA256 com salt próprio; `nonce` do desafio é guardado somente como
//! `sha256_base64url(nonce)`. `Debug`, `Display` e `Serialize` de todos os
//! tipos redigem segredos, hashes, salts, tokens e envelopes cifrados.

use crate::crypto::{decrypt_text, encrypt_text, AesGcmPayload, EncryptionKey};
use crate::domain_token::{
    clear_and_zeroize_strings, compute_expires_at, ensure_hmac_secret, is_exact_base64url_len,
    is_valid_timestamp_pair, sign_domain_token, validate_identifier, validate_now_ms,
    validate_workspace_id, verify_domain_token, REDACTED,
};
use crate::error::{Result, SecurityError};
use crate::judicial_credentials::{build_otpauth_uri, render_totp_qr_svg, SecretString};
use crate::password::verify_password;
use crate::recovery::{consume_recovery_code, generate_recovery_codes};
use crate::tokens::{
    constant_time_eq_str, random_token_base64url, sha256_base64url, SETUP_NONCE_BYTES,
};
use crate::totp::{generate_totp_secret, TotpReplayGuard};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Validade do desafio pendente de ativação ou rotação de MFA (10 minutos).
pub const MFA_ENROLL_TTL_MS: u64 = 10 * 60 * 1000;
/// Tentativas máximas de confirmação antes de descartar o desafio pendente.
pub const MFA_MAX_VERIFY_ATTEMPTS: u32 = 5;
/// Limite de bytes do token de desafio verificado antes de decodificar.
pub const MAX_MFA_TOKEN_BYTES: usize = 2048;
/// Prefixo de domínio HMAC do desafio de MFA.
pub const MFA_TOKEN_DOMAIN: &str = "atrium-mfa-enroll-v1";
/// Emissor padrão da URI `otpauth://totp/...`.
pub const DEFAULT_MFA_ISSUER: &str = "ATRIUM";

/// Finalidade do desafio de MFA pendente (impede reuso entre fluxos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaEnrollPurpose {
    /// Primeira ativação (ou reativação após desativação).
    Activate,
    /// Rotação do segredo TOTP mantendo MFA ativo até confirmar.
    Rotate,
}

impl fmt::Display for MfaEnrollPurpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Activate => formatter.write_str("activate"),
            Self::Rotate => formatter.write_str("rotate"),
        }
    }
}

/// Segundo fator apresentado pelo usuário. `Debug` e `Display` redigem o valor.
#[derive(Clone, Copy)]
pub enum MfaSecondFactor<'a> {
    /// Código TOTP de 6 dígitos.
    Totp(&'a str),
    /// Código de recuperação `DDDDD-DDDDD`.
    RecoveryCode(&'a str),
}

impl fmt::Debug for MfaSecondFactor<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Totp(_) => formatter.debug_tuple("Totp").field(&REDACTED).finish(),
            Self::RecoveryCode(_) => formatter
                .debug_tuple("RecoveryCode")
                .field(&REDACTED)
                .finish(),
        }
    }
}

impl fmt::Display for MfaSecondFactor<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "MfaSecondFactor({REDACTED})")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MfaEnrollTokenPayload {
    purpose: MfaEnrollPurpose,
    user_id: String,
    workspace_id: String,
    nonce: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl Drop for MfaEnrollTokenPayload {
    fn drop(&mut self) {
        self.user_id.zeroize();
        self.workspace_id.zeroize();
        self.nonce.zeroize();
    }
}

/// Registro persistível do desafio de ativação ou rotação de MFA.
///
/// Armazena o segredo TOTP apenas cifrado (`AesGcmPayload`) e o nonce apenas
/// como `sha256_base64url(nonce)`. `Debug`, `Display` e `Serialize` redigem os
/// campos sensíveis.
#[derive(Clone)]
pub struct PendingMfaEnroll {
    purpose: MfaEnrollPurpose,
    user_id: String,
    workspace_id: String,
    encrypted_totp: AesGcmPayload,
    nonce_hash: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
    verification_attempts: u32,
}

impl PendingMfaEnroll {
    /// Reconstrói um desafio a partir de campos persistidos.
    #[allow(clippy::too_many_arguments)]
    pub fn from_persisted(
        purpose: MfaEnrollPurpose,
        user_id: String,
        workspace_id: String,
        encrypted_totp: AesGcmPayload,
        nonce_hash: String,
        issued_at_ms: u64,
        expires_at_ms: u64,
        verification_attempts: u32,
    ) -> Result<Self> {
        let mut nonce_hash = Zeroizing::new(nonce_hash);
        let user_id = validate_identifier(&user_id, "Identificador de usuário")?;
        let workspace_id = validate_workspace_id(&workspace_id)?;
        if !is_exact_base64url_len(&nonce_hash, 32) {
            return Err(SecurityError::InvalidInput(
                "Hash de nonce de MFA inválido.".into(),
            ));
        }
        validate_now_ms(issued_at_ms)?;
        validate_now_ms(expires_at_ms)?;
        if expires_at_ms <= issued_at_ms
            || expires_at_ms.saturating_sub(issued_at_ms) > MFA_ENROLL_TTL_MS
        {
            return Err(SecurityError::InvalidInput(
                "Intervalo de validade do desafio de MFA inválido.".into(),
            ));
        }
        Ok(Self {
            purpose,
            user_id,
            workspace_id,
            encrypted_totp,
            nonce_hash: std::mem::take(&mut *nonce_hash),
            issued_at_ms,
            expires_at_ms,
            verification_attempts,
        })
    }

    /// Finalidade do desafio (`Activate` ou `Rotate`).
    pub fn purpose(&self) -> MfaEnrollPurpose {
        self.purpose
    }

    /// Usuário dono do desafio.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Workspace do desafio.
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Payload AES-256-GCM do segredo TOTP candidato.
    pub fn encrypted_totp(&self) -> &AesGcmPayload {
        &self.encrypted_totp
    }

    /// Hash SHA-256 base64url do nonce do desafio.
    pub fn nonce_hash(&self) -> &str {
        &self.nonce_hash
    }

    /// Emissão do desafio (ms Unix).
    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }

    /// Expiração do desafio (ms Unix).
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Tentativas já falhadas neste desafio.
    pub fn verification_attempts(&self) -> u32 {
        self.verification_attempts
    }
}

impl Drop for PendingMfaEnroll {
    fn drop(&mut self) {
        self.nonce_hash.zeroize();
    }
}

impl fmt::Debug for PendingMfaEnroll {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingMfaEnroll")
            .field("purpose", &self.purpose)
            .field("user_id", &self.user_id)
            .field("workspace_id", &self.workspace_id)
            .field("encrypted_totp", &REDACTED)
            .field("nonce_hash", &REDACTED)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("verification_attempts", &self.verification_attempts)
            .finish()
    }
}

impl fmt::Display for PendingMfaEnroll {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "PendingMfaEnroll(purpose={}, {REDACTED})",
            self.purpose
        )
    }
}

impl Serialize for PendingMfaEnroll {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("PendingMfaEnroll", 6)?;
        state.serialize_field("purpose", &self.purpose)?;
        state.serialize_field("userId", &self.user_id)?;
        state.serialize_field("workspaceId", &self.workspace_id)?;
        state.serialize_field("encryptedTotp", REDACTED)?;
        state.serialize_field("expiresAt", &self.expires_at_ms)?;
        state.serialize_field("verificationAttempts", &self.verification_attempts)?;
        state.end()
    }
}

/// Estado público (sem segredos) do MFA de uma conta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicMfaStatus {
    /// MFA está ativo?
    pub enabled: bool,
    /// Quantidade de códigos de recuperação ainda disponíveis.
    pub recovery_codes_remaining: usize,
    /// Há desafio pendente de ativação ou rotação?
    pub has_pending_enroll: bool,
    /// Último passo TOTP consumido (anti-replay monotônico).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_step: Option<u64>,
}

/// Estado interno de MFA de uma conta.
///
/// `Drop` zera `recovery_salt` e cada hash de recuperação; `Debug`, `Display`
/// e `Serialize` nunca expõem o envelope TOTP, o salt, os hashes ou o nonce
/// pendente.
#[derive(Clone, Default)]
pub struct MfaConfig {
    enabled: bool,
    encrypted_totp: Option<AesGcmPayload>,
    recovery_salt: Option<String>,
    recovery_hashes: Vec<String>,
    replay_guard: TotpReplayGuard,
    pending: Option<PendingMfaEnroll>,
}

impl MfaConfig {
    /// Conta inicialmente sem MFA.
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Reconstrói o estado a partir dos campos persistidos em `security.json`.
    pub fn from_persisted(
        enabled: bool,
        encrypted_totp: Option<AesGcmPayload>,
        recovery_salt: Option<String>,
        recovery_hashes: Vec<String>,
        last_used_step: Option<u64>,
        pending: Option<PendingMfaEnroll>,
    ) -> Result<Self> {
        if enabled && encrypted_totp.is_none() {
            return Err(SecurityError::InvalidInput(
                "Estado de MFA inconsistente: MFA ativo sem segredo TOTP cifrado.".into(),
            ));
        }
        Ok(Self {
            enabled,
            encrypted_totp,
            recovery_salt,
            recovery_hashes,
            replay_guard: TotpReplayGuard::new(last_used_step),
            pending,
        })
    }

    /// MFA está ativo?
    pub fn is_enabled(&self) -> bool {
        self.enabled && self.encrypted_totp.is_some()
    }

    /// Payload AES-256-GCM do segredo TOTP atual, se configurado.
    pub fn encrypted_totp(&self) -> Option<&AesGcmPayload> {
        self.encrypted_totp.as_ref()
    }

    /// Salt base64 dos códigos de recuperação atuais.
    pub fn recovery_salt(&self) -> Option<&str> {
        self.recovery_salt.as_deref()
    }

    /// Hashes HMAC-SHA256 base64url dos códigos de recuperação remanescentes.
    pub fn recovery_hashes(&self) -> &[String] {
        &self.recovery_hashes
    }

    /// Quantidade de códigos de recuperação ainda válidos.
    pub fn recovery_codes_remaining(&self) -> usize {
        self.recovery_hashes.len()
    }

    /// Guarda anti-replay (último passo TOTP consumido).
    pub fn replay_guard(&self) -> &TotpReplayGuard {
        &self.replay_guard
    }

    /// Desafio pendente de ativação ou rotação, se houver.
    pub fn pending_enroll(&self) -> Option<&PendingMfaEnroll> {
        self.pending.as_ref()
    }

    /// Visão pública sem segredos.
    pub fn public_status(&self) -> PublicMfaStatus {
        PublicMfaStatus {
            enabled: self.is_enabled(),
            recovery_codes_remaining: self.recovery_hashes.len(),
            has_pending_enroll: self.pending.is_some(),
            last_used_step: self.replay_guard.last_used_step,
        }
    }

    fn clear_recovery_material(&mut self) {
        if let Some(mut salt) = self.recovery_salt.take() {
            salt.zeroize();
        }
        clear_and_zeroize_strings(&mut self.recovery_hashes);
    }
}

impl Drop for MfaConfig {
    fn drop(&mut self) {
        self.clear_recovery_material();
    }
}

impl fmt::Debug for MfaConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MfaConfig")
            .field("enabled", &self.is_enabled())
            .field(
                "encrypted_totp",
                &self.encrypted_totp.as_ref().map(|_| REDACTED),
            )
            .field(
                "recovery_salt",
                &self.recovery_salt.as_ref().map(|_| REDACTED),
            )
            .field("recovery_codes_remaining", &self.recovery_hashes.len())
            .field("last_used_step", &self.replay_guard.last_used_step)
            .field("pending", &self.pending)
            .finish()
    }
}

impl fmt::Display for MfaConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "MfaConfig(enabled={}, recovery_codes_remaining={})",
            self.is_enabled(),
            self.recovery_hashes.len()
        )
    }
}

impl Serialize for MfaConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.public_status().serialize(serializer)
    }
}

/// Desafio emitido ao iniciar ativação ou rotação de MFA.
///
/// Todos os segredos usam [`SecretString`] e são redigidos em `Debug`,
/// `Display` e `Serialize`. Entregue ao titular uma única vez na sessão
/// autenticada e nunca registre em log.
#[derive(Clone)]
pub struct MfaEnrollChallenge {
    purpose: MfaEnrollPurpose,
    enroll_token: SecretString,
    manual_secret: SecretString,
    otpauth_uri: SecretString,
    expires_at_ms: u64,
}

impl MfaEnrollChallenge {
    /// Finalidade do desafio (`Activate` ou `Rotate`).
    pub fn purpose(&self) -> MfaEnrollPurpose {
        self.purpose
    }

    /// Token assinado exigido em [`confirm_mfa_enroll`].
    pub fn expose_enroll_token(&self) -> &str {
        self.enroll_token.expose_secret()
    }

    /// Segredo TOTP em base32 para cadastro manual no autenticador.
    pub fn expose_manual_secret(&self) -> &str {
        self.manual_secret.expose_secret()
    }

    /// URI `otpauth://totp/...` completa para o autenticador.
    pub fn expose_otpauth_uri(&self) -> &str {
        self.otpauth_uri.expose_secret()
    }

    /// Instante de expiração do desafio (ms Unix).
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Renderiza o QR Code SVG (embrulhado em [`SecretString`], pois contém o
    /// segredo TOTP).
    pub fn qr_svg(&self) -> Result<SecretString> {
        render_totp_qr_svg(self.otpauth_uri.expose_secret()).map(SecretString::new)
    }
}

impl fmt::Debug for MfaEnrollChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MfaEnrollChallenge")
            .field("purpose", &self.purpose)
            .field("enroll_token", &REDACTED)
            .field("manual_secret", &REDACTED)
            .field("otpauth_uri", &REDACTED)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl fmt::Display for MfaEnrollChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "MfaEnrollChallenge(purpose={}, {REDACTED})",
            self.purpose
        )
    }
}

impl Serialize for MfaEnrollChallenge {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("MfaEnrollChallenge", 5)?;
        state.serialize_field("purpose", &self.purpose)?;
        state.serialize_field("enrollToken", REDACTED)?;
        state.serialize_field("manualSecret", REDACTED)?;
        state.serialize_field("otpauthUri", REDACTED)?;
        state.serialize_field("expiresAt", &self.expires_at_ms)?;
        state.end()
    }
}

/// Resultado da confirmação de ativação ou rotação de MFA.
///
/// Os códigos de recuperação em claro aparecem aqui uma única vez e são
/// redigidos em `Debug`, `Display` e `Serialize`.
#[derive(Clone)]
pub struct MfaActivationResult {
    recovery_codes: Vec<SecretString>,
    last_used_step: u64,
    rotated: bool,
}

impl MfaActivationResult {
    /// Novos códigos de recuperação (`DDDDD-DDDDD`) para exibição única.
    pub fn recovery_codes(&self) -> &[SecretString] {
        &self.recovery_codes
    }

    /// Último passo TOTP consumido na confirmação.
    pub fn last_used_step(&self) -> u64 {
        self.last_used_step
    }

    /// `true` quando foi uma rotação de MFA já ativo.
    pub fn rotated(&self) -> bool {
        self.rotated
    }
}

impl fmt::Debug for MfaActivationResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MfaActivationResult")
            .field("recovery_codes", &REDACTED)
            .field("recovery_codes_count", &self.recovery_codes.len())
            .field("last_used_step", &self.last_used_step)
            .field("rotated", &self.rotated)
            .finish()
    }
}

impl fmt::Display for MfaActivationResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "MfaActivationResult(rotated={}, recovery_codes={REDACTED})",
            self.rotated
        )
    }
}

impl Serialize for MfaActivationResult {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("MfaActivationResult", 4)?;
        state.serialize_field("recoveryCodes", REDACTED)?;
        state.serialize_field("recoveryCodesCount", &self.recovery_codes.len())?;
        state.serialize_field("lastUsedStep", &self.last_used_step)?;
        state.serialize_field("rotated", &self.rotated)?;
        state.end()
    }
}

#[allow(clippy::too_many_arguments)]
fn create_pending_challenge(
    config: &mut MfaConfig,
    key: &EncryptionKey,
    session_secret: &[u8],
    user_id: &str,
    workspace_id: &str,
    account_label: &str,
    issuer: &str,
    purpose: MfaEnrollPurpose,
    now_ms: u64,
) -> Result<MfaEnrollChallenge> {
    ensure_hmac_secret(session_secret)?;
    let user_id = validate_identifier(user_id, "Identificador de usuário")?;
    let workspace_id = validate_workspace_id(workspace_id)?;
    let expires_at_ms = compute_expires_at(now_ms, MFA_ENROLL_TTL_MS, MFA_ENROLL_TTL_MS)?;

    let effective_issuer = if issuer.trim().is_empty() {
        DEFAULT_MFA_ISSUER
    } else {
        issuer
    };
    let mut secret = Zeroizing::new(generate_totp_secret());
    let mut otpauth_uri =
        Zeroizing::new(build_otpauth_uri(effective_issuer, account_label, &secret)?);
    let encrypted_totp = encrypt_text(key, &secret)?;
    let mut nonce = Zeroizing::new(random_token_base64url(SETUP_NONCE_BYTES)?);
    let nonce_hash = sha256_base64url(nonce.as_bytes());
    let payload = MfaEnrollTokenPayload {
        purpose,
        user_id: user_id.clone(),
        workspace_id: workspace_id.clone(),
        nonce: std::mem::take(&mut *nonce),
        issued_at_ms: now_ms,
        expires_at_ms,
    };
    let enroll_token = sign_domain_token(session_secret, MFA_TOKEN_DOMAIN, &payload)?;

    config.pending = Some(PendingMfaEnroll {
        purpose,
        user_id,
        workspace_id,
        encrypted_totp,
        nonce_hash,
        issued_at_ms: now_ms,
        expires_at_ms,
        verification_attempts: 0,
    });
    Ok(MfaEnrollChallenge {
        purpose,
        enroll_token,
        manual_secret: SecretString::new(std::mem::take(&mut *secret)),
        otpauth_uri: SecretString::new(std::mem::take(&mut *otpauth_uri)),
        expires_at_ms,
    })
}

/// Inicia a ativação de MFA para uma conta ainda sem MFA ativo.
///
/// O segredo TOTP é salvo somente cifrado com `key`; o `enroll_token` devolvido
/// vincula `user_id`, `workspace_id`, `purpose`, nonce e expiração (10 min).
#[allow(clippy::too_many_arguments)]
pub fn begin_mfa_enroll(
    config: &mut MfaConfig,
    key: &EncryptionKey,
    session_secret: &[u8],
    user_id: &str,
    workspace_id: &str,
    account_label: &str,
    issuer: &str,
    now_ms: u64,
) -> Result<MfaEnrollChallenge> {
    if config.is_enabled() {
        return Err(SecurityError::AccountConflict(
            "MFA já está ativado nesta conta. Use a rotação de TOTP.".into(),
        ));
    }
    create_pending_challenge(
        config,
        key,
        session_secret,
        user_id,
        workspace_id,
        account_label,
        issuer,
        MfaEnrollPurpose::Activate,
        now_ms,
    )
}

/// Inicia a rotação do segredo TOTP de uma conta com MFA ativo, exigindo um
/// segundo fator atual válido (TOTP anti-replay ou código de recuperação).
///
/// O segredo atual e os códigos de recuperação permanecem válidos até que o
/// usuário confirme o novo segredo em [`confirm_mfa_enroll`], evitando
/// bloqueio acidental se o cadastro for abandonado.
#[allow(clippy::too_many_arguments)]
pub fn rotate_mfa_totp(
    config: &mut MfaConfig,
    key: &EncryptionKey,
    session_secret: &[u8],
    user_id: &str,
    workspace_id: &str,
    account_label: &str,
    issuer: &str,
    current_second_factor: MfaSecondFactor<'_>,
    now_ms: u64,
) -> Result<MfaEnrollChallenge> {
    ensure_hmac_secret(session_secret)?;
    validate_now_ms(now_ms)?;
    let user_id = validate_identifier(user_id, "Identificador de usuário")?;
    let workspace_id = validate_workspace_id(workspace_id)?;
    if !config.is_enabled() {
        return Err(SecurityError::AccountConflict(
            "MFA não está ativado nesta conta.".into(),
        ));
    }
    let mut working = config.clone();
    verify_mfa_second_factor(&mut working, key, current_second_factor, now_ms)?;
    let challenge = create_pending_challenge(
        &mut working,
        key,
        session_secret,
        &user_id,
        &workspace_id,
        account_label,
        issuer,
        MfaEnrollPurpose::Rotate,
        now_ms,
    )?;
    *config = working;
    Ok(challenge)
}

/// Confirma o desafio de ativação ou rotação com um código TOTP anti-replay.
///
/// Em caso de sucesso, substitui o segredo TOTP (se rotação), gera 8 novos
/// códigos de recuperação invalidando todos os anteriores, avança
/// `totpLastUsedStep` e remove o desafio pendente (uso único).
#[allow(clippy::too_many_arguments)]
pub fn confirm_mfa_enroll(
    config: &mut MfaConfig,
    key: &EncryptionKey,
    session_secret: &[u8],
    user_id: &str,
    workspace_id: &str,
    enroll_token: &str,
    totp_code: &str,
    now_ms: u64,
) -> Result<MfaActivationResult> {
    ensure_hmac_secret(session_secret)?;
    validate_now_ms(now_ms)?;

    let Some(pending) = config.pending.as_ref() else {
        return Err(SecurityError::Unauthenticated);
    };
    if now_ms >= pending.expires_at_ms {
        config.pending = None;
        return Err(SecurityError::Unauthenticated);
    }
    if pending.verification_attempts >= MFA_MAX_VERIFY_ATTEMPTS {
        config.pending = None;
        return Err(SecurityError::Throttled {
            retry_after_secs: 60,
        });
    }
    if !constant_time_eq_str(&pending.user_id, user_id)
        || !constant_time_eq_str(&pending.workspace_id, workspace_id)
    {
        return Err(SecurityError::Unauthenticated);
    }
    let payload: MfaEnrollTokenPayload = verify_domain_token(
        session_secret,
        MFA_TOKEN_DOMAIN,
        enroll_token,
        MAX_MFA_TOKEN_BYTES,
    )
    .ok_or(SecurityError::Unauthenticated)?;

    let nonce_hash = Zeroizing::new(sha256_base64url(payload.nonce.as_bytes()));
    let matches = payload.purpose == pending.purpose
        && constant_time_eq_str(&payload.user_id, &pending.user_id)
        && constant_time_eq_str(&payload.workspace_id, &pending.workspace_id)
        && payload.issued_at_ms == pending.issued_at_ms
        && payload.expires_at_ms == pending.expires_at_ms
        && constant_time_eq_str(nonce_hash.as_str(), &pending.nonce_hash)
        && is_valid_timestamp_pair(
            payload.issued_at_ms,
            payload.expires_at_ms,
            MFA_ENROLL_TTL_MS,
            now_ms,
        );
    if !matches {
        return Err(SecurityError::Unauthenticated);
    }
    match pending.purpose {
        MfaEnrollPurpose::Activate if config.is_enabled() => {
            config.pending = None;
            return Err(SecurityError::AccountConflict(
                "MFA já está ativado nesta conta.".into(),
            ));
        }
        MfaEnrollPurpose::Rotate if !config.is_enabled() => {
            config.pending = None;
            return Err(SecurityError::AccountConflict(
                "MFA não está ativado nesta conta.".into(),
            ));
        }
        _ => {}
    }

    let secret = Zeroizing::new(decrypt_text(key, &pending.encrypted_totp)?);
    let mut next_guard = config.replay_guard.clone();
    let step = match next_guard.verify_and_consume(&secret, totp_code, now_ms) {
        Ok(step) => step,
        Err(_) => {
            if let Some(current_pending) = config.pending.as_mut() {
                current_pending.verification_attempts =
                    current_pending.verification_attempts.saturating_add(1);
                if current_pending.verification_attempts >= MFA_MAX_VERIFY_ATTEMPTS {
                    config.pending = None;
                }
            }
            return Err(SecurityError::Unauthenticated);
        }
    };

    let generated = generate_recovery_codes()?;
    let recovery_codes: Vec<SecretString> =
        generated.codes.into_iter().map(SecretString::new).collect();
    let pending = config
        .pending
        .take()
        .ok_or(SecurityError::Unauthenticated)?;
    let rotated = pending.purpose == MfaEnrollPurpose::Rotate;
    let encrypted_totp = pending.encrypted_totp.clone();
    drop(pending);

    config.clear_recovery_material();
    config.enabled = true;
    config.encrypted_totp = Some(encrypted_totp);
    config.recovery_salt = Some(generated.salt_base64);
    config.recovery_hashes = generated.hashes_base64url;
    config.replay_guard = next_guard;

    Ok(MfaActivationResult {
        recovery_codes,
        last_used_step: step,
        rotated,
    })
}

/// Verifica e consome um segundo fator (passo TOTP monotônico ou código de
/// recuperação de uso único) sem mutar `config` em caso de falha.
pub fn verify_mfa_second_factor(
    config: &mut MfaConfig,
    key: &EncryptionKey,
    second_factor: MfaSecondFactor<'_>,
    now_ms: u64,
) -> Result<()> {
    validate_now_ms(now_ms)?;
    if !config.is_enabled() {
        return Err(SecurityError::Unauthenticated);
    }
    match second_factor {
        MfaSecondFactor::Totp(code) => {
            let encrypted = config
                .encrypted_totp
                .as_ref()
                .ok_or(SecurityError::Unauthenticated)?;
            let secret = Zeroizing::new(decrypt_text(key, encrypted)?);
            let mut next_guard = config.replay_guard.clone();
            next_guard
                .verify_and_consume(&secret, code, now_ms)
                .map_err(|_| SecurityError::Unauthenticated)?;
            config.replay_guard = next_guard;
            Ok(())
        }
        MfaSecondFactor::RecoveryCode(code) => {
            let salt = config
                .recovery_salt
                .as_deref()
                .ok_or(SecurityError::Unauthenticated)?;
            let mut hashes = config.recovery_hashes.clone();
            let ok = consume_recovery_code(code, salt, &mut hashes);
            if !ok {
                clear_and_zeroize_strings(&mut hashes);
                return Err(SecurityError::Unauthenticated);
            }
            clear_and_zeroize_strings(&mut config.recovery_hashes);
            config.recovery_hashes = hashes;
            Ok(())
        }
    }
}

/// Desativa o MFA exigindo senha atual (scrypt em tempo constante) e segundo
/// fator válido (TOTP anti-replay ou código de recuperação de uso único).
///
/// Preserva `totpLastUsedStep` para impedir replay caso o MFA seja reativado.
pub fn disable_mfa(
    config: &mut MfaConfig,
    key: &EncryptionKey,
    password_salt: &str,
    password_hash: &str,
    current_password: &str,
    second_factor: MfaSecondFactor<'_>,
    now_ms: u64,
) -> Result<()> {
    validate_now_ms(now_ms)?;
    if !verify_password(current_password, password_salt, password_hash) {
        return Err(SecurityError::Unauthenticated);
    }
    if !config.is_enabled() {
        return Err(SecurityError::AccountConflict(
            "MFA não está ativado nesta conta.".into(),
        ));
    }
    let mut working = config.clone();
    verify_mfa_second_factor(&mut working, key, second_factor, now_ms)?;
    working.enabled = false;
    working.encrypted_totp = None;
    working.clear_recovery_material();
    working.pending = None;
    *config = working;
    Ok(())
}

/// Regenera os 8 códigos de recuperação, invalidando e zerando todos os
/// hashes anteriores. Exige MFA ativo e segundo fator válido.
pub fn regenerate_recovery_codes(
    config: &mut MfaConfig,
    key: &EncryptionKey,
    second_factor: MfaSecondFactor<'_>,
    now_ms: u64,
) -> Result<Vec<SecretString>> {
    validate_now_ms(now_ms)?;
    if !config.is_enabled() {
        return Err(SecurityError::AccountConflict(
            "MFA não está ativado nesta conta.".into(),
        ));
    }
    let mut working = config.clone();
    verify_mfa_second_factor(&mut working, key, second_factor, now_ms)?;
    let generated = generate_recovery_codes()?;
    let codes: Vec<SecretString> = generated.codes.into_iter().map(SecretString::new).collect();
    working.clear_recovery_material();
    working.recovery_salt = Some(generated.salt_base64);
    working.recovery_hashes = generated.hashes_base64url;
    *config = working;
    Ok(codes)
}
