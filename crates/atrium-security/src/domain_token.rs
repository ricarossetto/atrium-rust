//! Utilitários internos de tokens HMAC com separação de domínio e validações
//! estruturais estritas compartilhadas por `mfa`, `step_up`, `account` e
//! `session_snapshot`.

use crate::crypto::MAX_SAFE_JS_INTEGER;
use crate::encoding::{base64url_decode, base64url_encode};
use crate::error::{Result, SecurityError};
use crate::judicial_credentials::{SecretString, MAX_WORKSPACE_ID_CHARS};
use crate::tokens::constant_time_eq_str;
use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::Sha256;
use zeroize::Zeroizing;

pub(crate) const REDACTED: &str = "<redigido>";
pub(crate) const MIN_HMAC_SECRET_BYTES: usize = 32;
pub(crate) const MAX_IDENTIFIER_CHARS: usize = 128;
pub(crate) const MAX_EMAIL_CHARS: usize = 254;
pub(crate) const MAX_EMAIL_LOCAL_CHARS: usize = 64;
pub(crate) const MAX_USERNAME_CHARS: usize = 32;
pub(crate) const MIN_USERNAME_CHARS: usize = 3;
pub(crate) const MAX_DISPLAY_NAME_CHARS: usize = 100;
pub(crate) const MIN_DISPLAY_NAME_CHARS: usize = 3;
pub(crate) const MAX_SAFE_MS: u64 = MAX_SAFE_JS_INTEGER as u64;

pub(crate) fn ensure_hmac_secret(secret: &[u8]) -> Result<()> {
    if secret.len() < MIN_HMAC_SECRET_BYTES {
        return Err(SecurityError::InvalidSessionSecret);
    }
    Ok(())
}

/// Assina um token com prefixo de domínio explícito:
/// `<domínio>.<base64url(JSON)>.<base64url(HMAC-SHA256(segredo, "<domínio>.<corpo>"))>`.
///
/// A inclusão do domínio tanto no prefixo quanto na entrada do MAC impede
/// confusão de tokens entre fluxos distintos (step-up, reset, convite, MFA)
/// mesmo quando assinados com o mesmo `AUTH_SESSION_SECRET`.
pub(crate) fn sign_domain_token<T: Serialize>(
    secret: &[u8],
    domain: &str,
    payload: &T,
) -> Result<SecretString> {
    ensure_hmac_secret(secret)?;
    let json = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|_| SecurityError::InvalidInput("Carga do token inválida.".into()))?,
    );
    let encoded = Zeroizing::new(base64url_encode(&json));
    let signing_input = Zeroizing::new(format!("{domain}.{}", encoded.as_str()));
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret).map_err(|_| SecurityError::InvalidSessionSecret)?;
    mac.update(signing_input.as_bytes());
    let signature = Zeroizing::new(base64url_encode(&mac.finalize().into_bytes()));
    Ok(SecretString::new(format!(
        "{}.{}",
        signing_input.as_str(),
        signature.as_str()
    )))
}

/// Verifica tamanho, formato exato, domínio, assinatura HMAC em tempo
/// constante e decodificação base64url exata antes de desserializar o JSON.
/// Qualquer falha devolve `None` (fail-closed uniforme).
pub(crate) fn verify_domain_token<T: DeserializeOwned>(
    secret: &[u8],
    domain: &str,
    token: &str,
    max_token_bytes: usize,
) -> Option<T> {
    if secret.len() < MIN_HMAC_SECRET_BYTES {
        return None;
    }
    if token.is_empty() || token.len() > max_token_bytes {
        return None;
    }
    if token
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return None;
    }
    let mut parts = token.split('.');
    let prefix = parts.next()?;
    let encoded = parts.next()?;
    let signature = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !constant_time_eq_str(prefix, domain) || encoded.is_empty() || signature.is_empty() {
        return None;
    }
    let signing_input = Zeroizing::new(format!("{prefix}.{encoded}"));
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
    mac.update(signing_input.as_bytes());
    let expected_signature = Zeroizing::new(base64url_encode(&mac.finalize().into_bytes()));
    if !constant_time_eq_str(signature, expected_signature.as_str()) {
        return None;
    }
    let decoded = Zeroizing::new(base64url_decode(encoded).ok()?);
    let reencoded = Zeroizing::new(base64url_encode(&decoded));
    if reencoded.as_str() != encoded {
        return None;
    }
    serde_json::from_slice(&decoded).ok()
}

pub(crate) fn validate_now_ms(now_ms: u64) -> Result<u64> {
    if now_ms == 0 || now_ms > MAX_SAFE_MS {
        return Err(SecurityError::InvalidInput(
            "Timestamp atual inválido.".into(),
        ));
    }
    Ok(now_ms)
}

pub(crate) fn compute_expires_at(now_ms: u64, ttl_ms: u64, max_ttl_ms: u64) -> Result<u64> {
    let now = validate_now_ms(now_ms)?;
    if ttl_ms == 0 || ttl_ms > max_ttl_ms {
        return Err(SecurityError::InvalidInput(
            "TTL fora do intervalo permitido.".into(),
        ));
    }
    let expires_at = now
        .checked_add(ttl_ms)
        .filter(|value| *value <= MAX_SAFE_MS)
        .ok_or_else(|| SecurityError::InvalidInput("Timestamp de expiração inválido.".into()))?;
    Ok(expires_at)
}

pub(crate) fn is_valid_timestamp_pair(
    issued_at_ms: u64,
    expires_at_ms: u64,
    max_ttl_ms: u64,
    now_ms: u64,
) -> bool {
    now_ms > 0
        && now_ms <= MAX_SAFE_MS
        && issued_at_ms > 0
        && expires_at_ms > issued_at_ms
        && expires_at_ms <= MAX_SAFE_MS
        && expires_at_ms.saturating_sub(issued_at_ms) <= max_ttl_ms
        && now_ms >= issued_at_ms
        && now_ms < expires_at_ms
}

pub(crate) fn validate_workspace_id(workspace_id: &str) -> Result<String> {
    if workspace_id.is_empty()
        || workspace_id.trim() != workspace_id
        || workspace_id.len() > MAX_WORKSPACE_ID_CHARS
        || workspace_id == "."
        || workspace_id == ".."
        || !workspace_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        || !workspace_id
            .bytes()
            .any(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(SecurityError::InvalidInput(
            "Identificador de workspace inválido.".into(),
        ));
    }
    Ok(workspace_id.to_owned())
}

pub(crate) fn validate_identifier(value: &str, label: &str) -> Result<String> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > MAX_IDENTIFIER_CHARS
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        || !value.bytes().any(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(SecurityError::InvalidInput(format!("{label} inválido.")));
    }
    Ok(value.to_owned())
}

pub(crate) fn validate_session_id(session_id: &str) -> Result<String> {
    if session_id.is_empty()
        || session_id.trim() != session_id
        || session_id.len() > MAX_IDENTIFIER_CHARS
        || !session_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(SecurityError::InvalidInput(
            "Identificador de sessão inválido.".into(),
        ));
    }
    Ok(session_id.to_owned())
}

pub(crate) fn normalize_username_strict(username: &str) -> Result<String> {
    let normalized = username.trim().to_ascii_lowercase();
    let len = normalized.chars().count();
    let valid = (MIN_USERNAME_CHARS..=MAX_USERNAME_CHARS).contains(&len)
        && normalized
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && normalized
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric());
    if !valid {
        return Err(SecurityError::InvalidInput(
            "Nome de usuário inválido (use 3 a 32 caracteres: letras, números, ponto, hífen ou sublinhado)."
                .into(),
        ));
    }
    Ok(normalized)
}

pub(crate) fn normalize_display_name(display_name: &str) -> Result<String> {
    let trimmed = display_name.trim();
    let len = trimmed.chars().count();
    if !(MIN_DISPLAY_NAME_CHARS..=MAX_DISPLAY_NAME_CHARS).contains(&len)
        || trimmed.chars().any(char::is_control)
    {
        return Err(SecurityError::InvalidInput(
            "Informe o nome completo (3 a 100 caracteres).".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn normalize_email(email: &str) -> Result<String> {
    let normalized = email.trim().to_ascii_lowercase();
    if normalized.len() < 3
        || normalized.len() > MAX_EMAIL_CHARS
        || normalized
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(SecurityError::InvalidInput("E-mail inválido.".into()));
    }
    let Some((local, domain)) = normalized.split_once('@') else {
        return Err(SecurityError::InvalidInput("E-mail inválido.".into()));
    };
    if domain.contains('@')
        || local.is_empty()
        || local.len() > MAX_EMAIL_LOCAL_CHARS
        || domain.len() < 3
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.split('.').any(str::is_empty)
    {
        return Err(SecurityError::InvalidInput("E-mail inválido.".into()));
    }
    Ok(normalized)
}

pub(crate) fn is_exact_base64url_len(value: &str, expected_bytes: usize) -> bool {
    let Ok(decoded) = base64url_decode(value) else {
        return false;
    };
    decoded.len() == expected_bytes && base64url_encode(&decoded) == value
}

pub(crate) fn clear_and_zeroize_strings(values: &mut Vec<String>) {
    use zeroize::Zeroize;
    for value in values.iter_mut() {
        value.zeroize();
    }
    values.clear();
}
