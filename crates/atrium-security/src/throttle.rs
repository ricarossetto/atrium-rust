//! Throttle de autenticação persistido em `security.json`, portado de
//! `lib/security.mjs` (`LOGIN_BUCKET_SPECS`, `assertLoginAllowed`,
//! `registerLoginAttempt`, `recordLoginFailure`, `clearLoginAttempts`,
//! `pruneLoginAttempts`, hidratação e serialização).
//!
//! Três barreiras independentes no login: par endereço+usuário (`attempt`),
//! conta normalizada (`account`, anti-spraying distribuído) e endereço de
//! origem (`address`, anti-spraying com muitos usuários). O bloqueio é
//! progressivo: dobra a cada reincidência até 60 min. O sucesso limpa
//! `attempt`/`account`, mas não o balde global do endereço.
//!
//! O endereço de origem é SEMPRE o do socket (`remoteAddress`); este crate
//! não lê nem aceita `X-Forwarded-For`, `CF-Connecting-IP` ou `X-Real-IP` —
//! cabeçalhos controláveis pelo cliente nunca decidem o controle. A chave
//! persistida é o texto do map `loginAttempts` em `security.json`, com
//! `{ count, resetAt, blockedUntil, strikes }` por chave, e o bloqueio
//! sobrevive ao reinício (a hidratação ocorre antes do primeiro save).

use crate::error::{Result, SecurityError};
use crate::fs_hardening::{read_bytes_limited_no_symlink, write_private_atomic};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::Path;

/// Teto máximo de tamanho para leitura/gravação de `security.json` (4 MiB).
pub const MAX_SECURITY_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Janela de contagem das tentativas: 15 minutos.
pub const LOGIN_WINDOW_MS: u64 = 15 * 60 * 1000;
/// Teto do par endereço+usuário: 5 falhas.
pub const LOGIN_MAX_FAILURES: u64 = 5;
/// Teto por conta normalizada: 10 falhas.
pub const LOGIN_ACCOUNT_MAX_FAILURES: u64 = 10;
/// Teto por endereço de origem: 20 falhas.
pub const LOGIN_ADDRESS_MAX_FAILURES: u64 = 20;
/// Bloqueio base: 15 minutos.
pub const LOGIN_BLOCK_MS: u64 = 15 * 60 * 1000;
/// Bloqueio máximo após reincidências: 60 minutos.
pub const LOGIN_MAX_BLOCK_MS: u64 = 60 * 60 * 1000;
/// Teto de entradas persistidas em `loginAttempts`.
pub const LOGIN_ATTEMPT_MAX_ENTRIES: usize = 2000;
/// Teto de tentativas de setup por endereço.
pub const SETUP_MAX_ATTEMPTS_PER_ADDRESS: u64 = 10;

/// Parâmetros de um balde de throttle (espelho de `LOGIN_BUCKET_SPECS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketSpec {
    /// Janela de contagem em ms.
    pub window_ms: u64,
    /// Falhas que disparam o bloqueio.
    pub max_failures: u64,
    /// Duração base do bloqueio em ms.
    pub base_block_ms: u64,
    /// Duração máxima do bloqueio em ms.
    pub max_block_ms: u64,
}

const ATTEMPT_SPEC: BucketSpec = BucketSpec {
    window_ms: LOGIN_WINDOW_MS,
    max_failures: LOGIN_MAX_FAILURES,
    base_block_ms: LOGIN_BLOCK_MS,
    max_block_ms: LOGIN_MAX_BLOCK_MS,
};
const ACCOUNT_SPEC: BucketSpec = BucketSpec {
    window_ms: LOGIN_WINDOW_MS,
    max_failures: LOGIN_ACCOUNT_MAX_FAILURES,
    base_block_ms: LOGIN_BLOCK_MS,
    max_block_ms: LOGIN_MAX_BLOCK_MS,
};
const ADDRESS_SPEC: BucketSpec = BucketSpec {
    window_ms: LOGIN_WINDOW_MS,
    max_failures: LOGIN_ADDRESS_MAX_FAILURES,
    base_block_ms: LOGIN_BLOCK_MS,
    max_block_ms: LOGIN_MAX_BLOCK_MS,
};
const SETUP_SPEC: BucketSpec = BucketSpec {
    window_ms: LOGIN_WINDOW_MS,
    max_failures: SETUP_MAX_ATTEMPTS_PER_ADDRESS,
    base_block_ms: LOGIN_BLOCK_MS,
    max_block_ms: LOGIN_MAX_BLOCK_MS,
};
const MFA_SPEC: BucketSpec = ATTEMPT_SPEC;
const FACTORY_RESET_SPEC: BucketSpec = ATTEMPT_SPEC;
const PASSWORD_CHANGE_SPEC: BucketSpec = ATTEMPT_SPEC;

/// Especificação do balde pelo prefixo da chave (`attempt:`, `account:`,
/// `address:`, `setup:`, `mfa:`, `factoryReset:`, `passwordChange:`; qualquer
/// outro prefixo cai em `attempt`, como `reauth:` no Senda).
pub fn login_bucket_spec(key: &str) -> BucketSpec {
    let prefix = key.split(':').next().unwrap_or("");
    match prefix {
        "attempt" => ATTEMPT_SPEC,
        "account" => ACCOUNT_SPEC,
        "address" => ADDRESS_SPEC,
        "setup" => SETUP_SPEC,
        "mfa" => MFA_SPEC,
        "factoryReset" => FACTORY_RESET_SPEC,
        "passwordChange" => PASSWORD_CHANGE_SPEC,
        _ => ATTEMPT_SPEC,
    }
}

/// Registro persistido por chave (`{ count, resetAt, blockedUntil, strikes }`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitRecord {
    /// Falhas contadas na janela atual.
    pub count: u64,
    /// Fim da janela (ms Unix).
    #[serde(rename = "resetAt")]
    pub reset_at: u64,
    /// Fim do bloqueio (ms Unix); `0` quando não bloqueado.
    #[serde(rename = "blockedUntil", default)]
    pub blocked_until: u64,
    /// Reincidências (dobram o bloqueio até o teto).
    #[serde(default)]
    pub strikes: u64,
}

/// Conjunto de baldes de tentativas de autenticação.
///
/// Serializa diretamente como o objeto `loginAttempts` de `security.json`
/// (`BTreeMap` para saída determinística). O chamador persiste o objeto no
/// arquivo com [`save_login_attempts_to_security_file`] ou via
/// [`LoginAttempts::write_to_security_state`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LoginAttempts {
    records: BTreeMap<String, LimitRecord>,
}

impl LoginAttempts {
    /// Mapa vazio.
    pub fn new() -> Self {
        Self::default()
    }

    /// Quantidade de chaves ativas.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Sem chaves?
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Registro de uma chave, se existir.
    pub fn get(&self, key: &str) -> Option<&LimitRecord> {
        self.records.get(key)
    }

    /// Mapa completo (leitura).
    pub fn records(&self) -> &BTreeMap<String, LimitRecord> {
        &self.records
    }

    /// Hidrata a partir do objeto **completo** de estado de `security.json`,
    /// lendo o campo `loginAttempts`.
    ///
    /// Não aceita o mapa direto: se o `Value` recebido for apenas
    /// `{ "attempt:...": { ... } }` sem o campo `loginAttempts`, devolve mapa
    /// vazio e `changed = false`. Para um `Value` que já seja o mapa direto
    /// use [`LoginAttempts::hydrate_map`].
    ///
    /// Segue `hydrateLoginAttempts`: chave ausente/inválida ou entrada
    /// corrompida/vencida é descartada; entradas com `now >= resetAt &&
    /// blockedUntil <= now` são removidas. Devolve `(mapa, changed)`.
    pub fn hydrate_from_security_state(state: &Value, now_ms: u64) -> (Self, bool) {
        let Some(raw) = state.get("loginAttempts") else {
            return (Self::new(), false);
        };
        let Some(object) = raw.as_object() else {
            return (Self::new(), true);
        };
        let mut attempts = Self::new();
        let mut changed = false;
        for (key, value) in object {
            let Some(record) = parse_limit_record(value) else {
                changed = true;
                continue;
            };
            if now_ms >= record.reset_at && record.blocked_until <= now_ms {
                changed = true;
                continue;
            }
            attempts.records.insert(key.clone(), record);
        }
        let before_prune = attempts.records.len();
        attempts.prune(now_ms);
        if attempts.records.len() != before_prune {
            changed = true;
        }
        (attempts, changed)
    }

    /// Hidrata diretamente do mapa `loginAttempts` (um objeto
    /// `{ "<chave>": { count, resetAt, blockedUntil, strikes } }`, sem o
    /// envelope `security.json`), com a mesma tolerância de entradas.
    pub fn hydrate_map(map: &Value, now_ms: u64) -> (Self, bool) {
        let Some(object) = map.as_object() else {
            return (Self::new(), true);
        };
        let mut attempts = Self::new();
        let mut changed = false;
        for (key, value) in object {
            let Some(record) = parse_limit_record(value) else {
                changed = true;
                continue;
            };
            if now_ms >= record.reset_at && record.blocked_until <= now_ms {
                changed = true;
                continue;
            }
            attempts.records.insert(key.clone(), record);
        }
        let before_prune = attempts.records.len();
        attempts.prune(now_ms);
        if attempts.records.len() != before_prune {
            changed = true;
        }
        (attempts, changed)
    }

    /// Grava o mapa no campo `loginAttempts` de um objeto de estado de
    /// `security.json`, preservando os demais campos.
    pub fn write_to_security_state(&self, state: &mut Value) -> Result<()> {
        let object = state.as_object_mut().ok_or_else(|| {
            SecurityError::InvalidInput("Estado de segurança deve ser um objeto JSON.".into())
        })?;
        let value = serde_json::to_value(self).map_err(|_| {
            SecurityError::InvalidInput("Tentativas não puderam ser serializadas.".into())
        })?;
        object.insert("loginAttempts".to_owned(), value);
        Ok(())
    }

    /// Remove entradas vencidas e aplica o teto [`LOGIN_ATTEMPT_MAX_ENTRIES`]
    /// sem nunca evictar entradas com bloqueio ativo (`blocked_until > now_ms`).
    /// Entre entradas não bloqueadas, evicta primeiro baldes não-`address:` e
    /// com menor `reset_at` (mais próximos de expirar).
    pub fn prune(&mut self, now_ms: u64) {
        self.records
            .retain(|_, attempt| !(now_ms >= attempt.reset_at && attempt.blocked_until <= now_ms));
        if self.records.len() > LOGIN_ATTEMPT_MAX_ENTRIES {
            let excess = self.records.len() - LOGIN_ATTEMPT_MAX_ENTRIES;
            let mut candidates: Vec<(bool, u64, String)> = self
                .records
                .iter()
                .filter(|(_, attempt)| attempt.blocked_until <= now_ms)
                .map(|(key, attempt)| (key.starts_with("address:"), attempt.reset_at, key.clone()))
                .collect();
            candidates.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
            });
            for (_, _, key) in candidates.into_iter().take(excess) {
                self.records.remove(&key);
            }
        }
    }

    /// Segundos restantes de bloqueio para a chave (`None` se liberada).
    pub fn retry_after_secs(&self, key: &str, now_ms: u64) -> Option<u64> {
        let attempt = self.records.get(key)?;
        if attempt.blocked_until > now_ms {
            let remaining = attempt.blocked_until - now_ms;
            return Some(remaining.div_ceil(1000));
        }
        None
    }

    /// `true` se a chave está bloqueada neste instante.
    pub fn is_blocked(&self, key: &str, now_ms: u64) -> bool {
        self.retry_after_secs(key, now_ms).is_some()
    }

    /// Equivalente a `assertLoginAllowed`: poda, confere bloqueio e devolve
    /// `Throttled { retry_after_secs }` (HTTP 429 + `Retry-After`) se ativo.
    pub fn assert_allowed(&mut self, key: &str, now_ms: u64) -> Result<()> {
        self.prune(now_ms);
        if let Some(retry_after_secs) = self.retry_after_secs(key, now_ms) {
            return Err(SecurityError::Throttled { retry_after_secs });
        }
        Ok(())
    }

    /// Confere várias chaves em sequência, como as três barreiras do login.
    pub fn assert_allowed_keys(&mut self, keys: &[&str], now_ms: u64) -> Result<()> {
        self.prune(now_ms);
        for key in keys {
            if let Some(retry_after_secs) = self.retry_after_secs(key, now_ms) {
                return Err(SecurityError::Throttled { retry_after_secs });
            }
        }
        Ok(())
    }

    /// Registra uma falha na chave, com bloqueio progressivo e contagem do
    /// balde conforme o prefixo (`registerLoginAttempt`).
    ///
    /// Invariantes:
    /// - Nunca limpa `blocked_until` enquanto o bloqueio estiver ativo.
    /// - Ao ativar bloqueio, estende `reset_at = blocked_until + window_ms` para
    ///   que `strikes` sobreviva por uma janela pós-desbloqueio, garantindo o
    ///   escalonamento progressivo (`15m → 30m → 60m`) em reincidência.
    pub fn register_login_attempt(&mut self, key: &str, now_ms: u64) {
        let spec = login_bucket_spec(key);
        let current = self.records.get(key).copied();
        let mut attempt = match current {
            // Bloqueio ainda ativo: preserva `blocked_until` e `strikes` intactos
            // (nunca sobrescreve `blocked_until` com 0).
            Some(existing) if existing.blocked_until > now_ms => existing,
            // Dentro da janela ativa (inclusive janela pós-desbloqueio preservando strikes).
            Some(existing) if now_ms < existing.reset_at => existing,
            // Janela expirada ou primeira falha: reinicia contagem mantendo strikes se ainda
            // houver registro recente.
            _ => LimitRecord {
                count: 0,
                reset_at: now_ms.saturating_add(spec.window_ms),
                blocked_until: 0,
                strikes: 0,
            },
        };
        attempt.count = attempt.count.saturating_add(1);
        if attempt.count >= spec.max_failures {
            let max_factor = (spec.max_block_ms / spec.base_block_ms).max(1);
            let exponent = attempt.strikes.min(8) as u32;
            let factor = (1u64 << exponent).min(max_factor);
            let candidate_block = now_ms.saturating_add(spec.base_block_ms.saturating_mul(factor));
            attempt.blocked_until = attempt.blocked_until.max(candidate_block);
            attempt.reset_at = attempt.blocked_until.saturating_add(spec.window_ms);
            attempt.strikes = attempt.strikes.saturating_add(1);
            attempt.count = 0;
        }
        self.records.insert(key.to_owned(), attempt);
        self.prune(now_ms);
    }

    /// Registra uma falha (equivalente a `recordLoginFailure` para uma chave).
    pub fn record_failure(&mut self, key: &str, now_ms: u64) {
        self.register_login_attempt(key, now_ms);
    }

    /// Registra a mesma falha em várias chaves (login usa attempt/account/address).
    pub fn record_failures(&mut self, keys: &[&str], now_ms: u64) {
        for key in keys {
            self.register_login_attempt(key, now_ms);
        }
    }

    /// Limpa uma chave (equivalente a `clearLoginAttempts`); devolve se removeu.
    pub fn clear(&mut self, key: &str) -> bool {
        self.records.remove(key).is_some()
    }

    /// Limpa várias chaves; devolve se ao menos uma foi removida.
    pub fn clear_keys(&mut self, keys: &[&str]) -> bool {
        let mut removed = false;
        for key in keys {
            removed |= self.records.remove(*key).is_some();
        }
        removed
    }
}

fn parse_limit_record(value: &Value) -> Option<LimitRecord> {
    let object = value.as_object()?;
    let count = object.get("count").and_then(Value::as_f64)?;
    let reset_at = object.get("resetAt").and_then(Value::as_f64)?;
    if !count.is_finite() || count < 0.0 || !reset_at.is_finite() {
        return None;
    }
    let blocked_until = object
        .get("blockedUntil")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite() && *value > 0.0)
        .unwrap_or(0.0);
    let strikes = object
        .get("strikes")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite() && *value > 0.0)
        .map(f64::floor)
        .unwrap_or(0.0);
    Some(LimitRecord {
        count: count.floor() as u64,
        reset_at: if reset_at < 0.0 {
            0
        } else {
            reset_at.floor() as u64
        },
        blocked_until: blocked_until.floor() as u64,
        strikes: strikes as u64,
    })
}

/// Normaliza o identificador de login como o Senda (`trim().toLowerCase()`).
pub fn normalized_username(username: &str) -> String {
    username.trim().to_lowercase()
}

/// Chave de endereço de origem: vazio/nulo vira `unknown`; endereços IPv4/IPv6
/// válidos são normalizados via `std::net::IpAddr` em minúsculas (evitando
/// fragmentação de baldes por caixa/zeros em IPv6).
///
/// O valor esperado é sempre o endereço do socket (`peer_addr`), nunca um
/// cabeçalho HTTP de proxy.
pub fn remote_address_key(remote_address: Option<&str>) -> String {
    let Some(raw) = remote_address else {
        return "unknown".to_owned();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "unknown".to_owned();
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.to_string().to_lowercase();
    }
    trimmed.to_lowercase()
}

/// Chaves das três barreiras do login (`attempt`, `account`, `address`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginKeys {
    /// `attempt:<endereço>:<usuário>`.
    pub attempt: String,
    /// `account:<usuário>`.
    pub account: String,
    /// `address:<endereço>`.
    pub address: String,
}

/// Monta as três chaves do login para endereço de socket + usuário digitado.
pub fn login_keys(remote_address: Option<&str>, username: &str) -> LoginKeys {
    let address_key = remote_address_key(remote_address);
    let normalized = normalized_username(username);
    LoginKeys {
        attempt: format!("attempt:{address_key}:{normalized}"),
        account: format!("account:{normalized}"),
        address: format!("address:{address_key}"),
    }
}

/// Chave de reautenticação (`reauth:<endereço minúsculo>:<usuário>`),
/// enquadrada no balde padrão (`attempt`).
pub fn reauth_key(remote_address: Option<&str>, username: &str) -> String {
    format!(
        "reauth:{}:{}",
        remote_address_key(remote_address),
        normalized_username(username)
    )
}

/// Chave do setup inicial (`setup:<endereço>`, balde de 10 tentativas).
pub fn setup_key(remote_address: Option<&str>) -> String {
    format!("setup:{}", remote_address_key(remote_address))
}

/// Chave de MFA (`mfa:<usuário normalizado>:<endereço normalizado>`).
pub fn mfa_key(username: &str, remote_address: Option<&str>) -> String {
    format!(
        "mfa:{}:{}",
        normalized_username(username),
        remote_address_key(remote_address)
    )
}

/// Chave de factory reset (`factoryReset:<usuário normalizado>:<endereço normalizado>`).
pub fn factory_reset_key(username: &str, remote_address: Option<&str>) -> String {
    format!(
        "factoryReset:{}:{}",
        normalized_username(username),
        remote_address_key(remote_address)
    )
}

/// Chave de troca de senha (`passwordChange:<usuário normalizado>:<endereço normalizado>`).
pub fn password_change_key(username: &str, remote_address: Option<&str>) -> String {
    format!(
        "passwordChange:{}:{}",
        normalized_username(username),
        remote_address_key(remote_address)
    )
}

/// Lê `security.json` sem seguir symlinks/FIFOs e com teto de tamanho, hidrata
/// `loginAttempts` e poda entradas vencidas.
///
/// Arquivo ausente devolve mapa vazio; JSON inválido vira erro tipado para não
/// sobrescrever silenciosamente um arquivo corrompido.
pub fn load_login_attempts_from_security_file(
    path: &Path,
    now_ms: u64,
) -> Result<(LoginAttempts, bool)> {
    let bytes = match read_bytes_limited_no_symlink(path, MAX_SECURITY_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok((LoginAttempts::new(), false))
        }
        Err(error) => return Err(SecurityError::SecurityIo(error.to_string())),
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| SecurityError::InvalidInput("Arquivo security.json inválido.".into()))?;
    let state: Value = serde_json::from_str(text)
        .map_err(|_| SecurityError::InvalidInput("Arquivo security.json inválido.".into()))?;
    if !state.is_object() {
        return Err(SecurityError::InvalidInput(
            "Arquivo security.json deve conter um objeto JSON.".into(),
        ));
    }
    Ok(LoginAttempts::hydrate_from_security_state(&state, now_ms))
}

/// Atualiza apenas `loginAttempts` em `security.json` de forma atômica
/// (temporário 0600 no mesmo diretório + rename com retry, preservando
/// semanticamente os demais campos).
pub fn save_login_attempts_to_security_file(path: &Path, attempts: &LoginAttempts) -> Result<()> {
    let mut state = match read_bytes_limited_no_symlink(path, MAX_SECURITY_FILE_BYTES) {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes)
            .map_err(|_| SecurityError::InvalidInput("Arquivo security.json inválido.".into()))?,
        Err(error) if error.kind() == ErrorKind::NotFound => Value::Object(Default::default()),
        Err(error) => return Err(SecurityError::SecurityIo(error.to_string())),
    };
    if !state.is_object() {
        return Err(SecurityError::InvalidInput(
            "Arquivo security.json deve conter um objeto JSON.".into(),
        ));
    }
    attempts.write_to_security_state(&mut state)?;
    let bytes = serde_json::to_vec_pretty(&state)
        .map_err(|_| SecurityError::InvalidInput("Estado não pôde ser serializado.".into()))?;
    if bytes.len() > MAX_SECURITY_FILE_BYTES {
        return Err(SecurityError::InvalidInput(
            "Arquivo security.json excede o limite máximo de tamanho.".into(),
        ));
    }
    write_private_atomic(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn especificacoes_por_prefixo() {
        assert_eq!(login_bucket_spec("attempt:1.2.3.4:ana"), ATTEMPT_SPEC);
        assert_eq!(login_bucket_spec("account:ana"), ACCOUNT_SPEC);
        assert_eq!(login_bucket_spec("address:1.2.3.4"), ADDRESS_SPEC);
        assert_eq!(login_bucket_spec("setup:1.2.3.4"), SETUP_SPEC);
        assert_eq!(login_bucket_spec("mfa:ana:1.2.3.4"), MFA_SPEC);
        assert_eq!(
            login_bucket_spec("factoryReset:ana:1.2.3.4"),
            FACTORY_RESET_SPEC
        );
        assert_eq!(
            login_bucket_spec("passwordChange:ana:1.2.3.4"),
            PASSWORD_CHANGE_SPEC
        );
        // reauth não tem spec própria: cai no balde padrão (5/15/60).
        assert_eq!(login_bucket_spec("reauth:1.2.3.4:ana"), ATTEMPT_SPEC);
        assert_eq!(ATTEMPT_SPEC.max_failures, 5);
        assert_eq!(ACCOUNT_SPEC.max_failures, 10);
        assert_eq!(ADDRESS_SPEC.max_failures, 20);
        assert_eq!(SETUP_SPEC.max_failures, 10);
    }

    #[test]
    fn chaves_do_senda() {
        let keys = login_keys(Some("198.51.100.10"), " Ana.Sintetica ");
        assert_eq!(keys.attempt, "attempt:198.51.100.10:ana.sintetica");
        assert_eq!(keys.account, "account:ana.sintetica");
        assert_eq!(keys.address, "address:198.51.100.10");
        let unknown = login_keys(None, "ana");
        assert_eq!(unknown.attempt, "attempt:unknown:ana");
        assert_eq!(unknown.address, "address:unknown");
        assert_eq!(
            reauth_key(Some("198.51.100.10"), "Ana"),
            "reauth:198.51.100.10:ana"
        );
        assert_eq!(setup_key(Some("198.51.100.10")), "setup:198.51.100.10");
        assert_eq!(
            mfa_key("ana", Some("198.51.100.10")),
            "mfa:ana:198.51.100.10"
        );
        assert_eq!(factory_reset_key("ana", None), "factoryReset:ana:unknown");
        assert_eq!(
            password_change_key("ana", Some("198.51.100.10")),
            "passwordChange:ana:198.51.100.10"
        );
        assert_eq!(remote_address_key(Some("")), "unknown");
        assert_eq!(normalized_username("  ANA "), "ana");
    }

    #[test]
    fn bloqueio_429_com_retry_after_em_segundos() {
        let mut attempts = LoginAttempts::new();
        let now = 1_700_000_000_000;
        let key = "attempt:198.51.100.10:ana";
        for index in 0..4 {
            attempts.record_failure(key, now + index * 1000);
            assert!(attempts.assert_allowed(key, now + index * 1000).is_ok());
        }
        // Quinta falha dispara o bloqueio.
        attempts.record_failure(key, now + 4000);
        let err = attempts.assert_allowed(key, now + 4000).unwrap_err();
        match err {
            SecurityError::Throttled { retry_after_secs } => {
                assert_eq!(retry_after_secs, 900);
            }
            other => panic!("erro inesperado: {other:?}"),
        }
        assert_eq!(err.status_code(), 429);
        assert_eq!(
            attempts.retry_after_secs(key, now + 4000 + 900_000 - 1500),
            Some(2)
        );
        assert_eq!(
            attempts.retry_after_secs(key, now + 4000 + 900_000 - 1),
            Some(1)
        );
        assert!(attempts.is_blocked(key, now + 4000 + 900_000 - 1));
        // Fim exato do bloqueio: liberado para novas tentativas, mantendo strikes
        // vivos por uma janela pós-desbloqueio; só após `blocked_until + window_ms`
        // a entrada vencida é podada.
        assert!(attempts
            .assert_allowed_keys(&[key], now + 4000 + 900_000)
            .is_ok());
        assert_eq!(attempts.get(key).unwrap().strikes, 1);
        assert!(attempts
            .assert_allowed_keys(&[key], now + 4000 + 900_000 + LOGIN_WINDOW_MS)
            .is_ok());
        assert!(attempts.is_empty());
    }

    #[test]
    fn barreiras_de_conta_e_endereco() {
        let now = 1_700_000_000_000;
        // 10 falhas na mesma conta, variando IP, bloqueiam o balde account.
        let mut attempts = LoginAttempts::new();
        for index in 0..10 {
            let keys = login_keys(Some(&format!("203.0.113.{index}")), "ana");
            let refs = [
                keys.attempt.as_str(),
                keys.account.as_str(),
                keys.address.as_str(),
            ];
            assert!(attempts.assert_allowed_keys(&refs, now).is_ok());
            attempts.record_failures(&refs, now);
        }
        let err = attempts.assert_allowed("account:ana", now).unwrap_err();
        assert!(matches!(err, SecurityError::Throttled { .. }));
        // Outro IP para a mesma conta também está bloqueado no account.
        let other = login_keys(Some("203.0.113.200"), "ana");
        assert!(attempts.assert_allowed(&other.attempt, now).is_ok());
        assert!(attempts.assert_allowed(&other.account, now).is_err());

        // 20 falhas de usuários distintos no mesmo endereço bloqueiam address.
        let mut attempts = LoginAttempts::new();
        for index in 0..20 {
            let keys = login_keys(Some("192.0.2.77"), &format!("spray.{index}"));
            let refs = [
                keys.attempt.as_str(),
                keys.account.as_str(),
                keys.address.as_str(),
            ];
            assert!(
                attempts.assert_allowed_keys(&refs, now).is_ok(),
                "index={index}"
            );
            attempts.record_failures(&refs, now);
        }
        assert!(attempts
            .assert_allowed_keys(&["address:192.0.2.77"], now)
            .is_err());
        // 21º usuário distinto do mesmo endereço é bloqueado pelo limite global.
        let keys = login_keys(Some("192.0.2.77"), "spray.20");
        assert!(attempts.assert_allowed(&keys.address, now).is_err());
        // Outro endereço continua livre.
        let other_address = login_keys(Some("192.0.2.78"), "spray.20");
        assert!(attempts.assert_allowed(&other_address.address, now).is_ok());
    }

    #[test]
    fn sucesso_limpa_par_e_conta_mas_nao_endereco() {
        let mut attempts = LoginAttempts::new();
        let now = 1_700_000_000_000;
        let keys = login_keys(Some("198.51.100.20"), "ana");
        let refs = [
            keys.attempt.as_str(),
            keys.account.as_str(),
            keys.address.as_str(),
        ];
        attempts.record_failures(&refs, now);
        assert_eq!(attempts.len(), 3);
        assert!(attempts.clear_keys(&[keys.attempt.as_str(), keys.account.as_str()]));
        assert_eq!(attempts.len(), 1);
        assert!(attempts.get(keys.address.as_str()).is_some());
        assert!(!attempts.clear_keys(&[keys.attempt.as_str()]));
        assert!(attempts.clear(keys.address.as_str()));
        assert!(attempts.is_empty());
    }

    #[test]
    fn hidratacao_tolerante_e_serializacao() {
        let now = 1_700_000_000_000;
        let state = serde_json::json!({
            "configured": true,
            "loginAttempts": {
                "attempt:1.2.3.4:ana": {"count": 3, "resetAt": now + 60_000, "blockedUntil": 0, "strikes": 0},
                "account:ana": {"count": 0, "resetAt": now + 60_000, "blockedUntil": now + 900_000, "strikes": 1},
                "address:1.2.3.4": {"count": 5, "resetAt": now - 1, "blockedUntil": 0, "strikes": 0},
                "setup:1.2.3.4": {"count": 9, "resetAt": now + 1},
                "quebrado": {"count": -1, "resetAt": now + 1},
                "lixo": "nao-e-objeto"
            }
        });
        let (attempts, changed) = LoginAttempts::hydrate_from_security_state(&state, now);
        assert!(changed, "entradas removidas/inválidas sinalizam mudança");
        assert_eq!(attempts.len(), 3);
        assert!(!attempts.records().contains_key("address:1.2.3.4"));
        assert!(!attempts.records().contains_key("quebrado"));
        assert!(!attempts.records().contains_key("lixo"));
        assert_eq!(attempts.get("attempt:1.2.3.4:ana").unwrap().count, 3);
        assert_eq!(
            attempts.get("account:ana").unwrap().blocked_until,
            now + 900_000
        );
        assert_eq!(attempts.get("account:ana").unwrap().strikes, 1);
        assert!(attempts.is_blocked("account:ana", now + 1000));

        // Chave ausente não sinaliza mudança; tipo errado sinaliza.
        let (empty, changed) =
            LoginAttempts::hydrate_from_security_state(&serde_json::json!({}), now);
        assert!(empty.is_empty() && !changed);
        let (empty, changed) = LoginAttempts::hydrate_from_security_state(
            &serde_json::json!({"loginAttempts": []}),
            now,
        );
        assert!(empty.is_empty() && changed);

        // Escrita preserva os demais campos de security.json.
        let mut state = serde_json::json!({"configured": true, "username": "ana"});
        attempts.write_to_security_state(&mut state).unwrap();
        assert_eq!(state["configured"], true);
        assert_eq!(state["username"], "ana");
        assert!(state["loginAttempts"]["account:ana"].is_object());
        assert!(attempts
            .write_to_security_state(&mut serde_json::json!([]))
            .is_err());

        // JSON do mapa usa os nomes de campo do Senda.
        let value = serde_json::to_value(&attempts).unwrap();
        let record = &value["attempt:1.2.3.4:ana"];
        assert_eq!(record["count"], 3);
        assert_eq!(record["resetAt"], now + 60_000);
        assert_eq!(record["blockedUntil"], 0);
        assert_eq!(record["strikes"], 0);

        // Bloqueio progressivo: 5 falhas -> 15 min; reincidência dobra até 60 min.
        let mut attempts = LoginAttempts::new();
        let key = "attempt:198.51.100.30:bia";
        let base = 1_700_000_000_000;
        // Mantém strikes manualmente dentro de uma janela ativa para exercitar o fator.
        for _ in 0..5 {
            attempts.register_login_attempt(key, base);
        }
        let first_block = attempts.get(key).unwrap().blocked_until - base;
        assert_eq!(first_block, 900_000);
        // Após o bloqueio, uma nova janela com strikes=1 (simulada) dobra.
        let extrapolated = attempts.clone();
        let mut record = *extrapolated.get(key).unwrap();
        record.reset_at = base + 900_000 + 60_000;
        record.blocked_until = base + 900_000;
        record.strikes = 1;
        record.count = 4;
        // Reinsere via JSON/hydrate para respeitar campos privados.
        let mut map = serde_json::to_value(LoginAttempts::new()).unwrap();
        map.as_object_mut()
            .unwrap()
            .insert(key.to_owned(), serde_json::to_value(record).unwrap());
        let (mut extrapolated, _) = LoginAttempts::hydrate_map(&map, base + 900_000);
        extrapolated.register_login_attempt(key, base + 900_000);
        let double_block = extrapolated.get(key).unwrap().blocked_until - (base + 900_000);
        assert_eq!(double_block, 1_800_000);
    }

    #[test]
    fn persistencia_em_security_json_sobrevive_ao_reinicio() {
        let directory = tempdir().unwrap();
        let file = directory.path().join("security.json");
        // Arquivo preexistente com outros campos do SecurityManager.
        fs::write(&file, r#"{"configured":true,"username":"titular"}"#).unwrap();
        let now = 1_700_000_000_000;
        let keys = login_keys(Some("198.51.100.40"), "titular");
        let refs = [
            keys.attempt.as_str(),
            keys.account.as_str(),
            keys.address.as_str(),
        ];
        let mut attempts = LoginAttempts::new();
        for _ in 0..5 {
            attempts.record_failures(&refs, now);
        }
        assert!(attempts.assert_allowed(&keys.attempt, now).is_err());
        save_login_attempts_to_security_file(&file, &attempts).unwrap();

        // Novo processo lê o mesmo arquivo e continua bloqueado.
        let (reloaded, changed) =
            load_login_attempts_from_security_file(&file, now + 1000).unwrap();
        assert!(!changed);
        let err = reloaded
            .clone()
            .assert_allowed(&keys.attempt, now + 1000)
            .unwrap_err();
        assert!(matches!(err, SecurityError::Throttled { .. }));
        assert_eq!(
            reloaded.retry_after_secs(&keys.attempt, now + 1000),
            Some(899)
        );
        let state: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(state["configured"], true);
        assert_eq!(state["username"], "titular");
        assert!(state["loginAttempts"].is_object());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Sem temporários órfãos.
        let names: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["security.json".to_owned()]);

        // Depois de expirar totalmente (bloqueio + janela pós-desbloqueio), a
        // hidratação descarta e sinaliza mudança.
        let (expired, changed) =
            load_login_attempts_from_security_file(&file, now + 900_000 + LOGIN_WINDOW_MS + 1)
                .unwrap();
        assert!(expired.is_empty());
        assert!(changed);
        // Arquivo ausente => mapa vazio; arquivo inválido => erro tipado.
        let absent = directory.path().join("nao-existe.json");
        assert!(load_login_attempts_from_security_file(&absent, now)
            .unwrap()
            .0
            .is_empty());
        fs::write(&file, "{quebrado").unwrap();
        assert!(load_login_attempts_from_security_file(&file, now).is_err());
        assert!(save_login_attempts_to_security_file(&file, &LoginAttempts::new()).is_err());
    }
}
