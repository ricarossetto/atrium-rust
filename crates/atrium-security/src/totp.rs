//! TOTP RFC 4226/6238 (HOTP/TOTP com SHA-1, 6 dígitos, passo de 30 s) e
//! anti-replay monotônico por passo, como no login do Senda.
//!
//! O Senda aceita a janela ±1 passo (`verifyTotp`) e, no login, consome o
//! passo correspondente (`matchTotpStep` + `totpLastUsedStep` persistido):
//! um código já usado não volta a valer nem dentro da janela. Aqui as duas
//! formas são expostas: verificação pura e [`TotpReplayGuard`], que mantém o
//! último passo consumido por usuário.

use crate::encoding::{base32_decode, base32_encode};
use crate::error::{Result, SecurityError};
use crate::tokens::{constant_time_eq_str, random_bytes};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use zeroize::Zeroizing;

/// Passo do TOTP em segundos (RFC 6238).
pub const TOTP_STEP_SECS: u64 = 30;
/// Dígitos do código no ATRIUM.
pub const TOTP_DIGITS: u32 = 6;
/// Bytes do segredo TOTP sorteado (20 → 32 caracteres base32).
pub const TOTP_SECRET_BYTES: usize = 20;

/// Instante atual em milissegundos desde a época Unix.
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Segredo TOTP novo: 20 bytes aleatórios em base32 (formato persistido no
/// Senda como texto puro antes de `encrypt(...)`).
pub fn generate_totp_secret() -> String {
    base32_encode(&random_bytes(TOTP_SECRET_BYTES))
}

/// HOTP RFC 4226 com SHA-1 e truncamento dinâmico, `digits` decimais.
///
/// Generalizado para permitir os vetores de 8 dígitos do Apêndice B da
/// RFC 6238; o ATRIUM usa sempre 6 (ver [`generate_totp`]).
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> Result<String> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret)
        .map_err(|_| SecurityError::InvalidInput("Segredo TOTP inválido.".into()))?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let value = (u32::from_be_bytes([
        digest[offset],
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) & 0x7fff_ffff) as u64;
    if digits == 0 || digits > 18 {
        return Err(SecurityError::InvalidInput(
            "Quantidade de dígitos TOTP inválida.".into(),
        ));
    }
    let modulo = 10u64.pow(digits);
    Ok(format!(
        "{:0>width$}",
        value % modulo,
        width = digits as usize
    ))
}

/// Contador do passo para um instante em milissegundos.
pub fn totp_counter_at(now_ms: u64) -> u64 {
    now_ms / (TOTP_STEP_SECS * 1000)
}

/// Decodifica o segredo base32 em buffer zeroizável; segredo vazio é erro
/// (o Senda decodificaria para chave vazia — aqui recusamos para não emitir
/// código previsível).
fn decode_secret(secret_base32: &str) -> Result<Zeroizing<Vec<u8>>> {
    let decoded = Zeroizing::new(base32_decode(secret_base32));
    if decoded.is_empty() {
        return Err(SecurityError::InvalidInput("Segredo TOTP inválido.".into()));
    }
    Ok(decoded)
}

/// Código de 6 dígitos para um contador explícito.
pub fn generate_totp(secret_base32: &str, counter: u64) -> Result<String> {
    hotp(&decode_secret(secret_base32)?, counter, TOTP_DIGITS)
}

fn normalize_code(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}

fn is_six_digits(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

/// Verificação pura com janela ±1 (equivalente a `verifyTotp` do Senda).
/// Não consome o passo — para login, prefira [`TotpReplayGuard`].
pub fn verify_totp(secret_base32: &str, code: &str, now_ms: u64) -> bool {
    match_totp_step(secret_base32, code, now_ms).is_some()
}

/// Devolve o passo (±1) ao qual o código pertence, ou `None`
/// (equivalente a `matchTotpStep`, com a ordem de tentativa 0, −1, +1).
pub fn match_totp_step(secret_base32: &str, code: &str, now_ms: u64) -> Option<u64> {
    let normalized = normalize_code(code);
    if !is_six_digits(&normalized) {
        return None;
    }
    let key = decode_secret(secret_base32).ok()?;
    let counter = totp_counter_at(now_ms);
    for offset in [0i64, -1, 1] {
        let Some(step) = counter.checked_add_signed(offset) else {
            continue;
        };
        let Ok(expected) = hotp(&key, step, TOTP_DIGITS) else {
            continue;
        };
        if constant_time_eq_str(&expected, &normalized) {
            return Some(step);
        }
    }
    None
}

/// Guarda anti-replay por usuário: guarda o último passo consumido
/// (`totpLastUsedStep` no Senda) e recusa qualquer código cujo passo seja
/// menor ou igual a ele, mesmo dentro da janela ±1.
///
/// Serialize este valor junto ao usuário para o consumo sobreviver ao
/// reinício.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpReplayGuard {
    /// Último passo aceito; `None` antes do primeiro uso.
    #[serde(
        rename = "totpLastUsedStep",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_used_step: Option<u64>,
}

impl TotpReplayGuard {
    /// Cria a guarda a partir de um passo já persistido.
    pub fn new(last_used_step: Option<u64>) -> Self {
        Self { last_used_step }
    }

    /// Verifica o código e, se válido e nunca consumido, registra o passo e
    /// devolve-o. Código inválido ou reapresentado rende o mesmo erro
    /// genérico do Senda, sem distinguir os casos.
    ///
    /// O erro é `SecurityError::InvalidInput` (`Código de autenticação
    /// inválido.`, status 400 na primitiva); a rota de login do Senda devolve
    /// 401 uniforme `Usuário ou senha inválido.` e as rotas de MFA/step-up
    /// devolvem 401/403 conforme o fluxo — cabe ao servidor remapear o status
    /// e a mensagem de fronteira.
    pub fn verify_and_consume(
        &mut self,
        secret_base32: &str,
        code: &str,
        now_ms: u64,
    ) -> Result<u64> {
        let invalid = || SecurityError::InvalidInput("Código de autenticação inválido.".into());
        let step = match_totp_step(secret_base32, code, now_ms).ok_or_else(invalid)?;
        if self.last_used_step.is_some_and(|last| step <= last) {
            return Err(invalid());
        }
        self.last_used_step = Some(step);
        Ok(step)
    }

    /// Apenas verifica (sem consumir), ainda respeitando o anti-replay:
    /// útil para pré-checagem antes de transações maiores.
    pub fn check(&self, secret_base32: &str, code: &str, now_ms: u64) -> bool {
        match_totp_step(secret_base32, code, now_ms)
            .is_some_and(|step| self.last_used_step.is_none_or(|last| step > last))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Apêndice B (SHA-1, chave ASCII "12345678901234567890", 8 dígitos).
    const RFC_SECRET: &[u8] = b"12345678901234567890";
    const RFC_VECTORS: &[(u64, &str)] = &[
        (59, "94287082"),
        (1_111_111_109, "07081804"),
        (1_111_111_111, "14050471"),
        (1_234_567_890, "89005924"),
        (2_000_000_000, "69279037"),
        (20_000_000_000, "65353130"),
    ];

    #[test]
    fn vetor_rfc6238_apendice_b() {
        for (unix_secs, expected8) in RFC_VECTORS {
            let counter = unix_secs / TOTP_STEP_SECS;
            assert_eq!(
                hotp(RFC_SECRET, counter, 8).unwrap(),
                *expected8,
                "T={unix_secs}"
            );
            // Os 6 dígitos do ATRIUM são os últimos 6 do valor de 8.
            assert_eq!(&expected8[2..], hotp(RFC_SECRET, counter, 6).unwrap());
        }
        // Segredo RFC em base32 (SHA-1): vetor de referência.
        let secret_b32 = base32_encode(RFC_SECRET);
        assert_eq!(generate_totp(&secret_b32, 59 / 30).unwrap(), "287082");
    }

    #[test]
    fn vetor_rfc4226_hotp() {
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, code) in expected.iter().enumerate() {
            assert_eq!(hotp(RFC_SECRET, counter as u64, 6).unwrap(), *code);
        }
        assert!(hotp(RFC_SECRET, 0, 0).is_err());
        assert!(hotp(RFC_SECRET, 0, 19).is_err());
    }

    #[test]
    fn janela_e_formato() {
        let secret = generate_totp_secret();
        let now_ms = 1_700_000_040_000;
        let counter = totp_counter_at(now_ms);
        let code = generate_totp(&secret, counter).unwrap();
        assert!(verify_totp(&secret, &code, now_ms));
        assert!(verify_totp(&secret, &code, now_ms + 30_000)); // passo seguinte (janela -1)
        assert!(verify_totp(&secret, &code, now_ms - 30_000)); // passo anterior (janela +1)
        assert!(!verify_totp(&secret, &code, now_ms + 60_000));
        assert!(!verify_totp(&secret, "12345", now_ms));
        assert!(!verify_totp(&secret, "abcdef", now_ms));
        assert!(verify_totp(
            &secret,
            &format!("{} {} ", &code[..3], &code[3..]),
            now_ms
        ));
        assert_eq!(match_totp_step(&secret, &code, now_ms), Some(counter));
        assert_eq!(
            match_totp_step(&secret, &code, now_ms + 30_000),
            Some(counter)
        );
    }

    #[test]
    fn janela_no_inicio_da_epoca_nao_quebra() {
        let secret = generate_totp_secret();
        // Passo 1 com relógio no passo 0: offset -1 é negativo e deve ser pulado,
        // não abortar a busca antes de testar +1.
        let code = generate_totp(&secret, 1).unwrap();
        assert_eq!(match_totp_step(&secret, &code, 0), Some(1));
        // Passo 0 com relógio no passo 0 continua valendo.
        let code0 = generate_totp(&secret, 0).unwrap();
        assert_eq!(match_totp_step(&secret, &code0, 0), Some(0));
        assert_eq!(match_totp_step(&secret, &code0, 90_000), None);
        assert_eq!(match_totp_step("!!!", "000000", 0), None);
    }

    #[test]
    fn anti_replay_monotonico() {
        let secret = generate_totp_secret();
        let now_ms = 1_700_000_040_000;
        let counter = totp_counter_at(now_ms);
        let mut guard = TotpReplayGuard::default();

        let code_now = generate_totp(&secret, counter).unwrap();
        assert_eq!(
            guard
                .verify_and_consume(&secret, &code_now, now_ms)
                .unwrap(),
            counter
        );
        // Reapresentar o mesmo código falha, mesmo na mesma janela.
        assert!(guard
            .verify_and_consume(&secret, &code_now, now_ms)
            .is_err());
        assert!(!guard.check(&secret, &code_now, now_ms));

        // Código do passo anterior (ainda dentro da janela) também é replay.
        let code_prev = generate_totp(&secret, counter - 1).unwrap();
        assert!(guard
            .verify_and_consume(&secret, &code_prev, now_ms)
            .is_err());

        // O passo seguinte passa e avança a marca.
        let code_next = generate_totp(&secret, counter + 1).unwrap();
        assert_eq!(
            guard
                .verify_and_consume(&secret, &code_next, now_ms + 30_000)
                .unwrap(),
            counter + 1
        );
        assert!(guard
            .verify_and_consume(&secret, &code_now, now_ms + 30_000)
            .is_err());
        assert_eq!(guard.last_used_step, Some(counter + 1));
        assert!(!guard.check(&secret, &code_now, now_ms + 30_000));

        // Persistência: JSON usa o nome de campo do Senda e o passo sobrevive.
        let json = serde_json::to_value(&guard).unwrap();
        assert_eq!(json["totpLastUsedStep"], serde_json::json!(counter + 1));
        let restored: TotpReplayGuard = serde_json::from_value(json).unwrap();
        assert_eq!(restored, guard);
        let empty = serde_json::to_value(TotpReplayGuard::default()).unwrap();
        assert!(empty.as_object().unwrap().is_empty());
    }

    #[test]
    fn segredo_base32_roundtrip() {
        let secret = generate_totp_secret();
        assert_eq!(secret.len(), 32);
        assert_eq!(base32_decode(&secret).len(), 20);
        assert!(generate_totp("!!!", 1).is_err());
        assert!(generate_totp("", 1).is_err());
    }
}
