//! Codificações de texto usadas nos formatos persistidos do Senda.
//!
//! - Base64 padrão (com padding): `iv`, `tag`, `ciphertext` dos envelopes,
//!   chave de criptografia (`AUTH_ENCRYPTION_KEY`), salt e hash de senha.
//! - Base64url sem padding: tokens, revisão, hashes de sessão/recuperação.
//! - Base32 (RFC 4648, maiúsculas, sem padding): segredo TOTP.

use crate::error::{Result, SecurityError};
use base64::{engine::general_purpose, Engine as _};

/// Codifica em base64 padrão (com padding), como o `Buffer.toString('base64')`.
pub fn base64_encode(bytes: &[u8]) -> String {
    general_purpose::STANDARD.encode(bytes)
}

/// Decodifica base64 padrão. Aceita entrada sem padding final, como o Node.
pub fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let unpadded = text.trim().trim_end_matches('=');
    let mut normalized = unpadded.to_owned();
    while !normalized.len().is_multiple_of(4) {
        normalized.push('=');
    }
    general_purpose::STANDARD
        .decode(&normalized)
        .map_err(|_| SecurityError::InvalidInput("Codificação base64 inválida.".into()))
}

/// Codifica em base64url sem padding (`Buffer.toString('base64url')`).
pub fn base64url_encode(bytes: &[u8]) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodifica base64url com ou sem padding.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>> {
    let unpadded = text.trim().trim_end_matches('=');
    general_purpose::URL_SAFE_NO_PAD
        .decode(unpadded)
        .map_err(|_| SecurityError::InvalidInput("Codificação base64url inválida.".into()))
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Codifica em base32 maiúsculo sem padding (segredo TOTP do Senda:
/// `encodeBase32(randomBytes(20))` produz 32 caracteres).
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut output = String::with_capacity(bytes.len() * 8 / 5 + 2);
    for &byte in bytes {
        value = (value << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = ((value >> bits) & 31) as usize;
            output.push(BASE32_ALPHABET[index] as char);
        }
    }
    if bits > 0 {
        let index = ((value << (5 - bits)) & 31) as usize;
        output.push(BASE32_ALPHABET[index] as char);
    }
    output
}

/// Codifica bytes em hexadecimal minúsculo (checksums SHA-256 do Senda).
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Decodifica base32 tolerante como o `decodeBase32` do Senda: ignora
/// maiúsculas/minúsculas, espaços, '=' e caracteres fora do alfabeto.
pub fn base32_decode(text: &str) -> Vec<u8> {
    let mut bits: u32 = 0;
    let mut current: u32 = 0;
    let mut bytes = Vec::new();
    for character in text.chars() {
        let upper = character.to_ascii_uppercase();
        let index = match upper {
            'A'..='Z' => upper as u32 - 'A' as u32,
            '2'..='7' => upper as u32 - '2' as u32 + 26,
            _ => continue,
        };
        current = (current << 5) | index;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((current >> bits) & 0xff) as u8);
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_e_sem_padding() {
        assert_eq!(base64_decode(&base64_encode(b"atrium")).unwrap(), b"atrium");
        assert_eq!(base64url_decode("YXRyaXVt").unwrap(), b"atrium");
        assert_eq!(base64url_decode("YXRyaXVt==").unwrap(), b"atrium");
        assert_eq!(base64_decode("YXRyaXVt").unwrap(), b"atrium");
    }

    #[test]
    fn base32_vetores_rfc4648() {
        // RFC 4648 §10 (sem o padding que o formato do Senda omite).
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "MY"),
            (b"fo", "MZXQ"),
            (b"foo", "MZXW6"),
            (b"foob", "MZXW6YQ"),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI"),
        ];
        for (raw, encoded) in cases {
            assert_eq!(base32_encode(raw), *encoded);
            assert_eq!(base32_decode(encoded), *raw);
            assert_eq!(base32_decode(&encoded.to_lowercase()), *raw);
        }
    }
}
