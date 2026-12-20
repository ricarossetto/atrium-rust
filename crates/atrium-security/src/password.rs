//! Senhas: scrypt com os parâmetros do Senda e política de força.
//!
//! `hashPassword` em `lib/security.mjs`:
//! `scrypt(senha, salt[base64, 16 bytes], 64, { N: 32768, r: 8, p: 1,
//! maxmem: 64 MiB })` codificado em base64. No Senda a chave AES do estado já
//! vem pronta de `AUTH_ENCRYPTION_KEY` (32 bytes) e o scrypt protege apenas a
//! senha; não existe derivação de chave de workspace no fluxo atual. Para não
//! fechar a porta a esse uso, [`derive_workspace_key`] aplica os mesmos
//! parâmetros scrypt (N/r/p e salt) com `key_len` 32 — extensão documentada,
//! não usada para abrir arquivos existentes do Senda.

use crate::crypto::EncryptionKey;
use crate::encoding::{base64_decode, base64_encode};
use crate::error::{Result, SecurityError};
use crate::tokens::{constant_time_eq, random_bytes, SALT_BYTES};
use scrypt::scrypt;
use zeroize::Zeroizing;

/// Parâmetros scrypt (N deve ser potência de dois).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScryptParams {
    /// `log2(N)`. O Senda usa N = 32768, ou seja, 15.
    pub log_n: u8,
    /// Tamanho do bloco (Senda: 8).
    pub r: u32,
    /// Paralelismo (Senda: 1).
    pub p: u32,
    /// Bytes derivados (hash de senha do Senda: 64).
    pub key_len: usize,
}

impl ScryptParams {
    /// Parâmetros exatos do `hashPassword` do Senda.
    pub const SENDA_PASSWORD: Self = Self {
        log_n: 15,
        r: 8,
        p: 1,
        key_len: 64,
    };

    /// Mesmos custos do Senda (N=32768, r=8, p=1) com saída de 32 bytes para
    /// uma chave AES-256. Extensão do crate: o Senda não usa derivação de
    /// chave de workspace (a chave vem de `AUTH_ENCRYPTION_KEY`).
    pub const SENDA_WORKSPACE_KEY: Self = Self {
        log_n: 15,
        r: 8,
        p: 1,
        key_len: 32,
    };

    /// Constrói com validação via crate `scrypt` e limites de memória do Senda.
    pub fn new(log_n: u8, r: u32, p: u32, key_len: usize) -> Result<Self> {
        validate_params(&Self {
            log_n,
            r,
            p,
            key_len,
        })?;
        Ok(Self {
            log_n,
            r,
            p,
            key_len,
        })
    }
}

/// Limite de memória equivalente ao `maxmem: 64 MiB` do Node no Senda.
const SCRYPT_MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
/// Limite superior de paralelismo `p` para evitar abuso de CPU em parâmetros customizados.
const SCRYPT_MAX_PARALLELISM: u32 = 16;

fn validate_params(params: &ScryptParams) -> Result<()> {
    let invalid = || SecurityError::InvalidInput("Parâmetros scrypt inválidos.".into());
    if params.log_n == 0
        || params.log_n > 32
        || params.r == 0
        || params.p == 0
        || params.p > SCRYPT_MAX_PARALLELISM
    {
        return Err(invalid());
    }
    if params.key_len == 0 || params.key_len > 1024 {
        return Err(invalid());
    }
    let n = 1u64
        .checked_shl(u32::from(params.log_n))
        .ok_or_else(invalid)?;
    let memory = 128u64
        .checked_mul(n)
        .and_then(|value| value.checked_mul(u64::from(params.r)))
        .and_then(|value| value.checked_mul(u64::from(params.p)))
        .ok_or_else(invalid)?;
    if memory > SCRYPT_MAX_MEMORY_BYTES {
        return Err(invalid());
    }
    scrypt::Params::new(params.log_n, params.r, params.p, params.key_len).map_err(|_| invalid())?;
    Ok(())
}

/// Deriva `params.key_len` bytes de `password` com `salt` via scrypt.
pub fn derive_key_scrypt(
    password: &[u8],
    salt: &[u8],
    params: &ScryptParams,
) -> Result<Zeroizing<Vec<u8>>> {
    validate_params(params)?;
    let rust_params = scrypt::Params::new(params.log_n, params.r, params.p, params.key_len)
        .map_err(|_| SecurityError::InvalidInput("Parâmetros scrypt inválidos.".into()))?;
    let mut output = vec![0u8; params.key_len];
    scrypt(password, salt, &rust_params, &mut output)
        .map_err(|_| SecurityError::InvalidInput("Falha na derivação scrypt.".into()))?;
    Ok(Zeroizing::new(output))
}

/// Deriva uma chave AES-256 de "workspace" a partir de senha/segredo e salt de
/// 16 bytes em base64, com N=32768, r=8, p=1, keylen=32 (extensão documentada;
/// o Senda usa `AUTH_ENCRYPTION_KEY` pronta).
pub fn derive_workspace_key(password: &[u8], salt_base64: &str) -> Result<EncryptionKey> {
    let salt = base64_decode(salt_base64)
        .map_err(|_| SecurityError::InvalidInput("Salt em formato inválido.".into()))?;
    let derived = derive_key_scrypt(password, &salt, &ScryptParams::SENDA_WORKSPACE_KEY)?;
    EncryptionKey::from_slice(&derived)
}

/// Salt novo de 16 bytes em base64 padrão (formato persistido pelo Senda).
pub fn generate_salt_base64() -> String {
    base64_encode(&random_bytes(SALT_BYTES))
}

/// Hash de senha no formato exato do Senda: base64 de
/// `scrypt(senha, bytes(salt_b64), 64, N=32768, r=8, p=1)`.
pub fn hash_password(password: &str, salt_base64: &str) -> Result<String> {
    let salt = base64_decode(salt_base64)
        .map_err(|_| SecurityError::InvalidInput("Salt em formato inválido.".into()))?;
    let derived = derive_key_scrypt(password.as_bytes(), &salt, &ScryptParams::SENDA_PASSWORD)?;
    Ok(base64_encode(&derived))
}

/// Verifica a senha contra salt+hash persistidos, em tempo constante.
/// Entradas malformadas retornam `false` (nunca vazam o motivo).
pub fn verify_password(password: &str, salt_base64: &str, expected_hash_base64: &str) -> bool {
    let (Ok(salt), Ok(expected)) = (
        base64_decode(salt_base64),
        base64_decode(expected_hash_base64),
    ) else {
        return false;
    };
    let Ok(derived) = derive_key_scrypt(password.as_bytes(), &salt, &ScryptParams::SENDA_PASSWORD)
    else {
        return false;
    };
    constant_time_eq(&derived, &expected)
}

/// Política de força do Senda (`validatePassword`): 10 a 128 unidades UTF-16
/// (como `String.length` no JS) e ao menos três grupos entre minúsculas,
/// maiúsculas, dígitos e símbolos (qualquer caractere fora de `[A-Za-z0-9]`
/// conta como símbolo, como no JS).
pub fn validate_password_strength(password: &str) -> Result<()> {
    let length = password.encode_utf16().count();
    if !(10..=128).contains(&length) {
        return Err(SecurityError::InvalidInput(
            "A senha deve ter entre 10 e 128 caracteres.".into(),
        ));
    }
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_ascii_alphanumeric());
    let groups = [has_lower, has_upper, has_digit, has_symbol]
        .iter()
        .filter(|present| **present)
        .count();
    if groups < 3 {
        return Err(SecurityError::InvalidInput(
            "Combine ao menos três grupos: minúsculas, maiúsculas, números e símbolos.".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vetor gerado com o Node: scryptSync('Senha-Sintetica-2026!', Buffer.alloc(16, 7), 64,
    // {N:32768, r:8, p:1, maxmem: 64MiB}) em base64; salt = base64(Buffer.alloc(16, 7)).
    const SALT: &str = "BwcHBwcHBwcHBwcHBwcHBw==";
    const HASH: &str =
        "8rF7MaJ71m4ojA8dQtUIFbC8ERMpHVSFWnxE2I7AGqfXo1Rq3bGe7UWvETlJzvuPpTlhh0AO/sU74kDtz0/7Rw==";

    #[test]
    fn vetor_node_scrypt() {
        assert_eq!(hash_password("Senha-Sintetica-2026!", SALT).unwrap(), HASH);
        assert!(verify_password("Senha-Sintetica-2026!", SALT, HASH));
        assert!(!verify_password("Senha-Sintetica-2027!", SALT, HASH));
        assert!(!verify_password("Senha-Sintetica-2026!", SALT, "AA=="));
        assert!(!verify_password("x", "não-base64!!!", HASH));
    }

    #[test]
    fn salt_e_hash_roundtrip() {
        let salt = generate_salt_base64();
        assert_eq!(base64_decode(&salt).unwrap().len(), 16);
        let hash = hash_password("outra-senha-sintetica", &salt).unwrap();
        assert!(verify_password("outra-senha-sintetica", &salt, &hash));
        assert!(!verify_password("outra-senha-sintetica!", &salt, &hash));
    }

    #[test]
    fn chave_de_workspace_scrypt() {
        let salt = "BwcHBwcHBwcHBwcHBwcHBw==";
        let key_a = derive_workspace_key(b"segredo-sintetico", salt).unwrap();
        let key_b = derive_workspace_key(b"segredo-sintetico", salt).unwrap();
        // Mesmo determinismo do scrypt: cifrar com uma e abrir com a outra.
        let payload = crate::crypto::encrypt_text(&key_a, "workspace").unwrap();
        assert_eq!(
            crate::crypto::decrypt_text(&key_b, &payload).unwrap(),
            "workspace"
        );
        let other = derive_workspace_key(b"outro-segredo", salt).unwrap();
        assert!(crate::crypto::decrypt_text(&other, &payload).is_err());
        assert!(derive_workspace_key(b"x", "nao-base64!!!").is_err());
    }

    #[test]
    fn politica_de_senha() {
        assert!(validate_password_strength("Senha-Admin-2026!").is_ok());
        assert!(validate_password_strength("curta1!").is_err());
        assert!(validate_password_strength("somenteMinusculas").is_err());
        assert!(validate_password_strength("SOZINHO12345").is_err());
        // Símbolo Unicode conta como grupo de símbolo, como no regex do Senda.
        assert!(validate_password_strength("Abcdefghijé").is_ok());
        let long = format!("Aa1!{}", "x".repeat(126));
        assert!(validate_password_strength(&long).is_err()); // 130 > 128
                                                             // Contagem em unidades UTF-16, como String.length no JS.
        let emoji_long = format!("Aa1!{}", "😀".repeat(54)); // 4 + 108 = 112 ok
        assert!(validate_password_strength(&emoji_long).is_ok());
        let too_long = format!("Aa1!{}", "😀".repeat(63)); // 4 + 126 = 130
        assert!(validate_password_strength(&too_long).is_err());
    }

    #[test]
    fn parametros_invalidos_sao_recusados() {
        assert!(ScryptParams::new(15, 8, 1, 64).is_ok());
        assert!(ScryptParams::new(0, 8, 1, 64).is_err());
        assert!(derive_key_scrypt(
            b"pw",
            b"salt",
            &ScryptParams {
                log_n: 0,
                r: 8,
                p: 1,
                key_len: 64
            }
        )
        .is_err());
    }
}
