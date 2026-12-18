//! Códigos de recuperação de MFA: 8 códigos `DDDDD-DDDDD` exibidos uma única
//! vez, persistidos apenas como HMAC-SHA256 com salt próprio por usuário e
//! consumidos uma única vez (`hashRecovery`/`consumeRecoveryCode` do Senda).
//!
//! Formato do hash: `base64url(HMAC_SHA256(chave = bytes(salt[base64]),
//! mensagem = código))`. O salt tem 16 bytes em base64 padrão.

use crate::encoding::{base64_decode, base64url_encode};
use crate::error::{Result, SecurityError};
use crate::password::generate_salt_base64;
use crate::tokens::{constant_time_eq_str, random_bytes};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Quantidade de códigos gerada por ativação de MFA no Senda.
pub const RECOVERY_CODE_COUNT: usize = 8;

/// Resultado da geração: os códigos em claro (exibir uma única vez) e o
/// material persistível (salt + hashes).
#[derive(Debug, Clone)]
pub struct GeneratedRecoveryCodes {
    /// Códigos em claro, no formato `DDDDD-DDDDD`. Nunca persistir.
    pub codes: Vec<String>,
    /// Salt de 16 bytes em base64 padrão.
    pub salt_base64: String,
    /// Hashes base64url de cada código, na mesma ordem.
    pub hashes_base64url: Vec<String>,
}

/// Dígitos sem viés por módulo: rejeita bytes ≥ 250 (múltiplo de 10) e sorteia
/// de novo. O Senda usa `byte % 10` direto (viés leve); o formato de saída é o
/// mesmo e aqui a distribuição é uniforme.
fn random_digits(length: usize) -> String {
    let mut output = String::with_capacity(length);
    while output.len() < length {
        for byte in random_bytes(16) {
            if byte < 250 && output.len() < length {
                output.push(char::from(b'0' + (byte % 10)));
            }
        }
    }
    output
}

/// Gera um lote novo (8 códigos) com salt novo.
pub fn generate_recovery_codes() -> Result<GeneratedRecoveryCodes> {
    let salt_base64 = generate_salt_base64();
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let code = format!("{}-{}", random_digits(5), random_digits(5));
        hashes.push(hash_recovery_code(&code, &salt_base64)?);
        codes.push(code);
    }
    Ok(GeneratedRecoveryCodes {
        codes,
        salt_base64,
        hashes_base64url: hashes,
    })
}

/// Hash persistido de um código: base64url(HMAC-SHA256(salt, código)).
pub fn hash_recovery_code(code: &str, salt_base64: &str) -> Result<String> {
    let salt = base64_decode(salt_base64)
        .map_err(|_| SecurityError::InvalidInput("Salt em formato inválido.".into()))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&salt)
        .map_err(|_| SecurityError::InvalidInput("Salt inválido para HMAC.".into()))?;
    mac.update(code.as_bytes());
    Ok(base64url_encode(&mac.finalize().into_bytes()))
}

/// Formato aceito: exatamente `\d{5}-\d{5}` (espaços nas bordas são removidos,
/// como o `trim` aplicado pelo Senda antes de consumir).
pub fn is_recovery_code_format(code: &str) -> bool {
    let trimmed = code.trim();
    trimmed.len() == 11
        && trimmed.as_bytes()[5] == b'-'
        && trimmed
            .bytes()
            .enumerate()
            .all(|(index, byte)| index == 5 || byte.is_ascii_digit())
}

/// Consome um código: confere o formato, compara em tempo constante contra
/// todos os hashes e remove o correspondente. O segundo uso do mesmo código
/// falha. Retorna `false` para formato inválido, salt/hash ausentes ou
/// código desconhecido — sem distinguir os casos.
pub fn consume_recovery_code(code: &str, salt_base64: &str, hashes: &mut Vec<String>) -> bool {
    if !is_recovery_code_format(code) || hashes.is_empty() {
        return false;
    }
    let Ok(candidate) = hash_recovery_code(code.trim(), salt_base64) else {
        return false;
    };
    let mut matched: Option<usize> = None;
    for (index, stored) in hashes.iter().enumerate() {
        // Tempo constante por comparação; a remoção acontece uma só vez.
        if constant_time_eq_str(stored, &candidate) && matched.is_none() {
            matched = Some(index);
        }
    }
    match matched {
        Some(index) => {
            hashes.remove(index);
            true
        }
        None => false,
    }
}

/// Valida o formato com erro para a fronteira (uso em fluxos que preferem
/// distinguir "formato" de "código incorreto" na entrada).
pub fn validate_recovery_code_format(code: &str) -> Result<()> {
    if is_recovery_code_format(code) {
        Ok(())
    } else {
        Err(SecurityError::InvalidInput(
            "O código de recuperação deve estar no formato 00000-00000.".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vetor Node: HMAC-SHA256(chave=Buffer.alloc(16,9), '12345-67890') em base64url;
    // salt = base64(Buffer.alloc(16, 9)).
    const SALT: &str = "CQkJCQkJCQkJCQkJCQkJCQ==";
    const HASH: &str = "YInEXisHlDWXIMMYfQq_-_bHJe_9vARXV2Tg9ak4_aE";

    #[test]
    fn vetor_node_hash() {
        assert_eq!(hash_recovery_code("12345-67890", SALT).unwrap(), HASH);
        assert!(hash_recovery_code("12345-67890", "nao-base64!!!").is_err());
    }

    #[test]
    fn geracao_e_consumo_unico() {
        let generated = generate_recovery_codes().unwrap();
        assert_eq!(generated.codes.len(), 8);
        assert!(generated.codes.iter().all(|c| is_recovery_code_format(c)));
        assert_eq!(generated.hashes_base64url.len(), 8);

        let mut hashes = generated.hashes_base64url.clone();
        let first = generated.codes[0].clone();
        assert!(consume_recovery_code(
            &first,
            &generated.salt_base64,
            &mut hashes
        ));
        assert_eq!(hashes.len(), 7);
        // Uso único: a segunda apresentação falha.
        assert!(!consume_recovery_code(
            &first,
            &generated.salt_base64,
            &mut hashes
        ));
        // Espaços nas bordas são tolerados (trim do Senda).
        let second = generated.codes[1].clone();
        assert!(consume_recovery_code(
            &format!("  {second} "),
            &generated.salt_base64,
            &mut hashes
        ));
        // Código inexistente e formato inválido falham igual.
        assert!(!consume_recovery_code(
            "00000-00000",
            &generated.salt_base64,
            &mut hashes
        ));
        assert!(!consume_recovery_code(
            "1234-67890",
            &generated.salt_base64,
            &mut hashes
        ));
        assert!(!consume_recovery_code(
            "abcde-fghij",
            &generated.salt_base64,
            &mut hashes
        ));
        assert!(!consume_recovery_code(&first, "nao-base64!!!", &mut hashes));
    }

    #[test]
    fn hashes_nao_contem_o_codigo() {
        let generated = generate_recovery_codes().unwrap();
        for (code, hash) in generated.codes.iter().zip(&generated.hashes_base64url) {
            assert_ne!(code, hash);
            assert!(!hash.contains('-') || hash.len() != 11);
        }
        assert!(validate_recovery_code_format("12345-67890").is_ok());
        assert!(validate_recovery_code_format("12345 67890").is_err());
    }
}
