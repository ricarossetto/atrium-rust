//! Testes de propriedade da criptografia AES-256-GCM e envelope.

use atrium_security::{
    base64_decode, base64_encode, decrypt_bytes, decrypt_document_bytes, decrypt_text,
    encrypt_bytes, encrypt_document_bytes, encrypt_text, EncryptionKey, SecurityError,
};
use proptest::prelude::*;

fn key_from_bytes(bytes: [u8; 32]) -> EncryptionKey {
    EncryptionKey::from_bytes(bytes)
}

proptest! {
    #[test]
    fn roundtrip_bytes_quaisquer(key_bytes in proptest::array::uniform32(any::<u8>()), plaintext in proptest::collection::vec(any::<u8>(), 0..512)) {
        let key = key_from_bytes(key_bytes);
        let payload = encrypt_bytes(&key, &plaintext).unwrap();
        prop_assert_eq!(decrypt_bytes(&key, &payload).unwrap(), plaintext);
        // Nonce e tag têm os tamanhos do formato do Senda.
        prop_assert_eq!(base64_decode(&payload.iv).unwrap().len(), 12);
        prop_assert_eq!(base64_decode(&payload.tag).unwrap().len(), 16);
    }

    #[test]
    fn texto_utf8_roundtrip(key_bytes in proptest::array::uniform32(any::<u8>()), text in ".*") {
        let key = key_from_bytes(key_bytes);
        let payload = encrypt_text(&key, &text).unwrap();
        prop_assert_eq!(decrypt_text(&key, &payload).unwrap(), text);
    }

    #[test]
    fn documento_binario_roundtrip(key_bytes in proptest::array::uniform32(any::<u8>()), binary in proptest::collection::vec(any::<u8>(), 0..256)) {
        let key = key_from_bytes(key_bytes);
        let payload = encrypt_document_bytes(&key, &binary).unwrap();
        prop_assert_eq!(decrypt_document_bytes(&key, &payload).unwrap(), binary);
    }

    #[test]
    fn chave_errada_nunca_abre(key_a in proptest::array::uniform32(any::<u8>()), key_b in proptest::array::uniform32(any::<u8>()), plaintext in proptest::collection::vec(any::<u8>(), 1..128)) {
        prop_assume!(key_a != key_b);
        let payload = encrypt_bytes(&key_from_bytes(key_a), &plaintext).unwrap();
        let result = decrypt_bytes(&key_from_bytes(key_b), &payload);
        prop_assert!(matches!(result, Err(SecurityError::DecryptionFailed)));
    }

    #[test]
    fn adulteracao_de_byte_do_ciphertext_falha(key_bytes in proptest::array::uniform32(any::<u8>()), plaintext in proptest::collection::vec(any::<u8>(), 1..128), position in any::<usize>()) {
        let key = key_from_bytes(key_bytes);
        let payload = encrypt_bytes(&key, &plaintext).unwrap();
        let mut raw = base64_decode(&payload.ciphertext).unwrap();
        let index = position % raw.len();
        raw[index] ^= 0x01;
        let mut tampered = payload;
        tampered.ciphertext = base64_encode(&raw);
        prop_assert!(matches!(
            decrypt_bytes(&key, &tampered),
            Err(SecurityError::DecryptionFailed)
        ));
    }

    #[test]
    fn nonce_nunca_repete_no_lote(key_bytes in proptest::array::uniform32(any::<u8>()), plaintext in proptest::collection::vec(any::<u8>(), 0..64)) {
        let key = key_from_bytes(key_bytes);
        let mut nonces = std::collections::HashSet::new();
        for _ in 0..64 {
            let payload = encrypt_bytes(&key, &plaintext).unwrap();
            prop_assert!(nonces.insert(payload.iv), "nonce repetido");
        }
    }
}
