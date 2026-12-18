//! Propriedades do cofre de credenciais judiciais com dados sintéticos:
//! roundtrip do PFX/senha, detecção de adulteração e vínculo de workspace.

use atrium_security::{
    base64_decode, base64_encode, CertificateCredential, EncryptionKey, JudicialCredential,
    JudicialCredentialVault, NewJudicialCredential, SecurityError,
};
use proptest::prelude::*;

const NOW: &str = "2026-01-01T00:00:00.000Z";
const WORKSPACE: &str = "ws-sintetico";

fn credential(pfx: Vec<u8>, password: String) -> JudicialCredential {
    JudicialCredential::create(NewJudicialCredential {
        id: "cred-prop".into(),
        label: "Credencial sintética".into(),
        portal: "eproc".into(),
        certificate: Some(CertificateCredential::new(pfx, password).unwrap()),
        created_at: NOW.into(),
        updated_at: NOW.into(),
        ..NewJudicialCredential::default()
    })
    .unwrap()
}

proptest! {
    #[test]
    fn roundtrip_pfx_e_senha_quaisquer(
        pfx in proptest::collection::vec(any::<u8>(), 1..256),
        password in "[A-Za-z0-9!@#._-]{0,32}",
    ) {
        let key = EncryptionKey::from_bytes([3u8; 32]);
        let original = credential(pfx.clone(), password.clone());
        let mut vault = JudicialCredentialVault::new(WORKSPACE).unwrap();
        vault.save(original.clone(), NOW).unwrap();
        let envelope = vault.seal(&key, NOW).unwrap();
        let opened = JudicialCredentialVault::open(&envelope, &key, WORKSPACE).unwrap();
        prop_assert_eq!(opened.count(), 1);
        let restored = opened.get("cred-prop").unwrap();
        prop_assert_eq!(restored, &original);
        let cert = restored.certificate.as_ref().unwrap();
        prop_assert_eq!(cert.pfx(), pfx.as_slice());
        prop_assert_eq!(cert.password(), password.as_str());
        // A cifra não contém o PFX em claro nem em base64.
        let json = serde_json::to_string(&envelope).unwrap();
        prop_assert!(!json.contains(&base64_encode(&pfx)));
    }

    #[test]
    fn adulteracao_de_ciphertext_sempre_falha(
        pfx in proptest::collection::vec(any::<u8>(), 1..64),
        position in any::<usize>(),
    ) {
        let key = EncryptionKey::from_bytes([5u8; 32]);
        let mut vault = JudicialCredentialVault::new(WORKSPACE).unwrap();
        vault.save(credential(pfx, "Senha-Sintetica".into()), NOW).unwrap();
        let envelope = vault.seal(&key, NOW).unwrap();
        let mut raw = base64_decode(&envelope.encrypted.ciphertext).unwrap();
        let index = position % raw.len();
        raw[index] ^= 0x80;
        let mut tampered = envelope;
        tampered.encrypted.ciphertext = base64_encode(&raw);
        let outcome = JudicialCredentialVault::open(&tampered, &key, WORKSPACE);
        prop_assert!(matches!(outcome, Err(SecurityError::DecryptionFailed)));
    }

    #[test]
    fn workspace_errado_nunca_abre(
        pfx in proptest::collection::vec(any::<u8>(), 1..64),
        other_workspace in "[a-z0-9-]{3,20}",
    ) {
        prop_assume!(other_workspace != WORKSPACE);
        let key = EncryptionKey::from_bytes([6u8; 32]);
        let mut vault = JudicialCredentialVault::new(WORKSPACE).unwrap();
        vault.save(credential(pfx, "Senha-Sintetica".into()), NOW).unwrap();
        let envelope = vault.seal(&key, NOW).unwrap();
        let outcome = JudicialCredentialVault::open(&envelope, &key, &other_workspace);
        prop_assert!(matches!(
            outcome,
            Err(SecurityError::CredentialWorkspaceMismatch)
        ));
    }

    #[test]
    fn nonce_nunca_repete_no_lote(pfx in proptest::collection::vec(any::<u8>(), 1..32)) {
        let key = EncryptionKey::from_bytes([8u8; 32]);
        let mut vault = JudicialCredentialVault::new(WORKSPACE).unwrap();
        vault.save(credential(pfx, String::new()), NOW).unwrap();
        let mut nonces = std::collections::HashSet::new();
        for _ in 0..32 {
            let envelope = vault.seal(&key, NOW).unwrap();
            prop_assert!(nonces.insert(envelope.encrypted.iv));
        }
    }
}
