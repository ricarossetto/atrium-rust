//! Item 195: `release-verify` contra as chaves oficiais embutidas no binário.
//!
//! `fixtures/manifest.signed.json` é o manifesto público da v0.1.0-beta.1,
//! assinado no CI com a chave oficial.

use std::fs;
use std::process::{Command, Output};

use atrium_installer::{
    generate_release_keypair, sign_manifest, ReleaseManifest, SignedReleaseManifest,
    EMBEDDED_RELEASE_PUBLIC_KEYS,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use tempfile::TempDir;

fn official() -> SignedReleaseManifest {
    serde_json::from_str(include_str!("fixtures/manifest.signed.json")).unwrap()
}

fn verify(signed: &SignedReleaseManifest, args: &[&str]) -> Output {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("manifest.signed.json");
    fs::write(&path, serde_json::to_vec(signed).unwrap()).unwrap();
    Command::new(env!("CARGO_BIN_EXE_atrium-installer"))
        .arg("release-verify")
        .arg("--manifest")
        .arg(&path)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn aceita_manifesto_oficial_com_a_chave_embutida() {
    let key_id = EMBEDDED_RELEASE_PUBLIC_KEYS[0].0;
    for args in [
        &["--use-embedded-keys", "--json"][..],
        &["--json"],
        &["--use-embedded-keys", "--key-id", key_id, "--json"],
    ] {
        let output = verify(&official(), args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let manifest: ReleaseManifest = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(manifest.version, "0.1.0-beta.1");
    }
}

#[test]
fn recusa_manifesto_ou_assinatura_adulterados() {
    let mut content = official();
    content.manifest_json = content
        .manifest_json
        .replace("0.1.0-beta.1", "0.1.0-beta.2");
    let mut signature = official();
    let mut bytes = STANDARD.decode(&signature.signature_base64).unwrap();
    bytes[0] ^= 1;
    signature.signature_base64 = STANDARD.encode(bytes);
    for signed in [content, signature] {
        assert!(!verify(&signed, &["--use-embedded-keys"]).status.success());
        assert!(!verify(&signed, &[]).status.success());
    }
}

#[test]
fn recusa_outra_chave_mesmo_com_o_key_id_oficial() {
    let manifest: ReleaseManifest = serde_json::from_str(&official().manifest_json).unwrap();
    let other = generate_release_keypair().unwrap();
    let private = STANDARD.decode(&other.private_pkcs8_base64).unwrap();
    for key_id in [other.key_id.as_str(), EMBEDDED_RELEASE_PUBLIC_KEYS[0].0] {
        let mut signed = sign_manifest(&manifest, &private, &other.key_id).unwrap();
        signed.key_id = key_id.to_string();
        // A assinatura é boa para o próprio par: só a chave embutida a recusa.
        let own = [
            "--pubkey",
            other.public_key_base64.as_str(),
            "--key-id",
            key_id,
        ];
        assert!(verify(&signed, &own).status.success());
        assert!(!verify(&signed, &["--use-embedded-keys"]).status.success());
        assert!(!verify(&signed, &[]).status.success());
    }
}

#[test]
fn recusa_argumentos_ambiguos_ou_key_id_desconhecido() {
    let (key_id, pubkey) = EMBEDDED_RELEASE_PUBLIC_KEYS[0];
    for args in [
        &["--pubkey", pubkey][..],
        &[
            "--pubkey",
            pubkey,
            "--key-id",
            key_id,
            "--use-embedded-keys",
        ],
        &["--use-embedded-keys", "--key-id", "desconhecido"],
    ] {
        assert!(!verify(&official(), args).status.success(), "{args:?}");
    }
}
