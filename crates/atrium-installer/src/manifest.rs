//! Manifesto de release assinado com Ed25519 e verificação fail-closed.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{InstallerError, Result};
use crate::fs_safe::validate_safe_rel_path;
use crate::platform::TargetPlatform;

/// Versão atual do schema do manifesto de release.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Prefixo de domínio para assinatura Ed25519 (evita reutilização entre protocolos).
pub const MANIFEST_SIGNATURE_DOMAIN: &str = "atrium-release-manifest-v1\n";

/// Teto defensivo de tamanho para cada artefato `.zip` (256 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;

/// Teto defensivo para o tamanho do JSON de manifesto assinado (1 MiB).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// Chaves públicas Ed25519 embutidas para releases oficiais de produção.
/// Mantida vazia até a cerimônia de publicação da chave oficial (fail-closed).
pub const EMBEDDED_RELEASE_PUBLIC_KEYS: &[(&str, &str)] = &[];

/// Par de chaves Ed25519 gerado para assinatura de releases.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedReleaseKeypair {
    /// Identificador curto determinístico da chave pública (`sha256(pubkey)[0..16]` em hex).
    pub key_id: String,
    /// Chave privada em formato PKCS#8 DER codificado em Base64 (mantenha em segredo no CI).
    pub private_pkcs8_base64: String,
    /// Chave pública bruta Ed25519 (32 bytes) codificada em Base64.
    pub public_key_base64: String,
    /// Chave pública bruta Ed25519 (32 bytes) codificada em hexadecimal.
    pub public_key_hex: String,
}

/// Chave pública Ed25519 confiável embutida ou configurada no atualizador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPublicKey {
    /// Identificador da chave (`key_id`) usado para rotação controlada.
    pub key_id: String,
    /// Chave pública bruta Ed25519 (32 bytes) em Base64.
    pub public_key_base64: String,
}

/// Metadados de um artefato `.zip` por plataforma dentro do manifesto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    /// URL de download do pacote `.zip` (HTTPS obrigatório em produção).
    pub url: String,
    /// Digest SHA-256 esperado (64 caracteres hexadecimais).
    pub sha256: String,
    /// Tamanho exato esperado do artefato em bytes (`1..=MAX_ARTIFACT_BYTES`).
    pub size_bytes: u64,
    /// Caminho relativo seguro do executável dentro do `.zip` (ex.: `bin/atrium`).
    pub binary_rel_path: String,
    /// Caminho relativo seguro da pasta da UI WASM dentro do `.zip` (ex.: `ui-dist`).
    pub ui_dir_rel_path: String,
}

/// Manifesto estruturado de uma release do ATRIUM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    /// Versão do schema (atualmente `1`).
    pub schema_version: u32,
    /// Canal de distribuição (`"stable"` ou `"beta"`).
    pub channel: String,
    /// Versão SemVer estrita (ex.: `"0.2.0"`).
    pub version: String,
    /// Timestamp ISO-8601 UTC da publicação.
    pub published_at: String,
    /// Notas resumidas da versão.
    pub release_notes: String,
    /// Versão mínima do atualizador requerida, se houver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_updater_version: Option<String>,
    /// Mapa determinístico `platform_id -> ArtifactEntry`.
    pub artifacts: BTreeMap<String, ArtifactEntry>,
}

/// Envelope assinado entregue pelo feed de atualizações.
/// O campo `manifest_json` guarda exatamente os bytes assinados, eliminando
/// qualquer divergência de reserialização.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    /// Payload JSON exato que foi assinado.
    pub manifest_json: String,
    /// Assinatura Ed25519 (64 bytes) em Base64 sobre `MANIFEST_SIGNATURE_DOMAIN + manifest_json`.
    pub signature_base64: String,
    /// Identificador da chave pública correspondente em `trusted_public_keys`.
    pub key_id: String,
}

/// Opções de verificação do manifesto assinado.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyOptions {
    /// Permite URLs `http://127.0.0.1` / `http://localhost` / `http://[::1]` exclusivamente em testes.
    pub allow_insecure_loopback_for_tests: bool,
}

impl ReleaseManifest {
    /// Faz o parse SemVer estrito do campo `version`.
    pub fn parsed_version(&self) -> Result<Version> {
        Version::parse(&self.version).map_err(|e| {
            InstallerError::InvalidManifest(format!(
                "versão SemVer inválida '{}': {e}",
                self.version
            ))
        })
    }

    /// Obtém o artefato para a plataforma informada.
    pub fn artifact_for(&self, platform: TargetPlatform) -> Option<&ArtifactEntry> {
        self.artifacts.get(platform.id())
    }
}

/// Gera um novo par de chaves Ed25519 em PKCS#8 para assinatura de releases.
pub fn generate_release_keypair() -> Result<GeneratedReleaseKeypair> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| {
        InstallerError::Crypto("falha ao obter entropia para chave Ed25519".to_string())
    })?;
    let signing_key = SigningKey::from_bytes(&seed);
    let pkcs8_doc = signing_key.to_pkcs8_der().map_err(|_| {
        InstallerError::Crypto("falha ao codificar chave Ed25519 em PKCS#8".to_string())
    })?;
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let key_id = compute_key_id(&pub_bytes);

    Ok(GeneratedReleaseKeypair {
        key_id,
        private_pkcs8_base64: BASE64_STANDARD.encode(pkcs8_doc.as_bytes()),
        public_key_base64: BASE64_STANDARD.encode(pub_bytes),
        public_key_hex: hex::encode(pub_bytes),
    })
}

/// Calcula o identificador curto determinístico (`16` chars hex do SHA-256 da chave pública).
pub fn compute_key_id(public_key_bytes: &[u8]) -> String {
    let digest = Sha256::digest(public_key_bytes);
    hex::encode(&digest[..8])
}

/// Assina um `ReleaseManifest` com a chave privada Ed25519 PKCS#8.
pub fn sign_manifest(
    manifest: &ReleaseManifest,
    pkcs8_bytes: &[u8],
    key_id: &str,
) -> Result<SignedReleaseManifest> {
    if key_id.trim().is_empty() {
        return Err(InstallerError::Crypto(
            "key_id não pode ser vazio ao assinar manifesto".to_string(),
        ));
    }
    let signing_key = SigningKey::from_pkcs8_der(pkcs8_bytes)
        .map_err(|_| InstallerError::Crypto("chave privada Ed25519 PKCS#8 inválida".to_string()))?;
    let manifest_json =
        serde_json::to_string(manifest).map_err(|e| InstallerError::json("manifesto", e))?;
    let message = build_signing_message(&manifest_json);
    let sig: Signature = signing_key.sign(&message);
    Ok(SignedReleaseManifest {
        manifest_json,
        signature_base64: BASE64_STANDARD.encode(sig.to_bytes()),
        key_id: key_id.trim().to_string(),
    })
}

/// Verifica um `SignedReleaseManifest` em modo fail-closed estrito (HTTPS obrigatório).
pub fn verify_signed_manifest(
    signed: &SignedReleaseManifest,
    trusted_public_keys: &[TrustedPublicKey],
) -> Result<ReleaseManifest> {
    verify_signed_manifest_with_options(signed, trusted_public_keys, VerifyOptions::default())
}

/// Verifica um `SignedReleaseManifest` com opções explícitas (ex.: loopback em testes).
pub fn verify_signed_manifest_with_options(
    signed: &SignedReleaseManifest,
    trusted_public_keys: &[TrustedPublicKey],
    options: VerifyOptions,
) -> Result<ReleaseManifest> {
    if trusted_public_keys.is_empty() {
        return Err(InstallerError::InvalidManifest(
            "lista de chaves públicas confiáveis está vazia (fail-closed)".to_string(),
        ));
    }
    if signed.manifest_json.len() > MAX_MANIFEST_BYTES {
        return Err(InstallerError::InvalidManifest(format!(
            "manifesto excede limite máximo de {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    if signed.key_id.trim().is_empty() {
        return Err(InstallerError::InvalidManifest(
            "key_id ausente no envelope assinado".to_string(),
        ));
    }

    let mut seen_key_ids = BTreeSet::new();
    for key in trusted_public_keys {
        if !seen_key_ids.insert(key.key_id.as_str()) {
            return Err(InstallerError::InvalidManifest(format!(
                "key_id duplicado na lista de chaves confiáveis: '{}'",
                key.key_id
            )));
        }
    }

    let trusted = trusted_public_keys
        .iter()
        .find(|k| k.key_id == signed.key_id)
        .ok_or_else(|| {
            InstallerError::InvalidManifest(format!(
                "key_id '{}' não está na lista de chaves confiáveis",
                signed.key_id
            ))
        })?;

    let pub_bytes = BASE64_STANDARD
        .decode(trusted.public_key_base64.trim())
        .map_err(|_| {
            InstallerError::Crypto(format!(
                "chave pública Base64 inválida para key_id '{}'",
                trusted.key_id
            ))
        })?;
    let pub_array: [u8; 32] = pub_bytes.try_into().map_err(|v: Vec<u8>| {
        InstallerError::Crypto(format!(
            "chave pública Ed25519 deve ter 32 bytes (recebido {})",
            v.len()
        ))
    })?;

    let sig_bytes = BASE64_STANDARD
        .decode(signed.signature_base64.trim())
        .map_err(|_| InstallerError::InvalidManifest("assinatura Base64 malformada".to_string()))?;
    let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|v: Vec<u8>| {
        InstallerError::InvalidManifest(format!(
            "assinatura Ed25519 deve ter 64 bytes (recebido {})",
            v.len()
        ))
    })?;

    let verifying_key = VerifyingKey::from_bytes(&pub_array).map_err(|_| {
        InstallerError::Crypto(format!(
            "chave pública Ed25519 inválida para key_id '{}'",
            trusted.key_id
        ))
    })?;
    let signature = Signature::from_bytes(&sig_array);

    let message = build_signing_message(&signed.manifest_json);
    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|_| {
            InstallerError::InvalidManifest(
                "assinatura Ed25519 inválida ou payload adulterado".to_string(),
            )
        })?;

    let manifest: ReleaseManifest = serde_json::from_str(&signed.manifest_json)
        .map_err(|e| InstallerError::json("payload do manifesto", e))?;
    validate_manifest_contents(&manifest, options)?;
    Ok(manifest)
}

/// Valida uma URL de feed ou artefato: HTTPS obrigatório em produção;
/// HTTP loopback permitido somente quando `allow_insecure_loopback_for_tests` for `true`.
/// Rejeita credenciais embutidas (`@`), backslashes, espaços/controles, hosts inválidos
/// e portas fora de `1..=65535`.
pub fn validate_release_url(url: &str, allow_insecure_loopback_for_tests: bool) -> Result<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(InstallerError::InvalidManifest(
            "URL vazia não é permitida".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(InstallerError::InvalidManifest(
            "URL contém caracteres de controle, espaços ou barra invertida".to_string(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let _host = parse_and_validate_authority(rest, trimmed)?;
        return Ok(());
    }
    if allow_insecure_loopback_for_tests {
        if let Some(rest) = trimmed.strip_prefix("http://") {
            let host = parse_and_validate_authority(rest, trimmed)?;
            if is_loopback_host(host) {
                return Ok(());
            }
        }
    }
    Err(InstallerError::InvalidManifest(format!(
        "URL não utiliza HTTPS seguro: {trimmed}"
    )))
}

/// Valida formato de digest SHA-256 hexadecimal (exatamente 64 caracteres hex).
pub fn validate_sha256_hex(digest: &str) -> Result<String> {
    let trimmed = digest.trim().to_ascii_lowercase();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InstallerError::InvalidManifest(format!(
            "SHA-256 inválido (esperados 64 caracteres hex): '{digest}'"
        )));
    }
    Ok(trimmed)
}

fn validate_manifest_contents(manifest: &ReleaseManifest, options: VerifyOptions) -> Result<()> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(InstallerError::InvalidManifest(format!(
            "schema_version '{}' não suportada (esperada {MANIFEST_SCHEMA_VERSION})",
            manifest.schema_version
        )));
    }
    if manifest.channel != "stable" && manifest.channel != "beta" {
        return Err(InstallerError::InvalidManifest(format!(
            "canal '{}' inválido (use 'stable' ou 'beta')",
            manifest.channel
        )));
    }
    let parsed_version = manifest.parsed_version()?;
    if manifest.channel == "stable" && !parsed_version.pre.is_empty() {
        return Err(InstallerError::InvalidManifest(format!(
            "versão pré-release '{}' não é permitida no canal 'stable'",
            manifest.version
        )));
    }
    if manifest.published_at.trim().is_empty() {
        return Err(InstallerError::InvalidManifest(
            "campo published_at não pode ser vazio".to_string(),
        ));
    }
    if let Some(min_ver) = manifest.min_updater_version.as_deref() {
        Version::parse(min_ver).map_err(|e| {
            InstallerError::InvalidManifest(format!(
                "min_updater_version '{min_ver}' não é SemVer válido: {e}"
            ))
        })?;
    }
    if manifest.artifacts.is_empty() {
        return Err(InstallerError::InvalidManifest(
            "manifesto não contém nenhum artefato".to_string(),
        ));
    }

    for (platform_key, artifact) in &manifest.artifacts {
        let _: TargetPlatform = platform_key.parse().map_err(|_| {
            InstallerError::InvalidManifest(format!(
                "chave de plataforma desconhecida no manifesto: '{platform_key}'"
            ))
        })?;
        validate_release_url(&artifact.url, options.allow_insecure_loopback_for_tests)?;
        validate_sha256_hex(&artifact.sha256)?;
        if artifact.size_bytes == 0 || artifact.size_bytes > MAX_ARTIFACT_BYTES {
            return Err(InstallerError::InvalidManifest(format!(
                "size_bytes fora do limite permitido (1..={MAX_ARTIFACT_BYTES}) para '{platform_key}': {}",
                artifact.size_bytes
            )));
        }
        validate_safe_rel_path(&artifact.binary_rel_path)?;
        validate_safe_rel_path(&artifact.ui_dir_rel_path)?;
    }
    Ok(())
}

fn build_signing_message(manifest_json: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MANIFEST_SIGNATURE_DOMAIN.len() + manifest_json.len());
    msg.extend_from_slice(MANIFEST_SIGNATURE_DOMAIN.as_bytes());
    msg.extend_from_slice(manifest_json.as_bytes());
    msg
}

fn parse_and_validate_authority<'a>(after_scheme: &'a str, full_url: &str) -> Result<&'a str> {
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        return Err(InstallerError::InvalidManifest(format!(
            "URL sem autoridade/host válido: {full_url}"
        )));
    }
    if authority.contains('@') {
        return Err(InstallerError::InvalidManifest(format!(
            "URL com credenciais embutidas (userinfo '@') é proibida: {full_url}"
        )));
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(InstallerError::InvalidManifest(format!(
                "URL com colchete IPv6 não fechado: {full_url}"
            )));
        };
        let host = &rest[..close_idx];
        let after_bracket = &rest[close_idx + 1..];
        if host.is_empty() || host.parse::<Ipv6Addr>().is_err() {
            return Err(InstallerError::InvalidManifest(format!(
                "endereço IPv6 inválido na URL: {full_url}"
            )));
        }
        if !after_bracket.is_empty() {
            let Some(port_str) = after_bracket.strip_prefix(':') else {
                return Err(InstallerError::InvalidManifest(format!(
                    "autoridade IPv6 malformada na URL: {full_url}"
                )));
            };
            validate_port(port_str, full_url)?;
        }
        return Ok(host);
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(InstallerError::InvalidManifest(format!(
            "colchetes inválidos no host da URL: {full_url}"
        )));
    }

    let host = if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return Err(InstallerError::InvalidManifest(format!(
                "autoridade malformada com múltiplos ':' na URL: {full_url}"
            )));
        }
        validate_port(port_str, full_url)?;
        h
    } else {
        authority
    };

    if !is_valid_hostname(host) {
        return Err(InstallerError::InvalidManifest(format!(
            "host inválido na URL: {full_url}"
        )));
    }
    Ok(host)
}

fn validate_port(port_str: &str, full_url: &str) -> Result<()> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InstallerError::InvalidManifest(format!(
            "porta inválida na URL: {full_url}"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        InstallerError::InvalidManifest(format!("porta fora do intervalo 1..=65535: {full_url}"))
    })?;
    if port == 0 {
        return Err(InstallerError::InvalidManifest(format!(
            "porta 0 não é permitida na URL: {full_url}"
        )));
    }
    Ok(())
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
    {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}
