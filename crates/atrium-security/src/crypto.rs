//! AES-256-GCM e envelopes compatíveis com o Senda.
//!
//! Formato interno (`SecurityManager.encrypt`/`decrypt` em `lib/security.mjs`):
//! `{ "iv": base64(12 bytes), "tag": base64(16 bytes), "ciphertext": base64 }`,
//! sem AAD e sem campo de algoritmo. Nonce de 12 bytes gerado a cada
//! criptografia a partir de `OsRng` — nunca reutilizado em produção.
//!
//! Formatos externos observados no Senda (todos `algorithm: "aes-256-gcm"`):
//! - estado: `{ version: 1, schemaVersion, appVersion, algorithm, revision,
//!   encrypted: <interno>, updatedAt }` (`server.mjs`, envelope de estado);
//! - runtime/documentos/e-mail/segredos: `{ version: 1, algorithm, encrypted }`
//!   (o cofre judicial usa `version: 2` e `updatedAt`);
//! - backup (`.atrium-backup`): `{ format: "atrium-encrypted-backup-v1",
//!   createdAt, createdBy, appVersion, workspaceId, purpose?, sourceRevision?,
//!   encryptedState: <interno>, checksum: sha256hex(texto puro) }`;
//! - documentos: o texto puro criptografado é o base64 do binário
//!   (`encrypt(binary.toString('base64'))` em
//!   `lib/documents/document-storage-provider.mjs`).

use crate::encoding::{base64_decode, base64_encode, hex_lower};
use crate::error::{Result, SecurityError};
use crate::tokens::Revision;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Algoritmo gravado nos envelopes externos do Senda.
pub const ENVELOPE_ALGORITHM: &str = "aes-256-gcm";
/// Formato do arquivo de backup cifrado do Senda.
pub const ENCRYPTED_BACKUP_FORMAT: &str = "atrium-encrypted-backup-v1";

/// Chave AES-256 de 32 bytes. O material é zerado ao sair de escopo e nunca
/// aparece em `Debug`.
pub struct EncryptionKey(Zeroizing<[u8; 32]>);

impl EncryptionKey {
    /// Monta a partir de 32 bytes crus (ex.: `AUTH_ENCRYPTION_KEY` decodificado).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Monta a partir de fatia de exatamente 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(SecurityError::InvalidEncryptionKey);
        }
        let mut array = [0u8; 32];
        array.copy_from_slice(bytes);
        Ok(Self::from_bytes(array))
    }

    /// Decodifica a chave em base64 padrão (variável `AUTH_ENCRYPTION_KEY`).
    ///
    /// O Senda exige exatamente 32 bytes após decodificar em base64:
    /// "AUTH_ENCRYPTION_KEY deve conter exatamente 32 bytes em base64."
    pub fn from_base64(text: &str) -> Result<Self> {
        let decoded = base64_decode(text).map_err(|_| SecurityError::InvalidEncryptionKey)?;
        Self::from_slice(&decoded)
    }

    /// Valida o segredo de sessão (`AUTH_SESSION_SECRET`, base64url, ≥ 32 bytes)
    /// e devolve os bytes crus para HMAC de tokens de setup.
    pub fn parse_session_secret(text: &str) -> Result<Vec<u8>> {
        let decoded = crate::encoding::base64url_decode(text)
            .map_err(|_| SecurityError::InvalidSessionSecret)?;
        if decoded.len() < 32 {
            return Err(SecurityError::InvalidSessionSecret);
        }
        Ok(decoded)
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncryptionKey(***)")
    }
}

/// Payload interno `{iv, tag, ciphertext}` em base64 padrão, idêntico ao
/// retorno de `security.encrypt(...)` no Senda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AesGcmPayload {
    /// Nonce de 12 bytes em base64 padrão.
    pub iv: String,
    /// Tag de autenticação GCM de 16 bytes em base64 padrão.
    pub tag: String,
    /// Texto cifrado em base64 padrão.
    pub ciphertext: String,
}

fn cipher(key: &EncryptionKey) -> Aes256Gcm {
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_bytes()))
}

/// Criptografa com nonce aleatório novo (12 bytes de `OsRng`).
///
/// Esta é a operação de produção: o nonce nunca se repete porque é sorteado
/// a cada chamada. Para vetores determinísticos (testes/interoperabilidade),
/// use [`encrypt_with_nonce`].
pub fn encrypt_bytes(key: &EncryptionKey, plaintext: &[u8]) -> Result<AesGcmPayload> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    encrypt_with_nonce(key, &nonce, plaintext)
}

/// Criptografa com nonce explícito. Uso restrito a vetores de teste e
/// interoperabilidade: reutilizar nonce+chave em GCM compromete a
/// confidencialidade e a autenticidade. Produção deve usar [`encrypt_bytes`].
pub fn encrypt_with_nonce(
    key: &EncryptionKey,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<AesGcmPayload> {
    let ciphertext = cipher(key)
        .encrypt(Nonce::from_slice(nonce), Payload::from(plaintext))
        .map_err(|_| SecurityError::EncryptionFailed)?;
    let Some(split) = ciphertext.len().checked_sub(16) else {
        return Err(SecurityError::EncryptionFailed);
    };
    let (ciphertext_bytes, tag) = ciphertext.split_at(split);
    Ok(AesGcmPayload {
        iv: base64_encode(nonce),
        tag: base64_encode(tag),
        ciphertext: base64_encode(ciphertext_bytes),
    })
}

/// Descriptografa um payload interno. Qualquer falha — chave errada, tag ou
/// ciphertext adulterados, tamanhos inválidos — vira o mesmo
/// [`SecurityError::DecryptionFailed`], sem vazar qual etapa falhou.
pub fn decrypt_bytes(key: &EncryptionKey, payload: &AesGcmPayload) -> Result<Vec<u8>> {
    let iv = base64_decode(&payload.iv).map_err(|_| SecurityError::DecryptionFailed)?;
    let tag = base64_decode(&payload.tag).map_err(|_| SecurityError::DecryptionFailed)?;
    let ciphertext =
        base64_decode(&payload.ciphertext).map_err(|_| SecurityError::DecryptionFailed)?;
    if iv.len() != 12 || tag.len() != 16 {
        return Err(SecurityError::DecryptionFailed);
    }
    let mut joined = ciphertext;
    joined.extend_from_slice(&tag);
    cipher(key)
        .decrypt(Nonce::from_slice(&iv), Payload::from(joined.as_slice()))
        .map_err(|_| SecurityError::DecryptionFailed)
}

/// Criptografa texto UTF-8 (equivalente a `security.encrypt(string)`).
pub fn encrypt_text(key: &EncryptionKey, plaintext: &str) -> Result<AesGcmPayload> {
    encrypt_bytes(key, plaintext.as_bytes())
}

/// Descriptografa e interpreta como UTF-8 (equivalente a `security.decrypt`).
pub fn decrypt_text(key: &EncryptionKey, payload: &AesGcmPayload) -> Result<String> {
    let bytes = decrypt_bytes(key, payload)?;
    String::from_utf8(bytes).map_err(|_| SecurityError::DecryptionFailed)
}

/// Criptografa um valor JSON serializável como texto (`encrypt(JSON.stringify(v))`).
pub fn encrypt_json<T: Serialize>(key: &EncryptionKey, value: &T) -> Result<AesGcmPayload> {
    let text = serde_json::to_string(value).map_err(|_| {
        SecurityError::InvalidInput("Valor não pôde ser serializado em JSON.".into())
    })?;
    encrypt_text(key, &text)
}

/// Descriptografa e desserializa JSON.
pub fn decrypt_json<T: serde::de::DeserializeOwned>(
    key: &EncryptionKey,
    payload: &AesGcmPayload,
) -> Result<T> {
    let text = decrypt_text(key, payload)?;
    serde_json::from_str(&text).map_err(|_| {
        SecurityError::InvalidInput("Conteúdo descriptografado não é JSON válido.".into())
    })
}

/// Formato do provedor documental do Senda: o texto puro é o base64 do binário.
pub fn encrypt_document_bytes(key: &EncryptionKey, binary: &[u8]) -> Result<AesGcmPayload> {
    encrypt_text(key, &base64_encode(binary))
}

/// Inverso de [`encrypt_document_bytes`].
pub fn decrypt_document_bytes(key: &EncryptionKey, payload: &AesGcmPayload) -> Result<Vec<u8>> {
    let text = decrypt_text(key, payload)?;
    base64_decode(&text).map_err(|_| SecurityError::DecryptionFailed)
}

/// Envelope externo `{version, algorithm, [updatedAt], encrypted}` usado por
/// runtime, documentos, e-mail e cofre judicial no Senda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedEnvelope {
    /// Versão do envelope externo (1; 2 no cofre judicial do Senda).
    pub version: u32,
    /// Sempre `"aes-256-gcm"`.
    pub algorithm: String,
    /// Instante ISO 8601 opcional (presente no cofre judicial, versão 2).
    #[serde(rename = "updatedAt", skip_serializing_if = "Option::is_none", default)]
    pub updated_at: Option<String>,
    /// Payload interno `{iv, tag, ciphertext}`.
    pub encrypted: AesGcmPayload,
}

impl VersionedEnvelope {
    /// Monta o envelope com `algorithm` correto (sem `updatedAt`).
    pub fn new(version: u32, encrypted: AesGcmPayload) -> Self {
        Self {
            version,
            algorithm: ENVELOPE_ALGORITHM.to_owned(),
            updated_at: None,
            encrypted,
        }
    }

    /// Monta o envelope com `updatedAt` (formato do cofre judicial, versão 2).
    pub fn with_updated_at(version: u32, encrypted: AesGcmPayload, updated_at: &str) -> Self {
        Self {
            version,
            algorithm: ENVELOPE_ALGORITHM.to_owned(),
            updated_at: Some(updated_at.to_owned()),
            encrypted,
        }
    }

    /// Confere `version` esperada e `algorithm`.
    pub fn validate(&self, expected_version: u32) -> Result<()> {
        if self.version != expected_version {
            return Err(SecurityError::UnsupportedEnvelopeVersion);
        }
        if self.algorithm != ENVELOPE_ALGORITHM {
            return Err(SecurityError::UnsupportedAlgorithm);
        }
        Ok(())
    }

    /// Descriptografa após validar versão e algoritmo.
    pub fn decrypt_bytes(&self, key: &EncryptionKey, expected_version: u32) -> Result<Vec<u8>> {
        self.validate(expected_version)?;
        decrypt_bytes(key, &self.encrypted)
    }

    /// Descriptografa texto UTF-8 após validar versão e algoritmo.
    pub fn decrypt_text(&self, key: &EncryptionKey, expected_version: u32) -> Result<String> {
        self.validate(expected_version)?;
        decrypt_text(key, &self.encrypted)
    }
}

/// Envelope do estado da aplicação, espelho do que `saveAppStateDirectUnlocked`
/// grava em `server.mjs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateEnvelope {
    /// Sempre 1.
    pub version: u32,
    /// Versão do schema do estado (12 no Senda atual).
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    /// Versão do aplicativo que gravou (informativa).
    #[serde(rename = "appVersion")]
    pub app_version: String,
    /// Sempre `"aes-256-gcm"`.
    pub algorithm: String,
    /// Revisão opaca base64url de 18 bytes (ver [`Revision`]).
    pub revision: String,
    /// Payload interno com o JSON do estado.
    pub encrypted: AesGcmPayload,
    /// Instante da gravação em ISO 8601 (o chamador fornece o relógio).
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
}

impl StateEnvelope {
    /// Cria o envelope cifrando `plaintext_json` (JSON do estado já serializado).
    pub fn encrypt(
        key: &EncryptionKey,
        plaintext_json: &[u8],
        schema_version: u32,
        app_version: &str,
        revision: Revision,
        updated_at_iso: &str,
    ) -> Result<Self> {
        Ok(Self {
            version: 1,
            schema_version,
            app_version: app_version.to_owned(),
            algorithm: ENVELOPE_ALGORITHM.to_owned(),
            revision: revision.to_string(),
            encrypted: encrypt_bytes(key, plaintext_json)?,
            updated_at: updated_at_iso.to_owned(),
        })
    }

    /// Revisão gravada, validada no formato do Senda.
    pub fn revision_value(&self) -> Result<Revision> {
        Revision::parse(&self.revision)
    }

    /// Revisão para ETag/conflito como o Senda lê: `revision` quando presente,
    /// ou `updatedAt` em estados legados sem revisão.
    pub fn revision_or_updated_at(&self) -> &str {
        if self.revision.is_empty() {
            &self.updated_at
        } else {
            &self.revision
        }
    }

    /// Valida versão/algoritmo e descriptografa o estado.
    pub fn decrypt(&self, key: &EncryptionKey) -> Result<Vec<u8>> {
        if self.version != 1 {
            return Err(SecurityError::UnsupportedEnvelopeVersion);
        }
        if self.algorithm != ENVELOPE_ALGORITHM {
            return Err(SecurityError::UnsupportedAlgorithm);
        }
        decrypt_bytes(key, &self.encrypted)
    }
}

/// Arquivo de backup cifrado `.atrium-backup` (`format: atrium-encrypted-backup-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBackup {
    /// Sempre `"atrium-encrypted-backup-v1"`.
    #[serde(default)]
    pub format: String,
    /// Instante de criação em ISO 8601.
    #[serde(rename = "createdAt", default)]
    pub created_at: String,
    /// Autor/origem (`createdBy` no Senda; padrão `"system"`).
    #[serde(rename = "createdBy", default)]
    pub created_by: String,
    /// Versão do aplicativo que criou o backup.
    #[serde(rename = "appVersion", default)]
    pub app_version: String,
    /// Escritório dono do backup (vínculo obrigatório na restauração).
    #[serde(rename = "workspaceId", default)]
    pub workspace_id: String,
    /// Finalidade opcional (ex.: `"pre-restore-safety-snapshot"`).
    #[serde(rename = "purpose", skip_serializing_if = "Option::is_none", default)]
    pub purpose: Option<String>,
    /// Revisão de origem opcional.
    #[serde(
        rename = "sourceRevision",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub source_revision: Option<String>,
    /// Payload interno com o JSON do estado.
    #[serde(rename = "encryptedState")]
    pub encrypted_state: AesGcmPayload,
    /// SHA-256 em hex do texto puro criptografado (opcional na leitura, como
    /// o Senda aceita backup legado sem checksum).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub checksum: Option<String>,
}

/// Metadados para criar um [`EncryptedBackup`] (o relógio é do chamador).
pub struct BackupMetadata {
    /// Instante de criação em ISO 8601.
    pub created_at: String,
    /// Autor/origem.
    pub created_by: String,
    /// Versão do aplicativo.
    pub app_version: String,
    /// Escritório dono.
    pub workspace_id: String,
    /// Finalidade opcional.
    pub purpose: Option<String>,
    /// Revisão de origem opcional.
    pub source_revision: Option<String>,
}

/// Cria o backup cifrando `plaintext_json` e calculando o checksum SHA-256
/// hex sobre o texto puro, como `createEncryptedBackupPayload` no Senda.
pub fn create_encrypted_backup(
    key: &EncryptionKey,
    plaintext_json: &[u8],
    metadata: BackupMetadata,
) -> Result<EncryptedBackup> {
    let mut hasher = Sha256::new();
    hasher.update(plaintext_json);
    let checksum = hex_lower(&hasher.finalize());
    Ok(EncryptedBackup {
        format: ENCRYPTED_BACKUP_FORMAT.to_owned(),
        created_at: metadata.created_at,
        created_by: metadata.created_by,
        app_version: metadata.app_version,
        workspace_id: metadata.workspace_id,
        purpose: metadata.purpose,
        source_revision: metadata.source_revision,
        encrypted_state: encrypt_bytes(key, plaintext_json)?,
        checksum: Some(checksum),
    })
}

fn invalid_backup(message: &str) -> SecurityError {
    SecurityError::InvalidBackup(message.to_owned())
}

impl EncryptedBackup {
    /// Lê o texto JSON de um `.atrium-backup` com as validações de forma do
    /// Senda (`decryptAndValidateBackup`), sem ainda validar schema/estado
    /// (isso pertence a `atrium-storage`/`atrium-core`).
    ///
    /// Mensagens reproduzidas: formato/versão, payload ausente/inválido e
    /// checksum malformado. JSON que não seja objeto vira
    /// "Formato de arquivo de backup inválido.".
    pub fn parse_json(text: &str) -> Result<Self> {
        use serde_json::Value;
        let value: Value = serde_json::from_str(text)
            .map_err(|_| invalid_backup("Formato de arquivo de backup inválido."))?;
        let object = value
            .as_object()
            .ok_or_else(|| invalid_backup("Formato de arquivo de backup inválido."))?;
        let format = object.get("format").and_then(Value::as_str).unwrap_or("");
        if format != ENCRYPTED_BACKUP_FORMAT {
            return Err(invalid_backup(
                "Formato ou versão do arquivo de backup não é suportado.",
            ));
        }
        let encrypted = object.get("encryptedState");
        let valid_payload = encrypted.is_some_and(|value| {
            value.as_object().is_some_and(|map| {
                ["iv", "tag", "ciphertext"].iter().all(|field| {
                    map.get(*field)
                        .and_then(Value::as_str)
                        .is_some_and(|text| !text.is_empty())
                })
            })
        });
        if !valid_payload {
            return Err(invalid_backup(
                "Payload criptografado do backup é inválido ou está ausente.",
            ));
        }
        if let Some(checksum_value) = object.get("checksum") {
            let valid = checksum_value.as_str().is_some_and(|checksum| {
                checksum.len() == 64 && checksum.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
            if !valid {
                return Err(invalid_backup(
                    "Checksum do backup possui formato inválido.",
                ));
            }
        }
        let field_string = |key: &str| {
            object
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        let payload: AesGcmPayload =
            serde_json::from_value(object.get("encryptedState").cloned().unwrap_or(Value::Null))
                .map_err(|_| {
                    invalid_backup("Payload criptografado do backup é inválido ou está ausente.")
                })?;
        Ok(Self {
            format: format.to_owned(),
            created_at: field_string("createdAt"),
            created_by: field_string("createdBy"),
            app_version: field_string("appVersion"),
            workspace_id: field_string("workspaceId"),
            purpose: object
                .get("purpose")
                .and_then(Value::as_str)
                .map(str::to_owned),
            source_revision: object
                .get("sourceRevision")
                .and_then(Value::as_str)
                .map(str::to_owned),
            encrypted_state: payload,
            checksum: object
                .get("checksum")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }

    /// Descriptografa e valida o backup, com as mesmas recusas do Senda
    /// (`decryptAndValidateBackup`): formato, vínculo de escritório quando um
    /// destino é informado, checksum presente e íntegro.
    ///
    /// Diferença documentada: o Senda recalcula o checksum sobre
    /// `JSON.stringify(JSON.parse(texto))`; aqui ele é conferido sobre os bytes
    /// exatos descriptografados. Para JSON produzido por `JSON.stringify` (o
    /// caso real), os dois coincidem; bytes fora desse padrão são recusados
    /// aqui, o que é mais estrito. A validação de schema do estado fica na
    /// camada de armazenamento (inclusive o 422 de schema futuro).
    pub fn decrypt(
        &self,
        key: &EncryptionKey,
        expected_workspace_id: Option<&str>,
    ) -> Result<Vec<u8>> {
        if self.format != ENCRYPTED_BACKUP_FORMAT {
            return Err(invalid_backup(
                "Formato ou versão do arquivo de backup não é suportado.",
            ));
        }
        if let Some(expected) = expected_workspace_id {
            if !self.workspace_id.is_empty() && self.workspace_id != expected {
                return Err(invalid_backup(
                    "Este arquivo de backup pertence a outro escritório e não pode ser restaurado neste ambiente.",
                ));
            }
        }
        let has_valid_payload = !self.encrypted_state.iv.is_empty()
            && !self.encrypted_state.tag.is_empty()
            && !self.encrypted_state.ciphertext.is_empty();
        if !has_valid_payload {
            return Err(invalid_backup(
                "Payload criptografado do backup é inválido ou está ausente.",
            ));
        }
        if let Some(checksum) = &self.checksum {
            if checksum.len() != 64 || !checksum.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(invalid_backup(
                    "Checksum do backup possui formato inválido.",
                ));
            }
        }
        let plaintext = decrypt_bytes(key, &self.encrypted_state).map_err(|_| {
            invalid_backup(
                "Falha ao descriptografar o backup. Verifique se a chave do escritório é a mesma.",
            )
        })?;
        if let Some(checksum) = &self.checksum {
            let mut hasher = Sha256::new();
            hasher.update(&plaintext);
            let actual = hex_lower(&hasher.finalize());
            if !crate::tokens::constant_time_eq(actual.as_bytes(), checksum.as_bytes()) {
                return Err(invalid_backup(
                    "Falha de integridade: o checksum do backup não confere.",
                ));
            }
        }
        if let Some(expected) = expected_workspace_id {
            if self.workspace_id.is_empty() {
                return Err(invalid_backup(
                    "O arquivo de backup não declara o escritório de origem e não pode ser restaurado.",
                ));
            }
            if self.workspace_id != expected {
                return Err(invalid_backup(
                    "Este arquivo de backup pertence a outro escritório e não pode ser restaurado neste ambiente.",
                ));
            }
        }
        Ok(plaintext)
    }
}

/// Atalho para [`EncryptedBackup::decrypt`] (nome do Senda).
pub fn decrypt_encrypted_backup(
    key: &EncryptionKey,
    backup: &EncryptedBackup,
    expected_workspace_id: Option<&str>,
) -> Result<Vec<u8>> {
    backup.decrypt(key, expected_workspace_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> EncryptionKey {
        EncryptionKey::from_bytes([7u8; 32])
    }

    #[test]
    fn vetor_node_aes_256_gcm() {
        // Vetor gerado com o Node (crypto) no mesmo formato do Senda:
        // chave = bytes 0..32, iv = bytes 0..12, texto "estado sintetico atrium".
        let key =
            EncryptionKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap();
        let payload = AesGcmPayload {
            iv: "AAECAwQFBgcICQoL".into(),
            tag: "vsavqY1Xhzq46/DyrNlL3A==".into(),
            ciphertext: "InGieqGK4mjkL+PuxYAbAqO380aZDjI=".into(),
        };
        assert_eq!(
            decrypt_text(&key, &payload).unwrap(),
            "estado sintetico atrium"
        );

        let nonce: [u8; 12] = std::array::from_fn(|i| i as u8);
        let produced = encrypt_with_nonce(&key, &nonce, b"estado sintetico atrium").unwrap();
        assert_eq!(produced, payload);
    }

    #[test]
    fn roundtrip_bytes_e_texto() {
        let key = test_key();
        let payload = encrypt_bytes(&key, b"\x00\x01conteudo\xff").unwrap();
        assert_eq!(
            decrypt_bytes(&key, &payload).unwrap(),
            b"\x00\x01conteudo\xff"
        );
        let payload = encrypt_text(&key, "olá, escritório").unwrap();
        assert_eq!(decrypt_text(&key, &payload).unwrap(), "olá, escritório");
        let payload = encrypt_json(&key, &serde_json::json!({"schemaVersion": 12})).unwrap();
        let value: serde_json::Value = decrypt_json(&key, &payload).unwrap();
        assert_eq!(value["schemaVersion"], 12);
    }

    #[test]
    fn nonce_novo_a_cada_chamada() {
        let key = test_key();
        let a = encrypt_bytes(&key, b"mesmo texto").unwrap();
        let b = encrypt_bytes(&key, b"mesmo texto").unwrap();
        assert_ne!(a.iv, b.iv);
        assert_ne!(a.ciphertext, b.ciphertext);
        assert_eq!(base64_decode(&a.iv).unwrap().len(), 12);
        assert_eq!(base64_decode(&a.tag).unwrap().len(), 16);
    }

    #[test]
    fn adulteracao_e_chave_errada_falham_sem_detalhe() {
        let key = test_key();
        let mut payload = encrypt_bytes(&key, b"segredo sintetico").unwrap();
        // Adultera um byte do ciphertext.
        let mut raw = base64_decode(&payload.ciphertext).unwrap();
        raw[0] ^= 0xff;
        payload.ciphertext = base64_encode(&raw);
        let tampered = decrypt_bytes(&key, &payload).unwrap_err();
        assert_eq!(
            tampered.to_string(),
            SecurityError::DecryptionFailed.to_string()
        );

        // Adultera tag e iv: mesmo erro genérico.
        let mut bad_tag = encrypt_bytes(&key, b"x").unwrap();
        let mut tag = base64_decode(&bad_tag.tag).unwrap();
        tag[0] ^= 0x01;
        bad_tag.tag = base64_encode(&tag);
        assert!(matches!(
            decrypt_bytes(&key, &bad_tag),
            Err(SecurityError::DecryptionFailed)
        ));

        let good = encrypt_bytes(&key, b"segredo sintetico").unwrap();
        let wrong = EncryptionKey::from_bytes([9u8; 32]);
        let wrong_err = decrypt_bytes(&wrong, &good).unwrap_err();
        assert!(matches!(wrong_err, SecurityError::DecryptionFailed));
        assert_eq!(
            wrong_err.to_string(),
            SecurityError::DecryptionFailed.to_string()
        );

        // iv truncado também é falha genérica.
        let mut bad = encrypt_bytes(&key, b"x").unwrap();
        bad.iv = base64_encode(b"curto");
        assert!(matches!(
            decrypt_bytes(&key, &bad),
            Err(SecurityError::DecryptionFailed)
        ));
    }

    #[test]
    fn formato_documental_base64_duplo() {
        let key = test_key();
        let payload = encrypt_document_bytes(&key, b"\x89PNG binario").unwrap();
        assert_eq!(
            decrypt_document_bytes(&key, &payload).unwrap(),
            b"\x89PNG binario"
        );
        // O texto puro é o base64 do binário, como no provedor do Senda.
        assert_eq!(
            decrypt_text(&key, &payload).unwrap(),
            base64_encode(b"\x89PNG binario")
        );
    }

    #[test]
    fn envelope_de_estado_e_backup() {
        let key = test_key();
        let envelope = StateEnvelope::encrypt(
            &key,
            br#"{"schemaVersion":12}"#,
            12,
            "3.5.1",
            Revision::generate(),
            "2026-01-01T00:00:00.000Z",
        )
        .unwrap();
        assert_eq!(envelope.version, 1);
        assert_eq!(envelope.algorithm, "aes-256-gcm");
        assert_eq!(
            envelope.revision_value().unwrap().as_str(),
            envelope.revision
        );
        assert_eq!(
            envelope.revision_or_updated_at(),
            envelope.revision.as_str()
        );
        assert_eq!(envelope.decrypt(&key).unwrap(), br#"{"schemaVersion":12}"#);
        // JSON preserva os nomes de campo do Senda.
        let json = serde_json::to_value(&envelope).unwrap();
        for field in [
            "version",
            "schemaVersion",
            "appVersion",
            "algorithm",
            "revision",
            "encrypted",
            "updatedAt",
        ] {
            assert!(json.get(field).is_some(), "campo {field}");
        }
        assert_eq!(
            json["encrypted"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            vec!["ciphertext", "iv", "tag"]
        );
        // Envelope com algoritmo ou versão errados é recusado antes de abrir.
        let mut wrong_version = envelope.clone();
        wrong_version.version = 2;
        assert!(matches!(
            wrong_version.decrypt(&key),
            Err(SecurityError::UnsupportedEnvelopeVersion)
        ));
        let mut wrong_algorithm = envelope.clone();
        wrong_algorithm.algorithm = "aes-128-gcm".into();
        assert!(matches!(
            wrong_algorithm.decrypt(&key),
            Err(SecurityError::UnsupportedAlgorithm)
        ));

        let backup = create_encrypted_backup(
            &key,
            br#"{"schemaVersion":12}"#,
            BackupMetadata {
                created_at: "2026-01-01T00:00:00.000Z".into(),
                created_by: "teste".into(),
                app_version: "3.5.1".into(),
                workspace_id: "ws-sintetico".into(),
                purpose: None,
                source_revision: Some(envelope.revision.clone()),
            },
        )
        .unwrap();
        assert_eq!(backup.format, "atrium-encrypted-backup-v1");
        assert_eq!(
            decrypt_encrypted_backup(&key, &backup, Some("ws-sintetico")).unwrap(),
            br#"{"schemaVersion":12}"#
        );
        // Outro escritório: recusa com a mensagem do Senda.
        let err = decrypt_encrypted_backup(&key, &backup, Some("ws-outro")).unwrap_err();
        assert!(err.to_string().contains("outro escritório"));
        // Checksum adulterado: recusa de integridade.
        let mut bad = backup.clone();
        bad.checksum = Some("0".repeat(64));
        assert!(decrypt_encrypted_backup(&key, &bad, None)
            .unwrap_err()
            .to_string()
            .contains("integridade"));
        // Chave errada: falha genérica de descriptografia de backup.
        let wrong_key = EncryptionKey::from_bytes([1u8; 32]);
        assert!(decrypt_encrypted_backup(&wrong_key, &backup, None)
            .unwrap_err()
            .to_string()
            .contains("Falha ao descriptografar o backup"));
        // Backup sem `workspaceId` mas com cifra válida: recusa só no vínculo.
        let mut no_origin = backup.clone();
        no_origin.workspace_id.clear();
        assert!(
            decrypt_encrypted_backup(&key, &no_origin, Some("ws-sintetico"))
                .unwrap_err()
                .to_string()
                .contains("não declara o escritório")
        );
        // Sem vínculo obrigatório e sem checksum (legado): aceita.
        let mut legacy = backup.clone();
        legacy.workspace_id.clear();
        legacy.checksum = None;
        assert_eq!(
            decrypt_encrypted_backup(&key, &legacy, None).unwrap(),
            br#"{"schemaVersion":12}"#
        );

        // Leitura JSON: erros do Senda reproduzidos.
        let valid_json = serde_json::to_string(&backup).unwrap();
        let parsed = EncryptedBackup::parse_json(&valid_json).unwrap();
        assert_eq!(parsed, backup);
        assert!(EncryptedBackup::parse_json("[]")
            .unwrap_err()
            .to_string()
            .contains("Formato de arquivo de backup inválido"));
        assert!(
            EncryptedBackup::parse_json(r#"{"format":"atrium-encrypted-backup-v2"}"#)
                .unwrap_err()
                .to_string()
                .contains("Formato ou versão")
        );
        assert!(EncryptedBackup::parse_json(
            r#"{"format":"atrium-encrypted-backup-v1","checksum":"00"}"#
        )
        .unwrap_err()
        .to_string()
        .contains("Payload criptografado"));
        let mut wrong_checksum_json = serde_json::to_value(&backup).unwrap();
        wrong_checksum_json["checksum"] = serde_json::json!("00");
        assert!(
            EncryptedBackup::parse_json(&wrong_checksum_json.to_string())
                .unwrap_err()
                .to_string()
                .contains("Checksum do backup possui formato inválido")
        );
    }

    #[test]
    fn envelope_versionado_e_cofre() {
        let key = test_key();
        let payload = encrypt_json(&key, &serde_json::json!({"ok": true})).unwrap();
        let simple = VersionedEnvelope::new(1, payload.clone());
        let json = serde_json::to_value(&simple).unwrap();
        assert!(json.get("updatedAt").is_none());
        assert_eq!(json["version"], 1);
        assert_eq!(json["algorithm"], "aes-256-gcm");
        let parsed: VersionedEnvelope = serde_json::from_value(json).unwrap();
        assert!(parsed
            .decrypt_text(&key, 1)
            .unwrap()
            .contains("\"ok\":true"));
        assert!(matches!(
            simple.validate(2),
            Err(SecurityError::UnsupportedEnvelopeVersion)
        ));

        let vault = VersionedEnvelope::with_updated_at(
            2,
            encrypt_json(&key, &serde_json::json!({"certificate": null})).unwrap(),
            "2026-01-01T00:00:00.000Z",
        );
        let json = serde_json::to_value(&vault).unwrap();
        assert_eq!(json["version"], 2);
        assert_eq!(json["updatedAt"], "2026-01-01T00:00:00.000Z");
        assert!(json.get("encrypted").is_some());
        assert!(vault.decrypt_text(&key, 2).unwrap().contains("certificate"));
    }

    #[test]
    fn chave_invalida_e_segreto_curto() {
        assert!(matches!(
            EncryptionKey::from_base64("AAE="),
            Err(SecurityError::InvalidEncryptionKey)
        ));
        assert!(matches!(
            EncryptionKey::parse_session_secret("YQ=="),
            Err(SecurityError::InvalidSessionSecret)
        ));
        let long = crate::encoding::base64url_encode(&[3u8; 32]);
        assert_eq!(
            EncryptionKey::parse_session_secret(&long).unwrap().len(),
            32
        );
        // Debug não expõe bytes da chave.
        assert_eq!(format!("{:?}", test_key()), "EncryptionKey(***)");
    }
}
