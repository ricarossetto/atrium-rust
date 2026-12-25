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
//! - backup (`.atrium-backup`): formato padrão `atrium-encrypted-backup-v2`
//!   `{ format, createdAt, createdBy, appVersion, workspaceId, purpose?,
//!   sourceRevision?, encryptedState: <interno>, checksum: sha256hex(texto puro) }`
//!   com AAD AES-256-GCM vinculando `format`, `algorithm` e `workspaceId`; o
//!   formato legado `atrium-encrypted-backup-v1` (sem AAD) permanece apenas
//!   para leitura de backups do Senda, com aviso de auditoria na restauração;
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
/// Formato legado v1 do arquivo de backup cifrado do Senda (sem AAD de `workspaceId`).
pub const ENCRYPTED_BACKUP_FORMAT_V1: &str = "atrium-encrypted-backup-v1";
/// Formato autenticado v2 do arquivo de backup cifrado (vincula `workspaceId` via AAD AES-256-GCM).
pub const ENCRYPTED_BACKUP_FORMAT_V2: &str = "atrium-encrypted-backup-v2";
/// Formato padrão emitido por [`create_encrypted_backup`] (`v2` com AAD de `workspaceId`).
pub const ENCRYPTED_BACKUP_FORMAT: &str = ENCRYPTED_BACKUP_FORMAT_V2;
/// Maior inteiro exato em IEEE-754 / JavaScript (`Number.MAX_SAFE_INTEGER`,
/// 2^53 − 1). Inteiros fora desse intervalo perdem precisão em `JSON.parse`.
pub const MAX_SAFE_JS_INTEGER: i64 = 9_007_199_254_740_991;
/// Revisão hexadecimal legada do `TenantContext`: 12 bytes (24 caracteres).
pub const LEGACY_TENANT_REVISION_BYTES: usize = 12;

fn invalid_backup_json(detail: &str) -> SecurityError {
    SecurityError::InvalidInput(format!(
        "JSON do backup incompatível com JSON.parse/stringify do Senda: {detail}."
    ))
}

/// Valida o contrato de escrita Rust→Senda para o JSON puro de um backup.
///
/// O Senda recalcula o checksum de backup sobre
/// `JSON.stringify(JSON.parse(plaintext))`. Para que um backup criado no Rust
/// continue íntegro quando restaurado pelo Senda, o texto deve:
///
/// - ser um objeto JSON compacto (sem espaços fora de strings, como a saída de
///   `JSON.stringify`; `serde_json::to_string` de um objeto também é compacto);
/// - conter inteiros entre `-9007199254740991` e `9007199254740991`
///   (`MAX_SAFE_JS_INTEGER`; inteiros fora desse intervalo perdem precisão em
///   `JSON.parse`), sem `1.0`/`-0.0`/expoente (`1e2`, `1e-7`, `1e21`) e com
///   frações decimais simples na forma mais curta que o JS também emite
///   (`1.5`, `0.1`); `1.50` ou frações com muitos dígitos que o `parse` arredonda
///   são recusadas;
/// - manter chaves de objeto em ordem que o JS preserve: chaves que pareçam
///   índices de array (`"0"`, `"1"`, ...) são reordenadas pelo `JSON.parse`
///   antes dos demais nomes e podem divergir do texto original — evite-as em
///   mapas persistidos no estado.
///
/// O contrato não relaxa a leitura de backups do Senda: o checksum de um
/// arquivo existente continua conferido sobre os bytes exatos.
pub fn validate_senda_compatible_json(plaintext_json: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(plaintext_json)
        .map_err(|_| invalid_backup_json("texto não é UTF-8 válido"))?;
    // JSON.stringify não emite espaços insignificantes fora de strings; o
    // mesmo laço extrai cada token numérico para validar a representação JS.
    let bytes = plaintext_json;
    let mut index = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            index += 1;
            continue;
        }
        if matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
            return Err(invalid_backup_json(
                "o JSON deve estar compacto, sem espaços fora de strings",
            ));
        }
        if byte.is_ascii_digit() || byte == b'-' {
            let start = index;
            index += 1;
            while index < bytes.len()
                && (bytes[index].is_ascii_digit()
                    || matches!(bytes[index], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                index += 1;
            }
            let token = std::str::from_utf8(&bytes[start..index])
                .map_err(|_| invalid_backup_json("token numérico inválido"))?;
            validate_json_number_token(token)?;
            continue;
        }
        index += 1;
    }
    if in_string {
        return Err(invalid_backup_json("string JSON não fechada"));
    }
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| invalid_backup_json("o texto não é um JSON válido"))?;
    if !value.is_object() {
        return Err(invalid_backup_json(
            "a raiz do backup deve ser um objeto JSON",
        ));
    }
    Ok(())
}

fn validate_json_number_token(token: &str) -> Result<()> {
    if token == "-0" {
        return Err(invalid_backup_json(
            "zero negativo (-0) muda para 0 em JSON.stringify",
        ));
    }
    if token.contains(['e', 'E']) {
        return Err(invalid_backup_json(
            "notação exponencial (ex.: 1e2/1e-7) não é compatível; use inteiro seguro ou string decimal",
        ));
    }
    if !token.contains('.') {
        if let Ok(integer) = token.parse::<i64>() {
            if (-MAX_SAFE_JS_INTEGER..=MAX_SAFE_JS_INTEGER).contains(&integer) {
                return Ok(());
            }
        } else if let Ok(unsigned) = token.parse::<u64>() {
            if unsigned <= MAX_SAFE_JS_INTEGER as u64 {
                return Ok(());
            }
        }
        return Err(invalid_backup_json(
            "inteiro fora do intervalo seguro do JS (-9007199254740991 a 9007199254740991)",
        ));
    }
    let Ok(value) = token.parse::<f64>() else {
        return Err(invalid_backup_json("número inválido"));
    };
    if !value.is_finite() {
        return Err(invalid_backup_json("número não finito"));
    }
    if value.fract() == 0.0 {
        return Err(invalid_backup_json(
            "números integrais com ponto decimal (como 1.0/-0.0) mudam para inteiro em JSON.stringify",
        ));
    }
    let absolute = value.abs();
    if !(1e-6..1e21).contains(&absolute) {
        return Err(invalid_backup_json(
            "fração fora da faixa decimal do JS (1e-6 <= |x| < 1e21); use string decimal",
        ));
    }
    let Some(number) = serde_json::Number::from_f64(value) else {
        return Err(invalid_backup_json("número inválido"));
    };
    if number.to_string() != token {
        return Err(invalid_backup_json(
            "número decimal não está na forma mais curta/compatível com JSON.stringify",
        ));
    }
    Ok(())
}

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
        let decoded =
            Zeroizing::new(base64_decode(text).map_err(|_| SecurityError::InvalidEncryptionKey)?);
        Self::from_slice(&decoded)
    }

    /// Valida o segredo de sessão (`AUTH_SESSION_SECRET`, base64url, ≥ 32 bytes)
    /// e devolve os bytes crus em `Zeroizing` para HMAC de tokens de setup.
    pub fn parse_session_secret(text: &str) -> Result<Zeroizing<Vec<u8>>> {
        let decoded = Zeroizing::new(
            crate::encoding::base64url_decode(text)
                .map_err(|_| SecurityError::InvalidSessionSecret)?,
        );
        if decoded.len() < 32 {
            return Err(SecurityError::InvalidSessionSecret);
        }
        Ok(decoded)
    }

    /// Segredo derivado para outro uso interno. Não pode sair do servidor.
    pub fn derive_secret(&self, purpose: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.as_bytes());
        hash.update(purpose.as_bytes());
        hash.finalize().into()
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
    encrypt_bytes_with_aad(key, plaintext, b"")
}

/// Criptografa com nonce aleatório novo (12 bytes de `OsRng`) e dados
/// autenticados adicionais (AAD) vinculados à tag GCM.
pub fn encrypt_bytes_with_aad(
    key: &EncryptionKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<AesGcmPayload> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    encrypt_with_nonce_and_aad(key, &nonce, plaintext, aad)
}

/// Criptografa com nonce explícito. Uso restrito a vetores de teste e
/// interoperabilidade: reutilizar nonce+chave em GCM compromete a
/// confidencialidade e a autenticidade. Produção deve usar [`encrypt_bytes`].
pub fn encrypt_with_nonce(
    key: &EncryptionKey,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<AesGcmPayload> {
    encrypt_with_nonce_and_aad(key, nonce, plaintext, b"")
}

/// Criptografa com nonce explícito e dados autenticados adicionais (AAD).
pub fn encrypt_with_nonce_and_aad(
    key: &EncryptionKey,
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<AesGcmPayload> {
    let ciphertext = cipher(key)
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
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
    decrypt_bytes_with_aad(key, payload, b"")
}

/// Descriptografa um payload interno validando dados autenticados adicionais (AAD).
pub fn decrypt_bytes_with_aad(
    key: &EncryptionKey,
    payload: &AesGcmPayload,
    aad: &[u8],
) -> Result<Vec<u8>> {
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
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: joined.as_slice(),
                aad,
            },
        )
        .map_err(|_| SecurityError::DecryptionFailed)
}

/// Descriptografa um payload interno retornando buffer zeroizável ao sair de escopo.
pub fn decrypt_bytes_zeroizing(
    key: &EncryptionKey,
    payload: &AesGcmPayload,
) -> Result<Zeroizing<Vec<u8>>> {
    decrypt_bytes(key, payload).map(Zeroizing::new)
}

/// Criptografa texto UTF-8 (equivalente a `security.encrypt(string)`).
pub fn encrypt_text(key: &EncryptionKey, plaintext: &str) -> Result<AesGcmPayload> {
    encrypt_bytes(key, plaintext.as_bytes())
}

/// Descriptografa e interpreta como UTF-8 (equivalente a `security.decrypt`).
pub fn decrypt_text(key: &EncryptionKey, payload: &AesGcmPayload) -> Result<String> {
    let bytes = decrypt_bytes(key, payload)?;
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(error) => {
            let _ = Zeroizing::new(error.into_bytes());
            Err(SecurityError::DecryptionFailed)
        }
    }
}

/// Descriptografa texto UTF-8 retornando string zeroizável ao sair de escopo.
pub fn decrypt_text_zeroizing(
    key: &EncryptionKey,
    payload: &AesGcmPayload,
) -> Result<Zeroizing<String>> {
    decrypt_text(key, payload).map(Zeroizing::new)
}

/// Criptografa um valor JSON serializável como texto (`encrypt(JSON.stringify(v))`).
pub fn encrypt_json<T: Serialize>(key: &EncryptionKey, value: &T) -> Result<AesGcmPayload> {
    let text = Zeroizing::new(serde_json::to_string(value).map_err(|_| {
        SecurityError::InvalidInput("Valor não pôde ser serializado em JSON.".into())
    })?);
    encrypt_text(key, &text)
}

/// Descriptografa e desserializa JSON (zeroizando o texto intermediário).
pub fn decrypt_json<T: serde::de::DeserializeOwned>(
    key: &EncryptionKey,
    payload: &AesGcmPayload,
) -> Result<T> {
    let text = decrypt_text_zeroizing(key, payload)?;
    serde_json::from_str(&text).map_err(|_| {
        SecurityError::InvalidInput("Conteúdo descriptografado não é JSON válido.".into())
    })
}

/// Formato do provedor documental do Senda: o texto puro é o base64 do binário.
pub fn encrypt_document_bytes(key: &EncryptionKey, binary: &[u8]) -> Result<AesGcmPayload> {
    let encoded = Zeroizing::new(base64_encode(binary));
    encrypt_text(key, &encoded)
}

/// Inverso de [`encrypt_document_bytes`] (zeroizando o base64 intermediário).
pub fn decrypt_document_bytes(key: &EncryptionKey, payload: &AesGcmPayload) -> Result<Vec<u8>> {
    let text = decrypt_text_zeroizing(key, payload)?;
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
    ///
    /// `#[serde(default)]`: envelopes antigos sem este campo são lidos e
    /// caem em `updatedAt` via [`StateEnvelope::revision_or_updated_at`],
    /// como `envelope.revision || envelope.updatedAt || null` no Senda.
    #[serde(default)]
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

/// Envelope legado do `TenantContext` (`lib/tenant/tenant-manager.mjs`):
/// `{ "version": <schema corrente>, "encrypted": ..., "updatedAt": ...,
/// "revision": "<24 hex>" }`, sem `schemaVersion`, `appVersion` nem `algorithm`.
///
/// O `StateEnvelope` do servidor **não** aceita esse shape (campos obrigatórios
/// ausentes); leia arquivos legados de tenant com este tipo, valide a forma e
/// reescreva no formato atual depois da migração. `version` é a versão do
/// schema do estado e fica exposta em [`schema_version`](Self::schema_version)
/// para `atrium-storage` comparar com a versão corrente (migração/422);
/// `revision` é 12 bytes em hexadecimal (24 caracteres), opaca para o Senda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyTenantStateEnvelope {
    /// Versão do schema do estado (`CURRENT_SCHEMA_VERSION`, 12 na v3.5.1).
    pub version: u32,
    /// Payload interno com o JSON do estado.
    pub encrypted: AesGcmPayload,
    /// Instante de gravação em ISO 8601.
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
    /// Revisão legada em hexadecimal (12 bytes → 24 caracteres); ausente cai
    /// em `updatedAt` por [`revision_or_updated_at`](Self::revision_or_updated_at).
    #[serde(default)]
    pub revision: String,
}

/// `true` se o texto tem exatamente 12 bytes em hexadecimal (24 caracteres).
pub fn is_legacy_tenant_revision(text: &str) -> bool {
    text.len() == LEGACY_TENANT_REVISION_BYTES * 2
        && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl LegacyTenantStateEnvelope {
    /// Versão de schema gravada no envelope.
    pub fn schema_version(&self) -> u32 {
        self.version
    }

    /// Valida a forma: `version` positiva e, se presente, revisão hex de 12
    /// bytes. A comparação com a versão corrente do schema (migração/422) e a
    /// validação do corpo ficam em `atrium-storage`/`atrium-core`.
    pub fn validate(&self) -> Result<()> {
        if self.version == 0 {
            return Err(SecurityError::InvalidInput(
                "Envelope legado de tenant sem versão de schema válida.".into(),
            ));
        }
        if !self.revision.is_empty() && !is_legacy_tenant_revision(&self.revision) {
            return Err(SecurityError::InvalidRevision);
        }
        Ok(())
    }

    /// Revisão opaca ou `updatedAt` quando o campo está ausente, como no
    /// `readAppStateEnvelope` do Senda.
    pub fn revision_or_updated_at(&self) -> &str {
        if self.revision.is_empty() {
            &self.updated_at
        } else {
            &self.revision
        }
    }

    /// Valida a forma e descriptografa o estado.
    pub fn decrypt(&self, key: &EncryptionKey) -> Result<Vec<u8>> {
        self.validate()?;
        decrypt_bytes(key, &self.encrypted)
    }
}

/// Arquivo de backup cifrado `.atrium-backup` (formato padrão
/// `atrium-encrypted-backup-v2` com AAD de `workspaceId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBackup {
    /// Formato do arquivo: `"atrium-encrypted-backup-v2"` por padrão; backups
    /// legados do Senda usam `"atrium-encrypted-backup-v1"` (aceito na leitura
    /// com aviso de auditoria na restauração).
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

fn backup_v2_aad(format: &str, workspace_id: &str) -> Vec<u8> {
    format!("{format}\n{ENVELOPE_ALGORITHM}\n{workspace_id}").into_bytes()
}

fn is_supported_backup_format(format: &str) -> bool {
    format == ENCRYPTED_BACKUP_FORMAT_V2 || format == ENCRYPTED_BACKUP_FORMAT_V1
}

/// Cria o backup cifrando `plaintext_json` com AAD vinculando `workspaceId`
/// (`atrium-encrypted-backup-v2`) e calculando o checksum SHA-256 hex sobre o
/// texto puro.
///
/// Valida o contrato Rust→Senda com [`validate_senda_compatible_json`] antes
/// de cifrar/calcular o checksum (objeto compacto, inteiros seguros, sem
/// `1.0`/`-0`/expoente/fração). Normaliza metadados como o Senda: `createdBy`
/// vazio vira `"system"` e `purpose`/`sourceRevision` vazios são omitidos.
pub fn create_encrypted_backup(
    key: &EncryptionKey,
    plaintext_json: &[u8],
    metadata: BackupMetadata,
) -> Result<EncryptedBackup> {
    validate_senda_compatible_json(plaintext_json)?;
    let mut hasher = Sha256::new();
    hasher.update(plaintext_json);
    let checksum = hex_lower(&hasher.finalize());
    let created_by = if metadata.created_by.is_empty() {
        "system".to_owned()
    } else {
        metadata.created_by
    };
    let aad = backup_v2_aad(ENCRYPTED_BACKUP_FORMAT_V2, &metadata.workspace_id);
    Ok(EncryptedBackup {
        format: ENCRYPTED_BACKUP_FORMAT_V2.to_owned(),
        created_at: metadata.created_at,
        created_by,
        app_version: metadata.app_version,
        workspace_id: metadata.workspace_id,
        purpose: metadata.purpose.filter(|value| !value.is_empty()),
        source_revision: metadata.source_revision.filter(|value| !value.is_empty()),
        encrypted_state: encrypt_bytes_with_aad(key, plaintext_json, &aad)?,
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
        if !is_supported_backup_format(format) {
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
    /// destino é informado, JSON válido, checksum presente e íntegro.
    ///
    /// Checksum: o Senda recalcula sobre `JSON.stringify(JSON.parse(texto))`,
    /// isto é, sobre a re-serialização compacta do JS; aqui a conferência é
    /// sobre os bytes exatos descriptografados. Backups criados pelo Senda
    /// (`JSON.stringify(state)`) coincidem com os bytes exatos; para o caminho
    /// inverso Rust→Senda, [`create_encrypted_backup`] só aceita JSON que
    /// satisfaça [`validate_senda_compatible_json`] (objeto compacto, inteiros
    /// seguros, sem `1.0`/expoente/fração; ver restrições de chaves num objeto).
    /// O texto descriptografado precisa ser JSON válido; caso contrário retorna
    /// a mesma falha de descriptografia do Senda. A validação de schema do
    /// estado fica na camada de armazenamento (inclusive o 422 de schema futuro).
    pub fn decrypt(
        &self,
        key: &EncryptionKey,
        expected_workspace_id: Option<&str>,
    ) -> Result<Vec<u8>> {
        if !is_supported_backup_format(&self.format) {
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
        let plaintext = if self.format == ENCRYPTED_BACKUP_FORMAT_V2 {
            let aad = backup_v2_aad(&self.format, &self.workspace_id);
            decrypt_bytes_with_aad(key, &self.encrypted_state, &aad)
        } else {
            decrypt_bytes(key, &self.encrypted_state)
        }
        .map_err(|_| {
            invalid_backup(
                "Falha ao descriptografar o backup. Verifique se a chave do escritório é a mesma.",
            )
        })?;
        // No Senda o JSON.parse fica dentro do mesmo try da decifragem.
        if serde_json::from_slice::<serde_json::Value>(&plaintext).is_err() {
            return Err(invalid_backup(
                "Falha ao descriptografar o backup. Verifique se a chave do escritório é a mesma.",
            ));
        }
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
        assert_eq!(backup.format, "atrium-encrypted-backup-v2");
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
        // Backup v1 legado sem `workspaceId` mas com cifra válida: recusa só no vínculo.
        let legacy_v1 = EncryptedBackup {
            format: ENCRYPTED_BACKUP_FORMAT_V1.to_owned(),
            created_at: "2026-01-01T00:00:00.000Z".into(),
            created_by: "teste".into(),
            app_version: "3.5.1".into(),
            workspace_id: String::new(),
            purpose: None,
            source_revision: None,
            encrypted_state: encrypt_bytes(&key, br#"{"schemaVersion":12}"#).unwrap(),
            checksum: None,
        };
        assert!(
            decrypt_encrypted_backup(&key, &legacy_v1, Some("ws-sintetico"))
                .unwrap_err()
                .to_string()
                .contains("não declara o escritório")
        );
        // Sem vínculo obrigatório e sem checksum (legado v1): aceita.
        assert_eq!(
            decrypt_encrypted_backup(&key, &legacy_v1, None).unwrap(),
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
            EncryptedBackup::parse_json(r#"{"format":"atrium-encrypted-backup-v3"}"#)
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
    fn envelope_de_estado_sem_revision_usa_updated_at() {
        let key = test_key();
        let plaintext = br#"{"schemaVersion":12,"ok":true}"#;
        let payload = encrypt_bytes(&key, plaintext).unwrap();
        let envelope_json = serde_json::json!({
            "version": 1,
            "schemaVersion": 12,
            "appVersion": "3.5.1",
            "algorithm": "aes-256-gcm",
            "encrypted": payload,
            "updatedAt": "2026-01-01T00:00:00.000Z"
        });
        let envelope: StateEnvelope =
            serde_json::from_str(&serde_json::to_string(&envelope_json).unwrap()).unwrap();
        assert!(envelope.revision.is_empty());
        assert_eq!(
            envelope.revision_or_updated_at(),
            "2026-01-01T00:00:00.000Z"
        );
        assert_eq!(envelope.decrypt(&key).unwrap(), plaintext);
        // Sem revisão não há Revision válida para conflito otimista.
        assert!(matches!(
            envelope.revision_value(),
            Err(SecurityError::InvalidRevision)
        ));
    }

    #[test]
    fn envelope_legado_de_tenant_explicitamente_suportado() {
        let key = test_key();
        let plaintext = br#"{"schemaVersion":12,"tenant":{"id":"t1"}}"#;
        let payload = encrypt_bytes(&key, plaintext).unwrap();
        let revision_hex = "0123456789abcdef01234567";
        let legacy_json = serde_json::json!({
            "version": 12,
            "encrypted": payload,
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "revision": revision_hex
        });
        let legacy: LegacyTenantStateEnvelope =
            serde_json::from_value(legacy_json.clone()).unwrap();
        assert_eq!(legacy.schema_version(), 12);
        assert!(legacy.validate().is_ok());
        assert_eq!(legacy.revision_or_updated_at(), revision_hex);
        assert_eq!(legacy.decrypt(&key).unwrap(), plaintext);
        assert!(is_legacy_tenant_revision(revision_hex));
        // O shape legado não tem schemaVersion/appVersion/algorithm e por isso
        // é recusado pelo StateEnvelope comum (tipo explícito é obrigatório).
        assert!(serde_json::from_value::<StateEnvelope>(legacy_json.clone()).is_err());

        // Ausência de revision cai no updatedAt.
        let mut without_revision = legacy_json.clone();
        without_revision.as_object_mut().unwrap().remove("revision");
        let fallback: LegacyTenantStateEnvelope = serde_json::from_value(without_revision).unwrap();
        assert_eq!(
            fallback.revision_or_updated_at(),
            "2026-01-01T00:00:00.000Z"
        );
        assert!(fallback.validate().is_ok());

        // Validação explícita: revisão precisa ter 12 bytes em hex (24 chars)
        // e version precisa ser positiva.
        for invalid in [
            "",
            "abc",
            "0123456789abcdef0123456",
            "zzzzzzzzzzzzzzzzzzzzzzzz",
            "0123456789abcdef012345678",
        ] {
            if invalid.is_empty() {
                continue;
            }
            let mut broken = legacy_json.clone();
            broken["revision"] = serde_json::json!(invalid);
            let parsed: LegacyTenantStateEnvelope = serde_json::from_value(broken).unwrap();
            assert!(
                matches!(parsed.validate(), Err(SecurityError::InvalidRevision)),
                "revisão {invalid:?}"
            );
        }
        let mut zero_version = legacy_json.clone();
        zero_version["version"] = serde_json::json!(0);
        let parsed: LegacyTenantStateEnvelope = serde_json::from_value(zero_version).unwrap();
        assert!(matches!(
            parsed.validate(),
            Err(SecurityError::InvalidInput(_))
        ));
    }

    #[test]
    fn contrato_json_de_backup_para_o_senda() {
        let key = test_key();
        let metadata = || BackupMetadata {
            created_at: "2026-01-01T00:00:00.000Z".into(),
            created_by: String::new(),
            app_version: "3.5.1".into(),
            workspace_id: "ws-sintetico".into(),
            purpose: Some(String::new()),
            source_revision: Some(String::new()),
        };
        // Objeto compacto com inteiros seguros: aceito e normalizado (createdBy
        // vazio → "system"; purpose/sourceRevision vazios omitidos no JSON).
        let safe = br#"{"a":-9007199254740991,"b":9007199254740991,"c":true,"d":null,"e":"texto","f":1.5,"g":0.1}"#;
        validate_senda_compatible_json(safe).unwrap();
        let backup = create_encrypted_backup(&key, safe, metadata()).unwrap();
        assert_eq!(backup.created_by, "system");
        assert!(backup.purpose.is_none());
        assert!(backup.source_revision.is_none());
        let json = serde_json::to_value(&backup).unwrap();
        assert!(json.get("purpose").is_none());
        assert!(json.get("sourceRevision").is_none());
        assert_eq!(json["createdBy"], "system");
        // O checksum é o SHA-256 do texto compacto e o Senda re-serializa igual.
        assert_eq!(
            backup.checksum.as_deref(),
            Some(hex_lower(&Sha256::digest(safe)).as_str())
        );

        // `1.0`, expoente/fração e inteiros > 2^53-1 são recusados: em JS
        // JSON.stringify(JSON.parse(...)) muda o texto e quebra o checksum.
        for invalid in [
            br#"{"a":1.0}"#.as_slice(),
            br#"{"a":-0.0}"#.as_slice(),
            br#"{"a":1e2}"#.as_slice(),
            br#"{"a":1e-7}"#.as_slice(),
            br#"{"a":1.50}"#.as_slice(),
            br#"{"a":12345678901234567890.5}"#.as_slice(),
            br#"{"a":9007199254740993}"#.as_slice(),
            br#"{"a":-9007199254740992}"#.as_slice(),
            br#"{"a":1} "#.as_slice(),
            b"{\n  \"a\": 1\n}",
            b"[]",
            b"nao-json",
        ] {
            let err = validate_senda_compatible_json(invalid).unwrap_err();
            assert!(
                err.to_string().contains("Senda"),
                "entrada {:?}",
                String::from_utf8_lossy(invalid)
            );
            assert!(matches!(
                create_encrypted_backup(&key, invalid, metadata()),
                Err(SecurityError::InvalidInput(_))
            ));
        }
        // Espaço dentro de string é conteúdo, não formatação: permitido.
        validate_senda_compatible_json(br#"{"texto":"com espaco"}"#).unwrap();
    }

    #[test]
    fn backup_com_json_invalido_apos_decrypt_falha_como_senda() {
        let key = test_key();
        let plaintext = b"nao-e-json";
        let mut hasher = Sha256::new();
        hasher.update(plaintext);
        let backup = EncryptedBackup {
            format: ENCRYPTED_BACKUP_FORMAT.to_owned(),
            created_at: "2026-01-01T00:00:00.000Z".into(),
            created_by: "teste".into(),
            app_version: "3.5.1".into(),
            workspace_id: "ws-sintetico".into(),
            purpose: None,
            source_revision: None,
            encrypted_state: encrypt_bytes(&key, plaintext).unwrap(),
            checksum: Some(hex_lower(&hasher.finalize())),
        };
        let err = decrypt_encrypted_backup(&key, &backup, None).unwrap_err();
        assert!(err
            .to_string()
            .contains("Falha ao descriptografar o backup"));
        assert!(!err.to_string().contains("integridade"));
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
