//! Envelope cifrado interno por workspace (AES-256-GCM).
//!
//! Garante três invariantes em todos os stores dedicados (`collector-queue`,
//! `documents` e `communications`):
//! 1. Teto de tamanho em bytes verificado **antes** de ler/parsear/decifrar e
//!    **antes** de gravar em disco (um store nunca grava envelope acima do
//!    próprio teto de leitura);
//! 2. Precedência estrita de `WorkspaceMismatch` (`SecurityError::WorkspaceMismatch`,
//!    HTTP 403, `WORKSPACE_MISMATCH`) antes de erros de versão, schema,
//!    algoritmo ou formato tanto no cabeçalho externo (pré-decifragem) quanto
//!    no payload interno (pós-decifragem);
//! 3. Zero vazamento de plaintext no envelope em disco (apenas `workspaceId`,
//!    versão, schema, algoritmo e timestamp residem fora do ciphertext).

use crate::error::{Result, StorageError};
use atrium_security::{
    constant_time_eq_str, decrypt_bytes, encrypt_bytes, AesGcmPayload, EncryptionKey,
    SecurityError, ENVELOPE_ALGORITHM,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Versão atual do envelope interno por workspace.
pub(crate) const WORKSPACE_ENVELOPE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkspaceEnvelopeWire {
    version: u32,
    schema: String,
    algorithm: String,
    workspace_id: String,
    updated_at: String,
    encrypted: AesGcmPayload,
}

/// Erro uniforme de isolamento entre workspaces (HTTP 403 / `WORKSPACE_MISMATCH`).
pub(crate) fn workspace_mismatch_error() -> StorageError {
    StorageError::Security(SecurityError::WorkspaceMismatch)
}

/// Confere em tempo constante se o campo `workspaceId` (quando presente como
/// string) coincide com o workspace esperado. Retorna `WorkspaceMismatch`
/// antes de qualquer checagem de versão/schema/formato.
pub(crate) fn check_json_workspace_id_precedence(
    value: &Value,
    expected_workspace_id: &str,
) -> Result<()> {
    if let Some(found) = value
        .as_object()
        .and_then(|object| object.get("workspaceId"))
        .and_then(Value::as_str)
    {
        if !constant_time_eq_str(found, expected_workspace_id) {
            return Err(workspace_mismatch_error());
        }
    }
    Ok(())
}

/// Sela `plaintext` em JSON compacto do envelope cifrado por workspace,
/// conferindo tetos de plaintext e de envelope serializado antes de retornar.
pub(crate) fn seal_workspace_envelope(
    key: &EncryptionKey,
    workspace_id: &str,
    schema: &str,
    updated_at: &str,
    plaintext: &[u8],
    max_plaintext_bytes: usize,
    max_envelope_bytes: usize,
) -> Result<Vec<u8>> {
    if plaintext.len() > max_plaintext_bytes {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_plaintext_bytes,
        });
    }
    let encrypted = encrypt_bytes(key, plaintext)?;
    let envelope = WorkspaceEnvelopeWire {
        version: WORKSPACE_ENVELOPE_VERSION,
        schema: schema.to_string(),
        algorithm: ENVELOPE_ALGORITHM.to_string(),
        workspace_id: workspace_id.to_string(),
        updated_at: updated_at.to_string(),
        encrypted,
    };
    let encoded = serde_json::to_vec(&envelope).map_err(|error| {
        StorageError::InvalidState(format!("Falha ao serializar envelope cifrado: {error}"))
    })?;
    if encoded.len() > max_envelope_bytes {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_envelope_bytes,
        });
    }
    Ok(encoded)
}

fn estimated_base64_decoded_len(encoded: &str) -> Result<usize> {
    let mut non_ws_len = 0usize;
    let mut last_two = [0u8; 2];
    for byte in encoded.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        non_ws_len = non_ws_len
            .checked_add(1)
            .ok_or(StorageError::Security(SecurityError::DecryptionFailed))?;
        last_two[0] = last_two[1];
        last_two[1] = byte;
    }
    if non_ws_len == 0 {
        return Ok(0);
    }
    if !non_ws_len.is_multiple_of(4) {
        // Retorna limite inferior conservador quando não é múltiplo de 4;
        // se já estiver acima do teto, falhamos com 413 antes de decifrar.
        return Ok((non_ws_len / 4).saturating_mul(3));
    }
    let padding = match last_two {
        [b'=', b'='] => 2,
        [_, b'='] => 1,
        _ => 0,
    };
    (non_ws_len / 4)
        .checked_mul(3)
        .and_then(|value| value.checked_sub(padding))
        .ok_or(StorageError::Security(SecurityError::DecryptionFailed))
}

/// Abre um envelope cifrado aplicando:
/// 1. `encoded.len() <= max_envelope_bytes` antes de parsear ou decifrar;
/// 2. `WorkspaceMismatch` no cabeçalho antes de versão/schema/algoritmo/formato;
/// 3. validação do tamanho estimado do ciphertext contra `max_plaintext_bytes`
///    antes de decodificar base64 ou executar AES-256-GCM;
/// 4. decifragem AES-256-GCM;
/// 5. `plaintext.len() <= max_plaintext_bytes` antes de devolver ao chamador.
pub(crate) fn open_workspace_envelope(
    encoded: &[u8],
    key: &EncryptionKey,
    expected_workspace_id: &str,
    expected_schema: &str,
    max_plaintext_bytes: usize,
    max_envelope_bytes: usize,
) -> Result<Vec<u8>> {
    if encoded.len() > max_envelope_bytes {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_envelope_bytes,
        });
    }
    if encoded.is_empty() {
        return Err(StorageError::corrupted("Envelope cifrado vazio."));
    }
    let raw_value: Value = serde_json::from_slice(encoded)
        .map_err(|_| StorageError::corrupted("Envelope cifrado não é JSON válido."))?;
    if !raw_value.is_object() {
        return Err(StorageError::corrupted(
            "Envelope cifrado deve ser um objeto JSON.",
        ));
    }
    // Precedência estrita pré-decifragem: qualquer divergência de workspaceId
    // falha com WorkspaceMismatch mesmo se versão/schema/algoritmo/campos
    // estiverem ausentes ou inválidos.
    check_json_workspace_id_precedence(&raw_value, expected_workspace_id)?;

    let envelope: WorkspaceEnvelopeWire = serde_json::from_value(raw_value)
        .map_err(|_| StorageError::corrupted("Cabeçalho do envelope cifrado inválido."))?;
    if !constant_time_eq_str(&envelope.workspace_id, expected_workspace_id) {
        return Err(workspace_mismatch_error());
    }
    if envelope.version != WORKSPACE_ENVELOPE_VERSION {
        return Err(StorageError::corrupted(
            "Versão de envelope cifrado não suportada.",
        ));
    }
    if envelope.algorithm != ENVELOPE_ALGORITHM {
        return Err(StorageError::corrupted(
            "Algoritmo de envelope cifrado não suportado.",
        ));
    }
    if envelope.schema != expected_schema {
        return Err(StorageError::corrupted(
            "Schema de envelope cifrado inesperado.",
        ));
    }
    if envelope.updated_at.trim().is_empty() {
        return Err(StorageError::corrupted(
            "Envelope cifrado sem timestamp de atualização.",
        ));
    }
    let estimated_plaintext_len = estimated_base64_decoded_len(&envelope.encrypted.ciphertext)?;
    if estimated_plaintext_len > max_plaintext_bytes {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_plaintext_bytes,
        });
    }
    let plaintext = decrypt_bytes(key, &envelope.encrypted)?;
    if plaintext.len() > max_plaintext_bytes {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_plaintext_bytes,
        });
    }
    Ok(plaintext)
}

/// Abre um envelope cifrado cujo plaintext é um objeto JSON com `workspaceId`.
///
/// Verifica `WorkspaceMismatch` no objeto JSON decifrado antes de qualquer
/// validação estrutural.
pub(crate) fn open_workspace_json_envelope(
    encoded: &[u8],
    key: &EncryptionKey,
    expected_workspace_id: &str,
    expected_schema: &str,
    max_plaintext_bytes: usize,
    max_envelope_bytes: usize,
) -> Result<Value> {
    let plaintext = open_workspace_envelope(
        encoded,
        key,
        expected_workspace_id,
        expected_schema,
        max_plaintext_bytes,
        max_envelope_bytes,
    )?;
    let payload: Value = serde_json::from_slice(&plaintext)
        .map_err(|_| StorageError::corrupted("Conteúdo descriptografado não é JSON válido."))?;
    if !payload.is_object() {
        return Err(StorageError::corrupted(
            "Conteúdo descriptografado deve ser um objeto JSON.",
        ));
    }
    check_json_workspace_id_precedence(&payload, expected_workspace_id)?;
    Ok(payload)
}
