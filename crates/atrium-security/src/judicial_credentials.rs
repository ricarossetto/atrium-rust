//! Cofre de credenciais judiciais por workspace.
//!
//! Este módulo guarda os dados necessários ao ambiente de testes com
//! credenciais reais (item 43) sem expor segredos:
//!
//! - certificado A1/PFX em bytes + senha do certificado;
//! - OAB (número e UF) opcional, em par, e nome do titular opcional;
//! - segredo TOTP em base32 e/ou URI `otpauth://totp/...`/payload de QR;
//! - metadados não sensíveis do certificado (algoritmo, validade, resumo do
//!   titular/fingerprint mascarado).
//!
//! Os segredos só existem em memória dentro de [`SecretBytes`]/
//! [`SecretString`] (`Zeroizing`, `Debug`/`Display`/`Serialize` redigidos e
//! comparação em tempo constante). O cofre é persistido como um envelope
//! versionado (`schema`, `workspaceId`, `updatedAt` e payload AES-256-GCM);
//! o `workspaceId` é conferido tanto no cabeçalho quanto no texto
//! descriptografado. Chave errada, adulteração ou payload cifrado inválido
//! retornam erro genérico ([`SecurityError::DecryptionFailed`]); JSON do
//! envelope ou texto puro autenticado porém estruturalmente inválido retorna
//! [`SecurityError::InvalidCredential`]; cofre de outro workspace retorna
//! [`SecurityError::CredentialWorkspaceMismatch`].
//!
//! O módulo não faz validação criptográfica do PFX (isso exige o sandbox A1
//! do servidor/portal); valida presença, limite de tamanho, formato dos campos
//! e integridade do cofre. A decodificação de imagem de QR Code fica na
//! UI/servidor: aqui há geração de SVG puro em Rust e aceitação do payload
//! colado (`otpauth://...`, `otpauth-migration://offline?data=...` com uma
//! única conta TOTP compatível, ou base32 direto).
//!
//! Integração: prefira selar o cofre/registro e entregar os bytes JSON ao
//! `atrium-storage` (escrita atômica 0600 + fsync + rename). Os helpers
//! [`save_credential_envelope_file`]/[`load_credential_envelope_file`] fazem
//! a gravação atômica equivalente para uso direto pelo servidor, sem
//! substituir a fila/serialização de mutações do storage.

use crate::crypto::{
    decrypt_bytes, encrypt_bytes, AesGcmPayload, EncryptionKey, ENVELOPE_ALGORITHM,
};
use crate::encoding::{base32_decode, base64_decode, base64_encode, hex_lower};
use crate::error::{Result, SecurityError};
use crate::otpauth_migration::{parse_single_migration_totp_credential, MAX_MIGRATION_URI_BYTES};
use crate::tokens::{constant_time_eq, constant_time_eq_str, random_bytes, random_token_base64url};
use crate::totp::{generate_totp, totp_counter_at, TotpReplayGuard, TOTP_DIGITS, TOTP_STEP_SECS};
use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

/// Versão do envelope de credenciais judiciais.
pub const CREDENTIAL_ENVELOPE_VERSION: u32 = 1;
/// Schema do payload e do cabeçalho do envelope de credenciais judiciais.
pub const CREDENTIAL_SCHEMA: &str = "atrium-judicial-credentials-v1";
/// Tipo do payload para um cofre completo.
pub const CREDENTIAL_VAULT_KIND: &str = "vault";
/// Tipo do payload para um único registro de credencial.
pub const CREDENTIAL_RECORD_KIND: &str = "credential";

/// Portais/fontes judiciais aceitos (normalizados em minúsculas).
pub const SUPPORTED_PORTALS: &[&str] = &["domicilio", "eproc", "pje", "tjrs"];
/// Unidades federativas brasileiras aceitas para a OAB.
pub const BRAZILIAN_UFS: &[&str] = &[
    "AC", "AL", "AP", "AM", "BA", "CE", "DF", "ES", "GO", "MA", "MT", "MS", "MG", "PA", "PB", "PR",
    "PE", "PI", "RJ", "RN", "RS", "RO", "RR", "SC", "SP", "SE", "TO",
];

/// Limite do certificado A1/PFX em bytes (1 MiB).
pub const MAX_PFX_BYTES: usize = 1024 * 1024;
/// Limite da senha do certificado A1/PFX em bytes UTF-8.
pub const MAX_CERTIFICATE_PASSWORD_BYTES: usize = 1024;
/// Limite de tamanho do identificador de credencial.
pub const MAX_CREDENTIAL_ID_CHARS: usize = 128;
/// Limite de tamanho do rótulo humano da credencial.
pub const MAX_LABEL_CHARS: usize = 120;
/// Limite de tamanho do nome do titular.
pub const MAX_HOLDER_NAME_CHARS: usize = 120;
/// Limite de tamanho do identificador de workspace.
pub const MAX_WORKSPACE_ID_CHARS: usize = 128;
/// Menor quantidade de dígitos aceita no número da OAB.
pub const MIN_OAB_DIGITS: usize = 3;
/// Maior quantidade de dígitos aceita no número da OAB.
pub const MAX_OAB_DIGITS: usize = 12;
/// Limite de tamanho de uma URI `otpauth://`.
pub const MAX_OTPAUTH_URI_BYTES: usize = 4096;
/// Limite de tamanho de um payload de QR Code colado.
pub const MAX_QR_PAYLOAD_BYTES: usize = 4096;
/// Limite de tamanho dos campos de metadados não sensíveis.
pub const MAX_METADATA_FIELD_CHARS: usize = 200;
/// Limite de credenciais em um cofre.
pub const MAX_CREDENTIALS_PER_VAULT: usize = 128;
/// Limite do JSON do envelope aceito na leitura (64 MiB).
pub const MAX_ENVELOPE_BYTES: usize = 64 * 1024 * 1024;
/// Limite de tamanho de um timestamp ISO 8601 aceito.
pub const MAX_TIMESTAMP_CHARS: usize = 64;

const MIN_TOTP_SECRET_CHARS: usize = 8;
const MAX_TOTP_SECRET_CHARS: usize = 128;
const REDACTED: &str = "<redigido>";

fn invalid(message: &str) -> SecurityError {
    SecurityError::InvalidCredential(message.to_owned())
}

/// Texto secreto em memória: `Zeroizing` no drop, `Debug`/`Display`/`Serialize`
/// redigidos e comparação em tempo constante.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Cria um segredo a partir de um texto (o texto original é movido).
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Constrói a partir de um buffer já protegido por `Zeroizing`.
    pub(crate) fn from_zeroizing(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    /// Expõe o conteúdo apenas no ponto de uso autorizado (servidor/portal).
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// `true` quando o segredo está vazio.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Tamanho em bytes UTF-8.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SecretString({REDACTED})")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(REDACTED)
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(REDACTED)
    }
}

/// Bytes secretos em memória (PFX): `Zeroizing` no drop, `Debug`/`Display`/
/// `Serialize` redigidos e comparação em tempo constante.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Cria bytes secretos (o vetor original é movido).
    pub fn new(value: impl Into<Vec<u8>>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Expõe os bytes apenas no ponto de uso autorizado (sandbox/portal).
    pub fn expose_secret(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// `true` quando não há bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Tamanho em bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_slice(), other.0.as_slice())
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SecretBytes({REDACTED})")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(REDACTED)
    }
}

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(REDACTED)
    }
}

fn normalize_workspace_id(workspace_id: &str) -> Result<String> {
    let trimmed = workspace_id.trim();
    if trimmed.is_empty() {
        return Err(invalid("Informe o identificador do workspace."));
    }
    if trimmed.len() > MAX_WORKSPACE_ID_CHARS
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        || trimmed == "."
        || trimmed == ".."
    {
        return Err(invalid("Identificador de workspace inválido."));
    }
    Ok(trimmed.to_owned())
}

fn normalize_credential_id(id: &str) -> Result<String> {
    let trimmed = id.trim();
    if trimmed != id {
        return Err(invalid(
            "Identificador de credencial não pode conter espaços nas bordas.",
        ));
    }
    if id.is_empty() || id.len() > MAX_CREDENTIAL_ID_CHARS {
        return Err(invalid("Identificador de credencial inválido."));
    }
    let valid_chars = id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'));
    if !valid_chars
        || id == "."
        || id == ".."
        || !id.bytes().any(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(invalid("Identificador de credencial inválido."));
    }
    Ok(id.to_owned())
}

fn normalize_label(label: &str) -> Result<String> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_LABEL_CHARS {
        return Err(invalid("Rótulo da credencial inválido."));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(invalid(
            "Rótulo da credencial contém caracteres de controle.",
        ));
    }
    Ok(trimmed.to_owned())
}

fn normalize_holder_name(value: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_HOLDER_NAME_CHARS || trimmed.chars().any(char::is_control) {
        return Err(invalid("Nome do titular inválido."));
    }
    Ok(Some(trimmed.to_owned()))
}

fn normalize_portal(portal: &str) -> Result<String> {
    let normalized = portal.trim().to_ascii_lowercase();
    if !SUPPORTED_PORTALS.contains(&normalized.as_str()) {
        return Err(invalid("Portal ou fonte judicial não suportado."));
    }
    Ok(normalized)
}

fn normalize_oab_pair(number: &str, uf: &str) -> Result<(String, String)> {
    let digits: String = number
        .trim()
        .chars()
        .filter(|character| {
            !character.is_whitespace() && !matches!(character, '.' | '-' | '/' | '\\')
        })
        .collect();
    let normalized_uf = uf.trim().to_ascii_uppercase();
    if digits.is_empty() && normalized_uf.is_empty() {
        return Ok((String::new(), String::new()));
    }
    if digits.is_empty() || normalized_uf.is_empty() {
        return Err(invalid("Informe número e UF da OAB em conjunto."));
    }
    if !(MIN_OAB_DIGITS..=MAX_OAB_DIGITS).contains(&digits.len())
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid("Número de OAB inválido."));
    }
    if !BRAZILIAN_UFS.contains(&normalized_uf.as_str()) {
        return Err(invalid("UF da OAB inválida."));
    }
    Ok((digits, normalized_uf))
}

fn parse_timestamp_digits(bytes: &[u8], start: usize, len: usize) -> Option<u32> {
    let end = start.checked_add(len)?;
    let slice = bytes.get(start..end)?;
    if !slice.iter().all(u8::is_ascii_digit) {
        return None;
    }
    slice.iter().try_fold(0u32, |acc, byte| {
        acc.checked_mul(10)
            .and_then(|value| value.checked_add(u32::from(*byte - b'0')))
    })
}

/// Valida o subconjunto ISO 8601 aceito: `YYYY-MM-DD` ou
/// `YYYY-MM-DDTHH:MM:SS[.fração até 9 dígitos][Z|±HH:MM]`. A conferência é
/// estrutural (faixas de mês/dia/hora/minuto/segundo), sem calendário real nem
/// fuso horário; o chamador continua responsável pelo relógio e ordenação.
fn validate_timestamp(value: &str) -> Result<String> {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    let invalid_timestamp = || invalid("Data/hora ISO 8601 inválida.");
    if bytes.len() < 10 || trimmed.chars().count() > MAX_TIMESTAMP_CHARS {
        return Err(invalid_timestamp());
    }
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(invalid_timestamp());
    }
    let Some(year) = parse_timestamp_digits(bytes, 0, 4) else {
        return Err(invalid_timestamp());
    };
    let Some(month) = parse_timestamp_digits(bytes, 5, 2) else {
        return Err(invalid_timestamp());
    };
    let Some(day) = parse_timestamp_digits(bytes, 8, 2) else {
        return Err(invalid_timestamp());
    };
    if year == 0 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(invalid_timestamp());
    }
    if bytes.len() == 10 {
        return Ok(trimmed.to_owned());
    }
    if !matches!(bytes.get(10), Some(b'T' | b't'))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return Err(invalid_timestamp());
    }
    let Some(hour) = parse_timestamp_digits(bytes, 11, 2) else {
        return Err(invalid_timestamp());
    };
    let Some(minute) = parse_timestamp_digits(bytes, 14, 2) else {
        return Err(invalid_timestamp());
    };
    let Some(second) = parse_timestamp_digits(bytes, 17, 2) else {
        return Err(invalid_timestamp());
    };
    if hour > 23 || minute > 59 || second > 59 {
        return Err(invalid_timestamp());
    }
    let mut index = 19usize;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let fraction_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        let fraction_len = index.saturating_sub(fraction_start);
        if !(1..=9).contains(&fraction_len) {
            return Err(invalid_timestamp());
        }
    }
    if index < bytes.len() {
        match bytes.get(index) {
            Some(b'Z' | b'z') => index += 1,
            Some(b'+' | b'-') => {
                index += 1;
                let Some(offset_hour) = parse_timestamp_digits(bytes, index, 2) else {
                    return Err(invalid_timestamp());
                };
                index += 2;
                if bytes.get(index) != Some(&b':') {
                    return Err(invalid_timestamp());
                }
                index += 1;
                let Some(offset_minute) = parse_timestamp_digits(bytes, index, 2) else {
                    return Err(invalid_timestamp());
                };
                index += 2;
                if offset_hour > 23 || offset_minute > 59 {
                    return Err(invalid_timestamp());
                }
            }
            _ => return Err(invalid_timestamp()),
        }
    }
    if index != bytes.len() {
        return Err(invalid_timestamp());
    }
    Ok(trimmed.to_owned())
}

fn validate_pfx(pfx: &[u8]) -> Result<()> {
    if pfx.is_empty() {
        return Err(invalid("Certificado A1/PFX vazio."));
    }
    if pfx.len() > MAX_PFX_BYTES {
        return Err(invalid("Certificado A1/PFX excede o limite de 1 MiB."));
    }
    Ok(())
}

fn validate_certificate_password(password: &str) -> Result<()> {
    if password.len() > MAX_CERTIFICATE_PASSWORD_BYTES {
        return Err(invalid(
            "Senha do certificado excede o limite de 1024 bytes.",
        ));
    }
    if password.contains('\0') {
        return Err(invalid("Senha do certificado contém byte nulo."));
    }
    Ok(())
}

pub(crate) fn normalize_totp_secret(secret: &str) -> Result<String> {
    let trimmed = secret.trim();
    if trimmed.len() > MAX_TOTP_SECRET_CHARS * 4 {
        return Err(invalid("Segredo TOTP excede o limite de tamanho."));
    }
    let mut normalized = Zeroizing::new(String::with_capacity(trimmed.len()));
    for character in trimmed.chars() {
        if character.is_whitespace() || character == '-' {
            continue;
        }
        normalized.push(character.to_ascii_uppercase());
    }
    while normalized.ends_with('=') {
        normalized.pop();
    }
    if normalized.len() < MIN_TOTP_SECRET_CHARS
        || normalized.len() > MAX_TOTP_SECRET_CHARS
        || !normalized
            .bytes()
            .all(|byte| matches!(byte, b'A'..=b'Z' | b'2'..=b'7'))
    {
        return Err(invalid("Segredo TOTP deve estar em base32 válido."));
    }
    let decoded = Zeroizing::new(base32_decode(&normalized));
    if decoded.is_empty() {
        return Err(invalid("Segredo TOTP inválido."));
    }
    Ok(std::mem::take(&mut *normalized))
}

pub(crate) fn normalize_issuer(issuer: &str) -> Result<String> {
    let trimmed = issuer.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_LABEL_CHARS
        || trimmed.chars().any(char::is_control)
        || trimmed.contains(':')
    {
        return Err(invalid("Emissor da URI otpauth inválido."));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn normalize_account(account: &str) -> Result<String> {
    let trimmed = account.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_LABEL_CHARS * 2
        || trimmed.chars().any(char::is_control)
    {
        return Err(invalid("Conta da URI otpauth inválida."));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn percent_decode_bytes(input: &str) -> Result<Zeroizing<Vec<u8>>> {
    fn hex_value(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut output = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(invalid("URI otpauth com codificação percentual inválida."));
            }
            let high = hex_value(bytes[index + 1])
                .ok_or_else(|| invalid("URI otpauth com codificação percentual inválida."))?;
            let low = hex_value(bytes[index + 2])
                .ok_or_else(|| invalid("URI otpauth com codificação percentual inválida."))?;
            output.push((high << 4) | low);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    Ok(output)
}

fn percent_decode(input: &str) -> Result<String> {
    let mut bytes = percent_decode_bytes(input)?;
    String::from_utf8(std::mem::take(&mut *bytes)).map_err(|err| {
        let mut raw = err.into_bytes();
        raw.zeroize();
        invalid("URI otpauth com UTF-8 inválido.")
    })
}

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
        {
            output.push(byte as char);
        } else {
            output.push('%');
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    output
}

/// Metadados não sensíveis do certificado A1/PFX (sem chave, senha ou PFX).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CertificateMetadata {
    /// Algoritmo da chave pública/certificado (ex.: `RSA-2048`).
    pub algorithm: Option<String>,
    /// Início da vigência em ISO 8601.
    pub not_before: Option<String>,
    /// Fim da vigência em ISO 8601.
    pub not_after: Option<String>,
    /// Titular mascarado (sem documento completo).
    pub holder_masked: Option<String>,
    /// Emissor do certificado.
    pub issuer: Option<String>,
    /// Fingerprint SHA-256 mascarado.
    pub fingerprint_sha256_masked: Option<String>,
    /// Se o PFX contém chave privada exportável (informado pelo sandbox).
    pub has_private_key: Option<bool>,
}

impl CertificateMetadata {
    /// `true` quando nenhum metadado foi informado.
    pub fn is_empty(&self) -> bool {
        self.algorithm.is_none()
            && self.not_before.is_none()
            && self.not_after.is_none()
            && self.holder_masked.is_none()
            && self.issuer.is_none()
            && self.fingerprint_sha256_masked.is_none()
            && self.has_private_key.is_none()
    }

    /// Valida tamanho e caracteres dos campos não sensíveis.
    pub fn validate(&self) -> Result<()> {
        let fields = [
            self.algorithm.as_deref(),
            self.not_before.as_deref(),
            self.not_after.as_deref(),
            self.holder_masked.as_deref(),
            self.issuer.as_deref(),
            self.fingerprint_sha256_masked.as_deref(),
        ];
        for value in fields.into_iter().flatten() {
            if value.chars().count() > MAX_METADATA_FIELD_CHARS
                || value.chars().any(char::is_control)
            {
                return Err(invalid("Metadados do certificado inválidos."));
            }
        }
        Ok(())
    }
}

/// Certificado A1/PFX e sua senha, ambos guardados como segredos.
#[derive(Clone)]
pub struct CertificateCredential {
    pfx: SecretBytes,
    password: SecretString,
}

impl CertificateCredential {
    /// Cria o par PFX + senha validando limites. Senha vazia é aceita para
    /// PFX sem senha; a validação criptográfica do PFX fica no sandbox A1.
    pub fn new(pfx: impl Into<Vec<u8>>, password: impl Into<String>) -> Result<Self> {
        let pfx = Zeroizing::new(pfx.into());
        validate_pfx(&pfx)?;
        let password = Zeroizing::new(password.into());
        validate_certificate_password(&password)?;
        Ok(Self {
            pfx: SecretBytes(pfx),
            password: SecretString(password),
        })
    }

    /// Importa o PFX em base64 padrão (upload da UI/servidor) e a senha.
    ///
    /// O tamanho máximo do texto base64 é conferido antes de decodificar
    /// (≈ 4/3 de [`MAX_PFX_BYTES`] + padding), evitando alocar um `Vec` a
    /// partir de uma entrada excessiva.
    pub fn from_pfx_base64(pfx_base64: &str, password: impl Into<String>) -> Result<Self> {
        let trimmed = pfx_base64.trim();
        let max_encoded_len = MAX_PFX_BYTES.div_ceil(3).saturating_mul(4);
        if trimmed.len() > max_encoded_len {
            return Err(invalid("Certificado A1/PFX excede o limite de 1 MiB."));
        }
        let decoded = base64_decode(trimmed)
            .map_err(|_| invalid("Certificado A1/PFX em base64 inválido."))?;
        Self::new(decoded, password)
    }

    /// Bytes do PFX (uso restrito ao sandbox/portal).
    pub fn pfx(&self) -> &[u8] {
        self.pfx.expose_secret()
    }

    /// Referência ao segredo de bytes (Debug/Serialize redigidos).
    pub fn pfx_secret(&self) -> &SecretBytes {
        &self.pfx
    }

    /// Senha do certificado (uso restrito ao sandbox/portal).
    pub fn password(&self) -> &str {
        self.password.expose_secret()
    }

    /// Referência ao segredo da senha.
    pub fn password_secret(&self) -> &SecretString {
        &self.password
    }

    /// Compara uma senha candidata em tempo constante.
    pub fn password_matches(&self, candidate: &str) -> bool {
        constant_time_eq(self.password().as_bytes(), candidate.as_bytes())
    }
}

impl PartialEq for CertificateCredential {
    fn eq(&self, other: &Self) -> bool {
        self.pfx == other.pfx && self.password == other.password
    }
}

impl Eq for CertificateCredential {}

impl fmt::Debug for CertificateCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CertificateCredential")
            .field("pfx", &REDACTED)
            .field("password", &REDACTED)
            .finish()
    }
}

impl Serialize for CertificateCredential {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("CertificateCredential", 2)?;
        state.serialize_field("pfx", REDACTED)?;
        state.serialize_field("password", REDACTED)?;
        state.end()
    }
}

/// URI `otpauth://totp/...` validada (algoritmo SHA1, 6 dígitos, passo 30 s).
#[derive(Clone)]
pub struct TotpUri {
    issuer: Option<String>,
    account: String,
    secret: SecretString,
}

impl TotpUri {
    /// Monta a partir de emissor, conta e segredo base32 (equivalente a
    /// [`build_otpauth_uri`], mas com os campos já separados).
    pub fn new(issuer: &str, account: &str, secret_base32: &str) -> Result<Self> {
        let issuer = normalize_issuer(issuer)?;
        let account = normalize_account(account)?;
        let secret = SecretString::new(normalize_totp_secret(secret_base32)?);
        Ok(Self {
            issuer: Some(issuer),
            account,
            secret,
        })
    }

    /// Constrói a partir de partes já validadas (uso interno do decodificador
    /// de migração).
    pub(crate) fn from_parts(
        issuer: Option<String>,
        account: String,
        secret: SecretString,
    ) -> Self {
        Self {
            issuer,
            account,
            secret,
        }
    }

    /// Emissor opcional (presente na URI ou derivado do rótulo).
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Conta/rótulo sem o prefixo de emissor.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Rótulo completo (`emissor:conta` quando há emissor).
    pub fn label(&self) -> String {
        match &self.issuer {
            Some(issuer) => format!("{issuer}:{}", self.account),
            None => self.account.clone(),
        }
    }

    /// Segredo em base32 normalizado (uso restrito ao autenticador).
    pub fn secret_base32(&self) -> &str {
        self.secret.expose_secret()
    }

    /// Referência ao segredo redigido.
    pub fn secret(&self) -> &SecretString {
        &self.secret
    }

    /// Reconstrói a URI na forma de referência do Senda.
    pub fn to_uri(&self) -> Result<String> {
        build_otpauth_uri_parts(
            self.issuer.as_deref(),
            &self.account,
            self.secret.expose_secret(),
        )
    }

    /// Gera o QR Code SVG inline a partir do segredo.
    pub fn qr_svg(&self) -> Result<String> {
        let uri = Zeroizing::new(self.to_uri()?);
        render_qr_svg(&uri)
    }

    /// Verifica e consome um código com a guarda anti-replay informada.
    pub fn verify_and_consume(
        &self,
        guard: &mut TotpReplayGuard,
        code: &str,
        now_ms: u64,
    ) -> Result<u64> {
        guard.verify_and_consume(self.secret_base32(), code, now_ms)
    }
}

impl fmt::Debug for TotpUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpUri")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret", &REDACTED)
            .field("algorithm", &"SHA1")
            .field("digits", &TOTP_DIGITS)
            .field("period", &TOTP_STEP_SECS)
            .finish()
    }
}

impl Serialize for TotpUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("TotpUri", 7)?;
        state.serialize_field("issuer", &self.issuer)?;
        state.serialize_field("account", &self.account)?;
        state.serialize_field("label", &self.label())?;
        state.serialize_field("secret", REDACTED)?;
        state.serialize_field("algorithm", "SHA1")?;
        state.serialize_field("digits", &TOTP_DIGITS)?;
        state.serialize_field("period", &TOTP_STEP_SECS)?;
        state.end()
    }
}

/// Segredo TOTP e, opcionalmente, a URI `otpauth://` associada.
#[derive(Clone)]
pub struct TotpCredential {
    secret: SecretString,
    otpauth_uri: Option<SecretString>,
}

impl TotpCredential {
    /// Cria a partir de um segredo base32 (normalizado para maiúsculas, sem
    /// espaços/hífens/padding).
    pub fn from_secret(secret_base32: &str) -> Result<Self> {
        let normalized = normalize_totp_secret(secret_base32)?;
        Ok(Self {
            secret: SecretString::new(normalized),
            otpauth_uri: None,
        })
    }

    /// Cria a partir de uma URI `otpauth://totp/...` validada e normalizada.
    pub fn from_otpauth_uri(uri: &str) -> Result<Self> {
        let parsed = parse_otpauth_uri(uri)?;
        let normalized_uri = parsed.to_uri()?;
        Ok(Self {
            secret: parsed.secret,
            otpauth_uri: Some(SecretString::new(normalized_uri)),
        })
    }

    /// Constrói a partir de segredo e URI já validados (uso interno do
    /// decodificador de migração).
    pub(crate) fn from_parts(secret: SecretString, otpauth_uri: Option<SecretString>) -> Self {
        Self {
            secret,
            otpauth_uri,
        }
    }

    /// Aceita payload colado de QR Code: URI `otpauth://totp/...`, URI
    /// `otpauth-migration://offline?data=...` (apenas com exatamente 1 conta
    /// TOTP `SHA1`/6 dígitos; múltiplas contas exigem seleção explícita via
    /// [`crate::parse_otpauth_migration_uri`]) ou segredo base32 direto.
    pub fn from_qr_payload(payload: &str) -> Result<Self> {
        let text = payload.trim();
        if text.is_empty() {
            return Err(invalid("Payload de QR Code vazio."));
        }
        let is_migration = starts_with_ignore_ascii_case(text, "otpauth-migration://");
        let max_len = if is_migration {
            MAX_MIGRATION_URI_BYTES
        } else {
            MAX_QR_PAYLOAD_BYTES
        };
        if text.len() > max_len {
            return Err(invalid("Payload de QR Code excede o limite de tamanho."));
        }
        if text.chars().any(char::is_control) {
            return Err(invalid("Payload de QR Code contém caracteres de controle."));
        }
        if is_migration {
            return parse_single_migration_totp_credential(text);
        }
        if contains_ignore_ascii_case(text, "otpauth-migration:") {
            return Err(invalid(
                "URI de migração otpauth-migration inválida; use otpauth-migration://offline?data=...",
            ));
        }
        if starts_with_ignore_ascii_case(text, "otpauth://") {
            Self::from_otpauth_uri(text)
        } else {
            Self::from_secret(text)
        }
    }

    /// Segredo base32 normalizado (uso restrito ao autenticador).
    pub fn secret_base32(&self) -> &str {
        self.secret.expose_secret()
    }

    /// Referência ao segredo redigido.
    pub fn secret(&self) -> &SecretString {
        &self.secret
    }

    /// URI `otpauth://` associada, quando informada/derivada.
    pub fn otpauth_uri(&self) -> Option<&SecretString> {
        self.otpauth_uri.as_ref()
    }

    /// Gera o código TOTP de 6 dígitos para o instante informado.
    pub fn generate_code(&self, now_ms: u64) -> Result<String> {
        generate_totp(self.secret_base32(), totp_counter_at(now_ms))
    }

    /// Verifica e consome o código com anti-replay monotônico.
    pub fn verify_and_consume(
        &self,
        guard: &mut TotpReplayGuard,
        code: &str,
        now_ms: u64,
    ) -> Result<u64> {
        guard.verify_and_consume(self.secret_base32(), code, now_ms)
    }

    /// Pré-checa o código sem consumir o passo.
    pub fn check(&self, guard: &TotpReplayGuard, code: &str, now_ms: u64) -> bool {
        guard.check(self.secret_base32(), code, now_ms)
    }

    /// Monta uma URI `otpauth://` a partir do segredo e de emissor/conta.
    pub fn uri_for(&self, issuer: &str, account: &str) -> Result<String> {
        build_otpauth_uri(issuer, account, self.secret_base32())
    }

    /// Gera QR Code SVG usando a URI armazenada; erro se não houver URI.
    pub fn qr_svg(&self) -> Result<String> {
        let Some(uri) = &self.otpauth_uri else {
            return Err(invalid(
                "URI otpauth ausente; informe emissor e conta para gerar o QR Code.",
            ));
        };
        render_qr_svg(uri.expose_secret())
    }

    /// Gera QR Code SVG a partir do segredo com emissor/conta informados.
    pub fn qr_svg_for(&self, issuer: &str, account: &str) -> Result<String> {
        render_totp_secret_qr_svg(issuer, account, self.secret_base32())
    }

    /// Revalida a consistência entre segredo e URI (se presente).
    pub fn validate(&self) -> Result<()> {
        let normalized = Zeroizing::new(normalize_totp_secret(self.secret_base32())?);
        if !constant_time_eq_str(normalized.as_str(), self.secret_base32()) {
            return Err(invalid("Segredo TOTP inválido."));
        }
        if let Some(uri) = &self.otpauth_uri {
            let parsed = parse_otpauth_uri(uri.expose_secret())?;
            if !constant_time_eq_str(parsed.secret_base32(), self.secret_base32()) {
                return Err(invalid("Segredo TOTP diverge da URI otpauth."));
            }
        }
        Ok(())
    }
}

impl PartialEq for TotpCredential {
    fn eq(&self, other: &Self) -> bool {
        self.secret == other.secret && self.otpauth_uri == other.otpauth_uri
    }
}

impl Eq for TotpCredential {}

impl fmt::Debug for TotpCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpCredential")
            .field("secret", &REDACTED)
            .field("otpauth_uri", &self.otpauth_uri.as_ref().map(|_| REDACTED))
            .field("algorithm", &"SHA1")
            .field("digits", &TOTP_DIGITS)
            .field("period", &TOTP_STEP_SECS)
            .finish()
    }
}

impl Serialize for TotpCredential {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("TotpCredential", 5)?;
        state.serialize_field("secret", REDACTED)?;
        state.serialize_field("hasOtpauthUri", &self.otpauth_uri.is_some())?;
        state.serialize_field("algorithm", "SHA1")?;
        state.serialize_field("digits", &TOTP_DIGITS)?;
        state.serialize_field("period", &TOTP_STEP_SECS)?;
        state.end()
    }
}

pub(crate) fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn contains_ignore_ascii_case(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    text.as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

pub(crate) fn build_otpauth_uri_parts(
    issuer: Option<&str>,
    account: &str,
    secret_base32: &str,
) -> Result<String> {
    let account = normalize_account(account)?;
    let issuer = match issuer {
        Some(value) => Some(normalize_issuer(value)?),
        None => None,
    };
    if issuer.is_none() && account.contains(':') {
        return Err(invalid("Rótulo da URI otpauth inválido."));
    }
    let normalized_secret = Zeroizing::new(normalize_totp_secret(secret_base32)?);
    let label = match &issuer {
        Some(value) => format!("{value}:{account}"),
        None => account,
    };
    if label.chars().count() > MAX_LABEL_CHARS * 2 {
        return Err(invalid("Rótulo da URI otpauth inválido."));
    }
    let encoded_label = percent_encode(&label);
    let encoded_issuer = issuer.as_deref().map(percent_encode);
    const PREFIX: &str = "otpauth://totp/";
    const SECRET_PARAM: &str = "?secret=";
    const ISSUER_PARAM: &str = "&issuer=";
    const SUFFIX: &str = "&algorithm=SHA1&digits=6&period=30";
    let capacity = PREFIX
        .len()
        .checked_add(encoded_label.len())
        .and_then(|n| n.checked_add(SECRET_PARAM.len()))
        .and_then(|n| n.checked_add(normalized_secret.len()))
        .and_then(|n| {
            n.checked_add(
                encoded_issuer
                    .as_deref()
                    .map_or(0, |value| ISSUER_PARAM.len() + value.len()),
            )
        })
        .and_then(|n| n.checked_add(SUFFIX.len()))
        .ok_or_else(|| invalid("URI otpauth excede o limite de tamanho."))?;
    if capacity > MAX_OTPAUTH_URI_BYTES {
        return Err(invalid("URI otpauth excede o limite de tamanho."));
    }
    let mut uri = Zeroizing::new(String::with_capacity(capacity));
    uri.push_str(PREFIX);
    uri.push_str(&encoded_label);
    uri.push_str(SECRET_PARAM);
    uri.push_str(normalized_secret.as_str());
    if let Some(encoded_issuer) = encoded_issuer {
        uri.push_str(ISSUER_PARAM);
        uri.push_str(&encoded_issuer);
    }
    uri.push_str(SUFFIX);
    if uri.len() > MAX_OTPAUTH_URI_BYTES {
        return Err(invalid("URI otpauth excede o limite de tamanho."));
    }
    Ok(std::mem::take(&mut *uri))
}

/// Constrói `otpauth://totp/...` com os padrões do ATRIUM (SHA1, 6 dígitos,
/// passo de 30 s), na mesma ordem de parâmetros do Senda.
pub fn build_otpauth_uri(issuer: &str, account: &str, secret_base32: &str) -> Result<String> {
    let issuer = normalize_issuer(issuer)?;
    build_otpauth_uri_parts(Some(&issuer), account, secret_base32)
}

/// Faz o parse estrito de `otpauth://totp/...`.
///
/// Aceita apenas esquema `otpauth://`, tipo `totp`, segredo base32, emissor
/// opcional (no parâmetro `issuer` e/ou prefixo `emissor:conta` do rótulo),
/// `algorithm=SHA1` (padrão), `digits=6` (padrão) e `period=30` (padrão).
/// Parâmetros desconhecidos, duplicados ou valores inseguros são rejeitados
/// sem ecoar o valor recebido.
pub fn parse_otpauth_uri(raw: &str) -> Result<TotpUri> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(invalid("URI otpauth vazia."));
    }
    if text.len() > MAX_OTPAUTH_URI_BYTES {
        return Err(invalid("URI otpauth excede o limite de tamanho."));
    }
    if text.chars().any(char::is_control) || text.contains('#') {
        return Err(invalid("URI otpauth inválida."));
    }
    if !starts_with_ignore_ascii_case(text, "otpauth://") {
        return Err(invalid("URI otpauth inválida."));
    }
    let rest = &text["otpauth://".len()..];
    let Some((kind, after_kind)) = rest.split_once('/') else {
        return Err(invalid("URI otpauth sem tipo ou rótulo."));
    };
    if !kind.eq_ignore_ascii_case("totp") {
        return Err(invalid("Tipo de URI otpauth não suportado; use totp."));
    }
    let Some((raw_label, query)) = after_kind.split_once('?') else {
        return Err(invalid("URI otpauth sem parâmetro secret."));
    };
    if raw_label.is_empty() || raw_label.contains('/') || query.is_empty() {
        return Err(invalid("URI otpauth inválida."));
    }
    let decoded_label = percent_decode(raw_label)?;
    let decoded_label = decoded_label.trim();
    if decoded_label.is_empty()
        || decoded_label.chars().count() > MAX_LABEL_CHARS * 2
        || decoded_label.chars().any(char::is_control)
    {
        return Err(invalid("Rótulo da URI otpauth inválido."));
    }

    let mut secret: Option<SecretString> = None;
    let mut issuer_param: Option<String> = None;
    let mut issuer_seen = false;
    let mut algorithm_seen = false;
    let mut digits_seen = false;
    let mut period_seen = false;

    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(invalid("URI otpauth com parâmetro vazio."));
        }
        let Some((raw_key, raw_value)) = pair.split_once('=') else {
            return Err(invalid("URI otpauth com parâmetro malformado."));
        };
        let key = percent_decode(raw_key)?;
        let value = Zeroizing::new(percent_decode(raw_value)?);
        match key.as_str() {
            "secret" => {
                if secret.is_some() {
                    return Err(invalid("URI otpauth com parâmetro duplicado."));
                }
                if value.is_empty() {
                    return Err(invalid("URI otpauth sem parâmetro secret."));
                }
                secret = Some(SecretString::new(normalize_totp_secret(&value)?));
            }
            "issuer" => {
                if issuer_seen {
                    return Err(invalid("URI otpauth com parâmetro duplicado."));
                }
                issuer_seen = true;
                let normalized = normalize_issuer(&value)?;
                issuer_param = Some(normalized);
            }
            "algorithm" => {
                if algorithm_seen {
                    return Err(invalid("URI otpauth com parâmetro duplicado."));
                }
                algorithm_seen = true;
                if !value.eq_ignore_ascii_case("SHA1") {
                    return Err(invalid("Algoritmo otpauth não suportado; use SHA1."));
                }
            }
            "digits" => {
                if digits_seen {
                    return Err(invalid("URI otpauth com parâmetro duplicado."));
                }
                digits_seen = true;
                let digits = value
                    .parse::<u32>()
                    .map_err(|_| invalid("Quantidade de dígitos otpauth inválida."))?;
                if digits != TOTP_DIGITS {
                    return Err(invalid(
                        "Quantidade de dígitos otpauth não suportada; use 6.",
                    ));
                }
            }
            "period" => {
                if period_seen {
                    return Err(invalid("URI otpauth com parâmetro duplicado."));
                }
                period_seen = true;
                let period = value
                    .parse::<u64>()
                    .map_err(|_| invalid("Período otpauth inválido."))?;
                if period != TOTP_STEP_SECS {
                    return Err(invalid("Período otpauth não suportado; use 30."));
                }
            }
            _ => return Err(invalid("Parâmetro otpauth não suportado.")),
        }
    }

    let secret = secret.ok_or_else(|| invalid("URI otpauth sem parâmetro secret."))?;
    let (label_issuer, account_part) = match decoded_label.split_once(':') {
        Some((prefix, suffix)) => {
            let prefix = prefix.trim();
            let suffix = suffix.trim();
            if prefix.is_empty() || suffix.is_empty() {
                return Err(invalid("Rótulo da URI otpauth inválido."));
            }
            (Some(prefix.to_owned()), suffix.to_owned())
        }
        None => (None, decoded_label.to_owned()),
    };
    let issuer = match (issuer_param, label_issuer) {
        (Some(param), Some(from_label)) => {
            if param != from_label {
                return Err(invalid("Emissor da URI otpauth diverge do rótulo."));
            }
            Some(normalize_issuer(&param)?)
        }
        (Some(param), None) => Some(normalize_issuer(&param)?),
        (None, Some(from_label)) => Some(normalize_issuer(&from_label)?),
        (None, None) => None,
    };
    let account = normalize_account(&account_part)?;
    Ok(TotpUri {
        issuer,
        account,
        secret,
    })
}

/// Aceita payload colado de QR Code e devolve a credencial TOTP validada.
pub fn parse_totp_qr_payload(payload: &str) -> Result<TotpCredential> {
    TotpCredential::from_qr_payload(payload)
}

/// Gera um QR Code SVG inline (`<svg ...>`) puro em Rust. O SVG contém o
/// payload codificado (para TOTP, o segredo); não deve ser logado nem
/// persistido em claro — devolva-o apenas à UI autenticada no cadastro.
pub fn render_qr_svg(payload: &str) -> Result<String> {
    if payload.is_empty() || payload.len() > MAX_QR_PAYLOAD_BYTES {
        return Err(invalid("Payload de QR Code inválido."));
    }
    if payload.chars().any(char::is_control) {
        return Err(invalid("Payload de QR Code contém caracteres de controle."));
    }
    let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::M)
        .map_err(|_| invalid("Não foi possível gerar o QR Code."))?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(240, 240)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

/// Gera o SVG de uma URI `otpauth://totp/...` validada e normalizada.
pub fn render_totp_qr_svg(uri: &str) -> Result<String> {
    let parsed = parse_otpauth_uri(uri)?;
    let normalized_uri = Zeroizing::new(parsed.to_uri()?);
    render_qr_svg(&normalized_uri)
}

/// Gera o SVG a partir de emissor, conta e segredo base32.
pub fn render_totp_secret_qr_svg(
    issuer: &str,
    account: &str,
    secret_base32: &str,
) -> Result<String> {
    let uri = Zeroizing::new(build_otpauth_uri(issuer, account, secret_base32)?);
    render_qr_svg(&uri)
}

/// Entrada para criar uma credencial judicial (o relógio é do chamador).
#[derive(Debug, Clone, Default)]
pub struct NewJudicialCredential {
    /// Identificador estável da credencial no workspace.
    pub id: String,
    /// Rótulo humano exibido na UI.
    pub label: String,
    /// Portal/fonte permitido (`tjrs`, `eproc`, `pje`, `domicilio`).
    pub portal: String,
    /// Número da OAB (somente dígitos/separadores); vazio junto com `oab_uf`.
    pub oab_number: String,
    /// UF da OAB (duas letras); vazia junto com `oab_number`.
    pub oab_uf: String,
    /// Nome do titular, opcional.
    pub holder_name: Option<String>,
    /// Certificado A1/PFX + senha, opcional se houver TOTP.
    pub certificate: Option<CertificateCredential>,
    /// Segredo TOTP/URI otpauth, opcional se houver certificado.
    pub totp: Option<TotpCredential>,
    /// Metadados não sensíveis do certificado.
    pub metadata: CertificateMetadata,
    /// Criação em ISO 8601.
    pub created_at: String,
    /// Atualização em ISO 8601.
    pub updated_at: String,
}

/// Credencial judicial de um workspace.
///
/// `Debug`, `Display` e `Serialize` nunca imprimem PFX, senha, segredo TOTP
/// ou URI com segredo; os campos secretos são redigidos.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JudicialCredential {
    /// Identificador estável.
    pub id: String,
    /// Rótulo humano.
    pub label: String,
    /// Portal/fonte permitido.
    pub portal: String,
    /// Número da OAB (dígitos normalizados; vazio quando não informado).
    #[serde(rename = "oabNumber")]
    pub oab_number: String,
    /// UF da OAB (maiúscula; vazia quando não informado).
    #[serde(rename = "oabUf")]
    pub oab_uf: String,
    /// Nome do titular, quando informado.
    #[serde(rename = "holderName", skip_serializing_if = "Option::is_none")]
    pub holder_name: Option<String>,
    /// Certificado A1/PFX + senha (segredo redigido em Serialize).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateCredential>,
    /// Segredo TOTP/URI otpauth (segredo redigido em Serialize).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<TotpCredential>,
    /// Metadados não sensíveis do certificado.
    #[serde(skip_serializing_if = "CertificateMetadata::is_empty")]
    pub metadata: CertificateMetadata,
    /// Criação em ISO 8601.
    #[serde(rename = "createdAt")]
    pub created_at: String,
    /// Atualização em ISO 8601.
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
}

impl JudicialCredential {
    /// Cria e normaliza uma credencial validando todos os campos.
    pub fn create(input: NewJudicialCredential) -> Result<Self> {
        let mut credential = Self {
            id: input.id,
            label: input.label,
            portal: input.portal,
            oab_number: input.oab_number,
            oab_uf: input.oab_uf,
            holder_name: input.holder_name,
            certificate: input.certificate,
            totp: input.totp,
            metadata: input.metadata,
            created_at: input.created_at,
            updated_at: input.updated_at,
        };
        credential.normalize_in_place()?;
        Ok(credential)
    }

    /// Valida sem normalizar (aceita campos em forma válida, sem exigir
    /// minúsculas no portal, por exemplo). Erros nunca ecoam segredos.
    pub fn validate(&self) -> Result<()> {
        normalize_credential_id(&self.id)?;
        normalize_label(&self.label)?;
        normalize_portal(&self.portal)?;
        normalize_oab_pair(&self.oab_number, &self.oab_uf)?;
        normalize_holder_name(self.holder_name.as_deref())?;
        self.metadata.validate()?;
        validate_timestamp(&self.created_at)?;
        validate_timestamp(&self.updated_at)?;
        if self.certificate.is_none() && self.totp.is_none() {
            return Err(invalid(
                "A credencial judicial deve conter certificado A1/PFX ou segredo TOTP.",
            ));
        }
        if let Some(certificate) = &self.certificate {
            validate_pfx(certificate.pfx())?;
            validate_certificate_password(certificate.password())?;
        }
        if let Some(totp) = &self.totp {
            totp.validate()?;
        }
        Ok(())
    }

    fn normalize_in_place(&mut self) -> Result<()> {
        self.id = normalize_credential_id(&self.id)?;
        self.label = normalize_label(&self.label)?;
        self.portal = normalize_portal(&self.portal)?;
        let (oab_number, oab_uf) = normalize_oab_pair(&self.oab_number, &self.oab_uf)?;
        self.oab_number = oab_number;
        self.oab_uf = oab_uf;
        self.holder_name = normalize_holder_name(self.holder_name.as_deref())?;
        self.metadata.validate()?;
        self.created_at = validate_timestamp(&self.created_at)?;
        self.updated_at = validate_timestamp(&self.updated_at)?;
        if self.certificate.is_none() && self.totp.is_none() {
            return Err(invalid(
                "A credencial judicial deve conter certificado A1/PFX ou segredo TOTP.",
            ));
        }
        if let Some(certificate) = &self.certificate {
            validate_pfx(certificate.pfx())?;
            validate_certificate_password(certificate.password())?;
        }
        if let Some(totp) = &self.totp {
            totp.validate()?;
        }
        Ok(())
    }

    /// Visão pública somente com metadados não sensíveis.
    pub fn metadata(&self) -> CredentialMetadata {
        CredentialMetadata {
            id: self.id.clone(),
            label: self.label.clone(),
            portal: self.portal.clone(),
            oab_number: self.oab_number.clone(),
            oab_uf: self.oab_uf.clone(),
            holder_name: self.holder_name.clone(),
            has_certificate: self.certificate.is_some(),
            has_totp: self.totp.is_some(),
            certificate: self.metadata.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }
}

impl fmt::Debug for JudicialCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JudicialCredential")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("portal", &self.portal)
            .field("oab_number", &self.oab_number)
            .field("oab_uf", &self.oab_uf)
            .field("holder_name", &self.holder_name)
            .field("certificate", &self.certificate.as_ref().map(|_| REDACTED))
            .field("totp", &self.totp.as_ref().map(|_| REDACTED))
            .field("metadata", &self.metadata)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl fmt::Display for JudicialCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} [{}] ({})", self.label, self.id, self.portal)
    }
}

impl PartialEq for JudicialCredential {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.label == other.label
            && self.portal == other.portal
            && self.oab_number == other.oab_number
            && self.oab_uf == other.oab_uf
            && self.holder_name == other.holder_name
            && self.certificate == other.certificate
            && self.totp == other.totp
            && self.metadata == other.metadata
            && self.created_at == other.created_at
            && self.updated_at == other.updated_at
    }
}

impl Eq for JudicialCredential {}

/// Metadados públicos de uma credencial (sem PFX, senha ou TOTP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialMetadata {
    /// Identificador da credencial.
    pub id: String,
    /// Rótulo humano.
    pub label: String,
    /// Portal/fonte.
    pub portal: String,
    /// Número da OAB normalizado.
    #[serde(rename = "oabNumber")]
    pub oab_number: String,
    /// UF da OAB.
    #[serde(rename = "oabUf")]
    pub oab_uf: String,
    /// Nome do titular.
    #[serde(rename = "holderName", skip_serializing_if = "Option::is_none")]
    pub holder_name: Option<String>,
    /// Indica se há certificado A1/PFX armazenado.
    #[serde(rename = "hasCertificate")]
    pub has_certificate: bool,
    /// Indica se há segredo TOTP/URI armazenado.
    #[serde(rename = "hasTotp")]
    pub has_totp: bool,
    /// Metadados não sensíveis do certificado.
    pub certificate: CertificateMetadata,
    /// Criação em ISO 8601.
    #[serde(rename = "createdAt")]
    pub created_at: String,
    /// Atualização em ISO 8601.
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
}

/// Gera um identificador novo de credencial (`cred-` + 12 bytes base64url).
pub fn generate_credential_id() -> Result<String> {
    let token = random_token_base64url(12)?;
    Ok(format!("cred-{token}"))
}

/// Cofre de credenciais de um workspace, chaveado por `id`.
#[derive(Clone)]
pub struct JudicialCredentialVault {
    workspace_id: String,
    credentials: BTreeMap<String, JudicialCredential>,
}

impl JudicialCredentialVault {
    /// Cria um cofre vazio para o workspace informado.
    pub fn new(workspace_id: &str) -> Result<Self> {
        Ok(Self {
            workspace_id: normalize_workspace_id(workspace_id)?,
            credentials: BTreeMap::new(),
        })
    }

    /// Workspace dono do cofre.
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Quantidade de credenciais.
    pub fn len(&self) -> usize {
        self.credentials.len()
    }

    /// `true` quando o cofre está vazio.
    pub fn is_empty(&self) -> bool {
        self.credentials.is_empty()
    }

    /// Lê a credencial completa (com segredos) por identificador.
    pub fn get(&self, id: &str) -> Option<&JudicialCredential> {
        let id = normalize_credential_id(id).ok()?;
        self.credentials.get(&id)
    }

    /// Lê mutavelmente para edição antes de [`Self::save`] ou [`Self::seal`].
    pub fn get_mut(&mut self, id: &str) -> Option<&mut JudicialCredential> {
        let id = normalize_credential_id(id).ok()?;
        self.credentials.get_mut(&id)
    }

    /// `true` quando existe credencial com esse identificador.
    pub fn contains(&self, id: &str) -> bool {
        self.get(id).is_some()
    }

    /// Salva/atualiza por `id`, normalizando e definindo `updated_at` a partir
    /// de `now_iso`. Em atualização, preserva o `created_at` existente.
    pub fn save(&mut self, mut credential: JudicialCredential, now_iso: &str) -> Result<()> {
        let id = normalize_credential_id(&credential.id)?;
        credential.id = id.clone();
        let now = validate_timestamp(now_iso)?;
        let existing = self.credentials.get(&id);
        if let Some(existing) = existing {
            credential.created_at = existing.created_at.clone();
        } else {
            if self.credentials.len() >= MAX_CREDENTIALS_PER_VAULT {
                return Err(invalid(
                    "Cofre de credenciais atingiu o limite de registros.",
                ));
            }
            if credential.created_at.trim().is_empty() {
                credential.created_at = now.clone();
            }
        }
        credential.updated_at = now;
        credential.normalize_in_place()?;
        self.credentials.insert(id, credential);
        Ok(())
    }

    /// Remove por `id`; devolve `true` quando havia registro.
    pub fn remove(&mut self, id: &str) -> bool {
        let Ok(id) = normalize_credential_id(id) else {
            return false;
        };
        self.credentials.remove(&id).is_some()
    }

    /// Lista somente metadados não sensíveis, ordenados por `id`.
    pub fn list_metadata(&self) -> Vec<CredentialMetadata> {
        self.credentials
            .values()
            .map(JudicialCredential::metadata)
            .collect()
    }

    /// Conta as credenciais do cofre.
    pub fn count(&self) -> usize {
        self.credentials.len()
    }

    /// Sela o cofre em envelope versionado com AES-256-GCM, nonce novo e
    /// `workspaceId` vinculado.
    pub fn seal(
        &self,
        key: &EncryptionKey,
        updated_at: &str,
    ) -> Result<JudicialCredentialEnvelope> {
        let updated_at = validate_timestamp(updated_at)?;
        let workspace = normalize_workspace_id(&self.workspace_id)?;
        if self.credentials.len() > MAX_CREDENTIALS_PER_VAULT {
            return Err(invalid(
                "Cofre de credenciais excede o limite de registros.",
            ));
        }
        let mut wire_credentials = Vec::with_capacity(self.credentials.len());
        for credential in self.credentials.values() {
            let mut normalized = credential.clone();
            normalized.normalize_in_place()?;
            wire_credentials.push(wire_credential_from(&normalized)?);
        }
        let wire = WireVault {
            schema: CREDENTIAL_SCHEMA.to_owned(),
            workspace_id: workspace,
            kind: CREDENTIAL_VAULT_KIND.to_owned(),
            updated_at: updated_at.clone(),
            credentials: wire_credentials,
        };
        seal_wire(key, &wire, None, &updated_at)
    }

    /// Sela o cofre e devolve os bytes JSON do envelope (prontos para o
    /// `atrium-storage` gravar atomicamente).
    pub fn seal_bytes(&self, key: &EncryptionKey, updated_at: &str) -> Result<Vec<u8>> {
        self.seal(key, updated_at)?.to_json_bytes()
    }

    /// Abre o cofre a partir dos bytes JSON de um envelope selado.
    pub fn open_bytes(
        bytes: &[u8],
        key: &EncryptionKey,
        expected_workspace_id: &str,
    ) -> Result<Self> {
        let envelope = JudicialCredentialEnvelope::from_json_bytes(bytes)?;
        Self::open(&envelope, key, expected_workspace_id)
    }

    /// Abre o envelope, conferindo schema/versão/algoritmo, `workspaceId` no
    /// cabeçalho e no payload, e a integridade AES-256-GCM.
    pub fn open(
        envelope: &JudicialCredentialEnvelope,
        key: &EncryptionKey,
        expected_workspace_id: &str,
    ) -> Result<Self> {
        let expected = ensure_envelope_workspace(envelope, expected_workspace_id)?;
        if envelope.record_id.is_some() {
            return Err(invalid("Envelope contém registro único, não um cofre."));
        }
        let wire = open_wire(envelope, key, &expected)?;
        if wire.kind != CREDENTIAL_VAULT_KIND {
            return Err(invalid("Tipo de payload do cofre de credenciais inválido."));
        }
        let mut vault = Self {
            workspace_id: expected,
            credentials: BTreeMap::new(),
        };
        for wire_credential in wire.credentials {
            let credential = wire_credential_into(wire_credential)?;
            if vault.credentials.contains_key(&credential.id) {
                return Err(invalid(
                    "Cofre de credenciais contém identificadores duplicados.",
                ));
            }
            vault.credentials.insert(credential.id.clone(), credential);
        }
        if vault.credentials.len() > MAX_CREDENTIALS_PER_VAULT {
            return Err(invalid(
                "Cofre de credenciais excede o limite de registros.",
            ));
        }
        Ok(vault)
    }
}

impl fmt::Debug for JudicialCredentialVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JudicialCredentialVault")
            .field("workspace_id", &self.workspace_id)
            .field("credentials_count", &self.credentials.len())
            .finish()
    }
}

impl Serialize for JudicialCredentialVault {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("JudicialCredentialVault", 2)?;
        state.serialize_field("workspaceId", &self.workspace_id)?;
        state.serialize_field("credentials", &self.list_metadata())?;
        state.end()
    }
}

/// Envelope versionado do cofre/registro de credenciais judiciais.
///
/// ```json
/// {
///   "version": 1,
///   "schema": "atrium-judicial-credentials-v1",
///   "algorithm": "aes-256-gcm",
///   "workspaceId": "ws-...",
///   "updatedAt": "2026-01-01T00:00:00.000Z",
///   "recordId": "cred-...",
///   "encrypted": { "iv": "...", "tag": "...", "ciphertext": "..." }
/// }
/// ```
///
/// `recordId` só aparece no envelope de registro único; `encrypted` é o
/// payload interno do `crypto` (AES-256-GCM com nonce novo por operação).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudicialCredentialEnvelope {
    /// Sempre [`CREDENTIAL_ENVELOPE_VERSION`].
    pub version: u32,
    /// Sempre [`CREDENTIAL_SCHEMA`].
    pub schema: String,
    /// Sempre `"aes-256-gcm"`.
    pub algorithm: String,
    /// Workspace dono do conteúdo (conferido no cabeçalho e no payload).
    pub workspace_id: String,
    /// Instante da selagem em ISO 8601.
    pub updated_at: String,
    /// Identificador do registro no envelope de registro único.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub record_id: Option<String>,
    /// Payload AES-256-GCM interno.
    pub encrypted: AesGcmPayload,
}

impl JudicialCredentialEnvelope {
    /// Valida versão, schema, algoritmo, workspace, timestamp, `recordId` e
    /// presença dos componentes do payload (sem abrir a cifra).
    pub fn validate_header(&self) -> Result<()> {
        if self.version != CREDENTIAL_ENVELOPE_VERSION {
            return Err(SecurityError::UnsupportedEnvelopeVersion);
        }
        if self.schema != CREDENTIAL_SCHEMA {
            return Err(invalid(
                "Schema do envelope de credenciais judiciais não suportado.",
            ));
        }
        if self.algorithm != ENVELOPE_ALGORITHM {
            return Err(SecurityError::UnsupportedAlgorithm);
        }
        normalize_workspace_id(&self.workspace_id)?;
        validate_timestamp(&self.updated_at)?;
        if let Some(record_id) = &self.record_id {
            normalize_credential_id(record_id)?;
        }
        if self.encrypted.iv.is_empty()
            || self.encrypted.tag.is_empty()
            || self.encrypted.ciphertext.is_empty()
        {
            return Err(SecurityError::InvalidEnvelope);
        }
        Ok(())
    }

    /// Serializa o envelope em JSON indentado validando o cabeçalho.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        self.validate_header()?;
        serde_json::to_vec_pretty(self)
            .map_err(|_| invalid("Envelope de credenciais não pôde ser serializado."))
    }

    /// Lê o envelope de bytes JSON, aplicando o limite e o cabeçalho.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(invalid("Envelope de credenciais judiciais vazio."));
        }
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(invalid(
                "Envelope de credenciais excede o limite de tamanho.",
            ));
        }
        let envelope: Self = serde_json::from_slice(bytes)
            .map_err(|_| invalid("Envelope de credenciais judiciais inválido."))?;
        envelope.validate_header()?;
        Ok(envelope)
    }

    /// Serializa o envelope em texto JSON indentado.
    pub fn to_json_str(&self) -> Result<String> {
        String::from_utf8(self.to_json_bytes()?)
            .map_err(|_| invalid("Envelope de credenciais não pôde ser serializado."))
    }

    /// Lê o envelope de texto JSON.
    pub fn from_json_str(text: &str) -> Result<Self> {
        Self::from_json_bytes(text.as_bytes())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireVault {
    schema: String,
    workspace_id: String,
    kind: String,
    updated_at: String,
    #[serde(default)]
    credentials: Vec<WireCredential>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCredential {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    portal: String,
    #[serde(default)]
    oab_number: String,
    #[serde(default)]
    oab_uf: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    holder_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certificate: Option<WireCertificate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp: Option<WireTotp>,
    #[serde(default)]
    metadata: CertificateMetadata,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    updated_at: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCertificate {
    #[serde(default)]
    pfx_base64: String,
    #[serde(default)]
    password: String,
}

impl Drop for WireCertificate {
    fn drop(&mut self) {
        self.pfx_base64.zeroize();
        self.password.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireTotp {
    #[serde(default)]
    secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    otpauth_uri: Option<String>,
}

impl Drop for WireTotp {
    fn drop(&mut self) {
        self.secret.zeroize();
        if let Some(uri) = &mut self.otpauth_uri {
            uri.zeroize();
        }
    }
}

fn wire_credential_from(credential: &JudicialCredential) -> Result<WireCredential> {
    let certificate = credential
        .certificate
        .as_ref()
        .map(|certificate| WireCertificate {
            pfx_base64: base64_encode(certificate.pfx()),
            password: certificate.password().to_owned(),
        });
    let totp = credential.totp.as_ref().map(|totp| WireTotp {
        secret: totp.secret_base32().to_owned(),
        otpauth_uri: totp.otpauth_uri().map(|uri| uri.expose_secret().to_owned()),
    });
    Ok(WireCredential {
        id: credential.id.clone(),
        label: credential.label.clone(),
        portal: credential.portal.clone(),
        oab_number: credential.oab_number.clone(),
        oab_uf: credential.oab_uf.clone(),
        holder_name: credential.holder_name.clone(),
        certificate,
        totp,
        metadata: credential.metadata.clone(),
        created_at: credential.created_at.clone(),
        updated_at: credential.updated_at.clone(),
    })
}

fn wire_credential_into(mut wire: WireCredential) -> Result<JudicialCredential> {
    let certificate = match wire.certificate.take() {
        Some(mut wire_certificate) => {
            let pfx_base64 = Zeroizing::new(std::mem::take(&mut wire_certificate.pfx_base64));
            let password = Zeroizing::new(std::mem::take(&mut wire_certificate.password));
            let pfx = base64_decode(&pfx_base64)
                .map_err(|_| invalid("Certificado A1/PFX em base64 inválido."))?;
            Some(CertificateCredential::new(pfx, password.to_string())?)
        }
        None => None,
    };
    let totp = match wire.totp.take() {
        Some(mut wire_totp) => {
            let secret = Zeroizing::new(std::mem::take(&mut wire_totp.secret));
            let uri = wire_totp.otpauth_uri.take().map(Zeroizing::new);
            match uri {
                Some(uri) => {
                    let credential = TotpCredential::from_otpauth_uri(&uri)?;
                    let normalized_secret = Zeroizing::new(normalize_totp_secret(&secret)?);
                    if !constant_time_eq_str(credential.secret_base32(), normalized_secret.as_str())
                    {
                        return Err(invalid("Segredo TOTP diverge da URI otpauth."));
                    }
                    Some(credential)
                }
                None => Some(TotpCredential::from_secret(&secret)?),
            }
        }
        None => None,
    };
    let mut credential = JudicialCredential {
        id: std::mem::take(&mut wire.id),
        label: std::mem::take(&mut wire.label),
        portal: std::mem::take(&mut wire.portal),
        oab_number: std::mem::take(&mut wire.oab_number),
        oab_uf: std::mem::take(&mut wire.oab_uf),
        holder_name: wire.holder_name.take(),
        certificate,
        totp,
        metadata: std::mem::take(&mut wire.metadata),
        created_at: std::mem::take(&mut wire.created_at),
        updated_at: std::mem::take(&mut wire.updated_at),
    };
    credential.normalize_in_place()?;
    Ok(credential)
}

fn seal_wire(
    key: &EncryptionKey,
    wire: &WireVault,
    record_id: Option<String>,
    updated_at: &str,
) -> Result<JudicialCredentialEnvelope> {
    let plaintext = Zeroizing::new(
        serde_json::to_string(wire)
            .map_err(|_| invalid("Cofre de credenciais não pôde ser serializado."))?,
    );
    let encrypted = encrypt_bytes(key, plaintext.as_bytes())?;
    let envelope = JudicialCredentialEnvelope {
        version: CREDENTIAL_ENVELOPE_VERSION,
        schema: CREDENTIAL_SCHEMA.to_owned(),
        algorithm: ENVELOPE_ALGORITHM.to_owned(),
        workspace_id: wire.workspace_id.clone(),
        updated_at: updated_at.to_owned(),
        record_id,
        encrypted,
    };
    envelope.validate_header()?;
    Ok(envelope)
}

fn ensure_envelope_workspace(
    envelope: &JudicialCredentialEnvelope,
    expected_workspace_id: &str,
) -> Result<String> {
    envelope.validate_header()?;
    let expected = normalize_workspace_id(expected_workspace_id)?;
    if envelope.workspace_id != expected {
        return Err(SecurityError::CredentialWorkspaceMismatch);
    }
    Ok(expected)
}

fn open_wire(
    envelope: &JudicialCredentialEnvelope,
    key: &EncryptionKey,
    expected_workspace_id: &str,
) -> Result<WireVault> {
    let expected = ensure_envelope_workspace(envelope, expected_workspace_id)?;
    let plaintext = Zeroizing::new(decrypt_bytes(key, &envelope.encrypted)?);
    let wire: WireVault = serde_json::from_slice(&plaintext).map_err(|_| {
        invalid("Conteúdo descriptografado do cofre de credenciais judiciais é inválido.")
    })?;
    if wire.workspace_id != expected {
        return Err(SecurityError::CredentialWorkspaceMismatch);
    }
    if wire.schema != CREDENTIAL_SCHEMA
        || wire.updated_at != envelope.updated_at
        || envelope.updated_at.is_empty()
    {
        return Err(invalid("Envelope de credenciais judiciais inconsistente."));
    }
    if wire.credentials.len() > MAX_CREDENTIALS_PER_VAULT {
        return Err(invalid(
            "Cofre de credenciais excede o limite de registros.",
        ));
    }
    match (envelope.record_id.as_deref(), wire.kind.as_str()) {
        (None, CREDENTIAL_VAULT_KIND) => {}
        (Some(_), CREDENTIAL_RECORD_KIND) => {}
        _ => {
            return Err(invalid(
                "Tipo de payload do envelope de credenciais inválido.",
            ))
        }
    }
    Ok(wire)
}

/// Sela um único registro de credencial em envelope com `recordId`.
pub fn seal_credential_record(
    key: &EncryptionKey,
    workspace_id: &str,
    credential: &JudicialCredential,
    updated_at: &str,
) -> Result<JudicialCredentialEnvelope> {
    let workspace_id = normalize_workspace_id(workspace_id)?;
    let updated_at = validate_timestamp(updated_at)?;
    let mut normalized = credential.clone();
    normalized.normalize_in_place()?;
    let wire = WireVault {
        schema: CREDENTIAL_SCHEMA.to_owned(),
        workspace_id,
        kind: CREDENTIAL_RECORD_KIND.to_owned(),
        updated_at: updated_at.clone(),
        credentials: vec![wire_credential_from(&normalized)?],
    };
    seal_wire(key, &wire, Some(normalized.id), &updated_at)
}

/// Sela um registro único e devolve os bytes JSON do envelope.
pub fn seal_credential_record_bytes(
    key: &EncryptionKey,
    workspace_id: &str,
    credential: &JudicialCredential,
    updated_at: &str,
) -> Result<Vec<u8>> {
    seal_credential_record(key, workspace_id, credential, updated_at)?.to_json_bytes()
}

/// Abre um registro único a partir dos bytes JSON do envelope.
pub fn open_credential_record_bytes(
    bytes: &[u8],
    key: &EncryptionKey,
    expected_workspace_id: &str,
) -> Result<JudicialCredential> {
    let envelope = JudicialCredentialEnvelope::from_json_bytes(bytes)?;
    open_credential_record(&envelope, key, expected_workspace_id)
}

fn open_record_wire(
    envelope: &JudicialCredentialEnvelope,
    key: &EncryptionKey,
    expected_workspace_id: &str,
) -> Result<JudicialCredential> {
    let expected = ensure_envelope_workspace(envelope, expected_workspace_id)?;
    let record_id = envelope
        .record_id
        .clone()
        .ok_or_else(|| invalid("Envelope não contém registro único de credencial."))?;
    let wire = open_wire(envelope, key, &expected)?;
    if wire.credentials.len() != 1 {
        return Err(invalid(
            "Envelope de registro deve conter exatamente uma credencial.",
        ));
    }
    let Some(wire_credential) = wire.credentials.into_iter().next() else {
        return Err(invalid("Envelope de registro sem credencial."));
    };
    let credential = wire_credential_into(wire_credential)?;
    if credential.id != record_id {
        return Err(invalid(
            "Identificador do registro não confere com o envelope.",
        ));
    }
    Ok(credential)
}

/// Abre um registro único de credencial, conferindo o workspace e o
/// `recordId` do envelope.
pub fn open_credential_record(
    envelope: &JudicialCredentialEnvelope,
    key: &EncryptionKey,
    expected_workspace_id: &str,
) -> Result<JudicialCredential> {
    open_record_wire(envelope, key, expected_workspace_id)
}

/// Abre um registro único e exige que o `id` seja o esperado.
pub fn open_credential_record_for(
    envelope: &JudicialCredentialEnvelope,
    key: &EncryptionKey,
    expected_workspace_id: &str,
    expected_record_id: &str,
) -> Result<JudicialCredential> {
    let expected = normalize_credential_id(expected_record_id)?;
    let credential = open_credential_record(envelope, key, expected_workspace_id)?;
    if credential.id != expected {
        return Err(invalid(
            "Registro de credencial não corresponde ao identificador esperado.",
        ));
    }
    Ok(credential)
}

/// Rotaciona a chave de um envelope de cofre ou de registro: abre com a
/// chave antiga, confere o workspace e sela com a chave nova (nonce novo e
/// `updatedAt` informado). A gravação atômica do novo envelope fica com o
/// chamador.
pub fn reencrypt_credential_envelope(
    envelope: &JudicialCredentialEnvelope,
    old_key: &EncryptionKey,
    new_key: &EncryptionKey,
    expected_workspace_id: &str,
    updated_at: &str,
) -> Result<JudicialCredentialEnvelope> {
    let updated_at = validate_timestamp(updated_at)?;
    if envelope.record_id.is_some() {
        let credential = open_credential_record(envelope, old_key, expected_workspace_id)?;
        seal_credential_record(new_key, &envelope.workspace_id, &credential, &updated_at)
    } else {
        let vault = JudicialCredentialVault::open(envelope, old_key, expected_workspace_id)?;
        vault.seal(new_key, &updated_at)
    }
}

/// Grava o envelope em arquivo de forma atômica (temporário 0600 no mesmo
/// diretório + fsync + rename + fsync best-effort do diretório). Não
/// serializa mutações concorrentes: o chamador deve manter fila/lock em volta
/// da leitura-modificação-gravação.
pub fn save_credential_envelope_file(
    path: &Path,
    envelope: &JudicialCredentialEnvelope,
) -> Result<()> {
    let bytes = envelope.to_json_bytes()?;
    write_private_atomic(path, &bytes)
}

/// Lê e valida o cabeçalho de um envelope gravado por
/// [`save_credential_envelope_file`]. A abertura/descriptografia é feita
/// depois com [`JudicialCredentialVault::open`] ou
/// [`open_credential_record`].
pub fn load_credential_envelope_file(path: &Path) -> Result<JudicialCredentialEnvelope> {
    let metadata =
        fs::metadata(path).map_err(|error| SecurityError::SecurityIo(error.to_string()))?;
    if metadata.len() > MAX_ENVELOPE_BYTES as u64 {
        return Err(invalid(
            "Envelope de credenciais excede o limite de tamanho.",
        ));
    }
    let bytes = fs::read(path).map_err(|error| SecurityError::SecurityIo(error.to_string()))?;
    JudicialCredentialEnvelope::from_json_bytes(&bytes)
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|error| SecurityError::SecurityIo(error.to_string()))?;
        }
    }
    let suffix = hex_lower(&random_bytes(6));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| SecurityError::SecurityIo("Caminho de arquivo inválido.".into()))?;
    let temporary = path.with_file_name(format!("{file_name}.tmp-{suffix}"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> std::io::Result<()> {
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(SecurityError::SecurityIo(error.to_string()));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(directory) = OpenOptions::new().read(true).open(parent) {
                let _ = directory.sync_all();
            }
        }
    }
    Ok(())
}
