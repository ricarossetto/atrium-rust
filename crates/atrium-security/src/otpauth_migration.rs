//! Decodificador nativo (pure-Rust, sem dependências externas) para URIs
//! `otpauth-migration://offline?data=...` (formato protobuf `MigrationPayload`
//! de exportação do Google Authenticator).
//!
//! Segurança e invariantes:
//! - Limites rígidos anti-DoS antes e durante a decodificação:
//!   - [`MAX_MIGRATION_URI_BYTES`] bytes na URI completa;
//!   - [`MAX_MIGRATION_PAYLOAD_BYTES`] bytes no payload protobuf decodificado;
//!   - [`MAX_MIGRATION_ENTRIES`] entradas `otp_parameters`;
//!   - [`MAX_MIGRATION_UNKNOWN_FIELDS`] campos desconhecidos pulados no payload;
//!   - segredo bruto entre [`MIN_MIGRATION_SECRET_BYTES`] e
//!     [`MAX_MIGRATION_SECRET_BYTES`] bytes (8 a 128 caracteres base32).
//! - Todos os buffers com payload decodificado ou segredo usam `Zeroizing` /
//!   [`SecretString`].
//! - `Debug`, `Display` e `Serialize` nunca expõem `secret`, base32, `data=` ou
//!   URI `otpauth://` completa; mensagens de erro são sanitizadas em português.
//! - Rejeição fail-closed para wire types inválidos/deprecated (3, 4, 6, 7),
//!   número de campo 0 ou fora do limite, varint truncado ou >10 bytes, overflow
//!   em campos length-delimited, `MD5`, algoritmos/dígitos desconhecidos e
//!   `OtpType` diferente de `TOTP` (`HOTP` e `Unspecified` são recusados).
//! - Na conversão para [`TotpCredential`]/[`TotpUri`] (e em
//!   [`TotpCredential::from_qr_payload`]), apenas entradas compatíveis com
//!   `totp.rs` (`SHA1`, 6 dígitos, `TOTP`, passo 30 s) são aceitas.

use crate::encoding::base32_encode;
use crate::error::{Result, SecurityError};
use crate::judicial_credentials::{
    build_otpauth_uri_parts, normalize_account, normalize_issuer, normalize_totp_secret,
    parse_otpauth_uri, percent_decode_bytes, starts_with_ignore_ascii_case, SecretString,
    TotpCredential, TotpUri, MAX_LABEL_CHARS, MAX_OTPAUTH_URI_BYTES,
};
use crate::tokens::constant_time_eq_str;
use crate::totp::{TOTP_DIGITS, TOTP_STEP_SECS};
use base64::{engine::general_purpose, Engine as _};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::fmt;
use zeroize::Zeroizing;

/// Limite máximo da URI `otpauth-migration://` em bytes UTF-8.
pub const MAX_MIGRATION_URI_BYTES: usize = 8192;
/// Limite máximo do payload protobuf decodificado em bytes.
pub const MAX_MIGRATION_PAYLOAD_BYTES: usize = 6144;
/// Quantidade máxima de entradas `otp_parameters` aceitas em uma migração.
pub const MAX_MIGRATION_ENTRIES: usize = 32;
/// Quantidade máxima de campos desconhecidos pulados em todo o payload.
pub const MAX_MIGRATION_UNKNOWN_FIELDS: usize = 64;
/// Tamanho mínimo do segredo bruto em bytes (5 bytes → 8 caracteres base32).
pub const MIN_MIGRATION_SECRET_BYTES: usize = 5;
/// Tamanho máximo do segredo bruto em bytes (80 bytes → 128 caracteres base32).
pub const MAX_MIGRATION_SECRET_BYTES: usize = 80;

const MAX_PROTOBUF_FIELD_NUMBER: u64 = (1 << 29) - 1;
const WIRE_VARINT: u8 = 0;
const WIRE_FIXED64: u8 = 1;
const WIRE_LEN_DELIM: u8 = 2;
const WIRE_FIXED32: u8 = 5;
const REDACTED: &str = "<redigido>";

fn invalid(message: &str) -> SecurityError {
    SecurityError::InvalidCredential(message.to_owned())
}

/// Algoritmo declarado em `OtpParameters.algorithm` (MD5 e desconhecidos são
/// recusados no parse).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum MigrationAlgorithm {
    /// `ALGORITHM_UNSPECIFIED` (0) ou `ALGORITHM_SHA1` (1).
    Sha1,
    /// `ALGORITHM_SHA256` (2) — aceito no parse, recusado pelo TOTP atual.
    Sha256,
    /// `ALGORITHM_SHA512` (3) — aceito no parse, recusado pelo TOTP atual.
    Sha512,
}

impl MigrationAlgorithm {
    /// Representação textual em maiúsculas.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// Quantidade de dígitos declarada em `OtpParameters.digits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum MigrationDigitCount {
    /// `DIGIT_COUNT_UNSPECIFIED` (0) ou `DIGIT_COUNT_SIX` (1).
    Six,
    /// `DIGIT_COUNT_EIGHT` (2) — aceito no parse, recusado pelo TOTP atual.
    Eight,
}

impl MigrationDigitCount {
    /// Quantidade numérica de dígitos.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Six => 6,
            Self::Eight => 8,
        }
    }
}

/// Tipo de OTP aceito em `OtpParameters.type` (somente `TOTP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum MigrationOtpType {
    /// `OTP_TYPE_TOTP` (2).
    Totp,
}

impl MigrationOtpType {
    /// Representação textual em maiúsculas.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "TOTP",
        }
    }
}

/// Entrada individual `OtpParameters` decodificada de um payload de migração.
///
/// `Debug`, `Display` e `Serialize` sempre redigem o segredo e mascaram o nome
/// da conta.
#[derive(Clone, PartialEq, Eq)]
pub struct MigrationOtpEntry {
    index: usize,
    issuer: Option<String>,
    name: String,
    secret: SecretString,
    algorithm: MigrationAlgorithm,
    digits: MigrationDigitCount,
    otp_type: MigrationOtpType,
}

impl MigrationOtpEntry {
    /// Índice baseado em zero na ordem recebida no payload protobuf.
    pub fn index(&self) -> usize {
        self.index
    }

    /// Campo `issuer` bruto (normalizado com `trim`, `None` se ausente/vazio).
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Campo `name` bruto (normalizado com `trim`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Emissor resolvido (campo `issuer` ou prefixo `emissor:` do `name`).
    pub fn resolved_issuer(&self) -> Option<&str> {
        resolve_issuer_and_account(self.issuer.as_deref(), &self.name).0
    }

    /// Parte de conta sem prefixo duplicado do emissor.
    pub fn account(&self) -> &str {
        resolve_issuer_and_account(self.issuer.as_deref(), &self.name).1
    }

    /// Rótulo completo (`emissor:conta` quando há emissor e conta).
    pub fn label(&self) -> String {
        match resolve_issuer_and_account(self.issuer.as_deref(), &self.name) {
            (Some(issuer), "") => issuer.to_owned(),
            (Some(issuer), account) => format!("{issuer}:{account}"),
            (None, account) => account.to_owned(),
        }
    }

    /// Nome da conta mascarado para exibição/log sem expor PII completa.
    pub fn masked_name(&self) -> String {
        mask_account(self.account())
    }

    /// Rótulo mascarado (`emissor:conta_mascarada` quando há emissor).
    pub fn masked_label(&self) -> String {
        match resolve_issuer_and_account(self.issuer.as_deref(), &self.name) {
            (Some(issuer), account) => format!("{issuer}:{}", mask_account(account)),
            (None, account) => mask_account(account),
        }
    }

    /// Referência ao segredo base32 redigido.
    pub fn secret(&self) -> &SecretString {
        &self.secret
    }

    /// Segredo base32 maiúsculo sem padding (uso restrito ao autenticador).
    pub fn secret_base32(&self) -> &str {
        self.secret.expose_secret()
    }

    /// Algoritmo HMAC declarado.
    pub fn algorithm(&self) -> MigrationAlgorithm {
        self.algorithm
    }

    /// Quantidade de dígitos declarada.
    pub fn digits(&self) -> MigrationDigitCount {
        self.digits
    }

    /// Tipo de OTP (sempre `Totp`).
    pub fn otp_type(&self) -> MigrationOtpType {
        self.otp_type
    }

    /// `true` quando a entrada pode ser convertida em [`TotpCredential`]
    /// válido (`TOTP`, `SHA1`, 6 dígitos, passo 30 s, rótulo válido e URI
    /// `otpauth://` dentro de [`MAX_OTPAUTH_URI_BYTES`]).
    pub fn is_totp_compatible(&self) -> bool {
        self.to_totp_credential().is_ok()
    }

    /// Converte para [`TotpUri`] validando compatibilidade com `totp.rs`
    /// (`SHA1` e 6 dígitos) e com os limites da URI `otpauth://`.
    pub fn to_totp_uri(&self) -> Result<TotpUri> {
        self.ensure_totp_compatible()?;
        let (issuer_raw, account_raw) =
            resolve_issuer_and_account(self.issuer.as_deref(), &self.name);
        let issuer = match issuer_raw {
            Some(value) => Some(normalize_issuer(value).map_err(|_| {
                invalid("Emissor inválido na entrada de migração otpauth-migration.")
            })?),
            None => None,
        };
        let account = normalize_account(account_raw)
            .map_err(|_| invalid("Conta inválida na entrada de migração otpauth-migration."))?;
        if issuer.is_none() && account.contains(':') {
            return Err(invalid(
                "Conta inválida na entrada de migração otpauth-migration.",
            ));
        }
        let label_chars = match &issuer {
            Some(value) => value
                .chars()
                .count()
                .saturating_add(1)
                .saturating_add(account.chars().count()),
            None => account.chars().count(),
        };
        if label_chars > MAX_LABEL_CHARS * 2 {
            return Err(invalid(
                "Rótulo excede o limite na entrada de migração otpauth-migration.",
            ));
        }
        let normalized_secret = Zeroizing::new(
            normalize_totp_secret(self.secret.expose_secret())
                .map_err(|_| invalid("Segredo TOTP inválido na migração otpauth-migration."))?,
        );
        let normalized_uri = Zeroizing::new(
            build_otpauth_uri_parts(issuer.as_deref(), &account, normalized_secret.as_str())
                .map_err(|_| {
                    invalid("Não foi possível normalizar a entrada de migração otpauth-migration.")
                })?,
        );
        if normalized_uri.len() > MAX_OTPAUTH_URI_BYTES {
            return Err(invalid(
                "URI otpauth gerada pela migração otpauth-migration excede o limite de tamanho.",
            ));
        }
        parse_otpauth_uri(&normalized_uri).map_err(|_| {
            invalid("URI otpauth gerada pela migração otpauth-migration é inválida.")
        })?;
        Ok(TotpUri::from_parts(
            issuer,
            account,
            SecretString::from_zeroizing(normalized_secret),
        ))
    }

    /// Converte para [`TotpCredential`] com URI `otpauth://totp/...`
    /// normalizada e revalidada contra [`parse_otpauth_uri`] (somente para
    /// entradas `SHA1` e 6 dígitos).
    pub fn to_totp_credential(&self) -> Result<TotpCredential> {
        let uri = self.to_totp_uri()?;
        let normalized_uri = Zeroizing::new(
            build_otpauth_uri_parts(uri.issuer(), uri.account(), uri.secret_base32()).map_err(
                |_| invalid("Não foi possível normalizar a entrada de migração otpauth-migration."),
            )?,
        );
        if normalized_uri.len() > MAX_OTPAUTH_URI_BYTES {
            return Err(invalid(
                "URI otpauth gerada pela migração otpauth-migration excede o limite de tamanho.",
            ));
        }
        let reparsed = parse_otpauth_uri(&normalized_uri).map_err(|_| {
            invalid("URI otpauth gerada pela migração otpauth-migration é inválida.")
        })?;
        if !constant_time_eq_str(reparsed.secret_base32(), uri.secret_base32()) {
            return Err(invalid(
                "Segredo TOTP diverge da URI gerada na migração otpauth-migration.",
            ));
        }
        Ok(TotpCredential::from_parts(
            uri.secret().clone(),
            Some(SecretString::from_zeroizing(normalized_uri)),
        ))
    }

    fn ensure_totp_compatible(&self) -> Result<()> {
        if self.algorithm != MigrationAlgorithm::Sha1 {
            return Err(invalid(
                "Algoritmo da entrada de migração otpauth-migration não é suportado; apenas SHA1 é aceito.",
            ));
        }
        if self.digits != MigrationDigitCount::Six {
            return Err(invalid(
                "Quantidade de dígitos da entrada de migração otpauth-migration não é suportada; apenas 6 dígitos são aceitos.",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for MigrationOtpEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MigrationOtpEntry")
            .field("index", &self.index)
            .field("issuer", &self.issuer)
            .field("name_masked", &self.masked_name())
            .field("secret", &REDACTED)
            .field("algorithm", &self.algorithm.as_str())
            .field("digits", &self.digits.as_u32())
            .field("otp_type", &self.otp_type.as_str())
            .field("totp_compatible", &self.is_totp_compatible())
            .finish()
    }
}

impl fmt::Display for MigrationOtpEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "#{} {} ({}, {} dígitos)",
            self.index,
            self.masked_label(),
            self.algorithm.as_str(),
            self.digits.as_u32()
        )
    }
}

impl Serialize for MigrationOtpEntry {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("MigrationOtpEntry", 10)?;
        state.serialize_field("index", &self.index)?;
        state.serialize_field("issuer", &self.issuer)?;
        state.serialize_field("nameMasked", &self.masked_name())?;
        state.serialize_field("labelMasked", &self.masked_label())?;
        state.serialize_field("secret", REDACTED)?;
        state.serialize_field("algorithm", self.algorithm.as_str())?;
        state.serialize_field("digits", &self.digits.as_u32())?;
        state.serialize_field("period", &TOTP_STEP_SECS)?;
        state.serialize_field("otpType", self.otp_type.as_str())?;
        state.serialize_field("totpCompatible", &self.is_totp_compatible())?;
        state.end()
    }
}

/// Payload `MigrationPayload` decodificado (metadados do lote + entradas).
#[derive(Clone, PartialEq, Eq)]
pub struct MigrationPayload {
    version: i32,
    batch_size: i32,
    batch_index: i32,
    batch_id: i64,
    entries: Vec<MigrationOtpEntry>,
}

impl MigrationPayload {
    /// Versão informada no payload (0 quando omitida).
    pub fn version(&self) -> i32 {
        self.version
    }

    /// Tamanho do lote informado no payload (0 quando omitido).
    pub fn batch_size(&self) -> i32 {
        self.batch_size
    }

    /// Índice do lote informado no payload (0 quando omitido).
    pub fn batch_index(&self) -> i32 {
        self.batch_index
    }

    /// Identificador do lote informado no payload (0 quando omitido).
    pub fn batch_id(&self) -> i64 {
        self.batch_id
    }

    /// Entradas decodificadas.
    pub fn entries(&self) -> &[MigrationOtpEntry] {
        &self.entries
    }

    /// Consome o payload e devolve as entradas decodificadas.
    pub fn into_entries(self) -> Vec<MigrationOtpEntry> {
        self.entries
    }

    /// Seleciona uma entrada pelo índice baseado em zero.
    pub fn select_by_index(&self, index: usize) -> Result<&MigrationOtpEntry> {
        select_migration_entry_by_index(&self.entries, index)
    }

    /// Seleciona uma única entrada pelo emissor (sem diferenciar maiúsculas).
    pub fn select_by_issuer(&self, issuer: &str) -> Result<&MigrationOtpEntry> {
        select_migration_entry_by_issuer(&self.entries, issuer)
    }
}

impl fmt::Debug for MigrationPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MigrationPayload")
            .field("version", &self.version)
            .field("batch_size", &self.batch_size)
            .field("batch_index", &self.batch_index)
            .field("batch_id", &self.batch_id)
            .field("entries", &self.entries)
            .finish()
    }
}

impl Serialize for MigrationPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("MigrationPayload", 5)?;
        state.serialize_field("version", &self.version)?;
        state.serialize_field("batchSize", &self.batch_size)?;
        state.serialize_field("batchIndex", &self.batch_index)?;
        state.serialize_field("batchId", &self.batch_id)?;
        state.serialize_field("entries", &self.entries)?;
        state.end()
    }
}

/// Faz o parse estrito de uma URI `otpauth-migration://offline?data=...` e
/// devolve o payload completo (metadados do lote e entradas).
pub fn parse_otpauth_migration_payload(raw: &str) -> Result<MigrationPayload> {
    let encoded_data = extract_migration_data_param(raw)?;
    let decoded_bytes = decode_migration_base64(&encoded_data)?;
    decode_migration_protobuf(&decoded_bytes)
}

/// Faz o parse estrito de uma URI `otpauth-migration://offline?data=...` e
/// devolve todas as entradas `OtpParameters` decodificadas.
pub fn parse_otpauth_migration_uri(raw: &str) -> Result<Vec<MigrationOtpEntry>> {
    Ok(parse_otpauth_migration_payload(raw)?.into_entries())
}

/// Seleciona uma entrada de migração pelo índice baseado em zero.
pub fn select_migration_entry_by_index(
    entries: &[MigrationOtpEntry],
    index: usize,
) -> Result<&MigrationOtpEntry> {
    entries.get(index).ok_or_else(|| {
        invalid("Índice de conta inválido para o payload de migração otpauth-migration.")
    })
}

/// Seleciona uma única entrada de migração pelo emissor (ASCII
/// case-insensitive, conferindo o campo `issuer` e o prefixo `emissor:` de
/// `name`). Falha se não houver correspondência ou houver ambiguidade.
pub fn select_migration_entry_by_issuer<'a>(
    entries: &'a [MigrationOtpEntry],
    issuer: &str,
) -> Result<&'a MigrationOtpEntry> {
    let target = issuer.trim();
    if target.is_empty() {
        return Err(invalid(
            "Informe o emissor para selecionar a conta no payload de migração.",
        ));
    }
    let mut matched: Option<&'a MigrationOtpEntry> = None;
    for entry in entries {
        let Some(entry_issuer) = entry.resolved_issuer() else {
            continue;
        };
        if entry_issuer.eq_ignore_ascii_case(target) {
            if matched.is_some() {
                return Err(invalid(
                    "Mais de uma conta corresponde ao emissor no payload de migração; selecione pelo índice.",
                ));
            }
            matched = Some(entry);
        }
    }
    matched.ok_or_else(|| {
        invalid("Nenhuma conta encontrada para o emissor informado no payload de migração.")
    })
}

/// Caminho interno usado por [`TotpCredential::from_qr_payload`].
pub(crate) fn parse_single_migration_totp_credential(raw: &str) -> Result<TotpCredential> {
    let entries = parse_otpauth_migration_uri(raw)?;
    match entries.as_slice() {
        [single] => single.to_totp_credential(),
        [] => Err(invalid(
            "Payload de migração otpauth-migration não contém contas.",
        )),
        many => Err(invalid(&format!(
            "Payload de migração otpauth-migration contém {} contas; selecione explicitamente qual conta importar.",
            many.len()
        ))),
    }
}

fn extract_migration_data_param(raw: &str) -> Result<Zeroizing<String>> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(invalid("URI de migração otpauth-migration vazia."));
    }
    if text.len() > MAX_MIGRATION_URI_BYTES {
        return Err(invalid(
            "URI de migração otpauth-migration excede o limite de tamanho.",
        ));
    }
    if text.chars().any(char::is_control) || text.contains('#') {
        return Err(invalid("URI de migração otpauth-migration inválida."));
    }
    if !starts_with_ignore_ascii_case(text, "otpauth-migration://") {
        return Err(invalid("URI de migração otpauth-migration inválida."));
    }
    let rest = &text["otpauth-migration://".len()..];
    let Some((host_and_path, query)) = rest.split_once('?') else {
        return Err(invalid(
            "URI de migração otpauth-migration sem parâmetro data.",
        ));
    };
    let host = host_and_path.strip_suffix('/').unwrap_or(host_and_path);
    if !host.eq_ignore_ascii_case("offline") {
        return Err(invalid(
            "Host inválido na URI de migração otpauth-migration; esperado offline.",
        ));
    }
    if query.is_empty() {
        return Err(invalid(
            "URI de migração otpauth-migration sem parâmetro data.",
        ));
    }

    let mut data: Option<Zeroizing<String>> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(invalid(
                "URI de migração otpauth-migration com parâmetro vazio.",
            ));
        }
        let Some((raw_key, raw_value)) = pair.split_once('=') else {
            return Err(invalid(
                "URI de migração otpauth-migration com parâmetro malformado.",
            ));
        };
        let key_bytes = percent_decode_bytes(raw_key).map_err(|_| {
            invalid("URI de migração otpauth-migration com codificação percentual inválida.")
        })?;
        let key = std::str::from_utf8(&key_bytes)
            .map_err(|_| invalid("URI de migração otpauth-migration com UTF-8 inválido."))?;
        if key != "data" {
            return Err(invalid(
                "Parâmetro não suportado na URI de migração otpauth-migration.",
            ));
        }
        if data.is_some() {
            return Err(invalid(
                "URI de migração otpauth-migration com parâmetro duplicado.",
            ));
        }
        // Não converte `+` em espaço para preservar base64 padrão sem encoding.
        let mut value_bytes = percent_decode_bytes(raw_value).map_err(|_| {
            invalid("URI de migração otpauth-migration com codificação percentual inválida.")
        })?;
        if value_bytes.is_empty() {
            return Err(invalid(
                "Parâmetro data vazio na URI de migração otpauth-migration.",
            ));
        }
        if !value_bytes.is_ascii()
            || value_bytes
                .iter()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(invalid(
                "Parâmetro data inválido na URI de migração otpauth-migration.",
            ));
        }
        let text = String::from_utf8(std::mem::take(&mut *value_bytes)).map_err(|err| {
            use zeroize::Zeroize as _;
            let mut raw = err.into_bytes();
            raw.zeroize();
            invalid("Parâmetro data inválido na URI de migração otpauth-migration.")
        })?;
        data = Some(Zeroizing::new(text));
    }

    data.ok_or_else(|| invalid("URI de migração otpauth-migration sem parâmetro data."))
}

fn decode_migration_base64(input: &str) -> Result<Zeroizing<Vec<u8>>> {
    if input.is_empty() {
        return Err(invalid(
            "Payload base64 vazio na migração otpauth-migration.",
        ));
    }
    if input
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err(invalid(
            "Payload base64 inválido na migração otpauth-migration.",
        ));
    }

    let unpadded = input.trim_end_matches('=');
    let pad_count = input.len().saturating_sub(unpadded.len());
    if pad_count > 2 || (pad_count > 0 && !input.len().is_multiple_of(4)) {
        return Err(invalid(
            "Padding base64 inválido na migração otpauth-migration.",
        ));
    }
    if unpadded.is_empty() || unpadded.contains('=') {
        return Err(invalid(
            "Payload base64 inválido na migração otpauth-migration.",
        ));
    }

    let remainder = unpadded.len() % 4;
    let decoded_len = (unpadded.len() / 4)
        .checked_mul(3)
        .and_then(|base| match remainder {
            0 => Some(base),
            2 => base.checked_add(1),
            3 => base.checked_add(2),
            _ => None,
        })
        .ok_or_else(|| invalid("Payload base64 inválido na migração otpauth-migration."))?;
    if decoded_len == 0 {
        return Err(invalid("Payload de migração otpauth-migration está vazio."));
    }
    if decoded_len > MAX_MIGRATION_PAYLOAD_BYTES {
        return Err(invalid(
            "Payload decodificado da migração otpauth-migration excede o limite de tamanho.",
        ));
    }

    let has_standard = unpadded.bytes().any(|byte| matches!(byte, b'+' | b'/'));
    let has_url_safe = unpadded.bytes().any(|byte| matches!(byte, b'-' | b'_'));
    if has_standard && has_url_safe {
        return Err(invalid(
            "Alfabeto base64 misto não é aceito na migração otpauth-migration.",
        ));
    }

    let engine = if has_url_safe {
        &general_purpose::URL_SAFE_NO_PAD
    } else {
        &general_purpose::STANDARD_NO_PAD
    };
    let mut output = Zeroizing::new(vec![0u8; decoded_len]);
    let written = engine
        .decode_slice(unpadded.as_bytes(), &mut output)
        .map_err(|_| invalid("Codificação base64 inválida na migração otpauth-migration."))?;
    if written != decoded_len {
        return Err(invalid(
            "Codificação base64 inválida na migração otpauth-migration.",
        ));
    }
    Ok(output)
}

struct WireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    unknown_fields: &'a mut usize,
}

impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8], unknown_fields: &'a mut usize) -> Self {
        Self {
            bytes,
            pos: 0,
            unknown_fields,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        let mut index = 0usize;
        loop {
            let &byte = self
                .bytes
                .get(self.pos)
                .ok_or_else(|| invalid("Varint truncado no payload de migração."))?;
            self.pos += 1;
            if index == 9 {
                if (byte & 0x80) != 0 {
                    return Err(invalid(
                        "Varint excede o limite de 10 bytes no payload de migração.",
                    ));
                }
                if byte != 0x01 {
                    return Err(invalid("Varint inválido no payload de migração."));
                }
            }
            value |= u64::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                return Ok(value);
            }
            shift += 7;
            index += 1;
        }
    }

    fn read_tag(&mut self) -> Result<(u32, u8)> {
        let tag = self.read_varint()?;
        let wire_type = (tag & 0x07) as u8;
        let field_number = tag >> 3;
        if field_number == 0 || field_number > MAX_PROTOBUF_FIELD_NUMBER {
            return Err(invalid("Número de campo inválido no payload de migração."));
        }
        if !matches!(
            wire_type,
            WIRE_VARINT | WIRE_FIXED64 | WIRE_LEN_DELIM | WIRE_FIXED32
        ) {
            return Err(invalid("Wire type inválido no payload de migração."));
        }
        Ok((field_number as u32, wire_type))
    }

    fn read_length_delimited(&mut self) -> Result<&'a [u8]> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64)
            .map_err(|_| invalid("Comprimento inválido no payload de migração."))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| invalid("Overflow de comprimento no payload de migração."))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| invalid("Campo length-delimited truncado no payload de migração."))?;
        self.pos = end;
        Ok(slice)
    }

    fn expect_wire_type(actual: u8, expected: u8) -> Result<()> {
        if actual != expected {
            return Err(invalid(
                "Wire type incompatível para campo do payload de migração.",
            ));
        }
        Ok(())
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<()> {
        *self.unknown_fields = self
            .unknown_fields
            .checked_add(1)
            .ok_or_else(|| invalid("Excesso de campos desconhecidos no payload de migração."))?;
        if *self.unknown_fields > MAX_MIGRATION_UNKNOWN_FIELDS {
            return Err(invalid(
                "Payload de migração excede o limite de campos desconhecidos.",
            ));
        }
        match wire_type {
            WIRE_VARINT => {
                let _ = self.read_varint()?;
                Ok(())
            }
            WIRE_FIXED64 => {
                let end = self.pos.checked_add(8).ok_or_else(|| {
                    invalid("Overflow ao pular campo de 64 bits no payload de migração.")
                })?;
                if end > self.bytes.len() {
                    return Err(invalid("Campo de 64 bits truncado no payload de migração."));
                }
                self.pos = end;
                Ok(())
            }
            WIRE_LEN_DELIM => {
                let _ = self.read_length_delimited()?;
                Ok(())
            }
            WIRE_FIXED32 => {
                let end = self.pos.checked_add(4).ok_or_else(|| {
                    invalid("Overflow ao pular campo de 32 bits no payload de migração.")
                })?;
                if end > self.bytes.len() {
                    return Err(invalid("Campo de 32 bits truncado no payload de migração."));
                }
                self.pos = end;
                Ok(())
            }
            _ => Err(invalid("Wire type inválido no payload de migração.")),
        }
    }
}

fn decode_non_negative_i32(raw: u64, message: &str) -> Result<i32> {
    let signed = raw as i64;
    if signed < 0 {
        return Err(invalid(message));
    }
    i32::try_from(signed).map_err(|_| invalid(message))
}

fn decode_migration_protobuf(bytes: &[u8]) -> Result<MigrationPayload> {
    if bytes.is_empty() {
        return Err(invalid("Payload de migração otpauth-migration está vazio."));
    }
    if bytes.len() > MAX_MIGRATION_PAYLOAD_BYTES {
        return Err(invalid(
            "Payload decodificado da migração otpauth-migration excede o limite de tamanho.",
        ));
    }

    let mut unknown_fields = 0usize;
    let mut reader = WireReader::new(bytes, &mut unknown_fields);
    let mut entries = Vec::new();
    let mut version = 0i32;
    let mut batch_size = 0i32;
    let mut batch_index = 0i32;
    let mut batch_id = 0i64;

    while !reader.is_eof() {
        let (field_number, wire_type) = reader.read_tag()?;
        match field_number {
            1 => {
                WireReader::expect_wire_type(wire_type, WIRE_LEN_DELIM)?;
                if entries.len() >= MAX_MIGRATION_ENTRIES {
                    return Err(invalid(
                        "Payload de migração otpauth-migration excede o limite de contas.",
                    ));
                }
                let sub_bytes = reader.read_length_delimited()?;
                let index = entries.len();
                let entry = decode_otp_parameters(sub_bytes, index, reader.unknown_fields)?;
                entries.push(entry);
            }
            2 => {
                WireReader::expect_wire_type(wire_type, WIRE_VARINT)?;
                version = decode_non_negative_i32(
                    reader.read_varint()?,
                    "Versão inválida no payload de migração.",
                )?;
            }
            3 => {
                WireReader::expect_wire_type(wire_type, WIRE_VARINT)?;
                batch_size = decode_non_negative_i32(
                    reader.read_varint()?,
                    "Tamanho de lote inválido no payload de migração.",
                )?;
            }
            4 => {
                WireReader::expect_wire_type(wire_type, WIRE_VARINT)?;
                batch_index = decode_non_negative_i32(
                    reader.read_varint()?,
                    "Índice de lote inválido no payload de migração.",
                )?;
            }
            5 => {
                WireReader::expect_wire_type(wire_type, WIRE_VARINT)?;
                batch_id = reader.read_varint()? as i64;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    if (batch_size == 0 && batch_index > 0) || (batch_size > 0 && batch_index >= batch_size) {
        return Err(invalid(
            "Metadados de lote inconsistentes no payload de migração.",
        ));
    }
    if entries.is_empty() {
        return Err(invalid(
            "Payload de migração otpauth-migration não contém contas.",
        ));
    }

    Ok(MigrationPayload {
        version,
        batch_size,
        batch_index,
        batch_id,
        entries,
    })
}

fn decode_utf8_field(slice: &[u8], max_chars: usize, message: &str) -> Result<String> {
    let text = std::str::from_utf8(slice).map_err(|_| invalid(message))?;
    if text.chars().any(char::is_control) {
        return Err(invalid(message));
    }
    let trimmed = text.trim();
    if trimmed.chars().count() > max_chars {
        return Err(invalid(message));
    }
    Ok(trimmed.to_owned())
}

fn decode_algorithm(value: u64) -> Result<MigrationAlgorithm> {
    match value {
        0 | 1 => Ok(MigrationAlgorithm::Sha1),
        2 => Ok(MigrationAlgorithm::Sha256),
        3 => Ok(MigrationAlgorithm::Sha512),
        4 => Err(invalid(
            "Algoritmo MD5 no payload de migração otpauth-migration não é aceito.",
        )),
        _ => Err(invalid(
            "Algoritmo desconhecido no payload de migração otpauth-migration.",
        )),
    }
}

fn decode_digit_count(value: u64) -> Result<MigrationDigitCount> {
    match value {
        0 | 1 => Ok(MigrationDigitCount::Six),
        2 => Ok(MigrationDigitCount::Eight),
        _ => Err(invalid(
            "Quantidade de dígitos inválida no payload de migração otpauth-migration.",
        )),
    }
}

fn decode_otp_type(value: u64) -> Result<MigrationOtpType> {
    match value {
        0 => Err(invalid(
            "Tipo de OTP não especificado no payload de migração otpauth-migration; apenas TOTP é aceito.",
        )),
        1 => Err(invalid(
            "Tipo de OTP HOTP no payload de migração otpauth-migration não é suportado; apenas TOTP é aceito.",
        )),
        2 => Ok(MigrationOtpType::Totp),
        _ => Err(invalid(
            "Tipo de OTP desconhecido no payload de migração otpauth-migration.",
        )),
    }
}

fn decode_otp_parameters(
    bytes: &[u8],
    index: usize,
    unknown_fields: &mut usize,
) -> Result<MigrationOtpEntry> {
    if bytes.is_empty() {
        return Err(invalid(
            "Entrada vazia no payload de migração otpauth-migration.",
        ));
    }

    let mut reader = WireReader::new(bytes, unknown_fields);
    let mut secret: Option<SecretString> = None;
    let mut name: Option<String> = None;
    let mut issuer: Option<Option<String>> = None;
    let mut algorithm: Option<MigrationAlgorithm> = None;
    let mut digits: Option<MigrationDigitCount> = None;
    let mut otp_type: Option<MigrationOtpType> = None;

    while !reader.is_eof() {
        let (field_number, wire_type) = reader.read_tag()?;
        match field_number {
            1 => {
                WireReader::expect_wire_type(wire_type, WIRE_LEN_DELIM)?;
                if secret.is_some() {
                    return Err(invalid(
                        "Campo secret duplicado no payload de migração otpauth-migration.",
                    ));
                }
                let raw_secret = reader.read_length_delimited()?;
                if raw_secret.len() < MIN_MIGRATION_SECRET_BYTES
                    || raw_secret.len() > MAX_MIGRATION_SECRET_BYTES
                {
                    return Err(invalid(
                        "Segredo fora dos limites permitidos no payload de migração otpauth-migration.",
                    ));
                }
                let encoded = Zeroizing::new(base32_encode(raw_secret));
                let normalized = Zeroizing::new(normalize_totp_secret(&encoded).map_err(|_| {
                    invalid("Segredo TOTP inválido no payload de migração otpauth-migration.")
                })?);
                secret = Some(SecretString::from_zeroizing(normalized));
            }
            2 => {
                WireReader::expect_wire_type(wire_type, WIRE_LEN_DELIM)?;
                if name.is_some() {
                    return Err(invalid(
                        "Campo name duplicado no payload de migração otpauth-migration.",
                    ));
                }
                let decoded = decode_utf8_field(
                    reader.read_length_delimited()?,
                    MAX_LABEL_CHARS * 2,
                    "Nome da conta inválido no payload de migração otpauth-migration.",
                )?;
                name = Some(decoded);
            }
            3 => {
                WireReader::expect_wire_type(wire_type, WIRE_LEN_DELIM)?;
                if issuer.is_some() {
                    return Err(invalid(
                        "Campo issuer duplicado no payload de migração otpauth-migration.",
                    ));
                }
                let decoded = decode_utf8_field(
                    reader.read_length_delimited()?,
                    MAX_LABEL_CHARS,
                    "Emissor inválido no payload de migração otpauth-migration.",
                )?;
                issuer = Some(if decoded.is_empty() {
                    None
                } else {
                    Some(decoded)
                });
            }
            4 => {
                WireReader::expect_wire_type(wire_type, WIRE_VARINT)?;
                if algorithm.is_some() {
                    return Err(invalid(
                        "Campo algorithm duplicado no payload de migração otpauth-migration.",
                    ));
                }
                algorithm = Some(decode_algorithm(reader.read_varint()?)?);
            }
            5 => {
                WireReader::expect_wire_type(wire_type, WIRE_VARINT)?;
                if digits.is_some() {
                    return Err(invalid(
                        "Campo digits duplicado no payload de migração otpauth-migration.",
                    ));
                }
                digits = Some(decode_digit_count(reader.read_varint()?)?);
            }
            6 => {
                WireReader::expect_wire_type(wire_type, WIRE_VARINT)?;
                if otp_type.is_some() {
                    return Err(invalid(
                        "Campo type duplicado no payload de migração otpauth-migration.",
                    ));
                }
                otp_type = Some(decode_otp_type(reader.read_varint()?)?);
            }
            7 => {
                // counter: usado somente por HOTP; valida wire type e varint e ignora.
                WireReader::expect_wire_type(wire_type, WIRE_VARINT)?;
                let _ = reader.read_varint()?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    let secret = secret
        .ok_or_else(|| invalid("Entrada sem segredo no payload de migração otpauth-migration."))?;
    let otp_type = otp_type.ok_or_else(|| {
        invalid("Tipo de OTP não especificado no payload de migração otpauth-migration; apenas TOTP é aceito.")
    })?;
    let algorithm = algorithm.unwrap_or(MigrationAlgorithm::Sha1);
    let digits = digits.unwrap_or(MigrationDigitCount::Six);
    debug_assert_eq!(TOTP_DIGITS, 6);

    Ok(MigrationOtpEntry {
        index,
        issuer: issuer.flatten(),
        name: name.unwrap_or_default(),
        secret,
        algorithm,
        digits,
        otp_type,
    })
}

fn resolve_issuer_and_account<'a>(
    issuer: Option<&'a str>,
    name: &'a str,
) -> (Option<&'a str>, &'a str) {
    let trimmed_name = name.trim();
    let trimmed_issuer = issuer.map(str::trim).filter(|value| !value.is_empty());
    if let Some(iss) = trimmed_issuer {
        if let Some((prefix, suffix)) = trimmed_name.split_once(':') {
            let suffix = suffix.trim();
            if prefix.trim().eq_ignore_ascii_case(iss) && !suffix.is_empty() {
                return (Some(iss), suffix);
            }
        }
        return (Some(iss), trimmed_name);
    }
    if let Some((prefix, suffix)) = trimmed_name.split_once(':') {
        let prefix = prefix.trim();
        let suffix = suffix.trim();
        if !prefix.is_empty() && !suffix.is_empty() && !prefix.contains(':') {
            return (Some(prefix), suffix);
        }
    }
    (None, trimmed_name)
}

fn mask_account(account: &str) -> String {
    let trimmed = account.trim();
    if trimmed.is_empty() {
        return "***".to_owned();
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        if !domain.is_empty() && !domain.contains('@') {
            let local_chars: Vec<char> = local.chars().collect();
            return match local_chars.len() {
                0..=2 => format!("***@{domain}"),
                3..=5 => format!("{}***@{domain}", local_chars[0]),
                _ => format!("{}{}***@{domain}", local_chars[0], local_chars[1]),
            };
        }
    }
    let chars: Vec<char> = trimmed.chars().collect();
    match chars.len() {
        0..=4 => "***".to_owned(),
        5..=8 => format!("{}***", chars[0]),
        _ => format!("{}{}***", chars[0], chars[1]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recusa_payload_acima_do_limite_em_base64_e_protobuf() {
        let oversized_b64 = "A".repeat((MAX_MIGRATION_PAYLOAD_BYTES + 1).div_ceil(3) * 4);
        assert!(matches!(
            decode_migration_base64(&oversized_b64),
            Err(SecurityError::InvalidCredential(_))
        ));
        let oversized_bytes = vec![0x10u8; MAX_MIGRATION_PAYLOAD_BYTES + 1];
        assert!(matches!(
            decode_migration_protobuf(&oversized_bytes),
            Err(SecurityError::InvalidCredential(_))
        ));
    }

    #[test]
    fn mascara_unicode_curto_e_email_sem_panico() {
        assert_eq!(mask_account(""), "***");
        assert_eq!(mask_account("joão"), "***");
        assert_eq!(mask_account("joão.silva"), "jo***");
        assert_eq!(mask_account("ab@exemplo.br"), "***@exemplo.br");
        assert_eq!(mask_account("abcde@exemplo.br"), "a***@exemplo.br");
        assert_eq!(mask_account("abcdef@exemplo.br"), "ab***@exemplo.br");
    }

    #[test]
    fn decode_base64_rejeita_whitespace_e_controle_nas_bordas() {
        for bad in [" AAAA", "AAAA ", "\nAAAA", "AAAA\r\n", "\tAAAA", "AA\x00AA"] {
            assert!(
                matches!(
                    decode_migration_base64(bad),
                    Err(SecurityError::InvalidCredential(_))
                ),
                "deveria recusar {bad:?}"
            );
        }
    }
}
