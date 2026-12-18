//! Tokens aleatórios, revisão opaca, ETag e hashes auxiliares.
//!
//! Tamanhos em bytes usados pelo Senda (`lib/security.mjs`/`server.mjs`):
//! salt e nonce de setup 16/18, CSRF e convites 24, sessão/coletor/reset 32,
//! dispositivo confiável 48 e id de dispositivo 12. A revisão do estado é
//! `randomBytes(18)` em base64url (24 caracteres), distinta a cada gravação.

use crate::encoding::{base64url_decode, base64url_encode, hex_lower};
use crate::error::{Result, SecurityError};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;

/// Salt de senha e de códigos de recuperação: 16 bytes.
pub const SALT_BYTES: usize = 16;
/// Nonce de setup (token de verificação de cadastro): 18 bytes.
pub const SETUP_NONCE_BYTES: usize = 18;
/// Revisão do estado: 18 bytes em base64url.
pub const REVISION_BYTES: usize = 18;
/// Token CSRF da sessão e nonce de convite: 24 bytes.
pub const CSRF_TOKEN_BYTES: usize = 24;
/// Token de sessão, token do coletor e token de redefinição: 32 bytes.
pub const SESSION_TOKEN_BYTES: usize = 32;
/// Token de dispositivo confiável: 48 bytes.
pub const TRUSTED_DEVICE_TOKEN_BYTES: usize = 48;
/// ID aleatório do dispositivo confiável: 12 bytes (16 caracteres base64url).
pub const TRUSTED_DEVICE_ID_BYTES: usize = 12;

/// Bytes aleatórios de `OsRng`.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Token aleatório em base64url sem padding, como
/// `randomBytes(n).toString('base64url')`.
pub fn random_token_base64url(len_bytes: usize) -> Result<String> {
    if len_bytes == 0 {
        return Err(SecurityError::InvalidInput(
            "O tamanho do token deve ser positivo.".into(),
        ));
    }
    Ok(base64url_encode(&random_bytes(len_bytes)))
}

/// `sha256` de `data` em base64url — chave de sessão e hash de dispositivo
/// confiável no Senda (`sha256(token)`).
pub fn sha256_base64url(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    base64url_encode(&hasher.finalize())
}

/// `sha256` de `data` em hex minúsculo.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

/// Comparação em tempo constante (equivale a `constantEqual` com
/// `timingSafeEqual`; comprimentos diferentes são desiguais).
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

/// Comparação em tempo constante entre dois textos UTF-8.
pub fn constant_time_eq_str(left: &str, right: &str) -> bool {
    constant_time_eq(left.as_bytes(), right.as_bytes())
}

/// Revisão opaca do estado: base64url exato de 18 bytes aleatórios.
///
/// O Senda gera uma nova a cada salvamento bem-sucedido
/// (`revision: randomBytes(18).toString('base64url')`) e recusa escrita cuja
/// revisão esperada difere da atual (409), inclusive quando nenhuma revisão
/// é apresentada e já existe uma gravada.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Revision {
    text: String,
    bytes: [u8; REVISION_BYTES],
}

impl Revision {
    /// Gera uma revisão nova e imprevisível.
    pub fn generate() -> Self {
        let mut bytes = [0u8; REVISION_BYTES];
        OsRng.fill_bytes(&mut bytes);
        let text = base64url_encode(&bytes);
        Self { text, bytes }
    }

    /// Valida o formato: base64url sem padding de exatamente 18 bytes.
    ///
    /// Recusa padding, caracteres fora do alfabeto url-safe e qualquer
    /// comprimento que não decodifique para exatamente 18 bytes, além de
    /// formas alternativas que re-codificariam diferente do texto original.
    pub fn parse(text: &str) -> Result<Self> {
        let decoded = base64url_decode(text).map_err(|_| SecurityError::InvalidRevision)?;
        if decoded.len() != REVISION_BYTES || base64url_encode(&decoded) != text {
            return Err(SecurityError::InvalidRevision);
        }
        let mut bytes = [0u8; REVISION_BYTES];
        bytes.copy_from_slice(&decoded);
        Ok(Self {
            text: text.to_owned(),
            bytes,
        })
    }

    /// Texto base64url da revisão (24 caracteres).
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Bytes crus (18) da revisão.
    pub fn as_bytes(&self) -> &[u8; REVISION_BYTES] {
        &self.bytes
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::str::FromStr for Revision {
    type Err = SecurityError;

    fn from_str(text: &str) -> Result<Self> {
        Self::parse(text)
    }
}

impl Serialize for Revision {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for Revision {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Confere a revisão esperada contra a atual, com a semântica do Senda:
/// sem revisão atual gravada, qualquer (inclusive nenhuma) é aceita; havendo
/// revisão atual, a esperada precisa ser exatamente ela, senão 409.
pub fn check_expected_revision(
    current: Option<&Revision>,
    expected: Option<&Revision>,
) -> Result<()> {
    match (current, expected) {
        (Some(current), Some(expected)) if current == expected => Ok(()),
        (Some(_), _) => Err(SecurityError::RevisionConflict),
        (None, _) => Ok(()),
    }
}

/// Variante para a fronteira HTTP: aceita o texto cru de `revision`/`expectedRevision`.
///
/// Com revisão atual gravada, ausência (`None`), texto vazio ou qualquer
/// divergência resultam em [`SecurityError::RevisionConflict`] (409), como no
/// Senda; sem revisão atual, qualquer valor é aceito.
pub fn check_expected_revision_str(
    current: Option<&Revision>,
    expected: Option<&str>,
) -> Result<()> {
    match (current, expected) {
        (None, _) => Ok(()),
        (Some(current), Some(expected)) if expected == current.as_str() => Ok(()),
        (Some(_), _) => Err(SecurityError::RevisionConflict),
    }
}

/// `ETag` de `GET /api/state`: `"sha256(revisão:tag-do-principal)[..32]"`
/// entre aspas, como em `lib/http/state-routes.mjs`. Incluir o principal na
/// tag impede que um 304 reutilize o corpo filtrado de outro membro.
pub fn state_etag(revision: &str, principal_tag: &str) -> String {
    let digest = sha256_hex(format!("{revision}:{principal_tag}").as_bytes());
    format!("\"{}\"", &digest[..32])
}

/// Confere o cabeçalho `If-None-Match` contra o ETag atual, aceitando a forma
/// forte (igual) e a fraca (`W/` + ETag), como em `state-routes.mjs`.
pub fn etag_matches(if_none_match: Option<&str>, etag: &str) -> bool {
    let Some(value) = if_none_match else {
        return false;
    };
    let value = value.trim();
    value == etag || value == format!("W/{etag}")
}

/// Monta a tag do principal exatamente como o Senda:
/// `workspace:username:accessMode:officeRoleId:principal(1|0):equipes:permissões`
/// com equipes na ordem dada e permissões ordenadas.
pub fn principal_tag(
    workspace_id: &str,
    username: &str,
    access_mode: &str,
    office_role_id: &str,
    is_principal: bool,
    team_ids: &[String],
    permissions: &[String],
) -> String {
    let mut sorted = permissions.to_vec();
    sorted.sort();
    format!(
        "{workspace_id}:{username}:{access_mode}:{office_role_id}:{}:{}:{}",
        if is_principal { "1" } else { "0" },
        team_ids.join(","),
        sorted.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_tamanhos_do_senda() {
        // 12→16, 16→22, 18→24, 24→32, 32→43, 48→64 caracteres sem padding.
        for (bytes, chars) in [(12, 16), (16, 22), (18, 24), (24, 32), (32, 43), (48, 64)] {
            let token = random_token_base64url(bytes).unwrap();
            assert_eq!(token.len(), chars, "bytes={bytes}");
            assert!(!token.contains('='));
            assert_eq!(base64url_decode(&token).unwrap().len(), bytes);
        }
        assert!(random_token_base64url(0).is_err());
    }

    #[test]
    fn sha256_vetor_node() {
        // createHash('sha256').update('token-sintetico').digest('base64url')
        assert_eq!(
            sha256_base64url(b"token-sintetico"),
            "BracN03UxmraY7IfIfFlTx9mhV053oWOjQszVvQvsEY"
        );
        assert_eq!(
            sha256_hex(b"token-sintetico"),
            "06b69c374dd4c66ada63b21f21f1654f1f66855d39de858e8d0b3356f42fb046"
        );
    }

    #[test]
    fn revisao_formato_e_conflito() {
        let revision = Revision::generate();
        assert_eq!(revision.as_str().len(), 24);
        assert_eq!(Revision::parse(revision.as_str()).unwrap(), revision);
        assert_eq!(revision.as_bytes().len(), 18);

        // Padding, curto demais e lixo são recusados.
        assert!(Revision::parse(&format!("{}==", revision.as_str())).is_err());
        assert!(Revision::parse("YQ").is_err());
        assert!(Revision::parse("!!!").is_err());
        assert!(Revision::parse("").is_err());
        // Alternativas com o mesmo conteúdo decodificado não são a forma exata.
        assert!(Revision::parse(&format!("{} ", revision.as_str())).is_err());

        let other = Revision::generate();
        assert_ne!(revision, other);
        // Sem revisão atual: aceita. Com atual: exige igualdade exata.
        assert!(check_expected_revision(None, None).is_ok());
        assert!(check_expected_revision(None, Some(&revision)).is_ok());
        assert!(check_expected_revision(Some(&revision), Some(&revision)).is_ok());
        assert!(matches!(
            check_expected_revision(Some(&revision), Some(&other)),
            Err(SecurityError::RevisionConflict)
        ));
        assert!(matches!(
            check_expected_revision(Some(&revision), None),
            Err(SecurityError::RevisionConflict)
        ));
        // Fronteira textual: vazio/ausente/divergente conflitam.
        assert!(check_expected_revision_str(Some(&revision), Some(revision.as_str())).is_ok());
        assert!(matches!(
            check_expected_revision_str(Some(&revision), None),
            Err(SecurityError::RevisionConflict)
        ));
        assert!(matches!(
            check_expected_revision_str(Some(&revision), Some("")),
            Err(SecurityError::RevisionConflict)
        ));
        assert_eq!(SecurityError::RevisionConflict.status_code(), 409);
        assert_eq!(SecurityError::RevisionConflict.error_code(), None);
        assert_eq!(crate::error::REVISION_CONFLICT_CODE, "REVISION_CONFLICT");

        // Serialização JSON é apenas o texto base64url.
        let json = serde_json::to_string(&revision).unwrap();
        assert_eq!(json, format!("\"{}\"", revision.as_str()));
        assert_eq!(serde_json::from_str::<Revision>(&json).unwrap(), revision);
        assert!(serde_json::from_str::<Revision>("\"YQ\"").is_err());
    }

    #[test]
    fn etag_escopado_ao_principal() {
        let revision = Revision::generate();
        let tag_a = principal_tag(
            "ws1",
            "ana",
            "enforced",
            "associate",
            false,
            &[],
            &["ai.use".into()],
        );
        let tag_b = principal_tag(
            "ws1",
            "bia",
            "enforced",
            "associate",
            false,
            &[],
            &["ai.use".into()],
        );
        let etag_a = state_etag(revision.as_str(), &tag_a);
        assert_ne!(etag_a, state_etag(revision.as_str(), &tag_b));
        assert_eq!(etag_a, state_etag(revision.as_str(), &tag_a));
        assert!(etag_a.starts_with('"'));
        assert_eq!(etag_a.len(), 34);
        assert!(etag_matches(Some(&etag_a), &etag_a));
        assert!(etag_matches(Some(&format!("W/{etag_a}")), &etag_a));
        assert!(!etag_matches(Some("\"outro\""), &etag_a));
        assert!(!etag_matches(None, &etag_a));
    }
}
