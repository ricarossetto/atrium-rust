//! Sessão autenticada, CSRF obrigatório, dispositivo confiável, step-up e
//! tokens de setup assinados — primitivas independentes de HTTP.
//!
//! Contrato espelhado de `lib/security.mjs`:
//! - token de sessão aleatório de 32 bytes em base64url; o servidor guarda
//!   apenas `sha256(token)` (base64url) como chave;
//! - token CSRF aleatório de 24 bytes por sessão, exigido em toda mutação
//!   (`requireCsrf`: cabeçalho `x-csrf-token`, erro 403 sem detalhe);
//! - validade absoluta de 8 h e inatividade máxima de 30 min: vencida ou
//!   ociosa, a sessão é apagada no acesso;
//! - `mfaVerified`/`trustedDevice` registrados na sessão; dispositivo
//!   confiável usa token de 48 bytes guardado como hash, amarrado ao
//!   `User-Agent` normalizado (primeiros 500 caracteres, depois trim), por
//!   até 30 dias; a lista persistida retém no máximo 5 dispositivos por conta
//!   (`workspaceId` + usuário) e 500 no total, descartando os mais antigos — use
//!   [`add_trusted_device`] para criar+inserir+reter atomicamente;
//! - step-up de 10 min para operações sensíveis (`stepUpAt`).
//!
//! Tempo é sempre parâmetro (`now_ms`, milissegundos Unix), nunca relógio
//! escondido — o servidor passa `SystemTime` e os testes passam instantes
//! sintéticos. O encaixe HTTP (cookies `keller_session`/`atrium_session` e
//! `keller_trusted`, cabeçalho CSRF) fica em `atrium-server`; este módulo
//! expõe apenas as primitivas, as constantes e o formato dos cookies.

use crate::crypto::EncryptionKey;
use crate::encoding::base64url_encode;
use crate::error::{Result, SecurityError};
use crate::tokens::{
    constant_time_eq_str, random_token_base64url, sha256_base64url, CSRF_TOKEN_BYTES,
    SESSION_TOKEN_BYTES, TRUSTED_DEVICE_ID_BYTES, TRUSTED_DEVICE_TOKEN_BYTES,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::fmt;

/// Validade absoluta da sessão: 8 horas.
pub const SESSION_MAX_AGE_MS: u64 = 8 * 60 * 60 * 1000;
/// Inatividade máxima antes de a sessão cair: 30 minutos.
pub const SESSION_IDLE_MS: u64 = 30 * 60 * 1000;
/// Janela do step-up (reauth) para operações sensíveis: 10 minutos.
pub const STEP_UP_TTL_MS: u64 = 10 * 60 * 1000;
/// Validade do dispositivo confiável: 30 dias.
pub const TRUSTED_DEVICE_MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Teto de dispositivos confiáveis por conta (`workspaceId` + usuário). O sexto
/// dispositivo expulsa só o mais antigo da própria conta.
pub const TRUSTED_DEVICES_MAX_PER_ACCOUNT: usize = 5;
/// Teto global defensivo da lista persistida, somadas todas as contas.
pub const TRUSTED_DEVICES_MAX: usize = 500;

/// Nome atual do cookie de sessão emitido pelo Senda.
pub const SESSION_COOKIE_NAME: &str = "keller_session";
/// Nome legado aceito na leitura do cookie de sessão.
pub const LEGACY_SESSION_COOKIE_NAME: &str = "atrium_session";
/// Nome do cookie do dispositivo confiável.
pub const TRUSTED_DEVICE_COOKIE_NAME: &str = "keller_trusted";

/// Sessão autenticada (o token em claro nunca é guardado aqui).
///
/// `Debug` redige o `csrf_token` para não vazar o segredo em logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// ID do usuário no workspace (pode ser vazio no usuário mestre legado).
    #[serde(rename = "id", default)]
    pub user_id: String,
    /// Nome de usuário normalizado.
    pub username: String,
    /// Papel legado (`master_admin`, `admin`, `collaborator`, ...).
    pub role: String,
    /// Papel de escritório resolvido (ver módulo `rbac`).
    #[serde(rename = "officeRoleId")]
    pub office_role_id: String,
    /// Escritório da sessão.
    #[serde(rename = "workspaceId")]
    pub workspace_id: String,
    /// Permissões efetivas resolvidas no login.
    #[serde(rename = "permissions", default)]
    pub permissions: Vec<String>,
    /// Verdadeiro para o titular do escritório (`office_principal`).
    #[serde(rename = "isPrincipal", default)]
    pub is_principal: bool,
    /// Equipes do usuário no escritório.
    #[serde(rename = "teamIds", default)]
    pub team_ids: Vec<String>,
    /// Token CSRF esperado no cabeçalho das mutações.
    #[serde(rename = "csrfToken")]
    pub csrf_token: String,
    /// Criação (ms Unix).
    #[serde(rename = "createdAt")]
    pub created_at_ms: u64,
    /// Último uso autenticado (ms Unix).
    #[serde(rename = "lastSeenAt")]
    pub last_seen_at_ms: u64,
    /// Expiração absoluta (ms Unix).
    #[serde(rename = "expiresAt")]
    pub expires_at_ms: u64,
    /// Segundo fator verificado no login.
    #[serde(rename = "mfaVerified", default)]
    pub mfa_verified: bool,
    /// Sessão nascida de dispositivo confiável.
    #[serde(rename = "trustedDevice", default)]
    pub trusted_device: bool,
    /// Marca do último step-up bem-sucedido (ms Unix), se houve.
    #[serde(rename = "stepUpAt", default, skip_serializing_if = "Option::is_none")]
    pub step_up_at_ms: Option<u64>,
}

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("office_role_id", &self.office_role_id)
            .field("workspace_id", &self.workspace_id)
            .field("permissions", &self.permissions)
            .field("is_principal", &self.is_principal)
            .field("team_ids", &self.team_ids)
            .field("csrf_token", &"<redigido>")
            .field("created_at_ms", &self.created_at_ms)
            .field("last_seen_at_ms", &self.last_seen_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("mfa_verified", &self.mfa_verified)
            .field("trusted_device", &self.trusted_device)
            .field("step_up_at_ms", &self.step_up_at_ms)
            .finish()
    }
}

impl Session {
    /// Válida neste instante: não expirada e sem inatividade além do limite.
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        now_ms <= self.expires_at_ms
            && now_ms.saturating_sub(self.last_seen_at_ms) <= SESSION_IDLE_MS
    }

    /// Step-up ainda dentro da janela de 10 minutos (falha fechado em skew futuro).
    pub fn step_up_valid_at(&self, now_ms: u64) -> bool {
        self.step_up_at_ms
            .is_some_and(|at| at > 0 && now_ms >= at && now_ms - at <= STEP_UP_TTL_MS)
    }
}

/// Dados de entrada para abrir uma sessão (o servidor resolve papel,
/// permissões e equipes antes de chamar).
#[derive(Debug, Clone)]
pub struct NewSession {
    /// ID do usuário.
    pub user_id: String,
    /// Nome de usuário.
    pub username: String,
    /// Papel legado.
    pub role: String,
    /// Papel de escritório.
    pub office_role_id: String,
    /// Escritório.
    pub workspace_id: String,
    /// Permissões efetivas.
    pub permissions: Vec<String>,
    /// Titularidade.
    pub is_principal: bool,
    /// Equipes.
    pub team_ids: Vec<String>,
    /// Segundo fator verificado (senha+TOTP/recuperação ou MFA desligado).
    pub mfa_verified: bool,
    /// Nasceu de dispositivo confiável.
    pub trusted_device: bool,
}

impl Default for NewSession {
    fn default() -> Self {
        Self {
            user_id: String::new(),
            username: String::new(),
            role: "collaborator".into(),
            office_role_id: String::new(),
            workspace_id: String::new(),
            permissions: Vec::new(),
            is_principal: false,
            team_ids: Vec::new(),
            mfa_verified: false,
            trusted_device: false,
        }
    }
}

/// Resultado da criação: token e CSRF em claro (só aqui) + a sessão guardada.
///
/// `Debug` redige o token e delega para o `Debug` redigido de [`Session`].
#[derive(Clone)]
pub struct CreatedSession {
    /// Token de sessão em claro (vai no cookie `HttpOnly`).
    pub token: String,
    /// Sessão armazenada.
    pub session: Session,
}

impl fmt::Debug for CreatedSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreatedSession")
            .field("token", &"<redigido>")
            .field("session", &self.session)
            .finish()
    }
}

/// Loja de sessões em memória, chaveada por `sha256(token)`.
///
/// O Senda mantém o mapa no processo e persiste um snapshot cifrado ao
/// encerrar; o servidor decide quando persistir/restaurar (ver
/// `persistSessionsSnapshot` lá) usando `Serialize`/`Deserialize` do par
/// chave→sessão exposto por [`SessionStore::snapshot`] /
/// [`SessionStore::restore_snapshot`]. Para o snapshot, cifre `snapshot()` com
/// `crypto::encrypt_json` e grave em `sessions.snapshot.json` (0600); na
/// leitura, `crypto::decrypt_json::<Vec<(String, Session)>>` → `restore_snapshot`.
#[derive(Default)]
pub struct SessionStore {
    sessions: HashMap<String, Session>,
}

impl fmt::Debug for SessionStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionStore")
            .field("sessions", &self.sessions.len())
            .finish()
    }
}

impl SessionStore {
    /// Loja vazia.
    pub fn new() -> Self {
        Self::default()
    }

    /// Chave de uma sessão: `sha256(token)` em base64url, como no Senda.
    pub fn key_for_token(token: &str) -> String {
        sha256_base64url(token.as_bytes())
    }

    /// Cria a sessão com token (32 bytes) e CSRF (24 bytes) novos.
    ///
    /// Normaliza `username` (case-insensitive / trim) para consistência com a
    /// revogação e executa limpeza oportunista quando a loja acumula muitas
    /// sessões.
    pub fn create(&mut self, input: NewSession, now_ms: u64) -> Result<CreatedSession> {
        if self.sessions.len() >= 1024 {
            self.cleanup(now_ms);
        }
        let token = random_token_base64url(SESSION_TOKEN_BYTES)?;
        let csrf_token = random_token_base64url(CSRF_TOKEN_BYTES)?;
        let session = Session {
            user_id: input.user_id,
            username: crate::throttle::normalized_username(&input.username),
            role: input.role,
            office_role_id: input.office_role_id,
            workspace_id: input.workspace_id,
            permissions: input.permissions,
            is_principal: input.is_principal,
            team_ids: input.team_ids,
            csrf_token: csrf_token.clone(),
            created_at_ms: now_ms,
            last_seen_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(SESSION_MAX_AGE_MS),
            mfa_verified: input.mfa_verified,
            trusted_device: input.trusted_device,
            step_up_at_ms: None,
        };
        self.sessions
            .insert(Self::key_for_token(&token), session.clone());
        Ok(CreatedSession { token, session })
    }

    /// Resolve o token atualizando `lastSeenAt`. Sessão expirada ou ociosa é
    /// apagada e tratada como inexistente (sem distinguir o motivo).
    pub fn authenticate(&mut self, token: &str, now_ms: u64) -> Option<Session> {
        let key = Self::key_for_token(token);
        let valid = self
            .sessions
            .get(&key)
            .is_some_and(|session| session.is_valid_at(now_ms));
        if !valid {
            self.sessions.remove(&key);
            return None;
        }
        let session = self.sessions.get_mut(&key)?;
        session.last_seen_at_ms = now_ms;
        Some(session.clone())
    }

    /// Exige sessão válida e token CSRF coincidente (tempo constante).
    /// É a primitiva de `requireCsrf` do Senda para mutações autenticadas.
    ///
    /// Sessão ausente/expirada resulta em [`SecurityError::Unauthenticated`]
    /// (401); CSRF ausente/divergente em [`SecurityError::CsrfInvalid`] (403).
    /// O Senda autentica primeiro (`requireSession`) e só depois valida o CSRF.
    pub fn require_csrf(
        &mut self,
        token: &str,
        presented_csrf: Option<&str>,
        now_ms: u64,
    ) -> Result<Session> {
        let session = self
            .authenticate(token, now_ms)
            .ok_or(SecurityError::Unauthenticated)?;
        assert_csrf(&session, presented_csrf)?;
        Ok(session)
    }

    /// Marca o step-up agora (após reauth bem-sucedida) e devolve a sessão.
    pub fn mark_step_up(&mut self, token: &str, now_ms: u64) -> Option<Session> {
        let key = Self::key_for_token(token);
        let session = self.sessions.get_mut(&key)?;
        if !session.is_valid_at(now_ms) {
            return None;
        }
        session.step_up_at_ms = Some(now_ms);
        session.last_seen_at_ms = now_ms;
        Some(session.clone())
    }

    /// Step-up vigente para este token?
    pub fn step_up_valid(&self, token: &str, now_ms: u64) -> bool {
        self.sessions
            .get(&Self::key_for_token(token))
            .is_some_and(|session| session.is_valid_at(now_ms) && session.step_up_valid_at(now_ms))
    }

    /// Revoga uma sessão pelo token.
    pub fn revoke(&mut self, token: &str) -> bool {
        self.sessions.remove(&Self::key_for_token(token)).is_some()
    }

    /// Revoga todas as sessões do usuário (case-insensitive, opcionalmente mantendo uma).
    pub fn revoke_all_for_user(&mut self, username: &str, except_token: Option<&str>) -> usize {
        let target = crate::throttle::normalized_username(username);
        let keep = except_token.map(Self::key_for_token);
        let before = self.sessions.len();
        self.sessions.retain(|key, session| {
            crate::throttle::normalized_username(&session.username) != target
                || Some(key) == keep.as_ref()
        });
        before - self.sessions.len()
    }

    /// Revoga todas as sessões do usuário (case-insensitive) dentro de um único
    /// `workspace_id`, preservando sessões de outros workspaces (mesmo com o
    /// mesmo `username`).
    pub fn revoke_all_for_user_in_workspace(
        &mut self,
        workspace_id: &str,
        username: &str,
        except_token: Option<&str>,
    ) -> usize {
        let target = crate::throttle::normalized_username(username);
        let keep = except_token.map(Self::key_for_token);
        let before = self.sessions.len();
        self.sessions.retain(|key, session| {
            session.workspace_id != workspace_id
                || crate::throttle::normalized_username(&session.username) != target
                || Some(key) == keep.as_ref()
        });
        before - self.sessions.len()
    }

    /// Apaga sessões vencidas/ociosas e devolve quantas saíram.
    pub fn cleanup(&mut self, now_ms: u64) -> usize {
        let before = self.sessions.len();
        self.sessions
            .retain(|_, session| session.is_valid_at(now_ms));
        before - self.sessions.len()
    }

    /// Quantidade de sessões vivas na loja.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Sem sessões?
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Iterador interno sem cópia para selagem de snapshot.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&String, &Session)> {
        self.sessions.iter()
    }

    /// Pares chave→sessão para o snapshot cifrado ao encerrar o serviço
    /// (o chamador cifra com o envelope de `crypto` e guarda o arquivo).
    pub fn snapshot(&self) -> Vec<(String, Session)> {
        self.sessions
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }

    /// Restaura um snapshot, descartando o que já venceu ou está ocioso —
    /// sessão vencida não volta (mesma regra do `restoreSessionsSnapshot`).
    pub fn restore_snapshot(&mut self, entries: Vec<(String, Session)>, now_ms: u64) -> usize {
        let mut restored = 0;
        for (key, session) in entries {
            if session.is_valid_at(now_ms) {
                self.sessions.insert(key, session);
                restored += 1;
            }
        }
        restored
    }
}

/// Confere o CSRF apresentado contra o da sessão (tempo constante).
/// `None`/vazio e divergente são o mesmo erro 403 do Senda.
pub fn assert_csrf(session: &Session, presented: Option<&str>) -> Result<()> {
    match presented {
        Some(value) if !value.is_empty() && constant_time_eq_str(value, &session.csrf_token) => {
            Ok(())
        }
        _ => Err(SecurityError::CsrfInvalid),
    }
}

/// Dispositivo confiável: token de 48 bytes guardado só como hash, amarrado
/// ao `User-Agent`, por até 30 dias. Diferença de formato em relação ao
/// Senda: aqui os instantes são ms Unix (números); lá `createdAt` é ISO 8601
/// e `expiresAt` é número — o servidor converte na fronteira de `security.json`.
/// `Debug` redige `token_hash` e `user_agent_hash`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDevice {
    /// ID aleatório (12 bytes em base64url no Senda).
    pub id: String,
    /// `sha256(token)` em base64url.
    #[serde(rename = "tokenHash")]
    pub token_hash: String,
    /// `sha256(userAgent normalizado)` em base64url.
    #[serde(rename = "userAgentHash")]
    pub user_agent_hash: String,
    /// Dono do dispositivo.
    pub username: String,
    /// Escritório do dispositivo.
    #[serde(rename = "workspaceId")]
    pub workspace_id: String,
    /// Criação (ms Unix).
    #[serde(rename = "createdAt")]
    pub created_at_ms: u64,
    /// Expiração (ms Unix).
    #[serde(rename = "expiresAt")]
    pub expires_at_ms: u64,
    /// Resumo legível do navegador (ver [`user_agent_summary`]); vazio em
    /// registros anteriores a este campo.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// Último login que usou o dispositivo (ms Unix).
    #[serde(
        rename = "lastUsedAt",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_used_at_ms: Option<u64>,
}

impl TrustedDevice {
    /// Pertence à conta `(workspace_id, username)`? O nome de usuário é único
    /// na instalação e comparado sem distinguir caixa.
    pub fn belongs_to(&self, workspace_id: &str, username: &str) -> bool {
        self.workspace_id == workspace_id
            && crate::throttle::normalized_username(&self.username)
                == crate::throttle::normalized_username(username)
    }
}

impl fmt::Debug for TrustedDevice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustedDevice")
            .field("id", &self.id)
            .field("token_hash", &"<redigido>")
            .field("user_agent_hash", &"<redigido>")
            .field("username", &self.username)
            .field("workspace_id", &self.workspace_id)
            .field("created_at_ms", &self.created_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("label", &self.label)
            .field("last_used_at_ms", &self.last_used_at_ms)
            .finish()
    }
}

/// Resume o `User-Agent` em "Navegador em Sistema", só com nomes de uma lista
/// fixa: nenhum trecho do cabeçalho recebido é copiado para o resultado.
pub fn user_agent_summary(user_agent: &str) -> String {
    let normalized = normalize_user_agent(user_agent).to_ascii_lowercase();
    let pick = |table: &[(&str, &'static str)]| {
        table
            .iter()
            .find(|(needle, _)| normalized.contains(needle))
            .map(|(_, name)| *name)
    };
    // A ordem importa: Edge e Opera também declaram "chrome" e "safari".
    let browser = pick(&[
        ("edg", "Edge"),
        ("opr/", "Opera"),
        ("samsungbrowser", "Samsung Internet"),
        ("firefox", "Firefox"),
        ("fxios", "Firefox"),
        ("crios", "Chrome"),
        ("chrome", "Chrome"),
        ("safari", "Safari"),
    ]);
    let system = pick(&[
        ("android", "Android"),
        ("iphone", "iPhone"),
        ("ipad", "iPad"),
        ("windows", "Windows"),
        ("mac os", "macOS"),
        ("macintosh", "macOS"),
        ("cros", "ChromeOS"),
        ("linux", "Linux"),
    ]);
    match (browser, system) {
        (Some(browser), Some(system)) => format!("{browser} em {system}"),
        (Some(browser), None) => browser.to_owned(),
        (None, Some(system)) => format!("Navegador em {system}"),
        (None, None) => "Navegador não identificado".to_owned(),
    }
}

/// Normaliza o `User-Agent` como o Senda: corta em 500 unidades UTF-16
/// (`String(value).slice(0, 500)`) e depois remove espaços nas bordas.
///
/// Cortar em unidades UTF-16 preserva a paridade do hash com o Node mesmo
/// quando há caracteres fora do BMP (emoji) perto do limite; um par substituto
/// cortado vira U+FFFD, como no encoding UTF-8 do Node.
pub fn normalize_user_agent(user_agent: &str) -> String {
    let units: Vec<u16> = user_agent.encode_utf16().take(500).collect();
    String::from_utf16_lossy(&units).trim().to_owned()
}

/// Cria um dispositivo confiável; devolve o token em claro (uma única vez, para
/// o cookie) e o registro persistível (só hashes).
///
/// Esta função não altera a lista persistida. O chamador DEVE inserir o
/// registro e chamar [`retain_trusted_devices`] (ou usar
/// [`add_trusted_device`], que faz criação + inserção + retenção de forma
/// atômica) para garantir as cotas por conta e global.
pub fn create_trusted_device(
    username: &str,
    workspace_id: &str,
    user_agent: &str,
    now_ms: u64,
) -> Result<(String, TrustedDevice)> {
    let token = random_token_base64url(TRUSTED_DEVICE_TOKEN_BYTES)?;
    let id = random_token_base64url(TRUSTED_DEVICE_ID_BYTES)?;
    let device = TrustedDevice {
        id,
        token_hash: sha256_base64url(token.as_bytes()),
        user_agent_hash: sha256_base64url(normalize_user_agent(user_agent).as_bytes()),
        username: username.to_owned(),
        workspace_id: workspace_id.to_owned(),
        created_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(TRUSTED_DEVICE_MAX_AGE_MS),
        label: user_agent_summary(user_agent),
        last_used_at_ms: Some(now_ms),
    };
    Ok((token, device))
}

/// Descarta os expirados e retém os mais recentes (fim da lista): no máximo
/// [`TRUSTED_DEVICES_MAX_PER_ACCOUNT`] por conta e, como teto defensivo,
/// [`TRUSTED_DEVICES_MAX`] no total.
pub fn retain_trusted_devices(devices: &mut Vec<TrustedDevice>, now_ms: u64) {
    devices.retain(|device| device.expires_at_ms > now_ms);
    let mut per_account: HashMap<(String, String), usize> = HashMap::new();
    // Do mais novo para o mais antigo, para que o excesso caia nos antigos.
    let mut keep: Vec<bool> = devices
        .iter()
        .rev()
        .map(|device| {
            let account = (
                device.workspace_id.clone(),
                crate::throttle::normalized_username(&device.username),
            );
            let count = per_account.entry(account).or_insert(0);
            *count += 1;
            *count <= TRUSTED_DEVICES_MAX_PER_ACCOUNT
        })
        .collect();
    // `keep` está invertido: `pop` devolve as decisões na ordem da lista.
    devices.retain(|_| keep.pop().unwrap_or(false));
    if devices.len() > TRUSTED_DEVICES_MAX {
        let excess = devices.len() - TRUSTED_DEVICES_MAX;
        devices.drain(0..excess);
    }
}

/// Cria o dispositivo, insere na lista persistida e aplica expiração + cotas
/// de forma atômica. Caminho recomendado para o servidor.
pub fn add_trusted_device(
    devices: &mut Vec<TrustedDevice>,
    username: &str,
    workspace_id: &str,
    user_agent: &str,
    now_ms: u64,
) -> Result<(String, TrustedDevice)> {
    let (token, device) = create_trusted_device(username, workspace_id, user_agent, now_ms)?;
    devices.push(device.clone());
    retain_trusted_devices(devices, now_ms);
    Ok((token, device))
}

/// Localiza o dispositivo confiável para token+UA apresentados, comparando
/// os hashes em tempo constante e exigindo dispositivo não expirado.
pub fn find_trusted_device<'a>(
    devices: &'a [TrustedDevice],
    token: &str,
    user_agent: &str,
    now_ms: u64,
) -> Option<&'a TrustedDevice> {
    if token.is_empty() {
        return None;
    }
    let token_hash = sha256_base64url(token.as_bytes());
    let ua_hash = sha256_base64url(normalize_user_agent(user_agent).as_bytes());
    devices.iter().find(|device| {
        device.expires_at_ms > now_ms
            && constant_time_eq_str(&device.token_hash, &token_hash)
            && constant_time_eq_str(&device.user_agent_hash, &ua_hash)
    })
}

/// Carga de um token de setup assinado (cadastros/convites pendentes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupTokenPayload {
    /// Nonce aleatório que amarra o token ao registro pendente (18 ou 24 bytes).
    pub nonce: String,
    /// Expiração (ms Unix).
    #[serde(rename = "expiresAt")]
    pub expires_at_ms: u64,
    /// Finalidade opcional (`purpose` no Senda).
    #[serde(rename = "purpose", skip_serializing_if = "Option::is_none", default)]
    pub purpose: Option<String>,
}

/// Tamanho máximo aceito para um token de setup assinado (4 KiB).
pub const MAX_SETUP_TOKEN_BYTES: usize = 4096;

/// Assina no formato do Senda: `base64url(JSON) + "." + base64url(HMAC-SHA256(segredo, corpo))`.
///
/// Exige segredo HMAC com pelo menos 32 bytes e recusa `purpose` vazio (`Some("")`).
pub fn sign_setup_token(session_secret: &[u8], payload: &SetupTokenPayload) -> Result<String> {
    crate::domain_token::ensure_hmac_secret(session_secret)?;
    if matches!(payload.purpose.as_deref(), Some("")) {
        return Err(SecurityError::InvalidInput(
            "Finalidade do token de setup não pode ser vazia.".into(),
        ));
    }
    let encoded = base64url_encode(
        serde_json::to_string(payload)
            .map_err(|_| SecurityError::InvalidInput("Carga do token de setup inválida.".into()))?
            .as_bytes(),
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(session_secret)
        .map_err(|_| SecurityError::InvalidSessionSecret)?;
    mac.update(encoded.as_bytes());
    let token = format!(
        "{encoded}.{}",
        base64url_encode(&mac.finalize().into_bytes())
    );
    if token.len() > MAX_SETUP_TOKEN_BYTES {
        return Err(SecurityError::InvalidInput(
            "Token de setup excede o tamanho máximo permitido.".into(),
        ));
    }
    Ok(token)
}

/// Verifica assinatura (tempo constante), tamanho, chave mínima, nonce,
/// expiração e finalidade exata contra o registro pendente. Qualquer
/// divergência é `false`.
pub fn verify_setup_token(
    session_secret: &[u8],
    token: &str,
    expected_nonce: &str,
    expected_expires_at_ms: u64,
    expected_purpose: Option<&str>,
    now_ms: u64,
) -> bool {
    if session_secret.len() < crate::domain_token::MIN_HMAC_SECRET_BYTES {
        return false;
    }
    if token.is_empty() || token.len() > MAX_SETUP_TOKEN_BYTES {
        return false;
    }
    if matches!(expected_purpose, Some("")) {
        return false;
    }
    let Some((encoded, signature)) = token.split_once('.') else {
        return false;
    };
    if encoded.is_empty() || signature.is_empty() || signature.contains('.') {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(session_secret) else {
        return false;
    };
    mac.update(encoded.as_bytes());
    let expected_signature = base64url_encode(&mac.finalize().into_bytes());
    if !constant_time_eq_str(signature, &expected_signature) {
        return false;
    }
    let Ok(payload_bytes) = crate::encoding::base64url_decode(encoded) else {
        return false;
    };
    let Ok(payload) = serde_json::from_slice::<SetupTokenPayload>(&payload_bytes) else {
        return false;
    };
    if matches!(payload.purpose.as_deref(), Some("")) {
        return false;
    }
    let purpose_matches = payload.purpose.as_deref() == expected_purpose;
    constant_time_eq_str(&payload.nonce, expected_nonce)
        && payload.expires_at_ms == expected_expires_at_ms
        && purpose_matches
        && now_ms < payload.expires_at_ms
}

/// Atalho: valida o segredo de sessão de `AUTH_SESSION_SECRET` e assina.
pub fn sign_setup_token_with_env_secret(
    session_secret_base64url: &str,
    payload: &SetupTokenPayload,
) -> Result<String> {
    let secret = EncryptionKey::parse_session_secret(session_secret_base64url)?;
    sign_setup_token(secret.as_slice(), payload)
}

fn sanitize_cookie_component(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !matches!(ch, '\r' | '\n' | ';' | '\0'))
        .collect()
}

/// Cabeçalho `Set-Cookie` da sessão, idêntico ao `sessionCookie` do Senda.
pub fn session_cookie_header(token: &str, secure: bool) -> String {
    let safe_token = sanitize_cookie_component(token);
    format!(
        "{SESSION_COOKIE_NAME}={safe_token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        SESSION_MAX_AGE_MS / 1000,
        if secure { "; Secure" } else { "" }
    )
}

/// Cabeçalho `Set-Cookie` que limpa um cookie (sessão ou dispositivo).
pub fn clear_cookie_header(name: &str, secure: bool) -> String {
    let safe_name = sanitize_cookie_component(name);
    format!(
        "{safe_name}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

/// Os dois nomes de cookie de sessão limpos (`atrium_session`, `keller_session`).
pub fn clear_session_cookie_headers(secure: bool) -> [String; 2] {
    [
        clear_cookie_header(LEGACY_SESSION_COOKIE_NAME, secure),
        clear_cookie_header(SESSION_COOKIE_NAME, secure),
    ]
}

/// Cabeçalho `Set-Cookie` do dispositivo confiável, como
/// `trustedDeviceCookie` do Senda.
pub fn trusted_device_cookie_header(token: &str, secure: bool) -> String {
    let safe_token = sanitize_cookie_component(token);
    format!(
        "{TRUSTED_DEVICE_COOKIE_NAME}={safe_token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        TRUSTED_DEVICE_MAX_AGE_MS / 1000,
        if secure { "; Secure" } else { "" }
    )
}

/// Cabeçalho `Set-Cookie` que limpa o cookie do dispositivo confiável.
pub fn clear_trusted_device_cookie_header(secure: bool) -> String {
    clear_cookie_header(TRUSTED_DEVICE_COOKIE_NAME, secure)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> NewSession {
        NewSession {
            username: "ana.sintetica".into(),
            role: "admin".into(),
            office_role_id: "office_manager".into(),
            workspace_id: "ws-sintetico".into(),
            permissions: vec!["members.manage".into()],
            ..NewSession::default()
        }
    }

    #[test]
    fn ciclo_de_sessao_e_csrf() {
        let mut store = SessionStore::new();
        let now = 1_700_000_000_000;
        let created = store.create(input(), now).unwrap();
        assert_eq!(created.token.len(), 43); // 32 bytes base64url
        assert_eq!(created.session.csrf_token.len(), 32); // 24 bytes base64url
        assert_eq!(created.session.expires_at_ms, now + SESSION_MAX_AGE_MS);
        assert_eq!(
            SessionStore::key_for_token(&created.token),
            sha256_base64url(created.token.as_bytes())
        );
        // O token em claro não aparece na sessão serializada.
        let snapshot_json = serde_json::to_string(&created.session).unwrap();
        assert!(!snapshot_json.contains(&created.token));

        // Debug redigido não vaza token nem CSRF (sessão, criação e loja).
        let created_debug = format!("{created:?}");
        assert!(created_debug.contains("<redigido>"));
        assert!(!created_debug.contains(&created.token));
        assert!(!created_debug.contains(&created.session.csrf_token));
        let session_debug = format!("{:?}", created.session);
        assert!(session_debug.contains("<redigido>"));
        assert!(!session_debug.contains(&created.session.csrf_token));
        let store_debug = format!("{store:?}");
        assert!(store_debug.contains("sessions: 1"));
        assert!(!store_debug.contains(&created.token));
        assert!(!store_debug.contains(&created.session.csrf_token));

        // Autentica e toca o lastSeen.
        let later = now + 5 * 60 * 1000;
        let session = store.authenticate(&created.token, later).unwrap();
        assert_eq!(session.last_seen_at_ms, later);

        // CSRF: correto passa; ausente/divergente é 403.
        assert!(store
            .require_csrf(&created.token, Some(&created.session.csrf_token), later)
            .is_ok());
        let err = store.require_csrf(&created.token, None, later).unwrap_err();
        assert_eq!(err.status_code(), 403);
        assert!(matches!(err, SecurityError::CsrfInvalid));
        assert!(matches!(
            store.require_csrf(&created.token, Some("errado"), later),
            Err(SecurityError::CsrfInvalid)
        ));
        // Sem sessão: 401 antes do CSRF.
        let err = store
            .require_csrf("token-inventado", Some("qualquer"), later)
            .unwrap_err();
        assert!(matches!(err, SecurityError::Unauthenticated));
        assert_eq!(err.status_code(), 401);

        // Token desconhecido não autentica.
        assert!(store.authenticate("token-inventado", now).is_none());
    }

    #[test]
    fn expiracao_absoluta_e_por_inatividade() {
        let mut store = SessionStore::new();
        let now = 1_700_000_000_000;
        let created = store.create(input(), now).unwrap();
        // 30 min exatos de inatividade ainda valem; 1 ms além derruba.
        assert!(store
            .authenticate(&created.token, now + SESSION_IDLE_MS)
            .is_some());
        assert!(store
            .authenticate(&created.token, now + SESSION_IDLE_MS + SESSION_IDLE_MS + 1)
            .is_none());
        assert!(store.is_empty());

        let created = store.create(input(), now).unwrap();
        // Uso contínuo mantém viva por dentro das 8 h...
        let mut at = now;
        while at < now + SESSION_MAX_AGE_MS - 1 {
            at += 10 * 60 * 1000;
            assert!(store.authenticate(&created.token, at).is_some(), "at={at}");
        }
        // ...mas a expiração absoluta não perdoa.
        assert!(store
            .authenticate(&created.token, now + SESSION_MAX_AGE_MS + 1)
            .is_none());
    }

    #[test]
    fn revogacao_e_step_up() {
        let mut store = SessionStore::new();
        let now = 1_700_000_000_000;
        let a = store.create(input(), now).unwrap();
        let mut other_input = input();
        other_input.username = "bia.sintetica".into();
        let b = store.create(other_input.clone(), now).unwrap();

        assert!(store.mark_step_up(&a.token, now + 1000).is_some());
        assert!(store.step_up_valid(&a.token, now + 1000));
        assert!(store.step_up_valid(&a.token, now + 1000 + STEP_UP_TTL_MS));
        assert!(!store.step_up_valid(&a.token, now + 1000 + STEP_UP_TTL_MS + 1));
        assert!(!store.step_up_valid(&b.token, now));
        let marked = store.authenticate(&a.token, now + 2000).unwrap();
        assert!(marked.step_up_valid_at(now + 2000));
        assert!(!marked.step_up_valid_at(now + 2000 + STEP_UP_TTL_MS + 1));

        // Revogar mantendo a sessão atual.
        other_input.username = "ana.sintetica".into();
        let c = store.create(other_input, now).unwrap();
        assert_eq!(
            store.revoke_all_for_user("ana.sintetica", Some(&a.token)),
            1
        );
        assert!(store.authenticate(&a.token, now + 3000).is_some());
        assert!(store.authenticate(&c.token, now + 3000).is_none());
        assert_eq!(store.revoke_all_for_user("ana.sintetica", None), 1);
        assert!(store.revoke(&b.token));
        assert!(store.is_empty());
    }

    #[test]
    fn snapshot_descarta_vencidas() {
        let mut store = SessionStore::new();
        let now = 1_700_000_000_000;
        let created = store.create(input(), now).unwrap();
        let snapshot = store.snapshot();
        // Par chave→sessão serializa como array, igual ao Senda.
        let json = serde_json::to_string(&snapshot).unwrap();
        assert!(json.starts_with(&format!(
            "[[\"{}\"",
            SessionStore::key_for_token(&created.token)
        )));
        let roundtrip: Vec<(String, Session)> = serde_json::from_str(&json).unwrap();
        let mut restored = SessionStore::new();
        assert_eq!(restored.restore_snapshot(roundtrip.clone(), now + 1000), 1);
        assert!(restored.authenticate(&created.token, now + 2000).is_some());
        let mut expired = SessionStore::new();
        assert_eq!(
            expired.restore_snapshot(roundtrip, now + SESSION_MAX_AGE_MS + 1),
            0
        );
    }

    #[test]
    fn dispositivo_confiavel() {
        let now = 1_700_000_000_000;
        let (token, device) =
            create_trusted_device("ana", "ws1", "  Navegador-Sintetico/1.0  ", now).unwrap();
        assert_eq!(token.len(), 64); // 48 bytes
        assert_eq!(device.id.len(), 16); // 12 bytes
        assert_eq!(device.expires_at_ms, now + TRUSTED_DEVICE_MAX_AGE_MS);
        assert_eq!(
            device.user_agent_hash,
            sha256_base64url(b"Navegador-Sintetico/1.0")
        );
        // Normalização corta em 500 unidades UTF-16 e depois faz trim.
        let long = format!("{}  x", "a".repeat(500));
        assert_eq!(normalize_user_agent(&long).len(), 500);
        assert_eq!(normalize_user_agent("  curto \n"), "curto");
        // Emoji ocupa 2 unidades UTF-16; o corte em 500 parte o par substituto,
        // que vira U+FFFD como no encoding UTF-8 do Node.
        let with_emoji = format!("{}😀x", "a".repeat(499));
        let normalized_emoji = normalize_user_agent(&with_emoji);
        assert_eq!(normalized_emoji.chars().count(), 500);
        assert!(normalized_emoji.ends_with('\u{FFFD}'));
        assert!(!normalized_emoji.contains('😀'));
        // Debug do dispositivo redige os hashes.
        let device_debug = format!("{device:?}");
        assert!(device_debug.contains("<redigido>"));
        assert!(!device_debug.contains(&device.token_hash));
        assert!(!device_debug.contains(&device.user_agent_hash));

        let devices = vec![device];
        assert!(find_trusted_device(&devices, &token, "Navegador-Sintetico/1.0", now).is_some());
        assert!(find_trusted_device(&devices, &token, "Outro-Navegador", now).is_none());
        assert!(
            find_trusted_device(&devices, "token-errado", "Navegador-Sintetico/1.0", now).is_none()
        );
        assert!(find_trusted_device(&devices, "", "Navegador-Sintetico/1.0", now).is_none());
        assert!(find_trusted_device(
            &devices,
            &token,
            "Navegador-Sintetico/1.0",
            now + TRUSTED_DEVICE_MAX_AGE_MS
        )
        .is_none());

        // Retenção: expirados saem; o teto por conta preserva os mais novos.
        let mut many: Vec<TrustedDevice> = (0..15)
            .map(|i| {
                let (_, mut d) = create_trusted_device("ana", "ws1", "UA", now + i).unwrap();
                d.created_at_ms = now + i;
                d
            })
            .collect();
        many.push(TrustedDevice {
            expires_at_ms: now - 1,
            ..many[0].clone()
        });
        retain_trusted_devices(&mut many, now);
        assert_eq!(many.len(), TRUSTED_DEVICES_MAX_PER_ACCOUNT);
        assert!(many.iter().all(|d| d.username == "ana"));
        assert_eq!(many.first().unwrap().created_at_ms, now + 10);
        assert_eq!(many.last().unwrap().created_at_ms, now + 14);
    }

    #[test]
    fn add_trusted_device_aplica_cota_por_conta() {
        let now = 1_700_000_000_000;
        let mut devices = Vec::new();
        let mut last_token = String::new();
        for index in 0..12u64 {
            let (token, device) =
                add_trusted_device(&mut devices, "ana", "ws1", "Navegador", now + index * 1000)
                    .unwrap();
            assert_eq!(device.id.len(), 16);
            last_token = token;
            assert!(devices.len() <= TRUSTED_DEVICES_MAX_PER_ACCOUNT);
        }
        assert_eq!(devices.len(), TRUSTED_DEVICES_MAX_PER_ACCOUNT);
        // O mais novo continua na lista e é encontrado pelo token.
        assert_eq!(devices.last().unwrap().created_at_ms, now + 11_000);
        assert!(find_trusted_device(&devices, &last_token, "Navegador", now + 12_000).is_some());
        // Dispositivos expirados são descartados na próxima criação.
        devices[0].expires_at_ms = now;
        add_trusted_device(&mut devices, "ana", "ws1", "Navegador", now + 13_000).unwrap();
        assert_eq!(devices.len(), TRUSTED_DEVICES_MAX_PER_ACCOUNT);
        assert!(devices
            .iter()
            .all(|device| device.expires_at_ms > now + 13_000));
    }

    #[test]
    fn sexto_dispositivo_expulsa_so_o_mais_antigo_da_propria_conta() {
        let now = 1_700_000_000_000;
        let mut devices = Vec::new();
        // Mais antigos da lista, de outra conta e do mesmo usuário em outro workspace.
        let (_, bia) = add_trusted_device(&mut devices, "bia", "ws1", "UA", now).unwrap();
        let (_, other_ws) = add_trusted_device(&mut devices, "ana", "ws2", "UA", now).unwrap();
        let mut ana = Vec::new();
        for index in 1..=6u64 {
            // A caixa do nome não cria uma segunda cota.
            let name = if index % 2 == 0 { "ANA" } else { "ana" };
            let (_, device) =
                add_trusted_device(&mut devices, name, "ws1", "UA", now + index).unwrap();
            ana.push(device.id);
        }
        let ids: Vec<&str> = devices.iter().map(|device| device.id.as_str()).collect();
        let mut expected = vec![bia.id.as_str(), other_ws.id.as_str()];
        expected.extend(ana[1..].iter().map(String::as_str));
        assert_eq!(ids, expected);
    }

    #[test]
    fn teto_global_defensivo_de_dispositivos() {
        let now = 1_700_000_000_000;
        let (_, base) = create_trusted_device("ana", "ws1", "UA", now).unwrap();
        let mut devices: Vec<TrustedDevice> = (0..TRUSTED_DEVICES_MAX + 3)
            .map(|index| TrustedDevice {
                username: format!("conta-{index}"),
                ..base.clone()
            })
            .collect();
        retain_trusted_devices(&mut devices, now);
        assert_eq!(devices.len(), TRUSTED_DEVICES_MAX);
        assert_eq!(devices[0].username, "conta-3");
    }

    #[test]
    fn resumo_do_user_agent_usa_apenas_vocabulario_fixo() {
        for (ua, expected) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36 Edg/126.0",
                "Edge em Windows",
            ),
            (
                "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36",
                "Chrome em Android",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
                "Safari em macOS",
            ),
            ("<script>alert(1)</script>", "Navegador não identificado"),
            ("", "Navegador não identificado"),
        ] {
            assert_eq!(user_agent_summary(ua), expected);
        }
    }

    #[test]
    fn token_de_setup_assinado() {
        let secret = [42u8; 32];
        let now = 1_700_000_000_000;
        let payload = SetupTokenPayload {
            nonce: "nonce-sintetico".into(),
            expires_at_ms: now + 600_000,
            purpose: Some("register".into()),
        };
        let token = sign_setup_token(&secret, &payload).unwrap();
        assert!(token.contains('.'));
        let encoded = token.split_once('.').unwrap().0;
        let json: serde_json::Value =
            serde_json::from_slice(&crate::encoding::base64url_decode(encoded).unwrap()).unwrap();
        assert_eq!(json["expiresAt"], serde_json::json!(now + 600_000));
        assert_eq!(json["purpose"], "register");

        assert!(verify_setup_token(
            &secret,
            &token,
            "nonce-sintetico",
            now + 600_000,
            Some("register"),
            now
        ));
        // Finalidade omitida (None) NÃO deve aceitar token emitido com purpose="register".
        assert!(!verify_setup_token(
            &secret,
            &token,
            "nonce-sintetico",
            now + 600_000,
            None,
            now
        ));
        assert!(!verify_setup_token(
            &secret,
            &token,
            "outro-nonce",
            now + 600_000,
            Some("register"),
            now
        ));
        assert!(!verify_setup_token(
            &secret,
            &token,
            "nonce-sintetico",
            now + 600_000,
            Some("setup"),
            now
        ));
        assert!(!verify_setup_token(
            &secret,
            &token,
            "nonce-sintetico",
            now + 600_000,
            None,
            now + 600_000
        ));
        assert!(!verify_setup_token(
            &[1u8; 32],
            &token,
            "nonce-sintetico",
            now + 600_000,
            Some("register"),
            now
        ));
        let tampered = format!("{}x", &token[..token.len() - 1]);
        assert!(!verify_setup_token(
            &secret,
            &tampered,
            "nonce-sintetico",
            now + 600_000,
            Some("register"),
            now
        ));
        assert!(!verify_setup_token(
            &secret,
            "sem-ponto",
            "nonce-sintetico",
            now + 600_000,
            None,
            now
        ));

        // Atalho com AUTH_SESSION_SECRET em base64url (mínimo 32 bytes).
        let secret_b64 = crate::encoding::base64url_encode(&secret);
        let token_env = sign_setup_token_with_env_secret(
            &secret_b64,
            &SetupTokenPayload {
                nonce: "n".into(),
                expires_at_ms: now + 1,
                purpose: None,
            },
        )
        .unwrap();
        assert!(verify_setup_token(
            &secret,
            &token_env,
            "n",
            now + 1,
            None,
            now
        ));
        assert!(matches!(
            sign_setup_token_with_env_secret("YQ==", &payload),
            Err(SecurityError::InvalidSessionSecret)
        ));
    }

    #[test]
    fn cabecalhos_de_cookie_do_senda() {
        assert_eq!(
            session_cookie_header("tok", false),
            "keller_session=tok; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"
        );
        assert!(session_cookie_header("tok", true).ends_with("; Secure"));
        assert_eq!(
            clear_trusted_device_cookie_header(false),
            "keller_trusted=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        );
        assert_eq!(
            clear_session_cookie_headers(false),
            [
                "atrium_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_owned(),
                "keller_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_owned(),
            ]
        );
        assert!(trusted_device_cookie_header("t", false).starts_with("keller_trusted=t;"));
    }
}
