//! Lock de instância única por diretório de dados, portado de `server.mjs`.
//!
//! O arquivo fica FORA do diretório de dados, em `os.tmpdir()`
//! (`std::env::temp_dir()`), com nome
//! `atrium-instance-<16 primeiros hex de sha256(caminho absoluto do data dir)>.lock`.
//! O conteúdo é o PID decimal do processo dono — exatamente o formato lido
//! pelo Senda (`Number(readFileSync(lockFile, 'utf8').trim())`).
//!
//! Aquisição: `create_new` exclusivo (modo 0600). Se o arquivo já existe, a
//! recuperação de lock órfão é serializada por um diretório
//! `<lock>.takeover` (tentativas com espera, como os 40 × 50 ms do Senda);
//! o PID é lido e consultado. PID vivo recusa o boot com
//! [`SecurityError::InstanceLocked`] (mensagem com PID, como
//! `[ATRIUM_INSTANCE_LOCKED]`); PID morto remove o lock e recria. Conteúdo
//! sem PID positivo verificável recusa a recuperação automática (falha
//! fechada). O guard mantém `owner`, `token` local e `pid`; a liberação segura
//! só remove o arquivo se ele ainda contiver o próprio PID, e
//! [`InstanceLock::release_with_token`] exige o token do guard (evita
//! liberação por engano/droga dupla).
//!
//! Diferenças documentadas: o Senda lê o PID com `Number()` (aceita `0x10`,
//! `1e3`, negativo); aqui só inteiro decimal positivo é aceito. Um lock com
//! o PID do próprio processo é tratado como vivo (exclusividade também entre
//! chamadas no mesmo processo). No Linux a vida do PID é verificada por
//! `/proc/<pid>`; em outros Unix há fallback `kill -0`; nas demais
//! plataformas a verificação falha fechada (considera vivo).
//!
//! Riscos operacionais conhecidos (herdados do Senda, documentados em
//! `docs/API.md`):
//! - processo zumbi no Linux continua existindo em `/proc/<pid>` e é tratado
//!   como vivo (fail-closed); exige limpeza manual do lock após colher o zumbi;
//! - se o processo cair entre criar `<lock>.takeover` e removê-lo, o diretório
//!   fica órfão e os boots seguintes falham fechados (`InstanceLockUnavailable`)
//!   após as tentativas; o Senda tem o mesmo comportamento e a limpeza é
//!   manual (`rm -rf <lock>.takeover`) depois de confirmar que não há instância
//!   em recuperação;
//! - no Windows `process_is_alive` é fail-closed (não recupera lock órfão);
//! - em Unix não-Linux o fallback usa o comando externo `kill -0` do `PATH`;
//! - em Linux com `/proc` oculto (`hidepid=2`) um PID de outro usuário pode
//!   aparecer como inexistente; o arquivo 0600 normalmente impede a leitura e
//!   o caminho vira `InstanceLockUnverifiable` (fail-closed).

use crate::encoding::hex_lower;
use crate::error::{Result, SecurityError};
use crate::fs_hardening::read_bytes_limited_no_symlink;
use crate::tokens::{constant_time_eq_str, random_bytes, random_token_base64url, sha256_hex};
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Teto seguro de leitura do arquivo de lock (apenas um PID decimal).
const MAX_INSTANCE_LOCK_BYTES: usize = 64;

/// Prefixo do arquivo de lock no diretório temporário.
pub const INSTANCE_LOCK_PREFIX: &str = "atrium-instance-";
/// Sufixo do arquivo de lock.
pub const INSTANCE_LOCK_SUFFIX: &str = ".lock";
/// Sufixo do diretório de serialização da recuperação.
pub const INSTANCE_TAKEOVER_SUFFIX: &str = ".takeover";
/// Rótulo de dono padrão do guard.
pub const DEFAULT_OWNER: &str = "atrium-server";
/// Tentativas padrão para adquirir o diretório de takeover.
pub const DEFAULT_TAKEOVER_ATTEMPTS: u32 = 40;
/// Espera padrão entre tentativas de takeover (50 ms, como no Senda).
pub const DEFAULT_TAKEOVER_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Caminho absoluto normalizado lexicalmente (resolve `.` e `..`, sem
/// resolver symlinks, como `path.resolve` do Node).
pub fn lexical_absolute_path(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(current) => current.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        normalized.push(".");
    }
    normalized
}

enum LockPathPart {
    Root,
    Prefix(std::ffi::OsString),
    Normal(std::ffi::OsString),
    Parent,
    Cur,
}

fn decompose_lock_path(path: &Path) -> Vec<LockPathPart> {
    path.components()
        .map(|component| match component {
            Component::Prefix(prefix) => LockPathPart::Prefix(prefix.as_os_str().to_os_string()),
            Component::RootDir => LockPathPart::Root,
            Component::CurDir => LockPathPart::Cur,
            Component::ParentDir => LockPathPart::Parent,
            Component::Normal(name) => LockPathPart::Normal(name.to_os_string()),
        })
        .collect()
}

/// Resolve o caminho real do diretório (seguindo links de forma controlada,
/// com limite de saltos) para que aliases por link simbólico convirjam para o
/// mesmo hash de trava. Em erro/ausência mantém o caminho absoluto lexical.
fn resolve_lock_hash_path(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(current) => current.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    let mut pending: std::collections::VecDeque<LockPathPart> =
        decompose_lock_path(&absolute).into_iter().collect();
    let mut resolved = PathBuf::new();
    let mut symlink_hops = 0usize;
    while let Some(part) = pending.pop_front() {
        match part {
            LockPathPart::Cur => {}
            LockPathPart::Root => resolved.push(std::path::MAIN_SEPARATOR.to_string()),
            LockPathPart::Prefix(prefix) => resolved.push(prefix),
            LockPathPart::Parent => {
                let _ = resolved.pop();
            }
            LockPathPart::Normal(name) => {
                let candidate = resolved.join(&name);
                match fs::symlink_metadata(&candidate) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        if symlink_hops >= 40 {
                            return lexical_absolute_path(path);
                        }
                        symlink_hops += 1;
                        let Ok(target) = fs::read_link(&candidate) else {
                            return lexical_absolute_path(path);
                        };
                        if target.is_absolute() {
                            resolved = PathBuf::new();
                        }
                        let target_parts = decompose_lock_path(&target);
                        for part in target_parts.into_iter().rev() {
                            pending.push_front(part);
                        }
                    }
                    Ok(_) => resolved = candidate,
                    Err(error) if error.kind() == ErrorKind::NotFound => resolved = candidate,
                    Err(_) => return lexical_absolute_path(path),
                }
            }
        }
    }
    if resolved.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        resolved
    }
}

fn instance_lock_hash_text(path_text: &str, lowercase_path: bool) -> String {
    let normalized = if lowercase_path {
        path_text.to_lowercase()
    } else {
        path_text.to_owned()
    };
    let digest = sha256_hex(normalized.as_bytes());
    digest[..16].to_owned()
}

/// Hash de 16 hex (primeiros 64 bits do SHA-256) do caminho absoluto real do
/// data dir. Aliases simbólicos existentes resolvem para o mesmo hash; no
/// Windows a caixa do caminho é normalizada.
pub fn instance_lock_hash(data_directory: &Path) -> String {
    let resolved = resolve_lock_hash_path(data_directory);
    let path_text = resolved.to_string_lossy();
    instance_lock_hash_text(&path_text, cfg!(windows))
}

/// Caminho do arquivo de lock no diretório temporário do sistema.
pub fn instance_lock_path(data_directory: &Path) -> PathBuf {
    std::env::temp_dir().join(format!(
        "{INSTANCE_LOCK_PREFIX}{}{INSTANCE_LOCK_SUFFIX}",
        instance_lock_hash(data_directory)
    ))
}

/// Caminho do diretório de takeover correspondente (~`.takeover`).
pub fn instance_takeover_path(data_directory: &Path) -> PathBuf {
    let lock = instance_lock_path(data_directory);
    let mut name = lock.as_os_str().to_os_string();
    name.push(INSTANCE_TAKEOVER_SUFFIX);
    PathBuf::from(name)
}

/// Opções do lock (dono lógico e ajustes de espera do takeover).
#[derive(Debug, Clone)]
pub struct InstanceLockOptions {
    /// Rótulo do dono do guard (informativo; o arquivo guarda apenas o PID).
    pub owner: String,
    /// Número de tentativas de criar o diretório de takeover.
    pub takeover_attempts: u32,
    /// Espera entre tentativas de takeover.
    pub takeover_retry_delay: Duration,
}

impl Default for InstanceLockOptions {
    fn default() -> Self {
        Self {
            owner: DEFAULT_OWNER.to_owned(),
            takeover_attempts: DEFAULT_TAKEOVER_ATTEMPTS,
            takeover_retry_delay: DEFAULT_TAKEOVER_RETRY_DELAY,
        }
    }
}

impl InstanceLockOptions {
    /// Opções padrão do Senda.
    pub fn new() -> Self {
        Self::default()
    }

    /// Define o rótulo de dono.
    pub fn with_owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = owner.into();
        self
    }

    /// Ajusta tentativas/espera do takeover (útil em testes).
    pub fn with_takeover_retries(mut self, attempts: u32, delay: Duration) -> Self {
        self.takeover_attempts = attempts.max(1);
        self.takeover_retry_delay = delay;
        self
    }
}

/// Guarda do lock de instância; libera no `Drop` (equivalente ao
/// `releaseInstanceLock` no `process.on('exit')` do Senda). O servidor deve
/// chamar [`InstanceLock::release`] em SIGINT/SIGTERM antes de encerrar, se
/// quiser liberar antes do exit. `Debug` redige o token local.
pub struct InstanceLock {
    lock_path: PathBuf,
    takeover_path: PathBuf,
    pid: i64,
    owner: String,
    token: String,
    active: bool,
}

impl fmt::Debug for InstanceLock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InstanceLock")
            .field("lock_path", &self.lock_path)
            .field("takeover_path", &self.takeover_path)
            .field("pid", &self.pid)
            .field("owner", &self.owner)
            .field("token", &"<redigido>")
            .field("active", &self.active)
            .finish()
    }
}

struct TakeoverGuard {
    path: PathBuf,
}

impl Drop for TakeoverGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.path);
    }
}

impl TakeoverGuard {
    fn acquire(path: &Path, options: &InstanceLockOptions) -> Result<Self> {
        let attempts = options.takeover_attempts.max(1);
        for attempt in 0..attempts {
            match create_private_dir(path) {
                Ok(()) => {
                    return Ok(Self {
                        path: path.to_path_buf(),
                    })
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    if attempt + 1 >= attempts {
                        return Err(SecurityError::InstanceLockUnavailable(
                            "recuperação da trava já está em andamento (takeover ocupado)".into(),
                        ));
                    }
                    std::thread::sleep(options.takeover_retry_delay);
                }
                Err(error) => return Err(SecurityError::SecurityIo(error.to_string())),
            }
        }
        Err(SecurityError::InstanceLockUnavailable(
            "não foi possível adquirir o takeover".into(),
        ))
    }
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn current_pid() -> i64 {
    i64::from(std::process::id())
}

fn parse_pid(content: &str) -> Option<i64> {
    let trimmed = content.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let pid = trimmed.parse::<i64>().ok()?;
    if pid > 0 {
        Some(pid)
    } else {
        None
    }
}

fn read_lock_content_limited(lock_path: &Path) -> std::io::Result<String> {
    let bytes = read_bytes_limited_no_symlink(lock_path, MAX_INSTANCE_LOCK_BYTES)?;
    String::from_utf8(bytes)
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "lock com UTF-8 inválido"))
}

fn read_lock_content_with_retry_impl<F>(mut read: F) -> std::io::Result<String>
where
    F: FnMut() -> std::io::Result<String>,
{
    for attempt in 0..3 {
        let content = read()?;
        if !content.trim().is_empty() || attempt == 2 {
            return Ok(content);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(String::new())
}

fn read_lock_content_with_retry(lock_path: &Path) -> std::io::Result<String> {
    read_lock_content_with_retry_impl(|| read_lock_content_limited(lock_path))
}

fn try_create_lock(lock_path: &Path, pid: i64) -> std::io::Result<()> {
    let pid_text = pid.to_string();
    // Grava o PID em arquivo temporário 0600 e vincula atomicamente via
    // `hard_link` para eliminar a micro-janela de arquivo com 0 bytes.
    let suffix = hex_lower(&random_bytes(6));
    if let Some(file_name) = lock_path.file_name().and_then(|name| name.to_str()) {
        let temporary = lock_path.with_file_name(format!("{file_name}.tmp-{suffix}"));
        let mut temp_opts = OpenOptions::new();
        temp_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            temp_opts.mode(0o600);
        }
        if let Ok(mut file) = temp_opts.open(&temporary) {
            let write_res = file
                .write_all(pid_text.as_bytes())
                .and_then(|_| file.sync_all());
            drop(file);
            if let Err(error) = write_res {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
            let link_res = fs::hard_link(&temporary, lock_path);
            let _ = fs::remove_file(&temporary);
            match link_res {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => return Err(error),
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::Unsupported | ErrorKind::PermissionDenied
                    ) =>
                {
                    // Fallback abaixo para filesystems sem suporte a hard_link.
                }
                Err(error) => return Err(error),
            }
        }
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(lock_path)?;
    let result = file
        .write_all(pid_text.as_bytes())
        .and_then(|_| file.sync_all());
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(lock_path);
        return Err(error);
    }
    Ok(())
}

/// Verifica se o PID está vivo.
///
/// Linux: existência de `/proc/<pid>` (permissão negada conta como vivo;
/// qualquer erro inesperado falha fechado como vivo). Outros Unix: `kill -0`
/// (falha só é "morto" quando o stderr indica processo inexistente). Demais
/// plataformas: falha fechada (vivo).
pub fn process_is_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    if pid == current_pid() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        match fs::metadata(format!("/proc/{pid}")) {
            Ok(_) => true,
            Err(error) if error.kind() == ErrorKind::NotFound => false,
            Err(error) if error.kind() == ErrorKind::PermissionDenied => true,
            Err(_) => true,
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::process::Command;
        let kill_bin = if Path::new("/bin/kill").is_file() {
            "/bin/kill"
        } else {
            "kill"
        };
        match Command::new(kill_bin)
            .env("LC_ALL", "C")
            .arg("-0")
            .arg(pid.to_string())
            .output()
        {
            Ok(output) if output.status.success() => true,
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
                !stderr.contains("no such process")
            }
            Err(_) => true,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

impl InstanceLock {
    /// Adquire o lock com as opções padrão do Senda.
    pub fn acquire(data_directory: &Path) -> Result<Self> {
        Self::acquire_with_options(data_directory, &InstanceLockOptions::default())
    }

    /// Adquire o lock com opções explícitas.
    pub fn acquire_with_options(
        data_directory: &Path,
        options: &InstanceLockOptions,
    ) -> Result<Self> {
        let lock_path = instance_lock_path(data_directory);
        let takeover_path = instance_takeover_path(data_directory);
        let pid = current_pid();
        let token = random_token_base64url(16)?;
        match try_create_lock(&lock_path, pid) {
            Ok(()) => {
                return Ok(Self {
                    lock_path,
                    takeover_path,
                    pid,
                    owner: options.owner.clone(),
                    token,
                    active: true,
                });
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(SecurityError::SecurityIo(error.to_string())),
        }

        // Serializa a recuperação de lock órfão; se o takeover está ocupado
        // além das tentativas, falha fechada (como o EEXIST do Senda).
        let _takeover = TakeoverGuard::acquire(&takeover_path, options)?;

        // Senda trata erro de leitura (ou symlink/FIFO/excesso) como PID 0 => recusa recuperação.
        let content = read_lock_content_with_retry(&lock_path).unwrap_or_default();
        let holder_pid = parse_pid(&content).ok_or(SecurityError::InstanceLockUnverifiable)?;
        if process_is_alive(holder_pid) {
            return Err(SecurityError::InstanceLocked { holder_pid });
        }
        match fs::remove_file(&lock_path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(SecurityError::SecurityIo(error.to_string())),
        }
        match try_create_lock(&lock_path, pid) {
            Ok(()) => Ok(Self {
                lock_path,
                takeover_path,
                pid,
                owner: options.owner.clone(),
                token,
                active: true,
            }),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let content = read_lock_content_with_retry(&lock_path).unwrap_or_default();
                match parse_pid(&content) {
                    Some(holder_pid) if process_is_alive(holder_pid) => {
                        Err(SecurityError::InstanceLocked { holder_pid })
                    }
                    _ => Err(SecurityError::InstanceLockUnavailable(
                        "outro processo recriou a trava durante a recuperação".into(),
                    )),
                }
            }
            Err(error) => Err(SecurityError::SecurityIo(error.to_string())),
        }
    }

    /// PID gravado no lock (o do próprio processo).
    pub fn pid(&self) -> i64 {
        self.pid
    }

    /// Rótulo lógico do dono.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Token local de ownership do guard.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Caminho do arquivo de lock.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Caminho do diretório de takeover correspondente.
    pub fn takeover_path(&self) -> &Path {
        &self.takeover_path
    }

    /// `true` enquanto este guard ainda detém o lock.
    pub fn is_held(&self) -> bool {
        self.active
    }

    /// Libera o lock de forma segura: só remove o arquivo se ele ainda contiver
    /// o próprio PID. Idempotente; devolve `true` se removeu agora.
    pub fn release(&mut self) -> Result<bool> {
        self.release_inner(None)
    }

    /// Libera somente se o token apresentado coincidir com o do guard (tempo
    /// constante). Token errado não libera e mantém o guard ativo.
    pub fn release_with_token(&mut self, token: &str) -> Result<bool> {
        self.release_inner(Some(token))
    }

    fn release_inner(&mut self, token: Option<&str>) -> Result<bool> {
        if !self.active {
            return Ok(false);
        }
        if let Some(token) = token {
            if !constant_time_eq_str(token, &self.token) {
                return Ok(false);
            }
        }
        let content = match read_lock_content_limited(&self.lock_path) {
            Ok(content) => content,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                self.active = false;
                return Ok(false);
            }
            Err(error) => return Err(SecurityError::SecurityIo(error.to_string())),
        };
        if parse_pid(&content) != Some(self.pid) {
            // O arquivo foi substituído por outra instância: não tocar.
            self.active = false;
            return Ok(false);
        }
        match fs::remove_file(&self.lock_path) {
            Ok(()) => {
                self.active = false;
                Ok(true)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                self.active = false;
                Ok(false)
            }
            Err(error) => Err(SecurityError::SecurityIo(error.to_string())),
        }
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use tempfile::tempdir;

    fn cleanup(lock_path: &Path, takeover_path: &Path) {
        let _ = fs::remove_file(lock_path);
        let _ = fs::remove_dir(takeover_path);
    }

    #[test]
    fn caminho_e_hash_do_data_dir() {
        let directory = tempdir().unwrap();
        let normalized_path = lexical_absolute_path(directory.path());
        let resolved_path = resolve_lock_hash_path(&normalized_path);
        let hash = instance_lock_hash(directory.path());
        assert_eq!(hash.len(), 16);
        assert!(hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let expected_hash =
            instance_lock_hash_text(&resolved_path.to_string_lossy(), cfg!(windows));
        let expected = format!("atrium-instance-{expected_hash}.lock");
        let lock = instance_lock_path(directory.path());
        assert_eq!(lock.parent(), Some(std::env::temp_dir().as_path()));
        assert_eq!(lock.file_name().unwrap().to_string_lossy(), expected);
        let takeover = instance_takeover_path(directory.path());
        assert_eq!(
            takeover.file_name().unwrap().to_string_lossy(),
            format!("{expected}.takeover")
        );
        // Normalização lexical de `.` e `..`.
        let with_dots = directory.path().join("sub").join("..").join(".");
        assert_eq!(instance_lock_hash(&with_dots), hash);
        let other = tempdir().unwrap();
        assert_ne!(instance_lock_hash(other.path()), hash);
    }

    #[test]
    fn aquisicao_exclusiva_liberacao_e_token() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        let takeover_path = instance_takeover_path(directory.path());
        cleanup(&lock_path, &takeover_path);

        let mut lock = InstanceLock::acquire(directory.path()).unwrap();
        assert_eq!(lock.pid(), i64::from(std::process::id()));
        assert_eq!(lock.owner(), DEFAULT_OWNER);
        assert_eq!(lock.token().len(), 22); // 16 bytes base64url
        let debug = format!("{lock:?}");
        assert!(debug.contains("<redigido>"));
        assert!(!debug.contains(lock.token()));
        assert!(lock.is_held());
        assert_eq!(lock.lock_path(), lock_path.as_path());
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap().trim(),
            std::process::id().to_string()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Segundo guard no mesmo processo/diretório é recusado com PID vivo.
        let err = InstanceLock::acquire(directory.path()).unwrap_err();
        assert!(matches!(
            err,
            SecurityError::InstanceLocked { holder_pid } if holder_pid == i64::from(std::process::id())
        ));
        assert!(err
            .to_string()
            .contains("já está em execução neste diretório de dados"));
        assert!(lock_path.exists());

        // Token errado não libera nem desativa o guard.
        assert!(!lock.release_with_token("token-errado").unwrap());
        assert!(lock.is_held());
        assert!(lock_path.exists());
        // Token correto libera e remove o arquivo.
        let token = lock.token().to_owned();
        assert!(lock.release_with_token(&token).unwrap());
        assert!(!lock.is_held());
        assert!(!lock_path.exists());
        // Dupla liberação é no-op.
        assert!(!lock.release_with_token(&token).unwrap());
        assert!(!lock.release().unwrap());

        // Reaquisição após liberar funciona; Drop libera automaticamente.
        let lock2 = InstanceLock::acquire(directory.path()).unwrap();
        assert!(lock_path.exists());
        drop(lock2);
        assert!(!lock_path.exists());
        cleanup(&lock_path, &takeover_path);
    }

    #[test]
    fn liberacao_segura_nao_remove_lock_de_outro_pid() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        let takeover_path = instance_takeover_path(directory.path());
        cleanup(&lock_path, &takeover_path);
        let mut lock = InstanceLock::acquire(directory.path()).unwrap();
        // Simula que outra instância substituiu o arquivo.
        fs::write(&lock_path, "999999").unwrap();
        assert!(!lock.release().unwrap());
        assert!(!lock.is_held());
        assert_eq!(fs::read_to_string(&lock_path).unwrap().trim(), "999999");
        cleanup(&lock_path, &takeover_path);
    }

    #[test]
    fn lock_orfao_recuperado_e_takeover_ocupado_falha_fechado() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        let takeover_path = instance_takeover_path(directory.path());
        cleanup(&lock_path, &takeover_path);

        // PID inexistente (acima do máximo do Linux): lock órfão recuperado.
        fs::write(&lock_path, "4294967295").unwrap();
        assert!(!process_is_alive(4_294_967_295));
        let options = InstanceLockOptions::new().with_owner("teste-sintetico");
        let mut lock = InstanceLock::acquire_with_options(directory.path(), &options).unwrap();
        assert_eq!(lock.owner(), "teste-sintetico");
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap().trim(),
            std::process::id().to_string()
        );
        assert!(
            !takeover_path.exists(),
            "takeover deve ser removido ao final"
        );
        lock.release().unwrap();

        // Takeover já ocupado: após esgotar tentativas, falha fechado e não toca no lock.
        fs::write(&lock_path, "4294967295").unwrap();
        fs::create_dir(&takeover_path).unwrap();
        let fast = InstanceLockOptions::new().with_takeover_retries(2, Duration::from_millis(1));
        let err = InstanceLock::acquire_with_options(directory.path(), &fast).unwrap_err();
        assert!(matches!(err, SecurityError::InstanceLockUnavailable(_)));
        assert_eq!(fs::read_to_string(&lock_path).unwrap().trim(), "4294967295");
        assert!(takeover_path.exists());
        cleanup(&lock_path, &takeover_path);

        // Conteúdo sem PID verificável: recusa recuperação e preserva o lock.
        for invalid in ["", "abc", "0", "-12", "1.5"] {
            fs::write(&lock_path, invalid).unwrap();
            let err = InstanceLock::acquire_with_options(directory.path(), &fast).unwrap_err();
            assert!(
                matches!(err, SecurityError::InstanceLockUnverifiable),
                "conteúdo={invalid:?}"
            );
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), invalid);
            assert!(!takeover_path.exists());
        }
        cleanup(&lock_path, &takeover_path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zumbi_e_tratado_como_vivo_ate_ser_colhido() {
        use std::process::Command;
        let mut child = Command::new("sh").arg("-c").arg("exit 0").spawn().unwrap();
        let pid = i64::from(child.id());
        // Espera o processo terminar sem colhê-lo (fica zumbi no /proc).
        let mut zombie_ready = false;
        for _ in 0..200 {
            if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
                if stat.split_whitespace().nth(2) == Some("Z") {
                    zombie_ready = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if zombie_ready {
            // Mesmo zumbi é fail-closed (existência em /proc), como o
            // process.kill(pid, 0) do Senda.
            assert!(process_is_alive(pid));
        }
        let _ = child.wait();
        // Depois de colhido e reaped, o PID deixa de existir.
        assert!(!process_is_alive(pid));
    }

    #[test]
    fn concorrencia_no_mesmo_diretorio_tem_um_vencedor() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        let takeover_path = instance_takeover_path(directory.path());
        cleanup(&lock_path, &takeover_path);
        // Lock órfão inicial: todos os candidatos disputam a recuperação.
        fs::write(&lock_path, "4294967295").unwrap();
        let threads = 8usize;
        let barrier = Barrier::new(threads);
        let options =
            InstanceLockOptions::new().with_takeover_retries(200, Duration::from_millis(2));
        let results: Vec<std::result::Result<InstanceLock, SecurityError>> =
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for _ in 0..threads {
                    let data = directory.path().to_path_buf();
                    let opts = options.clone();
                    let barrier = &barrier;
                    handles.push(scope.spawn(move || {
                        barrier.wait();
                        InstanceLock::acquire_with_options(&data, &opts)
                    }));
                }
                handles
                    .into_iter()
                    .map(|handle| {
                        handle.join().unwrap_or_else(|_| {
                            Err(SecurityError::InstanceLockUnavailable(
                                "panic na thread".into(),
                            ))
                        })
                    })
                    .collect()
            });
        let winners: Vec<&InstanceLock> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(winners.len(), 1, "exatamente um vencedor");
        let losers = results.len() - winners.len();
        assert_eq!(losers, threads - 1);
        for result in &results {
            if let Err(error) = result {
                match error {
                    SecurityError::InstanceLocked { holder_pid } => {
                        assert_eq!(*holder_pid, i64::from(std::process::id()));
                    }
                    SecurityError::InstanceLockUnavailable(_) => {}
                    other => panic!("erro inesperado: {other:?}"),
                }
            }
        }
        // O vencedor mantém o lock; ao sair, libera.
        drop(results);
        assert!(!lock_path.exists());
        cleanup(&lock_path, &takeover_path);
    }

    #[cfg(unix)]
    #[test]
    fn hash_resolve_symlink_ancestral_e_final_para_o_mesmo_destino() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let real = dir.path().join("real");
        let sub = real.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let alias = dir.path().join("alias");
        symlink(&real, &alias).unwrap();
        let alias_sub = alias.join("sub");
        assert_eq!(instance_lock_hash(&sub), instance_lock_hash(&alias_sub));
        let alias_sub_final = dir.path().join("alias-sub-final");
        symlink(&sub, &alias_sub_final).unwrap();
        assert_eq!(
            instance_lock_hash(&sub),
            instance_lock_hash(&alias_sub_final)
        );
    }

    #[test]
    fn r3b1_hash_coincide_para_caminho_legitimo_com_parent_dir_e_normalizado() {
        let dir = tempdir().unwrap();
        let base_sub = dir.path().join("base").join("sub");
        let base_real = dir.path().join("base").join("real_dir");
        fs::create_dir_all(&base_sub).unwrap();
        fs::create_dir_all(&base_real).unwrap();

        let via_parent = base_real.join("..").join("sub");
        let normalized = lexical_absolute_path(&via_parent);
        assert_eq!(normalized, lexical_absolute_path(&base_sub));
        assert_eq!(
            instance_lock_hash(&via_parent),
            instance_lock_hash(&base_sub)
        );
        assert_eq!(
            instance_lock_hash(&via_parent),
            instance_lock_hash(&normalized)
        );

        let via_parent_new = base_real.join("..").join("novo");
        let direct_new = dir.path().join("base").join("novo");
        assert_eq!(
            instance_lock_hash(&via_parent_new),
            instance_lock_hash(&direct_new)
        );
    }

    #[test]
    fn s1_hash_windows_normaliza_caixa_do_caminho() {
        assert_eq!(
            instance_lock_hash_text("C:\\Data\\Atrium", true),
            instance_lock_hash_text("c:\\data\\atrium", true)
        );
        assert_ne!(
            instance_lock_hash_text("C:\\Data\\Atrium", false),
            instance_lock_hash_text("c:\\data\\atrium", false)
        );
        let some_dir = tempdir().unwrap();
        let expected = instance_lock_hash_text(
            &resolve_lock_hash_path(some_dir.path()).to_string_lossy(),
            cfg!(windows),
        );
        assert_eq!(instance_lock_hash(some_dir.path()), expected);
    }

    #[test]
    fn s1_hard_link_atomico_concorrente_tem_um_vencedor_e_conteudo_integro() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        let takeover_path = instance_takeover_path(directory.path());
        cleanup(&lock_path, &takeover_path);
        let threads = 8usize;
        let barrier = Barrier::new(threads);
        let pid = current_pid();
        let results: Vec<std::io::Result<()>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..threads {
                let lock_path = lock_path.clone();
                let barrier = &barrier;
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    try_create_lock(&lock_path, pid)
                }));
            }
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|_| Err(std::io::Error::other("panic na thread")))
                })
                .collect()
        });
        let winners = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(winners, 1, "hard_link deve ter exatamente um vencedor");
        for result in &results {
            if let Err(error) = result {
                assert_eq!(error.kind(), ErrorKind::AlreadyExists);
            }
        }
        let content = fs::read_to_string(&lock_path).unwrap();
        assert_eq!(content.trim(), pid.to_string());
        assert!(!content.is_empty());
        let lock_name = lock_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let temp_prefix = format!("{lock_name}.tmp-");
        let leftovers: Vec<String> = fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(&temp_prefix))
            .collect();
        assert!(leftovers.is_empty(), "temporários órfãos: {leftovers:?}");
        cleanup(&lock_path, &takeover_path);
    }

    #[test]
    fn s1_leitura_de_conteudo_vazio_faz_retry_ate_preencher() {
        use std::cell::Cell;
        use std::collections::VecDeque;

        let mut sequence = VecDeque::from([Ok(String::new()), Ok("4242".to_string())]);
        let calls = Cell::new(0usize);
        let content = read_lock_content_with_retry_impl(|| {
            calls.set(calls.get() + 1);
            sequence.pop_front().unwrap_or_else(|| Ok(String::new()))
        })
        .unwrap();
        assert_eq!(content, "4242");
        assert_eq!(calls.get(), 2, "leitura vazia deve tentar novamente");

        let mut empty = VecDeque::from([Ok(String::new()), Ok(String::new()), Ok(String::new())]);
        let calls = Cell::new(0usize);
        let content = read_lock_content_with_retry_impl(|| {
            calls.set(calls.get() + 1);
            empty.pop_front().unwrap_or_else(|| Ok(String::new()))
        })
        .unwrap();
        assert!(content.is_empty());
        assert_eq!(calls.get(), 3);

        let calls = Cell::new(0usize);
        let error = read_lock_content_with_retry_impl(|| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::new(ErrorKind::InvalidInput, "symlink"))
        })
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(calls.get(), 1);
    }
}
