//! Lock de instância única por diretório de dados.
//!
//! A trava principal fica **dentro do diretório de dados**, em
//! [`INSTANCE_DATA_LOCK_FILE`], com trava exclusiva do SO (`File::try_lock`). Ela
//! não depende de `%TEMP%`, é liberada pelo SO quando o processo morre (inclusive em
//! encerramento forçado) e o arquivo nunca é apagado. Para que remover o arquivo não
//! abra caminho a uma segunda instância:
//! - no Unix, o próprio diretório de dados também é travado;
//! - no Windows, o arquivo é aberto sem `FILE_SHARE_DELETE`, e o SO recusa apagá-lo.
//!
//! [`INSTANCE_DATA_PID_FILE`] guarda o PID do dono, só para a mensagem de erro: no
//! Windows o conteúdo de um arquivo travado não pode ser lido por outro processo.
//!
//! # Compatibilidade com a beta.1, a beta.2 e o Senda
//!
//! Essas versões só conhecem `atrium-instance-<hash>.lock` no diretório temporário,
//! com o PID decimal. Depois da trava principal, o mesmo arquivo é criado aqui para que
//! elas reconheçam esta instância e para que esta as reconheça:
//! - PID vivo gravado por elas => [`SecurityError::InstanceLocked`];
//! - PID morto => sobra recuperada, sob o diretório `<lock>.takeover` que elas usam;
//! - conteúdo sem PID, symlink ou takeover ocupado => falha fechada.
//!
//! No Unix, o arquivo compatível também fica travado pelo SO: a trava da pasta não cobre
//! outra pasta colocada no mesmo caminho com o aplicativo aberto (restauração de cópia).
//!
//! O arquivo criado por esta versão tem, depois do PID, um sufixo só de espaços
//! ([`COMPAT_SIGNATURE`]) que as versões antigas ignoram (`trim`). Com a trava principal
//! livre, uma sobra assim, sem trava, é de um processo morto e é recuperada mesmo que o PID já
//! pertença a outro programa. Uma versão antiga que use outro `%TEMP%` não pode ser
//! detectada; é a limitação que motivou a trava no diretório de dados.
//!
//! A vida de um PID antigo é verificada por `/proc/<pid>` no Linux, `kill -0` em outros
//! Unix e `tasklist` no Windows; consulta que falha conta como vivo.

use crate::encoding::hex_lower;
use crate::error::{Result, SecurityError};
use crate::fs_hardening::read_bytes_limited_no_symlink;
use crate::tokens::{constant_time_eq_str, random_bytes, random_token_base64url, sha256_hex};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Teto de leitura dos arquivos de PID, igual ao da beta.2.
const MAX_INSTANCE_LOCK_BYTES: usize = 64;
/// Arquivo da trava do SO dentro do diretório de dados.
pub const INSTANCE_DATA_LOCK_FILE: &str = "atrium-instance.lock";
/// PID do dono da trava, informativo, dentro do diretório de dados.
pub const INSTANCE_DATA_PID_FILE: &str = "atrium-instance.pid";
/// Sufixo invisível para as versões antigas que identifica o lock desta versão.
const COMPAT_SIGNATURE: &str = "\n \n\t\n";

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

/// Caminho do lock compatível com versões antigas, no diretório temporário do sistema.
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

/// Caminho da trava principal, dentro do diretório de dados.
pub fn instance_data_lock_path(data_directory: &Path) -> PathBuf {
    data_directory.join(INSTANCE_DATA_LOCK_FILE)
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
    pid_path: PathBuf,
    pid: i64,
    owner: String,
    token: String,
    /// Travas do SO; `None` depois de liberar. Soltas por último.
    data_lock: Option<DataDirLock>,
}

/// Arquivos abertos com a trava exclusiva do SO sobre o diretório de dados.
struct DataDirLock {
    files: Vec<File>,
}

impl Drop for DataDirLock {
    /// Destrava explicitamente: no Unix, um processo filho em criação herda o descritor
    /// até o `exec`, e só fechar o arquivo aqui deixaria a trava presa a ele.
    fn drop(&mut self) {
        for file in self.files.iter().rev() {
            let _ = file.unlock();
        }
    }
}

impl DataDirLock {
    /// `Ok(None)` quando outro dono já segura a trava.
    fn try_acquire(data_directory: &Path) -> Result<Option<Self>> {
        let mut held = Self {
            files: Vec::with_capacity(2),
        };
        // Sistemas de arquivos que não travam diretórios (ex.: NFS) ficam só com a
        // trava do arquivo.
        #[cfg(unix)]
        if let Ok(directory) = File::open(data_directory) {
            match directory.try_lock() {
                Ok(()) => held.files.push(directory),
                Err(TryLockError::WouldBlock) => return Ok(None),
                Err(TryLockError::Error(_)) => {}
            }
        }
        let path = instance_data_lock_path(data_directory);
        ensure_lock_path_is_regular_or_absent(&path)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x1;
            const FILE_SHARE_WRITE: u32 = 0x2;
            options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        let file = options
            .open(&path)
            .map_err(|error| SecurityError::SecurityIo(error.to_string()))?;
        match file.try_lock() {
            Ok(()) => held.files.push(file),
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(error)) => {
                return Err(SecurityError::SecurityIo(error.to_string()))
            }
        }
        Ok(Some(held))
    }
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
            .field("held", &self.is_held())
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

fn compat_lock_content(pid: i64) -> String {
    format!("{pid}{COMPAT_SIGNATURE}")
}

/// Sobra do lock compatível deixada por esta versão (nunca por uma antiga).
fn is_own_format(content: &str) -> bool {
    content
        .strip_suffix(COMPAT_SIGNATURE)
        .is_some_and(|pid| parse_pid(pid).is_some())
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

/// Mantém o arquivo travado no Unix. No Windows ele é fechado: travado, as versões antigas
/// não leriam o PID, e a pasta de dados já não pode ser trocada com o app aberto.
fn hold(file: File) -> Option<File> {
    #[cfg(unix)]
    let _ = file.try_lock();
    cfg!(unix).then_some(file)
}

/// Cria o arquivo com o conteúdo e o devolve se ele ficou travado (ver [`hold`]).
fn try_create_lock(lock_path: &Path, content: &str) -> std::io::Result<Option<File>> {
    // Grava o conteúdo em arquivo temporário 0600 e vincula atomicamente via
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
                .write_all(content.as_bytes())
                .and_then(|_| file.sync_all());
            // Travado antes de aparecer com o nome final.
            let file = hold(file);
            if let Err(error) = write_res {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
            let link_res = fs::hard_link(&temporary, lock_path);
            let _ = fs::remove_file(&temporary);
            match link_res {
                Ok(()) => return Ok(file),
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
        .write_all(content.as_bytes())
        .and_then(|_| file.sync_all());
    let file = hold(file);
    if let Err(error) = result {
        let _ = fs::remove_file(lock_path);
        return Err(error);
    }
    Ok(file)
}

fn ensure_lock_path_is_regular_or_absent(lock_path: &Path) -> Result<()> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            Err(SecurityError::InstanceLockUnverifiable)
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SecurityError::SecurityIo(error.to_string())),
    }
}

/// Verifica se o PID está vivo.
///
/// Linux: existência de `/proc/<pid>` (permissão negada conta como vivo;
/// qualquer erro inesperado falha fechado como vivo). Outros Unix: `kill -0`
/// (falha só é "morto" quando o stderr indica processo inexistente). Windows:
/// consulta `tasklist /FI "PID eq <pid>" /FO CSV /NH`; se a consulta falhar,
/// falha fechado (vivo). Só é usada para locks de versões antigas; a trava
/// principal é do SO e não depende de PID.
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
    #[cfg(windows)]
    {
        windows_process_is_alive(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true
    }
}

#[cfg(windows)]
fn windows_process_is_alive(pid: i64) -> bool {
    use std::path::PathBuf;
    use std::process::Command;

    let tasklist = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .map(|root| root.join("System32").join("tasklist.exe"))
        .filter(|candidate| candidate.is_file())
        .unwrap_or_else(|| PathBuf::from("tasklist.exe"));
    let filter = format!("PID eq {pid}");
    let output = match Command::new(tasklist)
        .args(["/FI", filter.as_str(), "/FO", "CSV", "/NH"])
        .output()
    {
        Ok(output) => output,
        Err(_) => return true,
    };
    if !output.status.success() {
        return true;
    }
    // A mensagem de "nenhuma tarefa" pode sair em qualquer um dos dois fluxos.
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    tasklist_shows_process(&text, pid)
}

/// Interpreta a saída do `tasklist` já filtrada pelo PID, sem depender do idioma nem do
/// separador de lista: só uma mensagem, sem linha de processo nem o PID, prova que ele
/// não existe. Saída vazia conta como vivo.
#[cfg(any(windows, test))]
fn tasklist_shows_process(output: &str, pid: i64) -> bool {
    let pid = pid.to_string();
    output.trim().is_empty()
        || output.lines().any(|line| {
            line.trim_start().starts_with('"')
                || line
                    .split(|ch: char| !ch.is_ascii_digit())
                    .any(|number| number == pid)
        })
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
        let pid_path = data_directory.join(INSTANCE_DATA_PID_FILE);
        let pid = current_pid();
        let token = random_token_base64url(16)?;

        let Some(mut data_lock) = DataDirLock::try_acquire(data_directory)? else {
            let holder = live_holder_pid(&[&pid_path, &lock_path]);
            return Err(match holder {
                Some(holder_pid) => SecurityError::InstanceLocked { holder_pid },
                None => SecurityError::InstanceLockUnavailable(
                    "outra instância está mantendo a trava".into(),
                ),
            });
        };
        let compat = acquire_compat_lock(&lock_path, &takeover_path, pid, options)?;
        data_lock.files.extend(compat);
        // Informativo: sem ele a recusa só perde o PID na mensagem.
        let _ = replace_pid_file(&pid_path, pid);

        Ok(Self {
            lock_path,
            takeover_path,
            pid_path,
            pid,
            owner: options.owner.clone(),
            token,
            data_lock: Some(data_lock),
        })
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

    /// Caminho do lock compatível com versões antigas.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Caminho do diretório de takeover correspondente.
    pub fn takeover_path(&self) -> &Path {
        &self.takeover_path
    }

    /// `true` enquanto este guard ainda detém o lock.
    pub fn is_held(&self) -> bool {
        self.data_lock.is_some()
    }

    /// Libera a trava. O lock compatível só é removido se ainda for o deste processo.
    /// Idempotente; devolve `true` se o removeu agora.
    pub fn release(&mut self) -> Result<bool> {
        self.release_inner(None)
    }

    /// Libera somente se o token apresentado coincidir com o do guard (tempo
    /// constante). Token errado não libera e mantém o guard ativo.
    pub fn release_with_token(&mut self, token: &str) -> Result<bool> {
        self.release_inner(Some(token))
    }

    fn release_inner(&mut self, token: Option<&str>) -> Result<bool> {
        if !self.is_held() {
            return Ok(false);
        }
        if let Some(token) = token {
            if !constant_time_eq_str(token, &self.token) {
                return Ok(false);
            }
        }
        // As remoções acontecem com a trava ainda presa; ela sai de escopo no fim.
        let _data_lock = self.data_lock.take();
        let _ = fs::remove_file(&self.pid_path);
        match read_lock_content_limited(&self.lock_path) {
            Ok(content) if content == compat_lock_content(self.pid) => {}
            // Ausente ou substituído por outra versão: não tocar nele.
            _ => return Ok(false),
        }
        match fs::remove_file(&self.lock_path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(SecurityError::SecurityIo(error.to_string())),
        }
    }
}

/// Cria o lock compatível, recusando se uma versão antiga viva o detém. A trava
/// principal já está presa, então outra instância desta versão não concorre aqui.
fn acquire_compat_lock(
    lock_path: &Path,
    takeover_path: &Path,
    pid: i64,
    options: &InstanceLockOptions,
) -> Result<Option<File>> {
    ensure_lock_path_is_regular_or_absent(lock_path)?;
    let content = compat_lock_content(pid);
    let io_error = |error: std::io::Error| SecurityError::SecurityIo(error.to_string());
    match try_create_lock(lock_path, &content) {
        Ok(file) => return Ok(file),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        // Diretório temporário ausente ou sem escrita: uma versão antiga também não
        // conseguiria criar o lock dela ali, e a trava principal já protege os dados.
        Err(_) => return Ok(None),
    }

    let _takeover = TakeoverGuard::acquire(takeover_path, options)?;
    ensure_lock_path_is_regular_or_absent(lock_path)?;
    let existing = read_lock_content_with_retry(lock_path).unwrap_or_default();
    let holder_pid = parse_pid(&existing).ok_or(SecurityError::InstanceLockUnverifiable)?;
    let alive = if is_own_format(&existing) {
        // Ainda travado: o dono está vivo em uma pasta de dados que foi trocada por outra
        // no mesmo caminho.
        cfg!(unix) && is_locked(lock_path)
    } else {
        process_is_alive(holder_pid)
    };
    if alive {
        return Err(SecurityError::InstanceLocked { holder_pid });
    }
    match fs::remove_file(lock_path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(error)),
    }
    // Uma versão antiga cria o arquivo sem passar pelo takeover e pode vencer aqui.
    try_create_lock(lock_path, &content).map_err(|error| {
        if error.kind() == ErrorKind::AlreadyExists {
            SecurityError::InstanceLockUnavailable(
                "outro processo recriou a trava durante a recuperação".into(),
            )
        } else {
            io_error(error)
        }
    })
}

/// `true` se o arquivo está travado pelo SO. Falha fechada: erro de abertura (que não
/// seja ausência do arquivo) e erro ao tentar travar contam como travado; só `Ok(())`
/// (conseguiu travar agora e o descritor será fechado) é "livre".
fn file_lock_is_held(path: &Path) -> bool {
    match File::open(path) {
        Ok(file) => !matches!(file.try_lock(), Ok(())),
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn is_locked(path: &Path) -> bool {
    file_lock_is_held(path)
}

fn is_data_dir_lock_held(data_directory: &Path) -> bool {
    file_lock_is_held(&instance_data_lock_path(data_directory))
}

/// Dono vivo da trava compatível. No formato desta versão, o dono mantém a trava do SO
/// no diretório de dados (e no arquivo compatível no Unix); no formato legado (beta.2,
/// beta.1 e Senda), a prova é o PID.
fn compat_lock_holder_is_alive(
    data_directory: &Path,
    lock_path: &Path,
    content: &str,
    holder_pid: i64,
) -> bool {
    if is_own_format(content) {
        is_data_dir_lock_held(data_directory) || is_locked(lock_path)
    } else {
        process_is_alive(holder_pid)
    }
}

/// Limpa a trava compatível deixada por um processo morto, sem tocar na de um processo
/// vivo. O instalador chama isto antes de iniciar ou restaurar uma versão antiga que não
/// recupera sobra no Windows (a beta.2 oficial falha fechada nesse caso). A remoção é
/// serializada pelo `.takeover`, como na aquisição; conteúdo sem PID verificável, link
/// ou takeover ocupado são preservados (falha fechada).
///
/// Devolve `true` se removeu a trava.
pub fn cleanup_dead_instance_lock(data_directory: &Path) -> Result<bool> {
    let lock_path = instance_lock_path(data_directory);
    ensure_lock_path_is_regular_or_absent(&lock_path)?;
    let existing = match read_lock_content_with_retry(&lock_path) {
        Ok(content) => content,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(SecurityError::SecurityIo(error.to_string())),
    };
    let holder_pid = parse_pid(&existing).ok_or(SecurityError::InstanceLockUnverifiable)?;
    if compat_lock_holder_is_alive(data_directory, &lock_path, &existing, holder_pid) {
        return Ok(false);
    }
    let takeover_path = instance_takeover_path(data_directory);
    let _takeover = TakeoverGuard::acquire(&takeover_path, &InstanceLockOptions::default())?;
    ensure_lock_path_is_regular_or_absent(&lock_path)?;
    let current = match read_lock_content_with_retry(&lock_path) {
        Ok(content) => content,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(SecurityError::SecurityIo(error.to_string())),
    };
    let current_pid = parse_pid(&current).ok_or(SecurityError::InstanceLockUnverifiable)?;
    if compat_lock_holder_is_alive(data_directory, &lock_path, &current, current_pid) {
        return Ok(false);
    }
    match fs::remove_file(&lock_path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(SecurityError::SecurityIo(error.to_string())),
    }
}

/// Classifica um caminho sem seguir links: `Ok(true)` arquivo regular, `Ok(false)`
/// ausente, `Err(())` erro de metadado ou tipo suspeito (link, diretório, etc.).
fn regular_file_state(path: &Path) -> std::result::Result<bool, ()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => Err(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(()),
    }
}

/// `true` se há uma instância do ATRIUM usando estes dados: trava do SO no diretório ou
/// trava compatível de PID vivo. Só devolve `false` quando há prova de ausência (arquivo
/// realmente inexistente) ou de PID morto/formato desta versão sem trava do SO; erro de
/// metadado/leitura, link, diretório no lugar do lock, conteúdo inválido ou vazio
/// persistente contam como aberto (falha fechada).
pub fn instance_lock_is_live(data_directory: &Path) -> bool {
    let data_lock = instance_data_lock_path(data_directory);
    match regular_file_state(&data_lock) {
        Ok(true) => {
            if is_data_dir_lock_held(data_directory) {
                return true;
            }
        }
        Ok(false) => {}
        // Erro de metadado ou caminho não regular: não há prova de que está livre.
        Err(()) => return true,
    }

    let lock_path = instance_lock_path(data_directory);
    match regular_file_state(&lock_path) {
        Ok(true) => {}
        Ok(false) => return false,
        Err(()) => return true,
    }
    // Uma versão antiga cria o arquivo compatível e só depois grava o PID; espera curta
    // para não confundir essa janela com trava morta. Vazio persistente é falha fechada.
    match read_lock_content_with_retry(&lock_path) {
        Ok(content) => match parse_pid(&content) {
            Some(pid) => compat_lock_holder_is_alive(data_directory, &lock_path, &content, pid),
            None => true,
        },
        // Desapareceu entre a checagem e a leitura: realmente não existe.
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// PID vivo de quem segura a trava. O dono grava o PID logo depois de travar; até lá os
/// arquivos podem ter a sobra de um processo morto, que não deve ir para a mensagem.
fn live_holder_pid(paths: &[&Path]) -> Option<i64> {
    for attempt in 0..10 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
        let holder = paths
            .iter()
            .filter_map(|path| parse_pid(&read_lock_content_limited(path).ok()?))
            .find(|pid| process_is_alive(*pid));
        if holder.is_some() {
            return holder;
        }
    }
    None
}

fn replace_pid_file(pid_path: &Path, pid: i64) -> std::io::Result<()> {
    match fs::remove_file(pid_path) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    try_create_lock(pid_path, &pid.to_string()).map(drop)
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
        let written = fs::read_to_string(&lock_path).unwrap();
        let pid_text = std::process::id().to_string();
        assert_eq!(
            written.lines().next().map(str::trim),
            Some(pid_text.as_str())
        );
        assert_eq!(written, compat_lock_content(current_pid()));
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
        let written = fs::read_to_string(&lock_path).unwrap();
        let pid_text = std::process::id().to_string();
        assert_eq!(
            written.lines().next().map(str::trim),
            Some(pid_text.as_str())
        );
        assert_eq!(written, compat_lock_content(current_pid()));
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
    fn recusa_nao_informa_pid_de_processo_morto() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        // Outro dono já travou, mas só há sobras de um processo morto.
        let _held = DataDirLock::try_acquire(directory.path()).unwrap().unwrap();
        fs::write(&lock_path, "4294967295").unwrap();
        fs::write(directory.path().join(INSTANCE_DATA_PID_FILE), "4294967295").unwrap();
        let error = InstanceLock::acquire(directory.path()).unwrap_err();
        assert!(
            matches!(error, SecurityError::InstanceLockUnavailable(_)),
            "{error:?}"
        );
        cleanup(&lock_path, &instance_takeover_path(directory.path()));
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
        let content = compat_lock_content(pid);
        let results: Vec<std::io::Result<()>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..threads {
                let lock_path = lock_path.clone();
                let content = content.clone();
                let barrier = &barrier;
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    try_create_lock(&lock_path, &content).map(drop)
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
        assert_eq!(
            content.lines().next().map(str::trim),
            Some(pid.to_string().as_str())
        );
        assert_eq!(content, compat_lock_content(pid));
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

    #[test]
    fn so_o_sufixo_exato_identifica_o_lock_desta_versao() {
        assert!(is_own_format(&compat_lock_content(4321)));
        for legacy in ["4321", "4321\n", " 4321 ", "abc\n \n\t\n", "\n \n\t\n"] {
            assert!(!is_own_format(legacy), "{legacy:?}");
        }
        assert_eq!(parse_pid(&compat_lock_content(4321)), Some(4321));
    }

    #[test]
    fn arquivos_no_diretorio_de_dados_sao_privados_e_a_trava_persiste() {
        let directory = tempdir().unwrap();
        let lock = InstanceLock::acquire(directory.path()).unwrap();
        let data_lock = instance_data_lock_path(directory.path());
        let pid_file = directory.path().join(INSTANCE_DATA_PID_FILE);
        assert_eq!(
            parse_pid(&fs::read_to_string(&pid_file).unwrap()),
            Some(current_pid())
        );
        #[cfg(unix)]
        for file in [&data_lock, &pid_file] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        drop(lock);
        assert!(data_lock.exists() && !pid_file.exists());
    }

    #[test]
    fn limpeza_de_trava_de_pid_morto_preserva_a_de_pid_vivo() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        let takeover_path = instance_takeover_path(directory.path());
        cleanup(&lock_path, &takeover_path);

        // Formato legado da beta.2: PID morto é limpo.
        fs::write(&lock_path, "4294967295").unwrap();
        assert!(!instance_lock_is_live(directory.path()));
        assert!(cleanup_dead_instance_lock(directory.path()).unwrap());
        assert!(!lock_path.exists());
        assert!(!cleanup_dead_instance_lock(directory.path()).unwrap());

        // Formato legado com PID vivo: nada é tocado.
        let alive = current_pid().to_string();
        fs::write(&lock_path, &alive).unwrap();
        assert!(instance_lock_is_live(directory.path()));
        assert!(!cleanup_dead_instance_lock(directory.path()).unwrap());
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), alive);

        // Formato desta versão com PID reciclado, mas sem trava do SO: morto.
        fs::write(&lock_path, compat_lock_content(4_294_967_295)).unwrap();
        assert!(cleanup_dead_instance_lock(directory.path()).unwrap());
        assert!(!lock_path.exists());

        // Com instância viva, a limpeza não libera a trava.
        let held = InstanceLock::acquire(directory.path()).unwrap();
        assert!(instance_lock_is_live(directory.path()));
        assert!(!cleanup_dead_instance_lock(directory.path()).unwrap());
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap(),
            compat_lock_content(current_pid())
        );
        drop(held);
        cleanup(&lock_path, &takeover_path);
    }

    #[test]
    fn limpeza_de_trava_fail_closed_em_conteudo_invalido_ou_takeover_ocupado() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        let takeover_path = instance_takeover_path(directory.path());
        cleanup(&lock_path, &takeover_path);

        for invalid in ["", "abc", "0", "-12"] {
            fs::write(&lock_path, invalid).unwrap();
            assert!(matches!(
                cleanup_dead_instance_lock(directory.path()),
                Err(SecurityError::InstanceLockUnverifiable)
            ));
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), invalid);
        }

        fs::write(&lock_path, "4294967295").unwrap();
        fs::create_dir(&takeover_path).unwrap();
        let err = cleanup_dead_instance_lock(directory.path()).unwrap_err();
        assert!(matches!(err, SecurityError::InstanceLockUnavailable(_)));
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), "4294967295");
        cleanup(&lock_path, &takeover_path);
    }

    #[test]
    fn instance_lock_is_live_falha_fechado_em_conteudo_invalido_vazio_e_suspeito() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        let takeover_path = instance_takeover_path(directory.path());
        cleanup(&lock_path, &takeover_path);

        // Conteúdo vazio persistente ou sem PID positivo: aberto (não há prova de morte).
        for invalid in ["", "abc", "0", "-12"] {
            fs::write(&lock_path, invalid).unwrap();
            assert!(
                instance_lock_is_live(directory.path()),
                "tratou como livre conteúdo inválido {invalid:?}"
            );
            assert!(matches!(
                cleanup_dead_instance_lock(directory.path()),
                Err(SecurityError::InstanceLockUnverifiable)
            ));
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), invalid);
        }

        // Caminho não regular (diretório no lugar do lock): aberto.
        fs::remove_file(&lock_path).unwrap();
        fs::create_dir(&lock_path).unwrap();
        assert!(instance_lock_is_live(directory.path()));
        assert!(matches!(
            cleanup_dead_instance_lock(directory.path()),
            Err(SecurityError::InstanceLockUnverifiable)
        ));
        fs::remove_dir(&lock_path).unwrap();

        // Sobra comprovadamente morta continua livre.
        fs::write(&lock_path, "4294967295").unwrap();
        assert!(!instance_lock_is_live(directory.path()));
        cleanup(&lock_path, &takeover_path);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Symlink no lugar do lock: aberto e recusado pela limpeza.
            let target = directory.path().join("alvo.lock");
            fs::write(&target, "4294967295").unwrap();
            std::os::unix::fs::symlink(&target, &lock_path).unwrap();
            assert!(instance_lock_is_live(directory.path()));
            assert!(matches!(
                cleanup_dead_instance_lock(directory.path()),
                Err(SecurityError::InstanceLockUnverifiable)
            ));
            fs::remove_file(&lock_path).unwrap();

            // Erro de leitura do lock compatível (permissão negada): aberto.
            fs::write(&lock_path, "4294967295").unwrap();
            fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(instance_lock_is_live(directory.path()));
            fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
            cleanup(&lock_path, &takeover_path);

            // Erro ao abrir a trava do SO dentro do diretório de dados: aberto.
            let data_lock = instance_data_lock_path(directory.path());
            fs::write(&data_lock, "").unwrap();
            fs::set_permissions(&data_lock, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(instance_lock_is_live(directory.path()));
            fs::set_permissions(&data_lock, fs::Permissions::from_mode(0o600)).unwrap();
            fs::remove_file(&data_lock).unwrap();

            // Erro de metadado (pasta sem permissão de busca) também não vira "livre".
            let hidden = directory.path().join("sem-acesso");
            fs::create_dir(&hidden).unwrap();
            let hidden_file = hidden.join("lock");
            fs::write(&hidden_file, "4294967295").unwrap();
            fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(regular_file_state(&hidden_file).is_err());
            fs::set_permissions(&hidden, fs::Permissions::from_mode(0o700)).unwrap();
            fs::remove_file(&hidden_file).unwrap();
            fs::remove_dir(&hidden).unwrap();
        }
    }

    #[test]
    fn lock_legado_com_pid_vivo_nao_e_recuperado() {
        let directory = tempdir().unwrap();
        let lock_path = instance_lock_path(directory.path());
        let takeover_path = instance_takeover_path(directory.path());
        cleanup(&lock_path, &takeover_path);
        let pid = std::process::id();
        fs::write(&lock_path, pid.to_string()).unwrap();
        let err = InstanceLock::acquire(directory.path()).unwrap_err();
        assert!(
            matches!(err, SecurityError::InstanceLocked { holder_pid } if holder_pid == i64::from(pid))
        );
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap().trim(),
            pid.to_string()
        );
        assert!(!takeover_path.exists());
        cleanup(&lock_path, &takeover_path);
    }

    #[test]
    fn tasklist_so_conta_como_morto_com_mensagem_sem_linhas() {
        // Processo listado, mesmo com separador ou formato localizado.
        for listed in [
            "\"atrium.exe\",\"4321\",\"Console\",\"1\",\"10.000 K\"",
            "\"atrium.exe\";\"4321\";\"Console\";\"1\";\"10.000 K\"",
            "atrium.exe   4321 Console   1   10.000 K",
            "\"atrium.exe\",\"4.321\"",
        ] {
            assert!(tasklist_shows_process(listed, 4321), "{listed}");
        }
        // Consulta sem resposta alguma não prova que o processo morreu.
        assert!(tasklist_shows_process(" \r\n", 4321));
        for absent in [
            "INFO: No tasks are running which match the specified criteria.\r\n",
            "INFORMAÇÕES: nenhuma tarefa em execução corresponde aos critérios especificados.\r\n",
        ] {
            assert!(!tasklist_shows_process(absent, 4321), "{absent}");
        }
    }

    /// Restaurar um backup trocando a pasta de dados com o app aberto cria outro
    /// diretório, que a trava de dentro da pasta não cobre.
    #[cfg(unix)]
    #[test]
    fn pasta_de_dados_trocada_com_app_aberto_continua_recusada() {
        let root = tempdir().unwrap();
        let data = root.path().join("dados");
        fs::create_dir(&data).unwrap();
        let first = InstanceLock::acquire(&data).unwrap();
        fs::rename(&data, root.path().join("dados.old")).unwrap();
        fs::create_dir(&data).unwrap();
        let error = InstanceLock::acquire(&data).unwrap_err();
        assert!(
            matches!(error, SecurityError::InstanceLocked { .. }),
            "{error:?}"
        );
        drop(first);
        InstanceLock::acquire(&data).unwrap();
    }
}
