//! Camada de biblioteca do ATRIUM desktop (Tauri 2).
//!
//! Sobe o servidor local Rust (`atrium-server`) em diretório de dados isolado
//! (`atrium-rust`), garante o bootstrap seguro de chaves em `runtime.env`
//! (`0700`/`0600`), injeta `ATRIUM_BOOT_TOKEN` efêmero por inicialização,
//! resolve `ATRIUM_STATIC_DIR`, espera `/api/health` (conferindo `bootToken` em
//! tempo constante) e abre a janela na origem local. Se o servidor não
//! responder em até 20 segundos ou for encerrado na abertura, a janela mostra a
//! tela local de erro (`www/index.html`) com o motivo, o caminho completo do
//! `server.log` e o botão "Tentar de novo" — nunca fecha calada.
//!
//! O shell não implementa regra de negócio nem autenticação de usuários: isso é
//! responsabilidade de `atrium-server` / `atrium-security`. A UI principal em
//! `http://127.0.0.1:<porta>/` roda fora da origem local do Tauri e, por padrão,
//! não recebe IPC/capabilities do shell.

mod boot_gate;
mod desktop_settings;
mod desktop_updater;
mod runtime_env;
mod startup;

// SAFETY: o único módulo do desktop autorizado a usar `unsafe` é o
// `process_guard` (FFI de Job Object/kill/proc_pidpath); o lint do Cargo nega
// `unsafe_code` no restante do crate.
#[allow(unsafe_code)]
mod process_guard;

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::menu::MenuBuilder;
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::Manager;

use boot_gate::{BootGate, ServerRecordState};
use runtime_env::{DesktopPaths, RuntimeEnv, SecretRedactor, SecretString};
use startup::{Attempt, Decision, Failure, RetryBudget, ServerRecord, StartupStatus};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

#[cfg(windows)]
pub(crate) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Limite do `server.log` antes de rotacionar para `server.log.1`.
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
/// Teto por linha copiada do servidor para log/tela de erro.
const MAX_LOG_LINE_BYTES: usize = 4096;
/// Teto de leitura da resposta de `/api/health`.
const MAX_HEALTH_RESPONSE_BYTES: u64 = 4096;

/// Estado da abertura e do servidor local desta sessão.
struct ShellState {
    child: Option<Child>,
    /// Token de criação do filho atual em `child` (usado se a parada falhar).
    child_creation: Option<u64>,
    /// Handle de filho cujo término não foi confirmado; preserva a identidade
    /// exata (evita matar PID reciclado) até o retry/limpeza.
    pending_child: Option<Child>,
    /// Token de criação do PID pendente vindo de server.pid ou do filho atual
    /// (sem handle em memória, ex.: após reabrir o app ou perder o handle).
    pending_creation: Option<u64>,
    /// Porta do filho pendente quando conhecida (para persistir recuperação).
    pending_port: Option<u16>,
    /// Registro de server.pid correspondente ao nosso filho/órfão assumido;
    /// só removemos o arquivo se ele ainda corresponder a este registro.
    owned_record: Option<ServerRecord>,
    status: StartupStatus,
    /// Porta da tentativa atual, quando há um servidor iniciado.
    port: Option<u16>,
    /// Token efêmero gerado por tentativa via CSPRNG e exigido no corpo de
    /// `/api/health` (nunca gravado em disco nem exibido em `Debug`).
    boot_token: Option<SecretString>,
    /// Coordenação testável de geração/busy/boot em andamento/bloqueio de update.
    gate: BootGate,
    /// Preferência do instalador: fechar a janela apenas esconde para a bandeja.
    minimize_to_tray: bool,
    /// `true` quando "Sair de verdade" foi pedido (não minimizar ao fechar).
    quitting: bool,
    /// `true` depois que a parada/persistência foi confirmada para sair.
    exit_prepared: bool,
}

/// Estado gerenciado pelo Tauri.
struct Shell {
    paths: DesktopPaths,
    state: Mutex<ShellState>,
    /// Windows: todo servidor entra neste Job Object com KILL_ON_JOB_CLOSE. O handle
    /// vive até o fim do processo do shell; se o shell morrer à força, o Windows
    /// fecha o handle e encerra o servidor empacotado junto.
    #[cfg(windows)]
    job: Result<process_guard::JobObject, String>,
}

impl Shell {
    fn new() -> Self {
        let paths = DesktopPaths::resolve();
        let log_path = paths.server_log_path().display().to_string();
        let gate = BootGate::with_record_path(&paths.server_record_path);
        Self {
            paths,
            state: Mutex::new(ShellState {
                child: None,
                child_creation: None,
                pending_child: None,
                pending_creation: None,
                pending_port: None,
                owned_record: None,
                status: StartupStatus::starting(log_path, 0),
                port: None,
                boot_token: None,
                gate,
                minimize_to_tray: desktop_settings::minimize_to_tray_on_close(),
                quitting: false,
                exit_prepared: false,
            }),
            #[cfg(windows)]
            job: process_guard::JobObject::kill_on_close(),
        }
    }
}

fn find_free_port() -> Option<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
    let port = listener.local_addr().ok()?.port();
    drop(listener);
    Some(port)
}

const OUTPUT_TAIL_LINES: usize = 40;
type OutputTail = Arc<Mutex<VecDeque<String>>>;

#[derive(Debug)]
enum LogOpenError {
    /// Caminho é link simbólico, arquivo não regular ou foi trocado na abertura.
    UnsafeTarget,
    /// Erro transitório de E/S ou corrida de criação.
    Io,
}

fn rotate_log_if_needed(paths: &DesktopPaths) {
    let path = paths.server_log_path();
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return;
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return;
    }
    if metadata.len() <= MAX_LOG_BYTES {
        return;
    }
    let rotated = paths.logs_dir.join("server.log.1");
    let _ = fs::remove_file(&rotated);
    let _ = fs::rename(&path, &rotated);
}

fn open_private_append_log(log_path: &Path) -> Result<fs::File, LogOpenError> {
    let pre_meta = match fs::symlink_metadata(log_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(LogOpenError::UnsafeTarget);
            }
            Some(meta)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(LogOpenError::Io),
    };
    let mut options = OpenOptions::new();
    if pre_meta.is_none() {
        options.write(true).create_new(true);
    } else {
        options.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
        ))]
        options.custom_flags(0o400_000);
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        options.custom_flags(0o100_000);
        #[cfg(target_os = "macos")]
        options.custom_flags(0x0100);
    }
    let file = options.open(log_path).map_err(|_| LogOpenError::Io)?;
    let opened_meta = file.metadata().map_err(|_| LogOpenError::Io)?;
    if !opened_meta.file_type().is_file() {
        return Err(LogOpenError::UnsafeTarget);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Some(meta) = pre_meta {
            if meta.dev() != opened_meta.dev() || meta.ino() != opened_meta.ino() {
                return Err(LogOpenError::UnsafeTarget);
            }
        }
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = pre_meta;
    Ok(file)
}

fn try_open_log(paths: &DesktopPaths) -> Option<fs::File> {
    let _ = runtime_env::ensure_private_dir(&paths.logs_dir);
    rotate_log_if_needed(paths);
    open_private_append_log(&paths.server_log_path()).ok()
}

/// Abre o `server.log` com novas tentativas curtas (arquivo preso por antivírus
/// ou por outro processo no Windows). Rejeição por symlink/arquivo não regular
/// interrompe imediatamente.
fn open_log_with_retry(paths: &DesktopPaths) -> Option<fs::File> {
    for attempt in 0..5u64 {
        let _ = runtime_env::ensure_private_dir(&paths.logs_dir);
        rotate_log_if_needed(paths);
        match open_private_append_log(&paths.server_log_path()) {
            Ok(file) => return Some(file),
            Err(LogOpenError::UnsafeTarget) => return None,
            Err(LogOpenError::Io) => thread::sleep(Duration::from_millis(50 * (attempt + 1))),
        }
    }
    None
}

/// Registra uma linha do shell no `server.log`, com data e hora (UTC).
pub(crate) fn shell_log(paths: &DesktopPaths, message: &str) {
    if let Some(mut file) = open_log_with_retry(paths) {
        let _ = writeln!(file, "[shell] {} {}", startup::now_utc_timestamp(), message);
        let _ = file.flush();
    }
}

/// Verificação de `/api/health` sem cliente HTTP externo: exige status 200,
/// `"ok": true` e `bootToken` conferindo em tempo constante com o token da
/// tentativa atual.
fn http_health_ok(port: u16, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_secs(1)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let request = b"GET /api/health HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    if stream.write_all(request).is_err() {
        return false;
    }
    let mut response = Vec::new();
    let mut limited = stream.take(MAX_HEALTH_RESPONSE_BYTES);
    if limited.read_to_end(&mut response).is_err() {
        return false;
    }
    let text = String::from_utf8_lossy(&response);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let Some(status_line) = head.lines().next() else {
        return false;
    };
    let is_http_200 = status_line == "HTTP/1.0 200"
        || status_line.starts_with("HTTP/1.0 200 ")
        || status_line == "HTTP/1.1 200"
        || status_line.starts_with("HTTP/1.1 200 ");
    if !is_http_200 {
        return false;
    }
    startup::health_body_has_token(body, token)
}

fn append_log_line(
    paths: &DesktopPaths,
    label: &str,
    safe_line: &str,
    tail: &OutputTail,
    file: &mut Option<fs::File>,
) {
    if file.is_none() {
        *file = try_open_log(paths);
    }
    let mut too_big = false;
    if let Some(handle) = file.as_mut() {
        let _ = writeln!(handle, "[{label}] {safe_line}");
        let _ = handle.flush();
        // Fecha o handle ao passar do limite para que a próxima linha rotacione
        // o arquivo em `try_open_log` (não só na abertura inicial).
        too_big = handle
            .metadata()
            .map(|metadata| metadata.len() > MAX_LOG_BYTES)
            .unwrap_or(false);
    }
    if too_big {
        *file = None;
    }
    if let Ok(mut tail) = tail.lock() {
        if tail.len() >= OUTPUT_TAIL_LINES {
            tail.pop_front();
        }
        tail.push_back(format!("[{label}] {safe_line}"));
    }
}

#[allow(clippy::too_many_arguments)]
fn flush_log_buffer(
    paths: &DesktopPaths,
    pending: &mut Vec<u8>,
    truncated: bool,
    max_line_bytes: usize,
    label: &'static str,
    tail: &OutputTail,
    redactor: &SecretRedactor,
    file: &mut Option<fs::File>,
) {
    let text = String::from_utf8_lossy(pending);
    let line = if truncated {
        let mut safe = redactor.redact_prefix(&text, max_line_bytes);
        safe.push_str("…[linha truncada]");
        safe
    } else {
        redactor.redact(text.trim_end_matches('\r'))
    };
    append_log_line(paths, label, &line, tail, file);
    pending.clear();
}

fn drain_reader_to_log<R: Read>(
    paths: &DesktopPaths,
    mut reader: R,
    label: &'static str,
    tail: &OutputTail,
    redactor: &SecretRedactor,
    max_line_bytes: usize,
) {
    let mut file = open_log_with_retry(paths);
    let overlap = redactor
        .max_secret_len()
        .saturating_sub(1)
        .min(max_line_bytes);
    let capture_limit = max_line_bytes.saturating_add(overlap);
    let mut chunk = [0u8; 2048];
    let mut pending: Vec<u8> = Vec::with_capacity(512);
    let mut truncated = false;
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        for &byte in &chunk[..read] {
            if byte == b'\n' {
                flush_log_buffer(
                    paths,
                    &mut pending,
                    truncated,
                    max_line_bytes,
                    label,
                    tail,
                    redactor,
                    &mut file,
                );
                truncated = false;
            } else if pending.len() < max_line_bytes {
                pending.push(byte);
            } else {
                truncated = true;
                if pending.len() < capture_limit {
                    pending.push(byte);
                }
            }
        }
    }
    if !pending.is_empty() || truncated {
        flush_log_buffer(
            paths,
            &mut pending,
            truncated,
            max_line_bytes,
            label,
            tail,
            redactor,
            &mut file,
        );
    }
}

/// Copia a saída do servidor para o `server.log` e guarda as últimas linhas para
/// a tela de erro, aplicando redação defensiva de chaves/tokens com janela de
/// sobreposição na fronteira de `MAX_LOG_LINE_BYTES`. A leitura nunca para por
/// falta de arquivo: pipe cheio travaria o servidor.
fn drain_to_log<R: Read + Send + 'static>(
    paths: DesktopPaths,
    reader: R,
    label: &'static str,
    tail: OutputTail,
    redactor: Arc<SecretRedactor>,
) {
    thread::spawn(move || {
        drain_reader_to_log(&paths, reader, label, &tail, &redactor, MAX_LOG_LINE_BYTES);
    });
}

fn server_bin_name() -> &'static str {
    if cfg!(windows) {
        "atrium-server.exe"
    } else {
        "atrium-server"
    }
}

fn absolute_or_original(path: PathBuf) -> PathBuf {
    std::path::absolute(&path).unwrap_or(path)
}

/// Localiza o binário do servidor local. Ordem: override explícito de
/// desenvolvimento (`ATRIUM_SERVER_BIN`, apenas em builds debug), recurso
/// empacotado (`resources/bin/`) e, por fim, irmão do executável atual (útil em
/// `cargo run`/Colab).
fn bundled_server(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    if cfg!(debug_assertions) {
        if let Some(explicit) =
            std::env::var_os("ATRIUM_SERVER_BIN").filter(|value| !value.is_empty())
        {
            let path = PathBuf::from(explicit);
            if path.is_file() {
                return Ok(absolute_or_original(path));
            }
            return Err(format!(
                "ATRIUM_SERVER_BIN aponta para um arquivo inexistente: {}",
                path.display()
            ));
        }
    }

    let name = server_bin_name();
    let resource_dir = app.path().resource_dir().ok();
    if let Some(resource_dir) = resource_dir.as_ref() {
        let bundled = resource_dir.join("bin").join(name);
        if bundled.is_file() {
            return Ok(absolute_or_original(bundled));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(name);
            if sibling.is_file() {
                return Ok(absolute_or_original(sibling));
            }
        }
    }
    let expected = resource_dir
        .map(|dir| dir.join("bin").join(name).display().to_string())
        .unwrap_or_else(|| format!("bin/{name}"));
    Err(format!(
        "Binário do servidor local não encontrado ({expected}). Compile o crate `atrium-server` e rode desktop/scripts/build-server.sh antes de empacotar."
    ))
}

#[allow(clippy::too_many_arguments)]
fn spawn_server(
    server: &Path,
    paths: &DesktopPaths,
    runtime_env: &RuntimeEnv,
    static_dir: Option<&Path>,
    port: u16,
    boot_token: &SecretString,
    tail: OutputTail,
    redactor: Arc<SecretRedactor>,
) -> Result<Child, String> {
    runtime_env::ensure_private_dir(&paths.config_root).map_err(|error| {
        format!("Não foi possível preparar o diretório de configuração: {error}")
    })?;
    runtime_env::ensure_private_dir(&paths.data_dir)
        .map_err(|error| format!("Não foi possível preparar o diretório de dados: {error}"))?;
    runtime_env::ensure_private_dir(&paths.logs_dir)
        .map_err(|error| format!("Não foi possível preparar o diretório de logs: {error}"))?;

    let mut command = Command::new(server);
    command
        .current_dir(&paths.config_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    runtime_env.apply_to_command(
        &mut command,
        boot_token,
        "127.0.0.1",
        port,
        &paths.data_dir,
        static_dir,
    );
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    // No Unix, o servidor inicia o próprio grupo de processos; assim o
    // encerramento atinge também os filhos dele, como o taskkill /T no Windows.
    #[cfg(unix)]
    command.process_group(0);

    let mut child = command
        .spawn()
        .map_err(|e| format!("Não foi possível iniciar o servidor local: {e}"))?;
    if let Some(stdout) = child.stdout.take() {
        drain_to_log(paths.clone(), stdout, "out", tail.clone(), redactor.clone());
    }
    if let Some(stderr) = child.stderr.take() {
        drain_to_log(paths.clone(), stderr, "err", tail, redactor);
    }
    Ok(child)
}

fn shell_paths(app: &tauri::AppHandle) -> &DesktopPaths {
    &app.state::<Shell>().inner().paths
}

fn lock_state(app: &tauri::AppHandle) -> MutexGuard<'_, ShellState> {
    let shell = app.state::<Shell>().inner();
    shell
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn log_path_text(paths: &DesktopPaths) -> String {
    paths.server_log_path().display().to_string()
}

/// Associa o servidor ao Job Object (Windows). Falha não impede o uso, mas fica no log.
fn attach_to_job(app: &tauri::AppHandle, paths: &DesktopPaths, child: &Child) {
    #[cfg(windows)]
    {
        match &app.state::<Shell>().inner().job {
            Ok(job) => {
                if let Err(error) = job.assign(child) {
                    shell_log(
                        paths,
                        &format!("Aviso: o servidor não entrou no Job Object ({error})."),
                    );
                }
            }
            Err(error) => shell_log(paths, &format!("Aviso: Job Object indisponível ({error}).")),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (app, paths, child);
    }
}

/// Encerra um servidor órfão registrado em `server.pid` por uma abertura anterior,
/// somente se o processo for de fato o binário `atrium-server` desta instalação.
fn set_orphan_pending(app: &tauri::AppHandle, record: Option<ServerRecord>) {
    let mut guard = lock_state(app);
    match record {
        Some(record) => {
            guard.gate.record_unterminated_child(record.pid);
            guard.pending_creation = record.creation_token;
            guard.pending_port = Some(record.port);
            guard.owned_record = Some(record);
        }
        None => {
            guard.owned_record = None;
            guard.pending_port = None;
        }
    }
    guard.gate.record_state = ServerRecordState::Pending;
}

fn clear_orphan_pending_if(app: &tauri::AppHandle, pid: u32) {
    let mut guard = lock_state(app);
    if guard.gate.confirm_record_absent(pid) {
        guard.pending_creation = None;
        guard.pending_port = None;
        if guard
            .owned_record
            .map(|record| record.pid == pid)
            .unwrap_or(true)
        {
            guard.owned_record = None;
        }
    }
}

fn remove_record_checked(path: &Path) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Remove server.pid somente se a ausência for confirmada ou se o conteúdo ainda
/// corresponder exatamente ao registro que este shell gravou/assumiu.
fn remove_owned_record_checked(path: &Path, expected: Option<ServerRecord>) -> bool {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    let Some(expected) = expected else {
        return false;
    };
    match ServerRecord::parse_strict(&text) {
        Ok(found) if found == expected => remove_record_checked(path),
        _ => false,
    }
}

fn cleanup_recorded_orphan(
    app: &tauri::AppHandle,
    paths: &DesktopPaths,
    server: &Path,
) -> Result<(), Failure> {
    let path = &paths.server_record_path;
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut guard = lock_state(app);
            guard.gate.record_state = ServerRecordState::ConfirmedAbsent;
            guard.owned_record = None;
            guard.pending_port = None;
            return Ok(());
        }
        Err(error) => {
            set_orphan_pending(app, None);
            shell_log(
                paths,
                &format!(
                    "Aviso: não foi possível ler server.pid ({error}); registro preservado e abertura/atualização cancelada."
                ),
            );
            return Err(Failure::Spawn(
                "Não foi possível ler o registro server.pid; o arquivo foi preservado e a abertura foi cancelada."
                    .to_string(),
            ));
        }
    };
    let record = match ServerRecord::parse_strict(&text) {
        Ok(record) => record,
        Err(error) => {
            set_orphan_pending(app, None);
            shell_log(
                paths,
                &format!(
                    "Aviso: server.pid inválido ({error}); registro preservado e abertura/atualização cancelada."
                ),
            );
            return Err(Failure::Spawn(
                "O registro server.pid está inválido/corrompido; o arquivo foi preservado e a abertura foi cancelada."
                    .to_string(),
            ));
        }
    };
    let identity = process_guard::identity_for_server(record.pid, server, record.creation_token);
    match identity {
        process_guard::ProcessIdentity::Gone | process_guard::ProcessIdentity::Foreign => {
            if !remove_owned_record_checked(path, Some(record)) {
                set_orphan_pending(app, Some(record));
                shell_log(
                    paths,
                    &format!(
                        "Aviso: server.pid do processo {} não pôde ser removido; registro preservado e abertura/atualização cancelada.",
                        record.pid
                    ),
                );
                return Err(Failure::Spawn(
                    "Não foi possível remover o registro server.pid; o arquivo foi preservado e a abertura foi cancelada."
                        .to_string(),
                ));
            }
            clear_orphan_pending_if(app, record.pid);
            Ok(())
        }
        process_guard::ProcessIdentity::Unknown => {
            set_orphan_pending(app, Some(record));
            shell_log(
                paths,
                &format!(
                    "Aviso: não foi possível confirmar a identidade do processo {} registrado em server.pid; pendência preservada e nova abertura/atualização cancelada.",
                    record.pid
                ),
            );
            Err(Failure::Spawn(
                "Não foi possível confirmar com segurança se o servidor anterior ainda está em execução; o registro de PID foi preservado. Feche o ATRIUM e tente de novo."
                    .to_string(),
            ))
        }
        process_guard::ProcessIdentity::OurServer => {
            shell_log(
                paths,
                &format!(
                    "Servidor de uma abertura anterior ainda em execução (processo {}, porta {}); encerrando antes de abrir um novo.",
                    record.pid, record.port
                ),
            );
            let confirmed = process_guard::terminate_bundled_server_if_alive(
                record.pid,
                server,
                record.creation_token,
                Duration::from_secs(5),
            );
            if confirmed {
                if !remove_owned_record_checked(path, Some(record)) {
                    set_orphan_pending(app, Some(record));
                    shell_log(
                        paths,
                        &format!(
                            "Aviso: server.pid do processo {} não pôde ser removido; registro preservado e abertura/atualização cancelada.",
                            record.pid
                        ),
                    );
                    return Err(Failure::Spawn(
                        "Não foi possível remover o registro server.pid; o arquivo foi preservado e a abertura foi cancelada."
                            .to_string(),
                    ));
                }
                clear_orphan_pending_if(app, record.pid);
                Ok(())
            } else {
                set_orphan_pending(app, Some(record));
                shell_log(
                    paths,
                    &format!(
                        "Aviso: o processo {} não confirmou término em 5 segundos (ou identidade inconclusiva); pendência preservada e abertura/atualização cancelada.",
                        record.pid
                    ),
                );
                Err(Failure::LockHeld { pid: record.pid })
            }
        }
    }
}

/// Inicia uma abertura em segundo plano sob o lock já adquirido. Recusa quando
/// a saída está em curso/reservada (quitting/exit_prepared/exit_reserved) ou o
/// gate não permite nova geração; impede boot concorrente no mesmo lock.
fn start_boot_locked(app: &tauri::AppHandle, guard: &mut ShellState) -> Option<StartupStatus> {
    if guard.quitting || guard.exit_prepared || guard.gate.exit_reserved {
        return None;
    }
    let paths = shell_paths(app).clone();
    let generation = guard.gate.try_begin_boot()?;
    let previous_port = guard.port.take();
    guard.boot_token = None;
    guard.status = StartupStatus::starting(log_path_text(&paths), generation as u32);
    let previous = guard.child.take();
    let previous_creation = guard.child_creation.take();
    let status = guard.status.clone();

    let app = app.clone();
    thread::spawn(move || {
        let mut previous_unconfirmed: Option<u32> = None;
        if let Some(mut child) = previous {
            let pid = child.id();
            shell_log(
                &paths,
                &format!("Encerrando o servidor da tentativa anterior (processo {pid})."),
            );
            if !process_guard::terminate_child(&mut child) {
                shell_log(
                    &paths,
                    &format!(
                        "Aviso: o processo {pid} não confirmou término ao iniciar nova abertura."
                    ),
                );
                let mut guard = lock_state(&app);
                guard.gate.record_unterminated_child(pid);
                guard.pending_child = Some(child);
                guard.pending_creation = previous_creation;
                guard.pending_port = previous_port;
                previous_unconfirmed = Some(pid);
            } else {
                let owned = lock_state(&app).owned_record;
                if remove_owned_record_checked(&paths.server_record_path, owned) {
                    lock_state(&app).owned_record = None;
                } else {
                    shell_log(
                        &paths,
                        "Aviso: server.pid não corresponde ao filho encerrado; arquivo preservado.",
                    );
                }
            }
        }
        if let Some(pid) = previous_unconfirmed {
            // Não inicia outro servidor nem sobrescreve server.pid enquanto o
            // anterior não confirmou término.
            finish_failed(
                &app,
                generation,
                Failure::Spawn(format!(
                    "O servidor anterior (processo {pid}) não confirmou término; o registro de PID foi preservado."
                )),
            );
        } else {
            // PID/filho pendente de cancelamento anterior também é reconferido
            // por identidade/handle antes de qualquer nova abertura.
            let pending_pid = lock_state(&app).gate.unterminated_child();
            let pending_resolved = pending_pid.is_none() || retry_pending_child(&app);
            if pending_resolved {
                run_boot(&app, generation);
            } else {
                finish_failed(
                    &app,
                    generation,
                    Failure::Spawn(
                        "O servidor anterior ainda não confirmou término; o registro de PID foi preservado."
                            .to_string(),
                    ),
                );
            }
        }
        lock_state(&app).gate.finish_boot_worker();
    });
    Some(status)
}

/// Inicia uma abertura em segundo plano. Devolve o estado inicial.
pub(crate) fn start_boot(app: &tauri::AppHandle) -> StartupStatus {
    let mut guard = lock_state(app);
    start_boot_locked(app, &mut guard).unwrap_or_else(|| guard.status.clone())
}

fn run_boot(app: &tauri::AppHandle, generation: u64) {
    if !lock_state(app).gate.is_current(generation) {
        return;
    }
    let paths = shell_paths(app).clone();
    let started = Instant::now();
    shell_log(
        &paths,
        &format!(
            "Abertura do ATRIUM {} (tentativa {generation}; dados isolados em {}).",
            app.package_info().version,
            paths.data_dir.display()
        ),
    );
    let server = match bundled_server(app) {
        Ok(server) => server,
        Err(message) => return finish_failed(app, generation, Failure::Spawn(message)),
    };
    // Examina/limpa server.pid antes da preparação de chaves/UI para que uma
    // falha de bootstrap não deixe o registro sem exame.
    if let Err(failure) = cleanup_recorded_orphan(app, &paths, &server) {
        return finish_failed(app, generation, failure);
    }
    let runtime_env = match runtime_env::bootstrap_runtime_env(&paths.data_dir) {
        Ok(env) => env,
        Err(error) => return finish_failed(app, generation, Failure::Spawn(error.to_string())),
    };
    let file_note = if runtime_env.created_file {
        format!("novo arquivo {}; ", runtime_env.runtime_env_path.display())
    } else if runtime_env.encryption_key_source == runtime_env::SecretSource::RuntimeFile
        || runtime_env.session_secret_source == runtime_env::SecretSource::RuntimeFile
    {
        format!("arquivo {}; ", runtime_env.runtime_env_path.display())
    } else {
        format!(
            "sem leitura/gravação de {}; ",
            runtime_env.runtime_env_path.display()
        )
    };
    shell_log(
        &paths,
        &format!(
            "Ambiente de chaves pronto ({file_note}ATRIUM_ENCRYPTION_KEY: {}; ATRIUM_SESSION_SECRET: {}).",
            runtime_env.encryption_key_source.label(),
            runtime_env.session_secret_source.label()
        ),
    );
    let resource_dir = app.path().resource_dir().ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let manifest_dir = cfg!(debug_assertions).then(|| Path::new(env!("CARGO_MANIFEST_DIR")));
    let explicit_static_dir = std::env::var("ATRIUM_STATIC_DIR").ok();
    let cwd = std::env::current_dir().ok();
    let static_dir = match runtime_env::resolve_static_dir(
        explicit_static_dir.as_deref(),
        resource_dir.as_deref(),
        exe_dir.as_deref(),
        manifest_dir,
        cfg!(debug_assertions),
        cwd.as_deref(),
    ) {
        Ok(dir) => dir,
        Err(error) => return finish_failed(app, generation, Failure::Spawn(error.to_string())),
    };
    match static_dir.as_deref() {
        Some(dir) => shell_log(
            &paths,
            &format!("UI WASM localizada em {} (ATRIUM_STATIC_DIR).", dir.display()),
        ),
        None => shell_log(
            &paths,
            "Aviso: diretório de estáticos da UI WASM não encontrado (rode desktop/scripts/build-ui.sh ou defina ATRIUM_STATIC_DIR).",
        ),
    }
    let mut budget = RetryBudget::default();
    loop {
        if !lock_state(app).gate.is_current(generation) {
            return;
        }
        let Some(port) = find_free_port() else {
            return finish_failed(app, generation, Failure::NoPort);
        };
        let boot_token = match runtime_env::generate_boot_token() {
            Ok(token) => token,
            Err(error) => return finish_failed(app, generation, Failure::Spawn(error.to_string())),
        };
        let redactor = Arc::new(SecretRedactor::new(&[
            runtime_env.encryption_key(),
            runtime_env.session_secret(),
            &boot_token,
        ]));
        let tail: OutputTail = Arc::default();
        let child = match spawn_server(
            &server,
            &paths,
            &runtime_env,
            static_dir.as_deref(),
            port,
            &boot_token,
            tail.clone(),
            redactor,
        ) {
            Ok(child) => child,
            Err(message) => return finish_failed(app, generation, Failure::Spawn(message)),
        };
        let pid = child.id();
        let creation_token = process_guard::process_creation_token(pid);
        attach_to_job(app, &paths, &child);
        let record = ServerRecord {
            pid,
            port,
            creation_token,
        };
        if let Err(error) = runtime_env::write_private_file_atomic(
            &paths.server_record_path,
            record.to_text().as_bytes(),
        ) {
            shell_log(
                &paths,
                &format!(
                    "Aviso: não foi possível gravar server.pid para o servidor iniciado (processo {pid}): {error}; encerrando pelo handle."
                ),
            );
            let mut child = child;
            let confirmed = process_guard::terminate_child(&mut child);
            if confirmed {
                let mut guard = lock_state(app);
                guard.gate.record_state = ServerRecordState::ConfirmedAbsent;
                guard.owned_record = None;
                guard.child_creation = None;
                guard.pending_port = None;
                drop(guard);
                return finish_failed(
                    app,
                    generation,
                    Failure::Spawn(format!(
                        "Não foi possível registrar server.pid; o servidor iniciado (processo {pid}) foi encerrado com confirmação."
                    )),
                );
            }
            let mut guard = lock_state(app);
            guard.gate.on_record_persist_failure(pid, false);
            guard.pending_child = Some(child);
            // Sem arquivo persistido, o handle e o token de criação ficam no
            // estado e podem ser gravados em server.pid na saída/recovery.
            guard.pending_creation = creation_token;
            guard.pending_port = Some(port);
            guard.child_creation = None;
            guard.owned_record = None;
            drop(guard);
            shell_log(
                &paths,
                &format!(
                    "Aviso: não foi possível gravar server.pid nem confirmar o término do processo {pid}; pendência preservada e atualização/abertura bloqueadas."
                ),
            );
            return finish_failed(
                app,
                generation,
                Failure::Spawn(format!(
                    "Não foi possível registrar server.pid nem confirmar o término do servidor iniciado (processo {pid}); a pendência foi preservada."
                )),
            );
        }
        shell_log(
            &paths,
            &format!("Servidor local iniciado (processo {pid}, porta {port})."),
        );
        {
            let mut guard = lock_state(app);
            if !guard.gate.is_current(generation) {
                drop(guard);
                let mut child = child;
                if !process_guard::terminate_child(&mut child) {
                    shell_log(
                        &paths,
                        &format!(
                            "Aviso: servidor de geração cancelada (processo {pid}) não confirmou término."
                        ),
                    );
                    let mut guard = lock_state(app);
                    guard.gate.record_unterminated_child(pid);
                    guard.pending_child = Some(child);
                    guard.pending_creation = creation_token;
                    guard.pending_port = Some(port);
                    guard.owned_record = Some(record);
                } else if remove_owned_record_checked(&paths.server_record_path, Some(record)) {
                    lock_state(app).owned_record = None;
                } else {
                    shell_log(
                        &paths,
                        "Aviso: server.pid de geração cancelada não pôde ser removido; arquivo preservado.",
                    );
                }
                return;
            }
            guard.child = Some(child);
            guard.child_creation = creation_token;
            guard.owned_record = Some(record);
            guard.gate.record_state = ServerRecordState::ConfirmedAbsent;
            guard.port = Some(port);
            guard.boot_token = Some(boot_token.clone());
        }

        // Cada tentativa tem seu próprio prazo; retries/limpeza de órfão não
        // consomem o orçamento da tentativa seguinte.
        let deadline = Instant::now() + startup::STARTUP_TIMEOUT;
        let Some(attempt) =
            wait_for_attempt(app, &paths, generation, port, &boot_token, deadline, &tail)
        else {
            return;
        };
        let decision = startup::decide(&attempt, &mut budget, |holder| {
            process_guard::is_bundled_server(holder, &server)
        });
        match decision {
            Decision::Ready => {
                shell_log(
                    &paths,
                    &format!(
                        "Servidor local pronto em {:.1} s (porta {port}).",
                        started.elapsed().as_secs_f32()
                    ),
                );
                return finish_ready(app, generation, port);
            }
            Decision::RetryWithNewPort => {
                shell_log(
                    &paths,
                    &format!(
                        "A porta {port} foi ocupada antes do servidor abrir; tentando outra porta."
                    ),
                );
            }
            Decision::TerminateOrphanAndRetry(orphan) => {
                shell_log(
                    &paths,
                    &format!(
                        "Um servidor anterior do ATRIUM (processo {orphan}) ainda segura os dados; encerrando esse processo e abrindo um servidor limpo."
                    ),
                );
                if !process_guard::terminate_bundled_server_if_alive(
                    orphan,
                    &server,
                    None,
                    Duration::from_secs(5),
                ) {
                    return finish_failed(app, generation, Failure::LockHeld { pid: orphan });
                }
            }
            Decision::Fail(failure) => {
                let keep_watching = failure == Failure::Timeout;
                finish_failed(app, generation, failure);
                if keep_watching {
                    watch_late_ready(app, generation, port, &boot_token);
                }
                return;
            }
        }
    }
}

fn snapshot(tail: &OutputTail) -> Vec<String> {
    tail.lock()
        .map(|lines| lines.iter().cloned().collect())
        .unwrap_or_default()
}

/// Espera o servidor desta tentativa: pronto, encerrado ou fora do prazo.
/// `None` quando outra abertura assumiu (geração trocada).
fn wait_for_attempt(
    app: &tauri::AppHandle,
    paths: &DesktopPaths,
    generation: u64,
    port: u16,
    boot_token: &SecretString,
    deadline: Instant,
    tail: &OutputTail,
) -> Option<Attempt> {
    loop {
        {
            let mut guard = lock_state(app);
            if !guard.gate.is_current(generation) {
                return None;
            }
            let exited = guard
                .child
                .as_mut()
                .and_then(|child| child.try_wait().ok().flatten());
            if let Some(status) = exited {
                guard.child = None;
                guard.child_creation = None;
                guard.port = None;
                guard.boot_token = None;
                let owned = guard.owned_record;
                drop(guard);
                if remove_owned_record_checked(&paths.server_record_path, owned) {
                    lock_state(app).owned_record = None;
                } else {
                    shell_log(
                        &paths,
                        "Aviso: server.pid do filho encerrado não pôde ser removido/confirmado; arquivo preservado.",
                    );
                }
                // Dá tempo para os drenos gravarem as últimas linhas do processo.
                thread::sleep(Duration::from_millis(250));
                return Some(Attempt::Exited {
                    code: status.code(),
                    output_tail: snapshot(tail),
                });
            }
        }
        if http_health_ok(port, boot_token.expose()) {
            return Some(Attempt::Ready);
        }
        if Instant::now() >= deadline {
            return Some(Attempt::TimedOut);
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn finish_ready(app: &tauri::AppHandle, generation: u64, port: u16) {
    let paths = shell_paths(app).clone();
    {
        let mut guard = lock_state(app);
        if !guard.gate.finish_attempt(generation) {
            return;
        }
        guard.status = StartupStatus::ready(log_path_text(&paths), generation as u32);
        guard.port = Some(port);
    }
    if let Some(window) = app.get_webview_window("main") {
        if let Ok(url) = tauri::Url::parse(&format!("http://127.0.0.1:{port}/")) {
            let _ = window.navigate(url);
        }
    }
}

fn write_startup_error(paths: &DesktopPaths, failure: &Failure) {
    let contents = format!(
        "{} {}\nRegistro completo: {}\n",
        startup::now_utc_timestamp(),
        failure.reason(),
        log_path_text(paths)
    );
    let _ = runtime_env::write_private_file_atomic(
        &paths.logs_dir.join("startup-error.log"),
        contents.as_bytes(),
    );
}

fn finish_failed(app: &tauri::AppHandle, generation: u64, failure: Failure) {
    let paths = shell_paths(app).clone();
    let reason = failure.reason();
    {
        let mut guard = lock_state(app);
        if !guard.gate.finish_attempt(generation) {
            return;
        }
        guard.status = StartupStatus::failed(&failure, log_path_text(&paths), generation as u32);
    }
    shell_log(&paths, &format!("Falha na abertura: {reason}"));
    write_startup_error(&paths, &failure);
}

/// Depois do prazo, se o servidor seguir vivo, a janela ainda abre sozinha quando
/// ele ficar pronto; se ele cair, o motivo da tela de erro é atualizado.
fn watch_late_ready(app: &tauri::AppHandle, generation: u64, port: u16, boot_token: &SecretString) {
    let paths = shell_paths(app).clone();
    let start = Instant::now();
    while start.elapsed() < startup::LATE_READY_WINDOW {
        thread::sleep(Duration::from_millis(500));
        {
            let mut guard = lock_state(app);
            if !guard.gate.is_current(generation) || guard.gate.busy {
                return;
            }
            let exited = guard
                .child
                .as_mut()
                .and_then(|child| child.try_wait().ok().flatten());
            match (exited, guard.child.is_some()) {
                (Some(status), _) => {
                    guard.child = None;
                    guard.child_creation = None;
                    guard.port = None;
                    guard.boot_token = None;
                    let failure = Failure::Exited {
                        code: status.code(),
                        detail: None,
                    };
                    guard.status =
                        StartupStatus::failed(&failure, log_path_text(&paths), generation as u32);
                    let owned = guard.owned_record;
                    drop(guard);
                    if remove_owned_record_checked(&paths.server_record_path, owned) {
                        lock_state(app).owned_record = None;
                    } else {
                        shell_log(
                            &paths,
                            "Aviso: server.pid do filho encerrado não pôde ser removido/confirmado; arquivo preservado.",
                        );
                    }
                    shell_log(&paths, &format!("Falha na abertura: {}", failure.reason()));
                    write_startup_error(&paths, &failure);
                    return;
                }
                (None, false) => return,
                (None, true) => {}
            }
        }
        if http_health_ok(port, boot_token.expose()) {
            shell_log(
                &paths,
                &format!(
                    "Servidor local respondeu depois do prazo (porta {port}); abrindo a janela."
                ),
            );
            return finish_ready(app, generation, port);
        }
    }
}

/// Estado da abertura para a tela local (`www/startup.js`).
#[tauri::command]
fn startup_status(app: tauri::AppHandle) -> StartupStatus {
    lock_state(&app).status.clone()
}

/// Botão "Tentar de novo": só reinicia a abertura depois de uma falha.
#[tauri::command]
fn retry_startup(app: tauri::AppHandle) -> StartupStatus {
    let paths = shell_paths(&app).clone();
    {
        let guard = lock_state(&app);
        if guard.quitting
            || guard.exit_prepared
            || guard.gate.exit_reserved
            || guard.gate.busy
            || guard.gate.update_locked
            || guard.status.phase != "failed"
        {
            return guard.status.clone();
        }
    }
    shell_log(&paths, "Nova tentativa pedida pela tela de erro.");
    start_boot(&app)
}

/// Versão do shell desktop (informativo, sem regra de negócio).
#[tauri::command]
fn app_version(app: tauri::AppHandle) -> String {
    app.package_info().version.to_string()
}

/// Resultado da sondagem de saúde do servidor local.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServerHealth {
    pub ok: bool,
    pub port: Option<u16>,
    pub log_path: String,
}

/// Sonda `/api/health` do servidor local desta sessão, sem expor dados ou tokens.
#[tauri::command]
fn server_health(app: tauri::AppHandle) -> ServerHealth {
    let paths = shell_paths(&app).clone();
    let (port, token) = {
        let guard = lock_state(&app);
        (guard.port, guard.boot_token.clone())
    };
    let ok = match (port, token.as_ref()) {
        (Some(port), Some(token)) => http_health_ok(port, token.expose()),
        _ => false,
    };
    ServerHealth {
        ok,
        port,
        log_path: log_path_text(&paths),
    }
}

/// Reconfirma e tenta encerrar o filho pendente usando o handle preservado (ou,
/// na falta dele, identidade do executável). Lê o PID sem manter o mutex durante
/// a espera e só limpa o registro se o PID verificado ainda for o mesmo.
fn retry_pending_child(app: &tauri::AppHandle) -> bool {
    boot_gate::confirm_unterminated_child(
        || lock_state(app).gate.unterminated_child(),
        |pid| {
            let pending_child = { lock_state(app).pending_child.take() };
            match pending_child {
                Some(mut child) => {
                    let ok = process_guard::terminate_child(&mut child);
                    if !ok {
                        lock_state(app).pending_child = Some(child);
                    }
                    ok
                }
                None => {
                    let creation_token = lock_state(app).pending_creation;
                    match bundled_server(app) {
                        Ok(server) => process_guard::terminate_bundled_server_if_alive(
                            pid,
                            &server,
                            creation_token,
                            Duration::from_secs(2),
                        ),
                        Err(_) => false,
                    }
                }
            }
        },
        |pid| {
            let mut guard = lock_state(app);
            if guard.gate.unterminated_child() == Some(pid) {
                guard.gate.clear_unterminated_child();
                guard.pending_creation = None;
                guard.pending_port = None;
                guard.gate.record_state = ServerRecordState::ConfirmedAbsent;
                true
            } else {
                false
            }
        },
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StopOutcome {
    all_stopped: bool,
    boot_worker_running: bool,
}

fn stop_server_internal(
    app: &tauri::AppHandle,
    lock_update: bool,
    wait_boot_worker: bool,
) -> StopOutcome {
    let paths = shell_paths(app).clone();
    let (child, child_creation, child_port) = {
        let mut guard = lock_state(app);
        if lock_update {
            if !guard.gate.begin_update_install() {
                return StopOutcome {
                    all_stopped: false,
                    boot_worker_running: guard.gate.boot_running,
                };
            }
        } else {
            guard.gate.reserve_exit();
        }
        guard.boot_token = None;
        let port = guard.port.take();
        (guard.child.take(), guard.child_creation.take(), port)
    };
    let mut all_stopped = true;
    if let Some(mut child) = child {
        let pid = child.id();
        if !process_guard::terminate_child(&mut child) {
            all_stopped = false;
            let mut guard = lock_state(app);
            guard.gate.record_unterminated_child(pid);
            guard.pending_child = Some(child);
            guard.pending_creation = child_creation.or(guard.pending_creation);
            guard.pending_port = child_port.or(guard.pending_port);
            drop(guard);
            shell_log(
                &paths,
                &format!("Aviso: o servidor local (processo {pid}) não confirmou término."),
            );
        }
    }
    if wait_boot_worker {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let running = lock_state(app).gate.boot_running;
            if !running {
                break;
            }
            if Instant::now() >= deadline {
                all_stopped = false;
                shell_log(
                    &paths,
                    "Aviso: worker de abertura não terminou em 10 s após cancelamento para saída/atualização.",
                );
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        // Um worker cancelado não deve mais deixar filho; garante a limpeza caso
        // tenha atribuído o filho pouco antes da troca de geração.
        let (late_child, late_creation, late_port) = {
            let mut guard = lock_state(app);
            (
                guard.child.take(),
                guard.child_creation.take(),
                guard.port.take(),
            )
        };
        if let Some(mut child) = late_child {
            let pid = child.id();
            if !process_guard::terminate_child(&mut child) {
                all_stopped = false;
                let mut guard = lock_state(app);
                guard.gate.record_unterminated_child(pid);
                guard.pending_child = Some(child);
                guard.pending_creation = late_creation.or(guard.pending_creation);
                guard.pending_port = late_port.or(guard.pending_port);
                drop(guard);
                shell_log(
                    &paths,
                    &format!("Aviso: servidor tardio (processo {pid}) não confirmou término."),
                );
            }
        }
    }
    // Se o worker terminou depois do timeout, recolhe filho tardio que tenha
    // sido atribuído nesse intervalo antes de avaliar a parada.
    if !lock_state(app).gate.boot_running {
        let (late_child, late_creation, late_port) = {
            let mut guard = lock_state(app);
            (
                guard.child.take(),
                guard.child_creation.take(),
                guard.port.take(),
            )
        };
        if let Some(mut child) = late_child {
            let pid = child.id();
            if !process_guard::terminate_child(&mut child) {
                all_stopped = false;
                let mut guard = lock_state(app);
                guard.gate.record_unterminated_child(pid);
                guard.pending_child = Some(child);
                guard.pending_creation = late_creation.or(guard.pending_creation);
                guard.pending_port = late_port.or(guard.pending_port);
                drop(guard);
                shell_log(
                    &paths,
                    &format!("Aviso: servidor tardio (processo {pid}) não confirmou término."),
                );
            }
        }
    }
    // Se algum cancelamento não confirmou término, tenta novamente usando o
    // handle preservado/identidade, sem reter o mutex durante a espera.
    if lock_state(app).gate.unterminated_child().is_some() && !retry_pending_child(app) {
        all_stopped = false;
        shell_log(
            &paths,
            "Aviso: processo pendente da parada anterior não confirmou término.",
        );
    }
    let (record_state, owned_record, boot_worker_running) = {
        let guard = lock_state(app);
        (
            guard.gate.record_state,
            guard.owned_record,
            guard.gate.boot_running,
        )
    };
    if record_state.blocks_stop_and_update() {
        all_stopped = false;
        shell_log(
            &paths,
            match record_state {
                ServerRecordState::Unexamined => {
                    "Aviso: server.pid ainda não foi examinado/confirmado; registro preservado e saída/atualização não liberadas."
                }
                ServerRecordState::Pending => {
                    "Aviso: server.pid pendente não pôde ser validado/encerrado; registro preservado."
                }
                ServerRecordState::ConfirmedAbsent => unreachable!(),
            },
        );
    }
    if boot_worker_running {
        all_stopped = false;
        shell_log(
            &paths,
            "Aviso: worker de abertura ainda em execução; saída/atualização bloqueadas até concluir.",
        );
    }
    let may_remove_record =
        !boot_worker_running && !record_state.blocks_stop_and_update() && all_stopped;
    if may_remove_record {
        if remove_owned_record_checked(&paths.server_record_path, owned_record) {
            lock_state(app).owned_record = None;
            shell_log(&paths, "ATRIUM encerrado; servidor local finalizado.");
        } else {
            all_stopped = false;
            shell_log(
                &paths,
                "Aviso: server.pid não corresponde ao filho encerrado ou não pôde ser removido; registro preservado.",
            );
        }
    }
    if !all_stopped {
        shell_log(
            &paths,
            "Aviso: servidor local não confirmou término; registro de PID preservado.",
        );
    }
    StopOutcome {
        all_stopped,
        boot_worker_running,
    }
}

/// Grava em server.pid o PID/token do filho pendente quando não há confirmação
/// de término nem registro correspondente em disco; só retorna true após
/// confirmar que o arquivo existe e corresponde à pendência (ou que uma
/// pendência opaca já estava preservada em disco).
fn persist_pending_recovery(app: &tauri::AppHandle, paths: &DesktopPaths) -> bool {
    let (pid, creation, port, record_state, boot_worker_running) = {
        let guard = lock_state(app);
        (
            guard.gate.unterminated_child(),
            guard.pending_creation.or(guard.child_creation),
            guard.pending_port.or(guard.port),
            guard.gate.record_state,
            guard.gate.boot_running,
        )
    };
    if boot_worker_running {
        return false;
    }
    if let Some(pid) = pid {
        let record = ServerRecord {
            pid,
            port: port.unwrap_or(0),
            creation_token: creation,
        };
        let expected = record.to_text();
        let ok = boot_gate::ensure_pending_record(
            &paths.server_record_path,
            &expected,
            |text| {
                matches!(
                    ServerRecord::parse_strict(text),
                    Ok(existing) if existing.pid == pid && existing.creation_token == creation
                )
            },
            |path, bytes| runtime_env::write_private_file_atomic(path, bytes).is_ok(),
        );
        if ok {
            let adopted = fs::read_to_string(&paths.server_record_path)
                .ok()
                .and_then(|text| ServerRecord::parse_strict(&text).ok())
                .unwrap_or(record);
            let mut guard = lock_state(app);
            guard.owned_record = Some(adopted);
            guard.pending_port = Some(adopted.port);
            guard.gate.record_state = ServerRecordState::Pending;
        }
        ok
    } else {
        match record_state {
            ServerRecordState::Pending | ServerRecordState::Unexamined => {
                fs::metadata(&paths.server_record_path).is_ok()
            }
            ServerRecordState::ConfirmedAbsent => true,
        }
    }
}

/// Reserva a saída sob o mesmo lock que impede novo boot, antes de qualquer
/// parada; idempotente enquanto a reserva está ativa.
fn reserve_exit(app: &tauri::AppHandle) {
    let mut guard = lock_state(app);
    guard.quitting = true;
    guard.exit_prepared = false;
    guard.gate.reserve_exit();
}

/// Libera a reserva de saída quando a parada/persistência é vetada.
fn release_exit_reservation(app: &tauri::AppHandle) {
    let mut guard = lock_state(app);
    guard.quitting = false;
    guard.exit_prepared = false;
    guard.gate.release_exit_reservation();
}

/// Reserva a saída, executa a parada/persistência e, em veto, libera a reserva
/// para o app voltar a abrir o servidor local.
fn prepare_exit_with_reservation(app: &tauri::AppHandle) -> bool {
    reserve_exit(app);
    if prepare_voluntary_exit(app) {
        lock_state(app).exit_prepared = true;
        true
    } else {
        release_exit_reservation(app);
        false
    }
}

/// Prepara saída voluntária (bandeja/fechar): aguarda o worker, tenta encerrar
/// o servidor/pendência e persiste PID/token em server.pid se não confirmar.
/// Retorna false somente quando não é seguro sair (pendência sem recuperação).
pub(crate) fn prepare_voluntary_exit(app: &tauri::AppHandle) -> bool {
    let paths = shell_paths(app).clone();
    let outcome = stop_server_internal(app, false, true);
    if outcome.all_stopped {
        return true;
    }
    if outcome.boot_worker_running {
        shell_log(
            &paths,
            "ERRO: worker de abertura ainda ativo; saída voluntária bloqueada até o worker concluir.",
        );
        return false;
    }
    let persisted = persist_pending_recovery(app, &paths);
    if boot_gate::exit_recovery_allowed(outcome.all_stopped, outcome.boot_worker_running, persisted)
    {
        shell_log(
            &paths,
            "Aviso: saída solicitada com pendência de servidor; PID/token persistentes em server.pid para recuperação na próxima abertura.",
        );
        true
    } else {
        shell_log(
            &paths,
            "ERRO: não foi possível confirmar o término do servidor nem persistir a pendência em server.pid; saída bloqueada.",
        );
        false
    }
}

/// Encerramento final (RunEvent::Exit). Não descarta falha: registra e tenta
/// persistir a recuperação; devolve false se nem isso foi confirmado.
pub(crate) fn shutdown_server(app: &tauri::AppHandle) -> bool {
    let paths = shell_paths(app).clone();
    let outcome = stop_server_internal(app, false, true);
    if outcome.all_stopped {
        return true;
    }
    if outcome.boot_worker_running {
        shell_log(
            &paths,
            "ERRO: encerramento final com worker de abertura ainda ativo; não há garantia de recuperação.",
        );
        return false;
    }
    let persisted = persist_pending_recovery(app, &paths);
    if boot_gate::exit_recovery_allowed(outcome.all_stopped, outcome.boot_worker_running, persisted)
    {
        shell_log(
            &paths,
            "Aviso: encerramento com pendência de servidor persistida em server.pid para recuperação na próxima abertura.",
        );
        true
    } else {
        shell_log(
            &paths,
            "ERRO: encerramento sem confirmação de término do servidor e sem persistir a pendência em server.pid.",
        );
        false
    }
}

/// Serializa a instalação de atualização com o boot: bloqueia nova abertura,
/// cancela a geração atual, encerra o servidor e aguarda o worker de abertura
/// terminar. Devolve `false` se algo não confirmou término.
pub(crate) fn prepare_for_update_install(app: &tauri::AppHandle) -> bool {
    let outcome = stop_server_internal(app, true, true);
    outcome.all_stopped && !outcome.boot_worker_running
}

/// Libera o bloqueio de atualização depois de falha anterior ao início do
/// instalador e religa o servidor local (aguardando eventual worker antigo).
/// A decisão de religar e o início do boot ocorrem sob o mesmo lock, então uma
/// saída concorrente que reserve a parada não pode ser atravessada por um boot
/// iniciado depois da consulta.
pub(crate) fn abort_update_install(app: &tauri::AppHandle) {
    let paths = shell_paths(app).clone();
    {
        let mut guard = lock_state(app);
        guard.gate.end_update_install();
        if guard.quitting || guard.exit_prepared || guard.gate.exit_reserved {
            return;
        }
        if !guard.gate.boot_running {
            let _ = start_boot_locked(app, &mut guard);
            return;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut guard = lock_state(app);
        if guard.gate.update_locked
            || guard.quitting
            || guard.exit_prepared
            || guard.gate.exit_reserved
        {
            return;
        }
        if !guard.gate.boot_running {
            let _ = start_boot_locked(app, &mut guard);
            return;
        }
        if Instant::now() >= deadline {
            break;
        }
        drop(guard);
        thread::sleep(Duration::from_millis(25));
    }
    shell_log(
        &paths,
        "Aviso: worker de abertura ainda ativo após falha da atualização; religando o servidor quando terminar.",
    );
    let app = app.clone();
    thread::spawn(move || {
        let paths = DesktopPaths::resolve();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let mut guard = lock_state(&app);
            if guard.gate.update_locked
                || guard.quitting
                || guard.exit_prepared
                || guard.gate.exit_reserved
            {
                return;
            }
            if !guard.gate.boot_running {
                let _ = start_boot_locked(&app, &mut guard);
                return;
            }
            if Instant::now() >= deadline {
                drop(guard);
                shell_log(
                    &paths,
                    "Aviso: não foi possível religar o servidor local após cancelamento da atualização.",
                );
                return;
            }
            drop(guard);
            thread::sleep(Duration::from_millis(50));
        }
    });
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

const TRAY_ICON_ID: &str = "main";

fn build_tray_menu(
    app: &tauri::AppHandle,
    pending_update: Option<&str>,
) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let mut builder = MenuBuilder::new(app)
        .text("open", "Abrir ATRIUM")
        .text("check-updates", "Verificar atualizações");
    if let Some(version) = pending_update {
        builder = builder.text("install-update", format!("Instalar atualização v{version}"));
    }
    builder.separator().text("quit", "Sair de verdade").build()
}

pub(crate) fn refresh_tray_menu(app: &tauri::AppHandle, pending_update: Option<&str>) {
    let Some(tray) = app.tray_by_id(TRAY_ICON_ID) else {
        return;
    };
    if let Err(error) =
        build_tray_menu(app, pending_update).and_then(|menu| tray.set_menu(Some(menu)))
    {
        let paths = shell_paths(app).clone();
        shell_log(
            &paths,
            &format!("Aviso: não foi possível atualizar o menu da bandeja ({error})."),
        );
        return;
    }
    let tooltip = match pending_update {
        Some(version) => format!("ATRIUM — atualização v{version} disponível"),
        None => "ATRIUM".to_string(),
    };
    let _ = tray.set_tooltip(Some(tooltip));
}

fn setup_tray(app: &tauri::AppHandle, paths: &DesktopPaths) -> bool {
    let menu = match build_tray_menu(app, None) {
        Ok(menu) => menu,
        Err(error) => {
            shell_log(
                paths,
                &format!("Aviso: não foi possível criar o menu da bandeja ({error})."),
            );
            return false;
        }
    };
    let mut builder = TrayIconBuilder::with_id(TRAY_ICON_ID)
        .tooltip("ATRIUM")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main_window(app),
            "check-updates" => desktop_updater::start_check(app, true),
            "install-update" => desktop_updater::start_install_pending(app),
            "quit" => {
                let paths = shell_paths(app).clone();
                shell_log(
                    &paths,
                    "Saída solicitada pela bandeja; confirmando o encerramento do servidor local.",
                );
                if prepare_exit_with_reservation(app) {
                    app.exit(0);
                } else {
                    shell_log(
                        &paths,
                        "Saída cancelada: pendência do servidor local não confirmada nem persistida.",
                    );
                    show_main_window(app);
                }
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            let open = matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick { .. }
            );
            if open {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    match builder.build(app) {
        Ok(_) => true,
        Err(error) => {
            shell_log(
                paths,
                &format!("Aviso: ícone da bandeja indisponível ({error})."),
            );
            false
        }
    }
}

pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .manage(Shell::new())
        .manage(desktop_updater::UpdaterState::default())
        .invoke_handler(tauri::generate_handler![
            startup_status,
            retry_startup,
            app_version,
            server_health
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let keep_in_tray = {
                    let shell = app.state::<Shell>();
                    let guard = shell
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.minimize_to_tray && !guard.quitting
                };
                if keep_in_tray {
                    api.prevent_close();
                    let _ = window.hide();
                    let paths = shell_paths(app).clone();
                    shell_log(&paths, "Janela fechada; ATRIUM continua ativo na bandeja.");
                } else {
                    let already_prepared = {
                        let guard = lock_state(app);
                        guard.exit_prepared
                            && guard.quitting
                            && guard.gate.exit_reserved
                            && !guard.gate.boot_running
                    };
                    if !already_prepared && !prepare_exit_with_reservation(app) {
                        shell_log(
                            &shell_paths(app),
                            "Fechamento bloqueado: pendência do servidor local não confirmada nem persistida em server.pid.",
                        );
                        api.prevent_close();
                        return;
                    }
                }
            }
        })
        .setup(|app| {
            let start_hidden = desktop_settings::launched_by_autostart();
            let paths = shell_paths(app.handle()).clone();
            let tray_ok = setup_tray(app.handle(), &paths);
            if !tray_ok {
                let shell = app.state::<Shell>();
                let mut guard = shell
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.minimize_to_tray = false;
            }
            if !start_hidden || !tray_ok {
                show_main_window(app.handle());
            }
            start_boot(app.handle());
            desktop_updater::start_startup_check(app.handle());
            Ok(())
        })
        .build(tauri::generate_context!());
    match result {
        Ok(app) => app.run(|app, event| match event {
            tauri::RunEvent::ExitRequested { api, .. } => {
                // Revalida também o caso já preparado: exige reserva ativa e
                // worker de abertura ausente sob o mesmo lock; se um worker
                // aparecer, passa pela parada/espera como qualquer saída.
                let already_prepared = {
                    let guard = lock_state(app);
                    guard.exit_prepared
                        && guard.quitting
                        && guard.gate.exit_reserved
                        && !guard.gate.boot_running
                };
                if !already_prepared && !prepare_exit_with_reservation(app) {
                    shell_log(
                        &shell_paths(app),
                        "Saída bloqueada: pendência do servidor local não confirmada nem persistida em server.pid.",
                    );
                    api.prevent_exit();
                    show_main_window(app);
                }
            }
            tauri::RunEvent::Exit => {
                if !shutdown_server(app) {
                    shell_log(
                        &shell_paths(app),
                        "ERRO: saída final sem confirmação de término do servidor nem persistência de server.pid.",
                    );
                }
            }
            _ => {}
        }),
        Err(error) => {
            eprintln!("Falha ao montar o aplicativo ATRIUM: {error}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "atrium-desktop-lib-test-{}-{}-{seq}",
                std::process::id(),
                label
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("cria diretório temporário");
            Self { path }
        }

        fn paths(&self) -> DesktopPaths {
            DesktopPaths {
                config_root: self.path.clone(),
                data_dir: self.path.join("data"),
                logs_dir: self.path.join("logs"),
                server_record_path: self.path.join("server.pid"),
                runtime_env_path: self.path.join("data").join("runtime.env"),
            }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn confirmed_absent_so_remove_registro_se_corresponder_ao_filho() {
        let temp = TempDirGuard::new("owned-record");
        let paths = temp.paths();
        let record = ServerRecord {
            pid: 42,
            port: 51515,
            creation_token: Some(777),
        };
        // Arquivo ausente: confirmado.
        assert!(remove_owned_record_checked(&paths.server_record_path, None));
        assert!(remove_owned_record_checked(
            &paths.server_record_path,
            Some(record)
        ));
        // Arquivo correspondente é removido.
        fs::write(&paths.server_record_path, record.to_text()).unwrap();
        assert!(remove_owned_record_checked(
            &paths.server_record_path,
            Some(record)
        ));
        assert!(!paths.server_record_path.exists());
        // Arquivo diferente/inválido é preservado mesmo com ConfirmedAbsent.
        let foreign = ServerRecord {
            pid: 43,
            port: 51515,
            creation_token: Some(777),
        };
        fs::write(&paths.server_record_path, foreign.to_text()).unwrap();
        assert!(!remove_owned_record_checked(
            &paths.server_record_path,
            Some(record)
        ));
        assert!(!remove_owned_record_checked(
            &paths.server_record_path,
            None
        ));
        assert_eq!(
            fs::read_to_string(&paths.server_record_path).unwrap(),
            foreign.to_text()
        );
        fs::write(&paths.server_record_path, b"invalido\n").unwrap();
        assert!(!remove_owned_record_checked(
            &paths.server_record_path,
            Some(record)
        ));
        assert_eq!(
            fs::read_to_string(&paths.server_record_path).unwrap(),
            "invalido\n"
        );
    }

    #[test]
    fn open_private_append_log_rejects_symlinks_and_tightens_mode() {
        let temp = TempDirGuard::new("log-symlink");
        let paths = temp.paths();
        runtime_env::ensure_private_dir(&paths.logs_dir).unwrap();
        let log_path = paths.server_log_path();

        // Cria arquivo regular novo com 0600 e aperta permissão frouxa via fchmod.
        {
            let mut file = open_private_append_log(&log_path).expect("cria server.log");
            writeln!(file, "ok").unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let initial_mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(initial_mode, 0o600);
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o644)).unwrap();
            let _file = open_private_append_log(&log_path).expect("reabre server.log");
            let tightened_mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(tightened_mode, 0o600);
        }

        // Diretório no lugar de server.log é rejeitado.
        let _ = fs::remove_file(&log_path);
        fs::create_dir(&log_path).unwrap();
        assert!(matches!(
            open_private_append_log(&log_path),
            Err(LogOpenError::UnsafeTarget)
        ));
        fs::remove_dir(&log_path).unwrap();

        #[cfg(unix)]
        {
            let target = temp.path.join("alvo.log");
            fs::write(&target, b"conteudo-protegido").unwrap();
            std::os::unix::fs::symlink(&target, &log_path).unwrap();
            assert!(matches!(
                open_private_append_log(&log_path),
                Err(LogOpenError::UnsafeTarget)
            ));
            assert!(open_log_with_retry(&paths).is_none());
            assert_eq!(fs::read(&target).unwrap(), b"conteudo-protegido");

            // Symlink quebrado também é rejeitado sem criar o destino.
            let _ = fs::remove_file(&log_path);
            let dangling = temp.path.join("nao-deve-nascer.log");
            std::os::unix::fs::symlink(&dangling, &log_path).unwrap();
            assert!(matches!(
                open_private_append_log(&log_path),
                Err(LogOpenError::UnsafeTarget)
            ));
            assert!(!dangling.exists());

            // rotate_log_if_needed ignora symlink mesmo se o alvo exceder MAX_LOG_BYTES.
            let _ = fs::remove_file(&log_path);
            let big_target = temp.path.join("grande.log");
            let big_file = fs::File::create(&big_target).unwrap();
            big_file.set_len(MAX_LOG_BYTES + 16).unwrap();
            std::os::unix::fs::symlink(&big_target, &log_path).unwrap();
            rotate_log_if_needed(&paths);
            assert!(fs::symlink_metadata(&log_path)
                .unwrap()
                .file_type()
                .is_symlink());
            assert!(!paths.logs_dir.join("server.log.1").exists());
        }
    }

    #[test]
    fn drain_reader_to_log_redacts_secrets_across_max_line_boundary() {
        let temp = TempDirGuard::new("drain-overlap");
        let paths = temp.paths();
        let key =
            runtime_env::validate_encryption_key("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .unwrap();
        let session = runtime_env::validate_session_secret(&runtime_env::base64url_encode_no_pad(
            &[0x5au8; runtime_env::SESSION_SECRET_GENERATED_BYTES],
        ))
        .unwrap();
        let boot_token = runtime_env::generate_boot_token().unwrap();
        let redactor = SecretRedactor::new(&[&key, &session, &boot_token]);

        let line1 = format!("{}{}resto-da-linha", "a".repeat(4080), key.expose());
        let line2 = format!("{}{}final", "b".repeat(4095), session.expose());
        let line3 = format!(
            "{}{}{}",
            "c".repeat(4070),
            key.expose(),
            boot_token.expose()
        );
        let exact_line = "d".repeat(MAX_LOG_LINE_BYTES);
        let input = format!("{line1}\n{line2}\n{line3}\n{exact_line}\n");

        let tail: OutputTail = Arc::default();
        drain_reader_to_log(
            &paths,
            Cursor::new(input.into_bytes()),
            "out",
            &tail,
            &redactor,
            MAX_LOG_LINE_BYTES,
        );

        let log_text = fs::read_to_string(paths.server_log_path()).expect("lê server.log");
        let tail_lines = snapshot(&tail);
        assert_eq!(tail_lines.len(), 4);

        for secret in [key.expose(), session.expose(), boot_token.expose()] {
            let prefix = &secret[..8];
            assert!(!log_text.contains(secret), "segredo vazou em server.log");
            assert!(!log_text.contains(prefix), "prefixo vazou em server.log");
            for line in &tail_lines {
                assert!(!line.contains(secret), "segredo vazou em output_tail");
                assert!(!line.contains(prefix), "prefixo vazou em output_tail");
            }
        }
        assert!(tail_lines[0].contains("[redigido]"));
        assert!(tail_lines[0].ends_with("…[linha truncada]"));
        assert!(tail_lines[1].contains("[redigido]"));
        assert!(tail_lines[1].ends_with("…[linha truncada]"));
        assert!(tail_lines[2].contains("[redigido]"));
        assert!(tail_lines[2].ends_with("…[linha truncada]"));
        assert_eq!(tail_lines[3], format!("[out] {exact_line}"));
    }

    #[cfg(unix)]
    #[test]
    fn drain_reader_to_log_keeps_tail_without_writing_to_symlink_target() {
        let temp = TempDirGuard::new("drain-symlink");
        let paths = temp.paths();
        runtime_env::ensure_private_dir(&paths.logs_dir).unwrap();
        let target = temp.path.join("externo.log");
        fs::write(&target, b"original").unwrap();
        std::os::unix::fs::symlink(&target, paths.server_log_path()).unwrap();

        let token = runtime_env::generate_boot_token().unwrap();
        let redactor = SecretRedactor::new(&[&token]);
        let tail: OutputTail = Arc::default();
        let input = format!("linha com {}\n", token.expose());
        drain_reader_to_log(
            &paths,
            Cursor::new(input.into_bytes()),
            "err",
            &tail,
            &redactor,
            MAX_LOG_LINE_BYTES,
        );

        assert_eq!(fs::read(&target).unwrap(), b"original");
        let lines = snapshot(&tail);
        assert_eq!(lines, vec!["[err] linha com [redigido]".to_string()]);
    }
}
