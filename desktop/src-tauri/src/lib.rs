//! Camada de biblioteca do ATRIUM desktop (Tauri 2).
//!
//! Sobe o servidor local Rust (`atrium-server`), espera `/api/health` (com o
//! token de abertura da sessão) e abre a janela na origem local. Se o servidor
//! não responder em até 20 segundos ou for encerrado na abertura, a janela mostra
//! a tela local de erro (`www/index.html`) com o motivo, o caminho completo do
//! `server.log` e o botão "Tentar de novo" — nunca fecha calada.
//!
//! O shell não implementa regra de negócio, autenticação nem segredos: isso é
//! responsabilidade de `atrium-server` / `atrium-security`. A UI principal em
//! `http://127.0.0.1:<porta>/` roda fora da origem local do Tauri e, por padrão,
//! não recebe IPC/capabilities do shell.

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
use tauri::Manager;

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
    status: StartupStatus,
    /// Porta da tentativa atual, quando há um servidor iniciado.
    port: Option<u16>,
    /// Token sortado por tentativa e exigido no corpo de `/api/health`.
    boot_token: Option<String>,
    /// Cada abertura (inclusive "Tentar de novo") ganha uma geração nova; threads
    /// de aberturas antigas param ao perceber a troca.
    generation: u64,
    busy: bool,
}

/// Estado gerenciado pelo Tauri.
struct Shell {
    state: Mutex<ShellState>,
    /// Windows: todo servidor entra neste Job Object com KILL_ON_JOB_CLOSE. O handle
    /// vive até o fim do processo do shell; se o shell morrer à força, o Windows
    /// fecha o handle e encerra o servidor empacotado junto.
    #[cfg(windows)]
    job: Result<process_guard::JobObject, String>,
}

impl Shell {
    fn new() -> Self {
        Self {
            state: Mutex::new(ShellState {
                child: None,
                status: StartupStatus::starting(server_log_path().display().to_string(), 0),
                port: None,
                boot_token: None,
                generation: 0,
                busy: false,
            }),
            #[cfg(windows)]
            job: process_guard::JobObject::kill_on_close(),
        }
    }
}

fn config_root() -> PathBuf {
    // Uma raiz por sistema, sempre no diretório de dados do usuário:
    //   Windows  %APPDATA%\ATRIUM
    //   macOS    ~/Library/Application Support/ATRIUM
    //   Linux    $XDG_DATA_HOME/atrium (ou ~/.local/share/atrium)
    // TODO: decidir diretório próprio do atrium-rust antes de instalar lado a
    // lado com o Senda (hoje compartilha o mesmo caminho).
    #[cfg(windows)]
    {
        return std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("ATRIUM");
    }
    #[cfg(target_os = "macos")]
    {
        return std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("Library")
            .join("Application Support")
            .join("ATRIUM");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        return std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|home| PathBuf::from(home).join(".local").join("share"))
            })
            .unwrap_or_else(std::env::temp_dir)
            .join("atrium");
    }
}

fn logs_dir() -> PathBuf {
    config_root().join("logs")
}

fn data_dir() -> PathBuf {
    config_root().join("data")
}

/// Cria diretório com permissão restrita ao usuário (0700 no Unix).
fn ensure_private_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path);
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = fs::create_dir_all(path);
    }
}

/// Grava arquivo de texto com permissão restrita ao usuário (0600 no Unix).
fn write_private_file(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent);
    }
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    file.write_all(contents.as_bytes())?;
    file.flush()
}

fn find_free_port() -> Option<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
    let port = listener.local_addr().ok()?.port();
    drop(listener);
    Some(port)
}

const OUTPUT_TAIL_LINES: usize = 40;
type OutputTail = Arc<Mutex<VecDeque<String>>>;

fn server_log_path() -> PathBuf {
    logs_dir().join("server.log")
}

fn server_record_path() -> PathBuf {
    config_root().join("server.pid")
}

fn rotate_log_if_needed() {
    let path = server_log_path();
    let too_big = fs::metadata(&path)
        .map(|metadata| metadata.len() > MAX_LOG_BYTES)
        .unwrap_or(false);
    if !too_big {
        return;
    }
    let rotated = logs_dir().join("server.log.1");
    let _ = fs::remove_file(&rotated);
    let _ = fs::rename(&path, &rotated);
}

fn try_open_log() -> Option<fs::File> {
    ensure_private_dir(&logs_dir());
    rotate_log_if_needed();
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(server_log_path()).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(server_log_path(), fs::Permissions::from_mode(0o600));
    }
    Some(file)
}

/// Abre o `server.log` com novas tentativas curtas (arquivo preso por antivírus
/// ou por outro processo no Windows).
fn open_log_with_retry() -> Option<fs::File> {
    for attempt in 0..5u64 {
        if let Some(file) = try_open_log() {
            return Some(file);
        }
        thread::sleep(Duration::from_millis(50 * (attempt + 1)));
    }
    None
}

/// Registra uma linha do shell no `server.log`, com data e hora (UTC).
fn shell_log(message: &str) {
    if let Some(mut file) = open_log_with_retry() {
        let _ = writeln!(file, "[shell] {} {}", startup::now_utc_timestamp(), message);
        let _ = file.flush();
    }
}

/// Token aleatório por tentativa de abertura (não é segredo de longo prazo;
/// serve para o shell confirmar que `/api/health` é do próprio filho).
fn generate_boot_token() -> String {
    use std::fmt::Write as _;
    use std::hash::{BuildHasher, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
        ^ u128::from(std::process::id());
    let mut token = String::with_capacity(64);
    for round in 0..4u128 {
        let state = std::hash::RandomState::new();
        let mut hasher = state.build_hasher();
        hasher.write_u128(seed.wrapping_add(round.wrapping_mul(0x9E37_79B9)));
        hasher.write_u32(std::process::id());
        let _ = write!(token, "{:016x}", hasher.finish());
    }
    token
}

/// Verificação de `/api/health` sem cliente HTTP externo: exige status 200 e o
/// token da tentativa atual no corpo JSON (`bootToken`).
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
    if !(status_line.starts_with("HTTP/1.0 200") || status_line.starts_with("HTTP/1.1 200")) {
        return false;
    }
    startup::health_body_has_token(body, token)
}

fn append_log_line(label: &str, line: &str, tail: &OutputTail, file: &mut Option<fs::File>) {
    if file.is_none() {
        *file = try_open_log();
    }
    let mut too_big = false;
    if let Some(handle) = file.as_mut() {
        let _ = writeln!(handle, "[{label}] {line}");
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
        tail.push_back(format!("[{label}] {line}"));
    }
}

fn flush_log_buffer(
    pending: &mut Vec<u8>,
    truncated: bool,
    label: &'static str,
    tail: &OutputTail,
    file: &mut Option<fs::File>,
) {
    let text = String::from_utf8_lossy(pending);
    let mut line = text.trim_end_matches('\r').to_string();
    if truncated {
        line.push_str("…[linha truncada]");
    }
    append_log_line(label, &line, tail, file);
    pending.clear();
}

/// Copia a saída do servidor para o `server.log` e guarda as últimas linhas para
/// a tela de erro. A leitura é limitada por linha (`MAX_LOG_LINE_BYTES`) e nunca
/// para por falta de arquivo: pipe cheio travaria o servidor.
fn drain_to_log<R: Read + Send + 'static>(mut reader: R, label: &'static str, tail: OutputTail) {
    thread::spawn(move || {
        let mut file = open_log_with_retry();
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
                    flush_log_buffer(&mut pending, truncated, label, &tail, &mut file);
                    truncated = false;
                } else if pending.len() < MAX_LOG_LINE_BYTES {
                    pending.push(byte);
                } else {
                    truncated = true;
                }
            }
        }
        if !pending.is_empty() || truncated {
            flush_log_buffer(&mut pending, truncated, label, &tail, &mut file);
        }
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

fn spawn_server(
    server: &Path,
    port: u16,
    boot_token: &str,
    tail: OutputTail,
) -> Result<Child, String> {
    ensure_private_dir(&config_root());
    ensure_private_dir(&data_dir());
    ensure_private_dir(&logs_dir());

    let mut command = Command::new(server);
    command
        .current_dir(config_root())
        // Contrato inicial do servidor local (TODO: alinhar com o CLI/atrium-server).
        .env("HOST", "127.0.0.1")
        .env("PORT", port.to_string())
        .env("ATRIUM_HOST", "127.0.0.1")
        .env("ATRIUM_PORT", port.to_string())
        .env("ATRIUM_DATA_DIR", data_dir())
        .env("ATRIUM_BOOT_TOKEN", boot_token)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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
        drain_to_log(stdout, "out", tail.clone());
    }
    if let Some(stderr) = child.stderr.take() {
        drain_to_log(stderr, "err", tail);
    }
    Ok(child)
}

fn lock_state(app: &tauri::AppHandle) -> MutexGuard<'_, ShellState> {
    let shell = app.state::<Shell>().inner();
    shell
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn log_path_text() -> String {
    server_log_path().display().to_string()
}

/// Associa o servidor ao Job Object (Windows). Falha não impede o uso, mas fica no log.
fn attach_to_job(app: &tauri::AppHandle, child: &Child) {
    #[cfg(windows)]
    {
        match &app.state::<Shell>().inner().job {
            Ok(job) => {
                if let Err(error) = job.assign(child) {
                    shell_log(&format!(
                        "Aviso: o servidor não entrou no Job Object ({error})."
                    ));
                }
            }
            Err(error) => shell_log(&format!("Aviso: Job Object indisponível ({error}).")),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (app, child);
    }
}

/// Encerra um servidor órfão registrado em `server.pid` por uma abertura anterior,
/// somente se o processo for de fato o binário `atrium-server` desta instalação.
fn cleanup_recorded_orphan(server: &Path) {
    let path = server_record_path();
    let Some(record) = fs::read_to_string(&path)
        .ok()
        .and_then(|text| ServerRecord::parse(&text))
    else {
        return;
    };
    if process_guard::is_bundled_server(record.pid, server) {
        shell_log(&format!(
            "Servidor de uma abertura anterior ainda em execução (processo {}, porta {}); encerrando antes de abrir um novo.",
            record.pid, record.port
        ));
        process_guard::terminate_tree(record.pid);
        if !process_guard::wait_until_gone(record.pid, Duration::from_secs(5)) {
            shell_log(&format!(
                "Aviso: o processo {} não encerrou em 5 segundos.",
                record.pid
            ));
        }
    }
    let _ = fs::remove_file(&path);
}

/// Inicia uma abertura em segundo plano. Devolve o estado inicial.
fn start_boot(app: &tauri::AppHandle) -> StartupStatus {
    let mut guard = lock_state(app);
    if guard.busy {
        return guard.status.clone();
    }
    guard.busy = true;
    guard.generation += 1;
    let generation = guard.generation;
    guard.port = None;
    guard.boot_token = None;
    guard.status = StartupStatus::starting(log_path_text(), generation as u32);
    let previous = guard.child.take();
    let status = guard.status.clone();
    drop(guard);

    let app = app.clone();
    thread::spawn(move || {
        if let Some(mut child) = previous {
            shell_log(&format!(
                "Encerrando o servidor da tentativa anterior (processo {}).",
                child.id()
            ));
            process_guard::terminate_child(&mut child);
            let _ = fs::remove_file(server_record_path());
        }
        run_boot(&app, generation);
    });
    status
}

fn run_boot(app: &tauri::AppHandle, generation: u64) {
    let started = Instant::now();
    shell_log(&format!(
        "Abertura do ATRIUM {} (tentativa {generation}).",
        app.package_info().version
    ));
    let server = match bundled_server(app) {
        Ok(server) => server,
        Err(message) => return finish_failed(app, generation, Failure::Spawn(message)),
    };
    cleanup_recorded_orphan(&server);

    let mut budget = RetryBudget::default();
    loop {
        let Some(port) = find_free_port() else {
            return finish_failed(app, generation, Failure::NoPort);
        };
        let boot_token = generate_boot_token();
        let tail: OutputTail = Arc::default();
        let child = match spawn_server(&server, port, &boot_token, tail.clone()) {
            Ok(child) => child,
            Err(message) => return finish_failed(app, generation, Failure::Spawn(message)),
        };
        let pid = child.id();
        attach_to_job(app, &child);
        let _ = write_private_file(&server_record_path(), &ServerRecord { pid, port }.to_text());
        shell_log(&format!(
            "Servidor local iniciado (processo {pid}, porta {port})."
        ));
        {
            let mut guard = lock_state(app);
            if guard.generation != generation {
                drop(guard);
                let mut child = child;
                process_guard::terminate_child(&mut child);
                return;
            }
            guard.child = Some(child);
            guard.port = Some(port);
            guard.boot_token = Some(boot_token.clone());
        }

        // Cada tentativa tem seu próprio prazo; retries/limpeza de órfão não
        // consomem o orçamento da tentativa seguinte.
        let deadline = Instant::now() + startup::STARTUP_TIMEOUT;
        let Some(attempt) = wait_for_attempt(app, generation, port, &boot_token, deadline, &tail)
        else {
            return;
        };
        let decision = startup::decide(&attempt, &mut budget, |holder| {
            process_guard::is_bundled_server(holder, &server)
        });
        match decision {
            Decision::Ready => {
                shell_log(&format!(
                    "Servidor local pronto em {:.1} s (porta {port}).",
                    started.elapsed().as_secs_f32()
                ));
                return finish_ready(app, generation, port);
            }
            Decision::RetryWithNewPort => {
                shell_log(&format!(
                    "A porta {port} foi ocupada antes do servidor abrir; tentando outra porta."
                ));
            }
            Decision::TerminateOrphanAndRetry(orphan) => {
                shell_log(&format!(
                    "Um servidor anterior do ATRIUM (processo {orphan}) ainda segura os dados; encerrando esse processo e abrindo um servidor limpo."
                ));
                process_guard::terminate_tree(orphan);
                if !process_guard::wait_until_gone(orphan, Duration::from_secs(5)) {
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
    generation: u64,
    port: u16,
    boot_token: &str,
    deadline: Instant,
    tail: &OutputTail,
) -> Option<Attempt> {
    loop {
        {
            let mut guard = lock_state(app);
            if guard.generation != generation {
                return None;
            }
            let exited = guard
                .child
                .as_mut()
                .and_then(|child| child.try_wait().ok().flatten());
            if let Some(status) = exited {
                guard.child = None;
                guard.port = None;
                guard.boot_token = None;
                drop(guard);
                let _ = fs::remove_file(server_record_path());
                // Dá tempo para os drenos gravarem as últimas linhas do processo.
                thread::sleep(Duration::from_millis(250));
                return Some(Attempt::Exited {
                    code: status.code(),
                    output_tail: snapshot(tail),
                });
            }
        }
        if http_health_ok(port, boot_token) {
            return Some(Attempt::Ready);
        }
        if Instant::now() >= deadline {
            return Some(Attempt::TimedOut);
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn finish_ready(app: &tauri::AppHandle, generation: u64, port: u16) {
    {
        let mut guard = lock_state(app);
        if guard.generation != generation {
            return;
        }
        guard.status = StartupStatus::ready(log_path_text(), generation as u32);
        guard.port = Some(port);
        guard.busy = false;
    }
    if let Some(window) = app.get_webview_window("main") {
        if let Ok(url) = tauri::Url::parse(&format!("http://127.0.0.1:{port}/")) {
            let _ = window.navigate(url);
        }
    }
}

fn write_startup_error(failure: &Failure) {
    let contents = format!(
        "{} {}\nRegistro completo: {}\n",
        startup::now_utc_timestamp(),
        failure.reason(),
        log_path_text()
    );
    let _ = write_private_file(&logs_dir().join("startup-error.log"), &contents);
}

fn finish_failed(app: &tauri::AppHandle, generation: u64, failure: Failure) {
    let reason = failure.reason();
    {
        let mut guard = lock_state(app);
        if guard.generation != generation {
            return;
        }
        guard.status = StartupStatus::failed(&failure, log_path_text(), generation as u32);
        guard.busy = false;
    }
    shell_log(&format!("Falha na abertura: {reason}"));
    write_startup_error(&failure);
}

/// Depois do prazo, se o servidor seguir vivo, a janela ainda abre sozinha quando
/// ele ficar pronto; se ele cair, o motivo da tela de erro é atualizado.
fn watch_late_ready(app: &tauri::AppHandle, generation: u64, port: u16, boot_token: &str) {
    let start = Instant::now();
    while start.elapsed() < startup::LATE_READY_WINDOW {
        thread::sleep(Duration::from_millis(500));
        {
            let mut guard = lock_state(app);
            if guard.generation != generation || guard.busy {
                return;
            }
            let exited = guard
                .child
                .as_mut()
                .and_then(|child| child.try_wait().ok().flatten());
            match (exited, guard.child.is_some()) {
                (Some(status), _) => {
                    guard.child = None;
                    guard.port = None;
                    guard.boot_token = None;
                    let failure = Failure::Exited {
                        code: status.code(),
                        detail: None,
                    };
                    guard.status =
                        StartupStatus::failed(&failure, log_path_text(), generation as u32);
                    drop(guard);
                    let _ = fs::remove_file(server_record_path());
                    shell_log(&format!("Falha na abertura: {}", failure.reason()));
                    write_startup_error(&failure);
                    return;
                }
                (None, false) => return,
                (None, true) => {}
            }
        }
        if http_health_ok(port, boot_token) {
            shell_log(&format!(
                "Servidor local respondeu depois do prazo (porta {port}); abrindo a janela."
            ));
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
    {
        let guard = lock_state(&app);
        if guard.busy || guard.status.phase != "failed" {
            return guard.status.clone();
        }
    }
    shell_log("Nova tentativa pedida pela tela de erro.");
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

/// Sonda `/api/health` do servidor local desta sessão, sem expor dados.
#[tauri::command]
fn server_health(app: tauri::AppHandle) -> ServerHealth {
    let (port, token) = {
        let guard = lock_state(&app);
        (guard.port, guard.boot_token.clone())
    };
    let ok = match (port, token.as_deref()) {
        (Some(port), Some(token)) => http_health_ok(port, token),
        _ => false,
    };
    ServerHealth {
        ok,
        port,
        log_path: log_path_text(),
    }
}

fn shutdown_server(app: &tauri::AppHandle) {
    let child = {
        let mut guard = lock_state(app);
        guard.generation += 1;
        guard.port = None;
        guard.boot_token = None;
        guard.child.take()
    };
    if let Some(mut child) = child {
        process_guard::terminate_child(&mut child);
    }
    let _ = fs::remove_file(server_record_path());
    shell_log("ATRIUM encerrado; servidor local finalizado.");
}

pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .manage(Shell::new())
        .invoke_handler(tauri::generate_handler![
            startup_status,
            retry_startup,
            app_version,
            server_health
        ])
        .setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
            }
            start_boot(app.handle());
            Ok(())
        })
        .build(tauri::generate_context!());
    match result {
        Ok(app) => app.run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                shutdown_server(app);
            }
        }),
        Err(error) => {
            eprintln!("Falha ao montar o aplicativo ATRIUM: {error}");
            std::process::exit(1);
        }
    }
}
