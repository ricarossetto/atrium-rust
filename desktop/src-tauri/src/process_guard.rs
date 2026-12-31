//! Ciclo de vida do processo do servidor local: Job Object no Windows (o servidor
//! morre junto com o shell, mesmo em encerramento forçado) e verificação de
//! identidade antes de encerrar um servidor órfão de uma abertura anterior.
//!
//! O acesso a APIs do sistema operacional (kernel32/libproc no Windows/macOS e
//! `kill`/`/proc` no Unix) fica confinado a este módulo, adaptado da casca desktop
//! do ATRIUM Senda. Nenhum outro módulo do desktop usa código inseguro; o lint
//! `unsafe_code = "deny"` do workspace desktop é afrouxado apenas para este módulo
//! em `lib.rs` (`#[allow(unsafe_code)] mod process_guard;`).

use std::path::{Path, PathBuf};
use std::process::Child;

#[cfg(windows)]
pub use windows_impl::{fill_os_random, show_message, JobObject, MessageKind};

/// Fallback fora do Windows: o updater do instalador desktop é Windows x64.
#[cfg(not(windows))]
#[derive(Clone, Copy)]
pub enum MessageKind {
    Info,
    Error,
    Question,
}

#[cfg(not(windows))]
pub fn show_message(_title: &str, _message: &str, _kind: MessageKind) -> bool {
    false
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut c_void;

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct JobObjectBasicLimitInformation {
        pub per_process_user_time_limit: i64,
        pub per_job_user_time_limit: i64,
        pub limit_flags: u32,
        pub minimum_working_set_size: usize,
        pub maximum_working_set_size: usize,
        pub active_process_limit: u32,
        pub affinity: usize,
        pub priority_class: u32,
        pub scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct IoCounters {
        pub read_operation_count: u64,
        pub write_operation_count: u64,
        pub other_operation_count: u64,
        pub read_transfer_count: u64,
        pub write_transfer_count: u64,
        pub other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct JobObjectExtendedLimitInformation {
        pub basic_limit_information: JobObjectBasicLimitInformation,
        pub io_info: IoCounters,
        pub process_memory_limit: usize,
        pub job_memory_limit: usize,
        pub peak_process_memory_used: usize,
        pub peak_job_memory_used: usize,
    }

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    pub(super) const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    pub(super) const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_TERMINATE: u32 = 0x0001;
    pub(super) const STILL_ACTIVE: u32 = 259;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: Handle,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut c_void,
            text: *const u16,
            caption: *const u16,
            box_type: u32,
        ) -> i32;
    }

    #[derive(Clone, Copy)]
    pub enum MessageKind {
        Info,
        Error,
        Question,
    }

    /// Exibe uma caixa de mensagem nativa (sem console/navegador) e devolve
    /// `true` para OK/Sim; em pergunta, `false` para Não/fechar.
    pub fn show_message(title: &str, message: &str, kind: MessageKind) -> bool {
        fn wide(text: &str) -> Vec<u16> {
            let mut units: Vec<u16> = text
                .encode_utf16()
                .map(|unit| if unit == 0 { b' ' as u16 } else { unit })
                .collect();
            units.push(0);
            units
        }
        const MB_YESNO: u32 = 0x0000_0004;
        const MB_ICONERROR: u32 = 0x0000_0010;
        const MB_ICONINFORMATION: u32 = 0x0000_0040;
        const MB_SETFOREGROUND: u32 = 0x0001_0000;
        const MB_TOPMOST: u32 = 0x0004_0000;
        const IDYES: i32 = 6;
        let (flags, question) = match kind {
            MessageKind::Info => (MB_ICONINFORMATION, false),
            MessageKind::Error => (MB_ICONERROR, false),
            MessageKind::Question => (MB_YESNO | MB_ICONINFORMATION, true),
        };
        let title_w = wide(title);
        let message_w = wide(message);
        // SAFETY: ambos os buffers são UTF-16 terminados em NUL e vivem até o
        // retorno da chamada; `MessageBoxW` não retém os ponteiros.
        let result = unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                message_w.as_ptr(),
                title_w.as_ptr(),
                flags | MB_SETFOREGROUND | MB_TOPMOST,
            )
        };
        if question {
            result == IDYES
        } else {
            result != 0
        }
    }

    /// Preenche `buffer` com bytes aleatórios criptográficos via
    /// `BCryptGenRandom` (mantido isolado aqui por ser o único módulo com
    /// permissão de `unsafe`).
    pub fn fill_os_random(buffer: &mut [u8]) -> Result<(), String> {
        if buffer.is_empty() {
            return Ok(());
        }
        let len = u32::try_from(buffer.len())
            .map_err(|_| "Tamanho solicitado ao CSPRNG excede o limite suportado.".to_string())?;
        // SAFETY: `h_algorithm` nulo é exigido com `BCRYPT_USE_SYSTEM_PREFERRED_RNG`,
        // `buffer` é uma fatia mutável válida por `len` bytes e o retorno é NTSTATUS
        // (0 indica sucesso).
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buffer.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(format!("BCryptGenRandom falhou (NTSTATUS 0x{status:08x})."));
        }
        Ok(())
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *mut c_void, length: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        pub(super) fn CloseHandle(handle: Handle) -> i32;
        pub(super) fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        pub(super) fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
        fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
        pub(super) fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn GetLastError() -> u32;
    }

    /// Job Object com `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: quando o último handle
    /// fecha — inclusive porque o shell foi morto à força —, o Windows encerra todos
    /// os processos do job (o servidor e qualquer filho dele herdam o job).
    pub struct JobObject(Handle);

    // SAFETY: o handle de um objeto do kernel pode ser usado de qualquer thread.
    unsafe impl Send for JobObject {}
    unsafe impl Sync for JobObject {}

    impl JobObject {
        pub fn kill_on_close() -> Result<Self, String> {
            // SAFETY: `CreateJobObjectW` com atributos/nome nulos devolve um handle
            // válido ou nulo; o handle é fechado no `Drop` de `JobObject`.
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if handle.is_null() {
                    return Err(format!("CreateJobObjectW falhou (erro {})", GetLastError()));
                }
                let job = JobObject(handle);
                let mut info = JobObjectExtendedLimitInformation::default();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                // SAFETY: o ponteiro aponta para uma struct `#[repr(C)]` local viva
                // pelo tamanho declarado e o handle veio de `CreateJobObjectW`.
                let ok = SetInformationJobObject(
                    job.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    &mut info as *mut _ as *mut c_void,
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok == 0 {
                    return Err(format!(
                        "SetInformationJobObject falhou (erro {})",
                        GetLastError()
                    ));
                }
                Ok(job)
            }
        }

        pub fn assign(&self, child: &Child) -> Result<(), String> {
            // SAFETY: ambos os handles são válidos: `self.0` pertence ao JobObject e
            // o handle do filho é emprestado de um `Child` vivo.
            let ok = unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle() as Handle) };
            if ok == 0 {
                // SAFETY: `GetLastError` apenas lê o erro da thread atual.
                return Err(format!(
                    "AssignProcessToJobObject falhou (erro {})",
                    unsafe { GetLastError() }
                ));
            }
            Ok(())
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            // SAFETY: o handle pertence a este JobObject e é fechado uma única vez.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// Fallback de `taskkill`: encerra o processo diretamente via `TerminateProcess`.
    pub(super) fn terminate_pid(pid: u32) {
        if pid == 0 || pid == std::process::id() {
            return;
        }
        // SAFETY: `OpenProcess` devolve handle válido ou nulo; se não nulo, ele é
        // usado em `TerminateProcess` e fechado em seguida.
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                return;
            }
            let _ = TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
    }
}

/// Lê o estado do processo a partir do conteúdo de `/proc/<pid>/stat` no Linux.
/// O campo `comm` pode conter espaços e parênteses, por isso o estado é lido
/// depois do último `)`.
#[cfg(target_os = "linux")]
fn parse_proc_stat_state(stat: &str) -> Option<char> {
    let close = stat.rfind(')')?;
    stat.get(close + 1..)?.trim_start().chars().next()
}

#[cfg(unix)]
fn unix_kill(target: i32, signal: i32) -> i32 {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: wrapper direto de `kill(2)`; `target` já foi validado pelo chamador
    // (PID positivo/negativo finito) e não há desreferência de ponteiros.
    unsafe { kill(target, signal) }
}

#[cfg(target_os = "macos")]
fn macos_process_is_zombie(pid: u32) -> bool {
    // Fallback sem FFI extra: `/bin/ps` reporta estado `Z` (zumbi) ou `X` (morto)
    // enquanto o filho não foi colhido pelo pai.
    let pid_arg = pid.to_string();
    let output = std::process::Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid_arg])
        .output();
    match output {
        Ok(output) if output.status.success() => {
            let state = String::from_utf8_lossy(&output.stdout);
            matches!(state.trim_start().chars().next(), Some('Z') | Some('X'))
        }
        _ => false,
    }
}

/// Indica se o processo `pid` ainda está em execução. Em Unix, processos
/// zumbis (já encerrados, aguardando `wait`) não contam como vivos.
pub fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        use windows_impl::*;
        if pid == 0 {
            return false;
        }
        // SAFETY: `OpenProcess` devolve handle válido ou nulo; o handle é fechado
        // antes de retornar e `GetExitCodeProcess` recebe ponteiro válido.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(handle, &mut code);
            CloseHandle(handle);
            return ok != 0 && code == STILL_ACTIVE;
        }
    }
    #[cfg(unix)]
    {
        if pid == 0 || pid > i32::MAX as u32 {
            return false;
        }
        if unix_kill(pid as i32, 0) != 0 {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                if let Some(state) = parse_proc_stat_state(&stat) {
                    if matches!(state, 'Z' | 'X' | 'x') {
                        return false;
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            if macos_process_is_zombie(pid) {
                return false;
            }
        }
        true
    }
}

/// Caminho do executável de um processo, quando o sistema permite descobrir.
pub fn process_image_path(pid: u32) -> Option<PathBuf> {
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStringExt;
        use windows_impl::*;
        // SAFETY: handle de processo válido ou nulo; buffer local com tamanho
        // comunicado em `size`; handle sempre fechado antes de retornar.
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buffer = vec![0u16; 32_768];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        let len = if size as usize <= buffer.len() {
            size as usize
        } else {
            buffer.len()
        };
        return Some(PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len])));
    }
    #[cfg(target_os = "linux")]
    {
        if pid == 0 {
            return None;
        }
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::c_void;
        use std::os::unix::ffi::OsStringExt;
        #[link(name = "proc")]
        extern "C" {
            fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
        }
        if pid == 0 || pid > i32::MAX as u32 {
            return None;
        }
        let mut buffer = vec![0u8; 4096];
        // SAFETY: `buffer` é um vetor local de 4096 bytes vivo durante a chamada
        // e `proc_pidpath` escreve no máximo `buffersize` bytes.
        let length = unsafe {
            proc_pidpath(
                pid as i32,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
            )
        };
        if length <= 0 {
            return None;
        }
        let mut end = (length as usize).min(buffer.len());
        while end > 0 && buffer[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return None;
        }
        return Some(PathBuf::from(std::ffi::OsString::from_vec(
            buffer[..end].to_vec(),
        )));
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    {
        let _ = pid;
        None
    }
}

fn resolve_final_symlink(path: &Path) -> PathBuf {
    let mut current = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    for _ in 0..16 {
        match std::fs::read_link(&current) {
            Ok(target) => {
                let next = if target.is_absolute() {
                    target
                } else {
                    current
                        .parent()
                        .map(|parent| parent.join(&target))
                        .unwrap_or(target)
                };
                current = std::path::absolute(&next).unwrap_or(next);
            }
            Err(_) => break,
        }
    }
    current
}

/// Compara caminhos de executável, resolvendo symlinks/caminhos relativos e
/// tolerando o prefixo estendido do Windows e a caixa. Em Unix a comparação
/// forte é por identidade do arquivo (`dev`+`ino`), que cobre symlinks em
/// qualquer componente do caminho.
pub fn same_executable(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(meta_a), Ok(meta_b)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return meta_a.dev() == meta_b.dev() && meta_a.ino() == meta_b.ino();
        }
    }
    let a = resolve_final_symlink(a);
    let b = resolve_final_symlink(b);
    if cfg!(windows) {
        let norm = |p: &Path| {
            let text = p.to_string_lossy().to_lowercase();
            text.strip_prefix(r"\\?\")
                .map(str::to_string)
                .unwrap_or(text)
        };
        norm(&a) == norm(&b)
    } else {
        a == b
    }
}

/// Só é "nosso órfão" o processo vivo cujo executável é exatamente o binário do
/// servidor empacotado desta instalação. Assim um PID reciclado por outro
/// programa nunca é encerrado.
pub fn is_bundled_server(pid: u32, bundled_server: &Path) -> bool {
    if pid == 0 || pid == std::process::id() || !process_alive(pid) {
        return false;
    }
    match process_image_path(pid) {
        Some(image) => same_executable(&image, bundled_server),
        None => false,
    }
}

/// Encerra a árvore do processo do servidor.
pub fn terminate_tree(pid: u32) {
    if pid == 0 || pid == std::process::id() {
        return;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let taskkill = system_root.join("System32").join("taskkill.exe");
        let ok = std::process::Command::new(&taskkill)
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .creation_flags(crate::CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !ok {
            windows_impl::terminate_pid(pid);
        }
    }
    #[cfg(unix)]
    {
        if pid > i32::MAX as u32 {
            return;
        }
        let pid = pid as i32;
        // O servidor roda em grupo próprio (`process_group(0)`): sinaliza o grupo
        // negativo com fallback ao PID isolado.
        let send = |signal: i32| -> bool {
            if unix_kill(-pid, signal) == 0 {
                true
            } else {
                unix_kill(pid, signal) == 0
            }
        };
        let group_or_process_alive =
            || -> bool { unix_kill(-pid, 0) == 0 || process_alive(pid as u32) };
        let _ = send(15);
        std::thread::sleep(std::time::Duration::from_millis(800));
        if group_or_process_alive() {
            let _ = send(9);
        }
    }
}

/// Encerra o PID somente se ele ainda for o servidor empacotado desta
/// instalação (protege contra PID reciclado por outro executável em uma nova
/// tentativa de término). Devolve `true` quando o processo deixou de ser o nosso
/// servidor — seja por já ter saído, por ter sido encerrado, ou porque o número
/// foi reciclado por outro executável.
pub fn terminate_bundled_server_if_alive(
    pid: u32,
    bundled_server: &Path,
    timeout: std::time::Duration,
) -> bool {
    if !is_bundled_server(pid, bundled_server) {
        return true;
    }
    terminate_tree(pid);
    let start = std::time::Instant::now();
    loop {
        if !is_bundled_server(pid, bundled_server) {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Espera o processo sumir, por no máximo `timeout`.
pub fn wait_until_gone(pid: u32, timeout: std::time::Duration) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if !process_alive(pid) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    !process_alive(pid)
}

fn wait_child_timeout(child: &mut Child, timeout: std::time::Duration) -> bool {
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(_) => return false,
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn terminate_child_with<F, W, K, A>(
    child: &mut Child,
    mut terminate: F,
    mut wait: W,
    mut kill: K,
    mut alive: A,
) -> bool
where
    F: FnMut(&mut Child),
    W: FnMut(&mut Child, std::time::Duration) -> bool,
    K: FnMut(&mut Child),
    A: FnMut(u32) -> bool,
{
    let pid = child.id();
    terminate(child);
    if wait(child, std::time::Duration::from_secs(2)) {
        return true;
    }
    kill(child);
    if wait(child, std::time::Duration::from_secs(2)) {
        return true;
    }
    // Último esforço e confirmação explícita: não retorna sucesso só porque o
    // timeout anterior expirou.
    terminate(child);
    kill(child);
    if wait(child, std::time::Duration::from_secs(1)) {
        return true;
    }
    !alive(pid)
}

/// Mantido para o encerramento normal: mesma rotina para filho próprio e órfão,
/// sem `wait()` bloqueante indefinidamente se o `taskkill`/sinal falhar.
/// Devolve `true` somente após confirmar o término (reap ou processo ausente).
pub fn terminate_child(child: &mut Child) -> bool {
    terminate_child_with(
        child,
        |c| terminate_tree(c.id()),
        |c, timeout| wait_child_timeout(c, timeout),
        |c| {
            let _ = c.kill();
        },
        process_alive,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn current_process_is_alive_and_has_image_path() {
        assert!(process_alive(std::process::id()));
        let image = process_image_path(std::process::id());
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        assert!(same_executable(
            &image.unwrap(),
            &std::env::current_exe().unwrap()
        ));
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        let _ = image;
    }

    #[test]
    fn own_process_is_never_treated_as_orphan() {
        let me = std::env::current_exe().unwrap();
        assert!(!is_bundled_server(std::process::id(), &me));
        assert!(!is_bundled_server(0, &me));
    }

    #[test]
    fn terminate_tree_ignores_zero_and_own_pid() {
        terminate_tree(0);
        terminate_tree(std::process::id());
        assert!(process_alive(std::process::id()));
    }

    fn long_running_child() -> std::process::Child {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // ping.exe direto: um único processo, sem neto que sobreviva ao teste.
            Command::new("ping")
                .args(["-n", "60", "127.0.0.1"])
                .creation_flags(crate::CREATE_NO_WINDOW)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        }
        #[cfg(unix)]
        {
            Command::new("sleep")
                .arg("60")
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        }
    }

    fn wait_until_reaped(child: &mut Child, timeout: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if child.try_wait().ok().flatten().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    #[test]
    fn foreign_process_is_not_our_server() {
        let mut child = long_running_child();
        let fake_server = std::env::temp_dir().join("atrium-teste-server-inexistente.exe");
        assert!(process_alive(child.id()));
        assert!(
            !is_bundled_server(child.id(), &fake_server),
            "PID de outro programa nunca é encerrado."
        );
        let _ = child.kill();
        let _ = child.wait();
        assert!(wait_until_gone(child.id(), Duration::from_secs(5)));
    }

    #[test]
    fn terminate_tree_stops_a_matching_process() {
        let mut child = long_running_child();
        let pid = child.id();
        let image = process_image_path(pid);
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        assert!(
            is_bundled_server(pid, &image.clone().unwrap()),
            "Executável igual ao esperado é reconhecido."
        );
        let _ = image;
        terminate_tree(pid);
        assert!(wait_until_reaped(&mut child, Duration::from_secs(5)));
        assert!(wait_until_gone(pid, Duration::from_secs(5)));
    }

    #[test]
    fn retry_de_termino_confere_identidade_do_executavel() {
        let mut child = long_running_child();
        let pid = child.id();
        let foreign = std::env::temp_dir().join("atrium-outro-programa.exe");
        assert!(
            terminate_bundled_server_if_alive(pid, &foreign, Duration::from_millis(100)),
            "PID de outro executável é tratado como já ausente"
        );
        assert!(
            process_alive(pid),
            "processo de outro executável não pode ser encerrado pelo retry"
        );
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            let image = process_image_path(pid).unwrap();
            assert!(terminate_bundled_server_if_alive(
                pid,
                &image,
                Duration::from_secs(3)
            ));
            assert!(wait_until_gone(pid, Duration::from_secs(3)));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn terminate_child_stops_and_reaps_process() {
        let mut child = long_running_child();
        let pid = child.id();
        assert!(terminate_child(&mut child));
        assert!(wait_until_gone(pid, Duration::from_secs(5)));
        assert!(!process_alive(pid));
    }

    #[test]
    fn terminate_child_confirma_termino_apos_ultimo_timeout() {
        let mut child = long_running_child();
        let still_alive = terminate_child_with(
            &mut child,
            |_c: &mut Child| {},
            |_c: &mut Child, _timeout| false,
            |_c: &mut Child| {},
            |_pid: u32| true,
        );
        assert!(
            !still_alive,
            "timeout final não pode ser tratado como término confirmado"
        );
        let confirmed_gone = terminate_child_with(
            &mut child,
            |_c: &mut Child| {},
            |_c: &mut Child, _timeout| false,
            |_c: &mut Child| {},
            |_pid: u32| false,
        );
        assert!(confirmed_gone);
        let _ = child.kill();
        let _ = child.wait();
    }

    #[cfg(unix)]
    #[test]
    fn zombie_process_is_not_reported_alive() {
        let mut child = long_running_child();
        let pid = child.id();
        let _ = child.kill();
        let start = Instant::now();
        let mut gone_while_unreaped = false;
        while start.elapsed() < Duration::from_secs(3) {
            if !process_alive(pid) {
                gone_while_unreaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.wait();
        assert!(
            gone_while_unreaped,
            "processo zumbi (ainda não colhido) não pode ser considerado vivo"
        );
        assert!(!process_alive(pid));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_proc_stat_state_after_comm_with_spaces_and_parens() {
        let line = "1234 (sleep (teste)) Z 1 1234 1234 0 -1 4194304";
        assert_eq!(parse_proc_stat_state(line), Some('Z'));
        let running = "1234 (sleep) R 1 2 3";
        assert_eq!(parse_proc_stat_state(running), Some('R'));
        assert_eq!(parse_proc_stat_state("sem parenteses"), None);
    }

    #[cfg(unix)]
    #[test]
    fn same_executable_resolves_symlinks() {
        let exe = std::env::current_exe().unwrap();
        let link = std::env::temp_dir().join(format!(
            "atrium-teste-exe-link-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("teste")
        ));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&exe, &link).unwrap();
        assert!(same_executable(&link, &exe));
        let _ = std::fs::remove_file(&link);
    }

    #[cfg(windows)]
    #[test]
    fn job_object_layout_matches_win64_abi() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(
                std::mem::size_of::<windows_impl::JobObjectBasicLimitInformation>(),
                64
            );
            assert_eq!(
                std::mem::size_of::<windows_impl::JobObjectExtendedLimitInformation>(),
                144
            );
        }
        assert_eq!(windows_impl::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0x2000);
    }

    #[cfg(windows)]
    #[test]
    fn closing_the_job_kills_the_child_tree() {
        let job = JobObject::kill_on_close().expect("Job Object criado");
        let mut child = long_running_child();
        job.assign(&child).expect("filho associado ao job");
        assert!(
            child.try_wait().unwrap().is_none(),
            "Filho vivo enquanto o job existe."
        );
        // Simula o shell morto à força: o handle do job fecha e o Windows encerra o filho.
        drop(job);
        let start = std::time::Instant::now();
        let mut exited = false;
        while start.elapsed() < Duration::from_secs(5) {
            if child.try_wait().unwrap().is_some() {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !exited {
            let _ = child.kill();
        }
        assert!(
            exited,
            "KILL_ON_JOB_CLOSE deve encerrar o filho quando o job fecha."
        );
    }
}
