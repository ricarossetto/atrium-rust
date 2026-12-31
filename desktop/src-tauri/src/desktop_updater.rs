//! Atualização automática verificável do aplicativo desktop (Windows x64).
//!
//! Reaproveita o mesmo manifesto assinado Ed25519, a mesma chave pública
//! embutida e o mesmo feed do instalador CLI (`atrium-installer`). O download do
//! instalador NSIS confere tamanho e SHA-256 contra o manifesto assinado antes
//! de gravar em diretório privado; a instalação só ocorre depois do aceite do
//! usuário e preserva o cofre em `%APPDATA%\atrium-rust`. Não há instalação
//! silenciosa automática sem confirmação nem URL/arquivo sem assinatura.

use std::sync::Mutex;
use std::thread;

use atrium_installer::{
    check_for_desktop_update, desktop_channel_for_version, resolve_desktop_update_feed_url,
    sanitize_urls_in_text, stage_desktop_installer, with_embedded_release_keys, DesktopArtifact,
    DesktopUpdateCheck, DesktopUpdaterConfig, DESKTOP_INSTALLER_FILE_NAME,
};
use tauri::Manager;

use crate::desktop_settings;
use crate::process_guard::MessageKind;
use crate::runtime_env::DesktopPaths;

/// Variável de ambiente opcional para apontar outro feed HTTPS assinado
/// (mesma chave embutida; útil para validar um manifesto novo antes do release).
pub const UPDATE_FEED_URL_ENV: &str = "ATRIUM_DESKTOP_UPDATE_FEED_URL";

const DIALOG_TITLE: &str = "Atualizar ATRIUM";

/// Estado do updater gerenciado pelo Tauri (evita checagens/instalações simultâneas).
#[derive(Default)]
pub(crate) struct UpdaterState {
    inner: Mutex<UpdaterInner>,
}

#[derive(Default)]
struct UpdaterInner {
    busy: bool,
    pending: Option<PendingUpdate>,
}

#[derive(Clone)]
struct PendingUpdate {
    current_version: String,
    new_version: String,
    release_notes: String,
    artifact: DesktopArtifact,
}

fn updater_supported() -> bool {
    cfg!(all(target_os = "windows", target_arch = "x86_64"))
}

fn lock_inner(app: &tauri::AppHandle) -> std::sync::MutexGuard<'_, UpdaterInner> {
    let state = app.state::<UpdaterState>();
    state
        .inner()
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn try_begin_busy(app: &tauri::AppHandle) -> bool {
    let mut inner = lock_inner(app);
    if inner.busy {
        false
    } else {
        inner.busy = true;
        true
    }
}

fn release_busy(app: &tauri::AppHandle) {
    lock_inner(app).busy = false;
}

fn short_text(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut short: String = trimmed.chars().take(max_chars).collect();
        short.push('…');
        short
    }
}

fn show_dialog(message: &str, kind: MessageKind) -> bool {
    crate::process_guard::show_message(DIALOG_TITLE, &sanitize_urls_in_text(message), kind)
}

fn sanitized_error(error: impl ToString) -> String {
    sanitize_urls_in_text(&error.to_string())
}

fn build_config(current_version: &str) -> Result<DesktopUpdaterConfig, String> {
    let channel = desktop_channel_for_version(current_version).map_err(|err| err.to_string())?;
    let override_url = std::env::var(UPDATE_FEED_URL_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let feed_url = match override_url {
        Some(url) => url,
        None => resolve_desktop_update_feed_url(current_version, false)
            .map_err(|err| sanitized_error(err))?,
    };
    Ok(DesktopUpdaterConfig {
        feed_url,
        channel: channel.to_string(),
        trusted_public_keys: with_embedded_release_keys(Vec::new()),
        allow_insecure_loopback_for_tests: false,
        updater_version: Some(current_version.to_string()),
    })
}

/// Checagem de início (configurável por registro/env): apenas registra e avisa
/// na bandeja; nunca instala nem abre diálogo modal no login/autostart.
pub(crate) fn start_startup_check(app: &tauri::AppHandle) {
    if !desktop_settings::check_updates_on_startup() {
        crate::shell_log(
            &DesktopPaths::resolve(),
            "Atualização: verificação automática no início desativada por configuração.",
        );
        return;
    }
    start_check(app, false);
}

/// Inicia uma verificação de atualização em segundo plano.
pub(crate) fn start_check(app: &tauri::AppHandle, manual: bool) {
    let paths = DesktopPaths::resolve();
    if !updater_supported() {
        let message = "A atualização automática está disponível somente no Windows x64.";
        crate::shell_log(&paths, &format!("Atualização: {message}"));
        if manual {
            show_dialog(message, MessageKind::Info);
        }
        return;
    }
    if !try_begin_busy(app) {
        crate::shell_log(
            &paths,
            "Atualização: já existe uma verificação ou instalação em andamento.",
        );
        return;
    }

    let app = app.clone();
    thread::spawn(move || {
        let paths = DesktopPaths::resolve();
        let current_version = app.package_info().version.to_string();
        let label = if manual { "manual" } else { "automática" };
        crate::shell_log(
            &paths,
            &format!("Atualização: verificação {label} iniciada (versão atual {current_version})."),
        );

        let result = build_config(&current_version).and_then(|config| {
            check_for_desktop_update(&current_version, &config).map_err(|err| err.to_string())
        });

        match result {
            Ok(DesktopUpdateCheck::UpToDate {
                current_version,
                latest_version,
            }) => {
                {
                    let mut inner = lock_inner(&app);
                    inner.busy = false;
                    inner.pending = None;
                }
                crate::refresh_tray_menu(&app, None);
                crate::shell_log(
                    &paths,
                    &format!(
                        "Atualização: já está atualizado (versão {current_version}; última publicada {latest_version})."
                    ),
                );
                if manual {
                    show_dialog(
                        &format!("O ATRIUM já está atualizado (versão {current_version})."),
                        MessageKind::Info,
                    );
                }
            }
            Ok(DesktopUpdateCheck::UpdateAvailable {
                current_version,
                new_version,
                release_notes,
                published_at: _,
                artifact,
            }) => {
                let pending = PendingUpdate {
                    current_version: current_version.clone(),
                    new_version: new_version.clone(),
                    release_notes,
                    artifact,
                };
                lock_inner(&app).pending = Some(pending.clone());
                crate::refresh_tray_menu(&app, Some(new_version.as_str()));
                crate::shell_log(
                    &paths,
                    &format!(
                        "Atualização: versão {new_version} disponível (atual {current_version}); aguardando aceite do usuário."
                    ),
                );
                if manual {
                    let prompt = install_prompt(&pending);
                    if show_dialog(&prompt, MessageKind::Question) {
                        // `busy` permanece true até o término da instalação.
                        install_verified_update(&app, &pending, &paths);
                    } else {
                        release_busy(&app);
                        crate::shell_log(
                            &paths,
                            "Atualização: adiada pelo usuário; item disponível no menu da bandeja.",
                        );
                    }
                } else {
                    release_busy(&app);
                }
            }
            Err(error) => {
                release_busy(&app);
                let error = sanitized_error(error);
                crate::shell_log(
                    &paths,
                    &format!("Atualização: falha na verificação: {error}"),
                );
                if manual {
                    show_dialog(
                        &format!(
                            "Não foi possível verificar atualizações agora.\n\n{}\n\nDetalhes no log: {}",
                            short_text(&error, 500),
                            paths.server_log_path().display()
                        ),
                        MessageKind::Error,
                    );
                }
            }
        }
    });
}

fn install_prompt(pending: &PendingUpdate) -> String {
    let notes = short_text(&pending.release_notes, 600);
    let notes_block = if notes.is_empty() {
        String::new()
    } else {
        format!("\n\nNotas: {notes}")
    };
    format!(
        "ATRIUM v{} está disponível (versão atual v{}).\n\nInstalar agora?\nO instalador será baixado, verificado (Ed25519 + SHA-256) e executado em modo silencioso. O aplicativo será encerrado e reiniciado; os dados em %APPDATA%\\atrium-rust são preservados.{notes_block}",
        pending.new_version, pending.current_version
    )
}

/// Clique no item da bandeja "Instalar atualização vX": pergunta em thread
/// própria (não bloqueia o loop da interface) e só então baixa/instala.
pub(crate) fn start_install_pending(app: &tauri::AppHandle) {
    let paths = DesktopPaths::resolve();
    if !updater_supported() {
        let message = "A atualização automática está disponível somente no Windows x64.";
        crate::shell_log(&paths, &format!("Atualização: {message}"));
        show_dialog(message, MessageKind::Info);
        return;
    }
    let pending = {
        let mut inner = lock_inner(app);
        if inner.busy {
            crate::shell_log(
                &paths,
                "Atualização: já existe uma verificação ou instalação em andamento.",
            );
            return;
        }
        let Some(pending) = inner.pending.clone() else {
            crate::shell_log(&paths, "Atualização: nenhuma atualização pendente.");
            return;
        };
        inner.busy = true;
        pending
    };

    let app = app.clone();
    thread::spawn(move || {
        if !show_dialog(&install_prompt(&pending), MessageKind::Question) {
            release_busy(&app);
            crate::shell_log(&paths, "Atualização: instalação adiada pelo usuário.");
            return;
        }
        install_verified_update(&app, &pending, &paths);
    });
}

/// Baixa, confere SHA-256, encerra o servidor local, inicia o NSIS silencioso
/// (`/S /UPDATE /R /ARGS`) e sai para o instalador reiniciar o app atualizado.
/// Em qualquer falha antes de iniciar o instalador, libera o estado e mantém o
/// aplicativo (e o servidor) funcionando na versão atual.
fn install_verified_update(app: &tauri::AppHandle, pending: &PendingUpdate, paths: &DesktopPaths) {
    let dest = paths
        .config_root
        .join("updates")
        .join(DESKTOP_INSTALLER_FILE_NAME);
    crate::shell_log(
        paths,
        &format!(
            "Atualização: baixando e verificando o instalador v{}...",
            pending.new_version
        ),
    );
    let installer_path = match stage_desktop_installer(&pending.artifact, false, &dest) {
        Ok(path) => path,
        Err(error) => {
            release_busy(app);
            crate::refresh_tray_menu(app, Some(pending.new_version.as_str()));
            let error = sanitized_error(error);
            crate::shell_log(
                paths,
                &format!(
                    "Atualização: falha ao baixar/verificar o instalador v{}: {error}",
                    pending.new_version
                ),
            );
            show_dialog(
                &format!(
                    "Não foi possível baixar ou verificar a atualização v{}.\n\n{}\n\nNada foi instalado; o ATRIUM continua na versão {}.\nLog: {}",
                    pending.new_version,
                    short_text(&error, 500),
                    pending.current_version,
                    paths.server_log_path().display()
                ),
                MessageKind::Error,
            );
            return;
        }
    };

    crate::shell_log(
        paths,
        &format!(
            "Atualização: instalador v{} verificado (SHA-256 {}); executando NSIS silencioso.",
            pending.new_version, pending.artifact.sha256
        ),
    );
    // Serializa instalação e boot: bloqueia novo boot, cancela a geração em
    // andamento, encerra o servidor e espera o worker de abertura terminar antes
    // de o NSIS substituir bin\atrium-server.exe.
    if !crate::prepare_for_update_install(app) {
        release_busy(app);
        crate::refresh_tray_menu(app, Some(pending.new_version.as_str()));
        crate::shell_log(
            paths,
            "Atualização: não foi possível encerrar o servidor/abertura com segurança; atualização cancelada.",
        );
        crate::abort_update_install(app);
        show_dialog(
            &format!(
                "Não foi possível encerrar o servidor local com segurança; a atualização foi cancelada e o ATRIUM continua na versão {}.\nLog: {}",
                pending.current_version,
                paths.server_log_path().display()
            ),
            MessageKind::Error,
        );
        return;
    }
    match launch_installer(&installer_path) {
        Ok(()) => {
            crate::shell_log(
                paths,
                &format!(
                    "Atualização: instalador v{} iniciado; saindo para o NSIS reiniciar o ATRIUM.",
                    pending.new_version
                ),
            );
            // Igual ao updater oficial do Tauri: sai imediatamente para liberar o
            // executável antes de o instalador copiar os arquivos; o servidor já
            // foi encerrado, o bloqueio de boot está ativo e o cofre em
            // %APPDATA%\atrium-rust não é tocado. Falhas do próprio NSIS são
            // recuperadas pelo instalador (rollback dos arquivos e relançamento).
            std::process::exit(0);
        }
        Err(error) => {
            release_busy(app);
            crate::refresh_tray_menu(app, Some(pending.new_version.as_str()));
            let error = sanitized_error(error);
            crate::shell_log(
                paths,
                &format!(
                    "Atualização: falha ao iniciar o instalador: {error}; religando o servidor local."
                ),
            );
            crate::abort_update_install(app);
            show_dialog(
                &format!(
                    "Não foi possível iniciar o instalador verificado.\n\n{}\n\nO ATRIUM continua aberto na versão {}.\nLog: {}",
                    short_text(&error, 400),
                    pending.current_version,
                    paths.server_log_path().display()
                ),
                MessageKind::Error,
            );
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn launch_installer(path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    let mut command = Command::new(path);
    command
        .args(["/S", "/UPDATE", "/R", "/ARGS"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(crate::CREATE_NO_WINDOW);
    let child = command.spawn().map_err(|error| {
        format!(
            "não foi possível iniciar o instalador ({}): {error}",
            path.display()
        )
    })?;
    // O processo do instalador é filho direto do shell e não entra no Job Object
    // do servidor; ao sair do shell ele continua e reinicia o app via /R.
    drop(child);
    Ok(())
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn launch_installer(_path: &std::path::Path) -> Result<(), String> {
    Err("instalação automática disponível somente no Windows x64".to_string())
}
