//! Subcomandos `atrium update <status|check|apply|rollback>` delegando para `atrium-installer`.

use std::path::PathBuf;
use std::process::ExitCode;

use atrium_installer::{
    apply_update, check_for_update, clamp_check_interval_minutes, default_binary_health_probe,
    default_update_feed_url, is_official_update_feed_url, load_install_state,
    resolve_default_install_dir, resolve_latest_release_manifest_url, rollback_to_previous,
    with_embedded_release_keys, InstallerError, TargetPlatform, TrustedPublicKey,
    UpdateCheckResult, UpdaterConfig,
};
use atrium_server::update_env_config_from_env;
use clap::{Args, Subcommand};

#[derive(Debug, Subcommand)]
pub(crate) enum UpdateCommands {
    #[command(about = "Exibe o estado atual da instalação e do atualizador")]
    Status(UpdateStatusArgs),
    #[command(about = "Consulta o feed assinado para verificar se há nova versão")]
    Check(UpdateCheckArgs),
    #[command(about = "Baixa, verifica assinatura/SHA-256 e aplica atualização")]
    Apply(UpdateApplyArgs),
    #[command(about = "Reverte atomicamente para a versão anterior instalada")]
    Rollback(UpdateRollbackArgs),
}

#[derive(Debug, Args)]
pub(crate) struct UpdateStatusArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório raiz da instalação (padrão: ATRIUM_INSTALL_DIR ou padrão da plataforma)"
    )]
    install_dir: Option<PathBuf>,
    #[arg(long, help = "Emite saída estruturada em JSON")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct UpdateCheckArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório raiz da instalação (padrão: ATRIUM_INSTALL_DIR ou padrão da plataforma)"
    )]
    install_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "URL",
        help = "URL HTTPS do feed assinado (sobrescreve install-state.json)"
    )]
    feed_url: Option<String>,
    #[arg(long, help = "Emite saída estruturada em JSON")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct UpdateApplyArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório raiz da instalação (padrão: ATRIUM_INSTALL_DIR ou padrão da plataforma)"
    )]
    install_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "URL",
        help = "URL HTTPS do feed assinado (sobrescreve install-state.json)"
    )]
    feed_url: Option<String>,
    #[arg(long, help = "Emite saída estruturada em JSON")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct UpdateRollbackArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório raiz da instalação (padrão: ATRIUM_INSTALL_DIR ou padrão da plataforma)"
    )]
    install_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "MOTIVO",
        help = "Motivo opcional registrado no estado"
    )]
    reason: Option<String>,
    #[arg(long, help = "Emite saída estruturada em JSON")]
    json: bool,
}

pub(crate) fn run(command: UpdateCommands) -> ExitCode {
    let outcome = match command {
        UpdateCommands::Status(args) => cmd_status(args),
        UpdateCommands::Check(args) => cmd_check(args),
        UpdateCommands::Apply(args) => cmd_apply(args),
        UpdateCommands::Rollback(args) => cmd_rollback(args),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Erro: {err}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_install_dir(explicit: Option<PathBuf>) -> Result<PathBuf, InstallerError> {
    if let Some(dir) = explicit {
        return Ok(dir);
    }
    if let Ok(env_dir) = std::env::var("ATRIUM_INSTALL_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let platform = TargetPlatform::current()?;
    resolve_default_install_dir(platform)
}

fn env_update_config() -> Result<(Option<String>, Vec<TrustedPublicKey>, bool), InstallerError> {
    update_env_config_from_env().map_err(|err| InstallerError::Config(err.to_string()))
}

fn build_updater_config(
    install_dir: PathBuf,
    explicit_feed_url: Option<String>,
) -> Result<(TargetPlatform, String, UpdaterConfig), InstallerError> {
    let state = load_install_state(&install_dir)?;
    let (env_feed, env_keys, allow_loopback) = env_update_config()?;
    let explicit = explicit_feed_url.or(env_feed);
    let feed_url = if let Some(url) = explicit {
        // Override explícito do usuário (CLI/avançado) é sempre respeitado.
        url
    } else if let Some(url) = state
        .update_feed_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty() && !is_official_update_feed_url(url))
    {
        url.to_string()
    } else if state.channel == "beta" {
        resolve_latest_release_manifest_url(allow_loopback).map_err(|err| {
            InstallerError::Config(format!(
                "não foi possível descobrir o manifesto beta oficial: {err}"
            ))
        })?
    } else {
        state
            .update_feed_url
            .clone()
            .filter(|url| !url.trim().is_empty())
            .or_else(|| default_update_feed_url(&state.channel, &state.active_version))
            .ok_or_else(|| {
                InstallerError::Config(
                    "feed de atualização não configurado (use --feed-url ou ATRIUM_UPDATE_FEED_URL)"
                        .to_string(),
                )
            })?
    };
    let mut keys = env_keys;
    for key in &state.trusted_public_keys {
        if !keys.iter().any(|existing| existing.key_id == key.key_id) {
            keys.push(key.clone());
        }
    }
    let keys = with_embedded_release_keys(keys);
    if keys.is_empty() {
        return Err(InstallerError::Config(
            "nenhuma chave pública Ed25519 confiável configurada para verificar atualizações"
                .to_string(),
        ));
    }
    let platform = state.platform;
    let active_version = state.active_version.clone();
    let cfg = UpdaterConfig {
        install_dir,
        feed_url,
        channel: state.channel,
        trusted_public_keys: keys,
        auto_update_enabled: state.auto_update_enabled,
        check_interval_minutes: clamp_check_interval_minutes(state.check_interval_minutes),
        allow_insecure_loopback_for_tests: allow_loopback,
        updater_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        allowed_release_hosts: Vec::new(),
    };
    Ok((platform, active_version, cfg))
}

fn print_json_str(res: Result<String, serde_json::Error>) -> Result<(), InstallerError> {
    let text =
        res.map_err(|err| InstallerError::Config(format!("erro ao serializar saída JSON: {err}")))?;
    println!("{text}");
    Ok(())
}

fn cmd_status(args: UpdateStatusArgs) -> Result<(), InstallerError> {
    let install_dir = resolve_install_dir(args.install_dir)?;
    let state = load_install_state(&install_dir)?;
    if args.json {
        print_json_str(serde_json::to_string_pretty(&state))?;
    } else {
        println!("ATRIUM — estado da instalação:");
        println!("  Plataforma  : {}", state.platform);
        println!("  Versão ativa: {}", state.active_version);
        if let Some(prev) = &state.previous_version {
            println!("  Anterior    : {prev}");
        }
        println!("  Canal       : {}", state.channel);
        println!(
            "  Auto-update : {} (a cada {} min)",
            if state.auto_update_enabled {
                "ativado"
            } else {
                "desativado"
            },
            state.check_interval_minutes
        );
        println!("  Instalação  : {}", state.install_dir.display());
        println!("  Dados/Cofre : {}", state.data_dir.display());
    }
    Ok(())
}

fn cmd_check(args: UpdateCheckArgs) -> Result<(), InstallerError> {
    let install_dir = resolve_install_dir(args.install_dir)?;
    let (platform, current_version, cfg) = build_updater_config(install_dir, args.feed_url)?;
    let result = check_for_update(&current_version, platform, &cfg)?;
    if args.json {
        print_json_str(serde_json::to_string_pretty(&result))?;
    } else {
        match result {
            UpdateCheckResult::UpToDate {
                current_version,
                latest_version,
            } => {
                println!(
                    "ATRIUM já está atualizado (versão atual: {current_version}, última publicada: {latest_version})."
                );
            }
            UpdateCheckResult::UpdateAvailable {
                current_version,
                new_version,
                release_notes,
                ..
            } => {
                println!("Nova versão disponível: {current_version} -> {new_version}");
                if !release_notes.trim().is_empty() {
                    println!("Notas: {release_notes}");
                }
            }
        }
    }
    Ok(())
}

fn cmd_apply(args: UpdateApplyArgs) -> Result<(), InstallerError> {
    let install_dir = resolve_install_dir(args.install_dir)?;
    let (platform, current_version, cfg) = build_updater_config(install_dir, args.feed_url)?;
    let checked = check_for_update(&current_version, platform, &cfg)?;
    if matches!(checked, UpdateCheckResult::UpToDate { .. }) {
        if args.json {
            print_json_str(serde_json::to_string_pretty(&checked))?;
        } else {
            println!("ATRIUM já está na versão mais recente ({current_version}).");
        }
        return Ok(());
    }
    let report = apply_update(&checked, &cfg, default_binary_health_probe)?;
    for warning in &report.warnings {
        eprintln!("AVISO: {warning}");
    }
    if args.json {
        print_json_str(serde_json::to_string_pretty(&report))?;
    } else {
        println!(
            "ATRIUM atualizado com sucesso: {} -> {}",
            report.previous_version, report.active_version
        );
        println!("Reinicie o aplicativo para executar a nova versão.");
    }
    Ok(())
}

fn cmd_rollback(args: UpdateRollbackArgs) -> Result<(), InstallerError> {
    let install_dir = resolve_install_dir(args.install_dir)?;
    let report = rollback_to_previous(&install_dir, args.reason.as_deref())?;
    if args.json {
        print_json_str(serde_json::to_string_pretty(&report))?;
    } else {
        println!(
            "Rollback concluído: {} -> {}",
            report.rolled_back_from, report.restored_version
        );
        println!("Reinicie o aplicativo para executar a versão restaurada.");
    }
    Ok(())
}
