//! Binário `atrium-installer`: instalador personalizado multiplataforma e ferramenta
//! de empacotamento/assinatura/atualização do ATRIUM.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atrium_installer::{
    apply_update, build_install_plan, check_for_update, default_binary_health_probe,
    generate_release_keypair, install, load_install_state, orphan_legacy_data_dir,
    pack_release_bundle_with_files, resolve_default_install_dir, resolve_install_paths,
    resolve_local_bundle_sha256, rollback_to_previous, sign_manifest, uninstall,
    verify_signed_manifest, with_embedded_release_keys, InstallConfig, InstallSource,
    InstallerError, ReleaseManifest, Result, SignedReleaseManifest, TargetPlatform,
    TrustedPublicKey, UpdateCheckResult, UpdaterConfig, DEFAULT_CHECK_INTERVAL_MINUTES,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use clap::{Args, Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use pkcs8::DecodePrivateKey;

#[derive(Debug, Parser)]
#[command(
    name = "atrium-installer",
    version,
    about = "ATRIUM — instalador personalizado multiplataforma e auto-updater seguro"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Instala ou reinstala o ATRIUM do início ao fim.
    Install(InstallArgs),
    /// Exibe o estado da instalação atual do ATRIUM.
    Status(StatusArgs),
    /// Consulta o feed assinado para verificar se há atualização disponível.
    CheckUpdate(CheckUpdateArgs),
    /// Baixa, verifica e aplica uma atualização com rollback automático em falha.
    Update(UpdateArgs),
    /// Reverte atomicamente para a versão anterior instalada.
    Rollback(RollbackArgs),
    /// Remove a instalação do ATRIUM (preserva dados do cofre por padrão).
    Uninstall(UninstallArgs),
    /// Gera par de chaves Ed25519 para assinatura de manifestos de release.
    ReleaseKeygen(ReleaseKeygenArgs),
    /// Empacota binário + ui-dist em um pacote .zip reproduzível e imprime SHA-256.
    ReleasePack(ReleasePackArgs),
    /// Assina um manifesto JSON de release com chave privada Ed25519 PKCS#8.
    ReleaseSign(ReleaseSignArgs),
    /// Verifica um manifesto assinado Ed25519 contra uma chave pública confiável.
    ReleaseVerify(ReleaseVerifyArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AutoUpdateToggle {
    On,
    Off,
}

#[derive(Debug, Args)]
struct InstallArgs {
    /// Pacote .zip local para instalação offline.
    #[arg(long)]
    bundle: Option<PathBuf>,
    /// SHA-256 esperado do pacote local. Sem ele, usa a entrada do pacote no
    /// `SHA256SUMS.txt` do mesmo diretório; se ambos faltarem, a instalação é recusada.
    #[arg(long)]
    sha256: Option<String>,
    /// Uso avançado: instala o pacote local mesmo sem nenhum SHA-256 disponível.
    #[arg(long, requires = "bundle", conflicts_with = "sha256")]
    allow_unverified_bundle: bool,
    /// Versão explícita para o pacote local (opcional; lida de bundle-meta.json se ausente).
    #[arg(long)]
    bundle_version: Option<String>,
    /// URL HTTPS do manifesto assinado (instalação online).
    #[arg(long)]
    feed_url: Option<String>,
    /// Chave pública confiável no formato `key_id:base64` (pode ser repetida).
    #[arg(long = "trusted-key")]
    trusted_keys: Vec<String>,
    /// Canal de atualizações (`stable` ou `beta`). Padrão: o da instalação existente ou `stable`.
    #[arg(long)]
    channel: Option<String>,
    /// Diretório de instalação. Obrigatório para atualizar uma instalação personalizada.
    #[arg(long)]
    install_dir: Option<PathBuf>,
    /// Diretório de dados/cofre. Em instalação existente, precisa ser o mesmo dela.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Diretório customizado para o wrapper CLI (`atrium`).
    #[arg(long)]
    bin_dir: Option<PathBuf>,
    /// Não criar atalhos de desktop/menu ou bundle .app.
    #[arg(long)]
    no_shortcuts: bool,
    /// Não instalar serviço/daemon de usuário.
    #[arg(long)]
    no_service: bool,
    /// Ativa ou desativa auto-update automático. Padrão: o da instalação existente ou `on`.
    #[arg(long, value_enum)]
    auto_update: Option<AutoUpdateToggle>,
    /// Intervalo de verificação em minutos. Padrão: o da instalação existente ou 360.
    #[arg(long)]
    check_interval_minutes: Option<u64>,
    /// Confirma sem prompt interativo.
    #[arg(long, short = 'y')]
    yes: bool,
    /// Saída estruturada em JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    #[arg(long)]
    install_dir: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CheckUpdateArgs {
    #[arg(long)]
    install_dir: Option<PathBuf>,
    #[arg(long)]
    feed_url: Option<String>,
    #[arg(long = "trusted-key")]
    trusted_keys: Vec<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct UpdateArgs {
    #[arg(long)]
    install_dir: Option<PathBuf>,
    #[arg(long)]
    feed_url: Option<String>,
    #[arg(long = "trusted-key")]
    trusted_keys: Vec<String>,
    #[arg(long, short = 'y')]
    yes: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RollbackArgs {
    #[arg(long)]
    install_dir: Option<PathBuf>,
    #[arg(long)]
    reason: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct UninstallArgs {
    #[arg(long)]
    install_dir: Option<PathBuf>,
    /// Apaga também o cofre, os backups e os outros arquivos do ATRIUM no diretório de
    /// dados (irreversível!). O que não é do ATRIUM fica.
    #[arg(long)]
    purge_data: bool,
    #[arg(long, short = 'y')]
    yes: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseKeygenArgs {
    /// Diretório onde salvar o par de chaves gerado.
    #[arg(long)]
    out_dir: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleasePackArgs {
    #[arg(long)]
    binary: PathBuf,
    #[arg(long)]
    ui_dist: PathBuf,
    #[arg(long)]
    platform: String,
    #[arg(long)]
    version: Option<String>,
    #[arg(long)]
    out: PathBuf,
    /// Arquivo adicional copiado para a raiz do pacote, como LICENSE (pode ser repetido).
    #[arg(long = "include-file")]
    include_files: Vec<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseSignArgs {
    #[arg(long)]
    manifest: PathBuf,
    /// Caminho para arquivo contendo a chave privada PKCS#8 em Base64.
    #[arg(long)]
    key: PathBuf,
    #[arg(long)]
    key_id: String,
    #[arg(long)]
    out: PathBuf,
    /// Grava a chave pública Ed25519 derivada em Base64 no arquivo indicado (opcional).
    #[arg(long)]
    write_pubkey: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseVerifyArgs {
    /// Caminho do arquivo `manifest.signed.json`.
    #[arg(long)]
    manifest: PathBuf,
    /// Chave pública Ed25519 bruta (32 bytes) em Base64. Sem ela, a verificação usa
    /// as chaves oficiais embutidas neste binário.
    #[arg(long, requires = "key_id")]
    pubkey: Option<String>,
    /// Identificador esperado da chave (`key_id`).
    #[arg(long)]
    key_id: Option<String>,
    /// Verifica contra as chaves oficiais embutidas neste binário.
    #[arg(long, conflicts_with = "pubkey")]
    use_embedded_keys: bool,
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Erro: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Install(args) => cmd_install(args),
        Commands::Status(args) => cmd_status(args),
        Commands::CheckUpdate(args) => cmd_check_update(args),
        Commands::Update(args) => cmd_update(args),
        Commands::Rollback(args) => cmd_rollback(args),
        Commands::Uninstall(args) => cmd_uninstall(args),
        Commands::ReleaseKeygen(args) => cmd_release_keygen(args),
        Commands::ReleasePack(args) => cmd_release_pack(args),
        Commands::ReleaseSign(args) => cmd_release_sign(args),
        Commands::ReleaseVerify(args) => cmd_release_verify(args),
    }
}

fn cmd_install(args: InstallArgs) -> Result<()> {
    let platform = TargetPlatform::current()?;
    let trusted_public_keys = parse_trusted_keys(&args.trusted_keys)?;

    let source = match (args.bundle, args.feed_url.clone()) {
        (Some(zip_path), _) => InstallSource::LocalBundle {
            zip_path,
            expected_sha256: args.sha256,
            allow_unverified: args.allow_unverified_bundle,
            version: args.bundle_version,
        },
        (None, Some(feed_url)) => InstallSource::RemoteManifest {
            feed_url,
            trusted_public_keys: with_embedded_release_keys(trusted_public_keys.clone()),
            allow_insecure_loopback_for_tests: false,
        },
        (None, None) => {
            return Err(InstallerError::Config(
                "informe --bundle <arquivo.zip> ou --feed-url <https://...> para instalar"
                    .to_string(),
            ));
        }
    };

    if let InstallSource::LocalBundle {
        zip_path,
        expected_sha256,
        allow_unverified,
        ..
    } = &source
    {
        let resolved =
            resolve_local_bundle_sha256(zip_path, expected_sha256.as_deref(), *allow_unverified)?;
        if *allow_unverified && resolved.is_none() {
            eprintln!(
                "AVISO: instalando pacote local sem verificação de SHA-256 \
                 (--allow-unverified-bundle)."
            );
        }
    }

    let install_dir = args.install_dir.map(absolute).transpose()?;
    let mut paths = resolve_install_paths(platform, install_dir.as_deref())?;
    let existing = match load_install_state(&paths.install_dir) {
        Ok(state) => Some(state),
        Err(InstallerError::NotInstalled(_)) => None,
        Err(error) => return Err(error),
    };
    if existing.is_none() && args.data_dir.is_none() {
        if let Some(old) = orphan_legacy_data_dir(platform)? {
            return Err(InstallerError::Config(format!(
                "há dados de uma instalação anterior em '{old}'. Para usá-los, repita com \
                 --data-dir '{old}'. Para começar um cofre novo, informe outro --data-dir, por \
                 exemplo '{new}'",
                old = old.display(),
                new = paths.data_dir.display()
            )));
        }
    }
    if let Some(dir) = args.data_dir {
        paths.data_dir = absolute(dir)?;
    }
    if let Some(dir) = args.bin_dir {
        paths.bin_dir = absolute(dir)?;
    }

    let config = InstallConfig {
        platform,
        source,
        paths,
        channel: args
            .channel
            .or_else(|| existing.as_ref().map(|state| state.channel.clone()))
            .unwrap_or_else(|| "stable".to_string()),
        auto_update_enabled: match args.auto_update {
            Some(toggle) => matches!(toggle, AutoUpdateToggle::On),
            None => existing
                .as_ref()
                .is_none_or(|state| state.auto_update_enabled),
        },
        update_feed_url: args.feed_url,
        trusted_public_keys,
        check_interval_minutes: args
            .check_interval_minutes
            .or_else(|| existing.as_ref().map(|state| state.check_interval_minutes))
            .unwrap_or(DEFAULT_CHECK_INTERVAL_MINUTES),
        create_shortcuts: !args.no_shortcuts,
        install_service: !args.no_service,
    };

    let plan = build_install_plan(&config);
    if !args.yes && !args.json {
        println!("Plano de instalação do ATRIUM ({}):", plan.platform);
        if plan.existing_installation {
            println!("  Instalação existente: será atualizada no mesmo lugar");
        }
        println!("  Aplicativo : {}", plan.install_dir.display());
        println!("  Dados/Cofre: {}", plan.data_dir.display());
        println!("  Canal      : {}", plan.channel);
        println!(
            "  Auto-update: {}",
            if plan.auto_update_enabled {
                "ativado"
            } else {
                "desativado"
            }
        );
        if !confirm_prompt("Deseja prosseguir com a instalação? [s/N]: ")? {
            println!("Instalação cancelada pelo usuário.");
            return Ok(());
        }
    }

    let report = install(&config)?;
    print_warnings(&report.warnings);
    if args.json {
        print_json(&report)?;
    } else {
        println!("ATRIUM {} instalado com sucesso!", report.version);
        println!("  Binário    : {}", report.binary_path.display());
        println!("  UI WASM    : {}", report.ui_index_path.display());
        println!(
            "  Config     : {} ({})",
            report.env_file_path.display(),
            if report.env_file_created {
                "criado com chaves CSPRNG modo 0600"
            } else {
                "preservado (instalação anterior)"
            }
        );
    }
    Ok(())
}

fn cmd_status(args: StatusArgs) -> Result<()> {
    let install_dir = resolve_install_dir(args.install_dir)?;
    let state = load_install_state(&install_dir)?;
    if args.json {
        print_json(&state)?;
    } else {
        println!("Estado da instalação ATRIUM:");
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
        println!("  Aplicativo  : {}", state.install_dir.display());
        println!("  Dados/Cofre : {}", state.data_dir.display());
        if let Some(err) = &state.last_error {
            println!("  Último erro : {err}");
        }
    }
    Ok(())
}

fn cmd_check_update(args: CheckUpdateArgs) -> Result<()> {
    let install_dir = resolve_install_dir(args.install_dir)?;
    let state = load_install_state(&install_dir)?;
    let updater_cfg = build_updater_config(&state, args.feed_url, &args.trusted_keys)?;
    let result = check_for_update(&state.active_version, state.platform, &updater_cfg)?;

    if args.json {
        print_json(&result)?;
    } else {
        match result {
            UpdateCheckResult::UpToDate {
                current_version, ..
            } => {
                println!("ATRIUM já está atualizado na versão {current_version}.");
            }
            UpdateCheckResult::UpdateAvailable {
                current_version,
                new_version,
                release_notes,
                ..
            } => {
                println!("Atualização disponível: {current_version} -> {new_version}");
                if !release_notes.trim().is_empty() {
                    println!("Notas da versão:\n{release_notes}");
                }
            }
        }
    }
    Ok(())
}

fn cmd_update(args: UpdateArgs) -> Result<()> {
    let install_dir = resolve_install_dir(args.install_dir)?;
    let state = load_install_state(&install_dir)?;
    let updater_cfg = build_updater_config(&state, args.feed_url, &args.trusted_keys)?;
    let check = check_for_update(&state.active_version, state.platform, &updater_cfg)?;

    match &check {
        UpdateCheckResult::UpToDate {
            current_version, ..
        } => {
            if args.json {
                print_json(&check)?;
            } else {
                println!("ATRIUM já está atualizado na versão {current_version}.");
            }
            return Ok(());
        }
        UpdateCheckResult::UpdateAvailable {
            current_version,
            new_version,
            ..
        } => {
            if !args.yes && !args.json {
                let prompt = format!(
                    "Atualizar ATRIUM de {current_version} para {new_version}? (dados do cofre serão preservados) [s/N]: "
                );
                if !confirm_prompt(&prompt)? {
                    println!("Atualização cancelada.");
                    return Ok(());
                }
            }
        }
    }

    let report = apply_update(&check, &updater_cfg, default_binary_health_probe)?;
    print_warnings(&report.warnings);
    if args.json {
        print_json(&report)?;
    } else {
        println!(
            "ATRIUM atualizado com sucesso: {} -> {}",
            report.previous_version, report.active_version
        );
    }
    Ok(())
}

fn cmd_rollback(args: RollbackArgs) -> Result<()> {
    let install_dir = resolve_install_dir(args.install_dir)?;
    let report = rollback_to_previous(&install_dir, args.reason.as_deref())?;
    if args.json {
        print_json(&report)?;
    } else {
        println!(
            "Rollback concluído: {} -> {}",
            report.rolled_back_from, report.restored_version
        );
    }
    Ok(())
}

fn cmd_uninstall(args: UninstallArgs) -> Result<()> {
    let install_dir = resolve_install_dir(args.install_dir)?;
    if !args.yes && !args.json {
        let warn = if args.purge_data {
            "ATENÇÃO: --purge-data apaga para sempre o cofre, os backups e os outros arquivos do ATRIUM na pasta de dados. Confirmar? [s/N]: "
        } else {
            "Remover instalação do ATRIUM? (seus dados do cofre serão preservados) [s/N]: "
        };
        if !confirm_prompt(warn)? {
            println!("Desinstalação cancelada.");
            return Ok(());
        }
    }

    let report = uninstall(&install_dir, args.purge_data)?;
    print_warnings(&report.warnings);
    if args.json {
        print_json(&report)?;
    } else {
        println!("ATRIUM desinstalado de {}.", report.install_dir.display());
        if let Some(data_dir) = &report.data_dir {
            if report.data_purged {
                println!("Diretório de dados removido: {}", data_dir.display());
            } else if args.purge_data && !data_dir.exists() {
                println!("A pasta de dados {} já não existia.", data_dir.display());
            } else if args.purge_data {
                println!(
                    "A pasta de dados {} não foi removida por inteiro; os avisos explicam o motivo.",
                    data_dir.display()
                );
            } else {
                println!("Dados do cofre preservados em: {}", data_dir.display());
            }
        }
    }
    Ok(())
}

fn cmd_release_keygen(args: ReleaseKeygenArgs) -> Result<()> {
    let keypair = generate_release_keypair()?;
    atrium_installer::fs_safe::ensure_dir_no_symlink(&args.out_dir, Some(0o700))?;
    let priv_path = args
        .out_dir
        .join(format!("release-{}.pkcs8.b64", keypair.key_id));
    let pub_path = args
        .out_dir
        .join(format!("release-{}.pub.json", keypair.key_id));

    atrium_installer::fs_safe::write_file_atomic(
        &priv_path,
        format!("{}\n", keypair.private_pkcs8_base64).as_bytes(),
        Some(0o600),
    )?;
    let trusted = TrustedPublicKey {
        key_id: keypair.key_id.clone(),
        public_key_base64: keypair.public_key_base64.clone(),
    };
    let pub_json = serde_json::to_vec_pretty(&trusted)
        .map_err(|e| InstallerError::Config(format!("erro ao serializar chave pública: {e}")))?;
    atrium_installer::fs_safe::write_file_atomic(&pub_path, &pub_json, Some(0o644))?;

    if args.json {
        print_json(&serde_json::json!({
            "key_id": keypair.key_id,
            "public_key_base64": keypair.public_key_base64,
            "public_key_hex": keypair.public_key_hex,
            "private_key_file": priv_path,
            "public_key_file": pub_path,
        }))?;
    } else {
        println!("Par de chaves Ed25519 gerado:");
        println!("  key_id        : {}", keypair.key_id);
        println!("  Chave privada : {} (modo 0600)", priv_path.display());
        println!("  Chave pública : {}", pub_path.display());
    }
    Ok(())
}

fn cmd_release_pack(args: ReleasePackArgs) -> Result<()> {
    let platform: TargetPlatform = args.platform.parse()?;
    let packed = pack_release_bundle_with_files(
        &args.binary,
        &args.ui_dist,
        &args.out,
        platform,
        args.version.as_deref(),
        &args.include_files,
    )?;
    if args.json {
        print_json(&packed)?;
    } else {
        println!("Pacote gerado: {}", packed.archive_path.display());
        println!("  Plataforma : {}", packed.platform);
        println!("  SHA-256    : {}", packed.sha256);
        println!("  Tamanho    : {} bytes", packed.size_bytes);
        println!("  Arquivos   : {}", packed.file_count);
    }
    Ok(())
}

fn cmd_release_sign(args: ReleaseSignArgs) -> Result<()> {
    let manifest_bytes = fs::read(&args.manifest).map_err(|e| InstallerError::Io {
        path: args.manifest.clone(),
        source: e,
    })?;
    let manifest: ReleaseManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        InstallerError::InvalidManifest(format!("falha ao ler manifesto JSON: {e}"))
    })?;

    let key_b64 = fs::read_to_string(&args.key).map_err(|e| InstallerError::Io {
        path: args.key.clone(),
        source: e,
    })?;
    let pkcs8_bytes = BASE64_STANDARD.decode(key_b64.trim()).map_err(|_| {
        InstallerError::Crypto("arquivo de chave privada não é Base64 válido".to_string())
    })?;

    let signed = sign_manifest(&manifest, &pkcs8_bytes, &args.key_id)?;
    let out_bytes = serde_json::to_vec_pretty(&signed).map_err(|e| {
        InstallerError::Config(format!("falha ao serializar envelope assinado: {e}"))
    })?;
    atrium_installer::fs_safe::write_file_atomic(&args.out, &out_bytes, Some(0o644))?;

    if let Some(pubkey_out) = &args.write_pubkey {
        let signing_key = SigningKey::from_pkcs8_der(&pkcs8_bytes).map_err(|_| {
            InstallerError::Crypto("chave privada Ed25519 PKCS#8 inválida".to_string())
        })?;
        let pub_b64 = BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes());
        atrium_installer::fs_safe::write_file_atomic(
            pubkey_out,
            format!("{pub_b64}\n").as_bytes(),
            Some(0o600),
        )?;
    }

    if args.json {
        print_json(&signed)?;
    } else {
        println!("Manifesto assinado gravado em {}", args.out.display());
        println!("  key_id : {}", signed.key_id);
        println!("  versão : {}", manifest.version);
    }
    Ok(())
}

fn cmd_release_verify(args: ReleaseVerifyArgs) -> Result<()> {
    let signed_bytes = fs::read(&args.manifest).map_err(|e| InstallerError::Io {
        path: args.manifest.clone(),
        source: e,
    })?;
    let signed: SignedReleaseManifest = serde_json::from_slice(&signed_bytes).map_err(|e| {
        InstallerError::InvalidManifest(format!("falha ao ler manifesto assinado JSON: {e}"))
    })?;
    let mut trusted = match (args.pubkey, &args.key_id) {
        (Some(public_key_base64), Some(key_id)) if !args.use_embedded_keys => {
            vec![TrustedPublicKey {
                key_id: key_id.clone(),
                public_key_base64,
            }]
        }
        (None, _) => with_embedded_release_keys(Vec::new()),
        _ => {
            return Err(InstallerError::Config(
                "use --pubkey com --key-id, ou --use-embedded-keys".to_string(),
            ))
        }
    };
    if let Some(key_id) = &args.key_id {
        trusted.retain(|key| key.key_id == *key_id);
    }
    let verified = verify_signed_manifest(&signed, &trusted)?;
    if args.json {
        print_json(&verified)?;
    } else {
        println!(
            "Assinatura Ed25519 verificada com sucesso: v{} ({}, {} artefatos).",
            verified.version,
            verified.channel,
            verified.artifacts.len()
        );
    }
    Ok(())
}

/// Caminho absoluto: ele é gravado nos lançadores e no estado.
fn absolute(path: PathBuf) -> Result<PathBuf> {
    std::path::absolute(&path).map_err(|source| InstallerError::Io { path, source })
}

fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("AVISO: {warning}");
    }
}

fn resolve_install_dir(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return absolute(dir);
    }
    let platform = TargetPlatform::current()?;
    resolve_default_install_dir(platform)
}

fn build_updater_config(
    state: &atrium_installer::InstallState,
    feed_override: Option<String>,
    extra_keys: &[String],
) -> Result<UpdaterConfig> {
    let feed_url = feed_override
        .or_else(|| state.update_feed_url.clone())
        .ok_or_else(|| {
            InstallerError::Config(
                "nenhuma URL de feed configurada; informe --feed-url <https://...>".to_string(),
            )
        })?;

    let mut keys = state.trusted_public_keys.clone();
    keys.extend(parse_trusted_keys(extra_keys)?);

    Ok(UpdaterConfig {
        install_dir: state.install_dir.clone(),
        feed_url,
        channel: state.channel.clone(),
        trusted_public_keys: with_embedded_release_keys(keys),
        auto_update_enabled: state.auto_update_enabled,
        check_interval_minutes: state.check_interval_minutes,
        allow_insecure_loopback_for_tests: false,
        updater_version: None,
        allowed_release_hosts: Vec::new(),
    })
}

fn parse_trusted_keys(raw_keys: &[String]) -> Result<Vec<TrustedPublicKey>> {
    let mut out = Vec::with_capacity(raw_keys.len());
    for raw in raw_keys {
        let Some((key_id, pub_b64)) = raw.split_once(':') else {
            return Err(InstallerError::Config(format!(
                "formato de --trusted-key inválido (esperado 'key_id:base64'): '{raw}'"
            )));
        };
        if key_id.trim().is_empty() || pub_b64.trim().is_empty() {
            return Err(InstallerError::Config(format!(
                "--trusted-key com key_id ou chave vazia: '{raw}'"
            )));
        }
        out.push(TrustedPublicKey {
            key_id: key_id.trim().to_string(),
            public_key_base64: pub_b64.trim().to_string(),
        });
    }
    Ok(out)
}

fn confirm_prompt(prompt: &str) -> Result<bool> {
    print!("{prompt}");
    io::stdout().flush().map_err(|e| InstallerError::Io {
        path: Path::new("stdout").to_path_buf(),
        source: e,
    })?;
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| InstallerError::Io {
            path: Path::new("stdin").to_path_buf(),
            source: e,
        })?;
    let ans = line.trim().to_ascii_lowercase();
    Ok(matches!(ans.as_str(), "s" | "sim" | "y" | "yes"))
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| InstallerError::Config(format!("erro ao serializar saída JSON: {e}")))?;
    println!("{text}");
    Ok(())
}
