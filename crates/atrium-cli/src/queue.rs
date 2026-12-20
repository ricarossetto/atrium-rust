//! Subcomandos `atrium judicial queue` para inspeção e enfileiramento local da
//! fila durável cifrada (`CollectorQueueStore`, `0600`).

use std::path::PathBuf;
use std::process::ExitCode;

use atrium_server::{default_data_dir, DEFAULT_WORKSPACE_ID};
use atrium_storage::{
    format_iso8601_ms, validate_registry_workspace_id, CollectorErrorKind, CollectorJob,
    CollectorJobStatus, CollectorPortal, CollectorQueueStore, EnqueueJobRequest,
};
use clap::{Args, Subcommand};
use serde_json::{json, Value};

use crate::common::{
    acquire_lock_creating, now_unix_ms, print_json, reject_data_dir_symlink, require_key,
};

#[derive(Debug, Subcommand)]
pub(crate) enum QueueCommands {
    #[command(about = "Lista os jobs da fila durável cifrada de coletores")]
    List(QueueListArgs),
    #[command(about = "Enfileira um job pendente na fila durável cifrada")]
    Enqueue(QueueEnqueueArgs),
}

#[derive(Debug, Args)]
pub(crate) struct QueueListArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "WORKSPACE",
        default_value = DEFAULT_WORKSPACE_ID,
        help = "Identificador do workspace"
    )]
    workspace: String,
    #[arg(long, help = "Emite a saída em JSON")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct QueueEnqueueArgs {
    #[arg(
        long,
        value_name = "PORTAL",
        help = "Portal judicial: djen, datajud, eproc, pje ou domicilio"
    )]
    portal: String,
    #[arg(
        long,
        value_name = "ID",
        help = "Identificador opcional do termo/OAB pesquisado"
    )]
    term_id: Option<String>,
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "WORKSPACE",
        default_value = DEFAULT_WORKSPACE_ID,
        help = "Identificador do workspace"
    )]
    workspace: String,
    #[arg(long, help = "Emite a saída em JSON")]
    json: bool,
}

pub(crate) fn run(command: QueueCommands) -> ExitCode {
    match command {
        QueueCommands::List(args) => run_list(args),
        QueueCommands::Enqueue(args) => run_enqueue(args),
    }
}

fn status_str(status: CollectorJobStatus) -> &'static str {
    match status {
        CollectorJobStatus::Pending => "pending",
        CollectorJobStatus::Running => "running",
        CollectorJobStatus::Completed => "completed",
        CollectorJobStatus::FailedPermanent => "failed_permanent",
    }
}

fn error_kind_str(kind: CollectorErrorKind) -> &'static str {
    match kind {
        CollectorErrorKind::RateLimited => "rate_limited",
        CollectorErrorKind::Timeout => "timeout",
        CollectorErrorKind::NetworkError => "network_error",
        CollectorErrorKind::UpstreamUnavailable => "upstream_unavailable",
        CollectorErrorKind::AuthRequired => "auth_required",
        CollectorErrorKind::CertificateError => "certificate_error",
        CollectorErrorKind::InvalidResponse => "invalid_response",
        CollectorErrorKind::InternalError => "internal_error",
    }
}

fn job_to_json(job: &CollectorJob) -> Value {
    json!({
        "jobId": job.job_id,
        "portal": job.portal.as_str(),
        "status": status_str(job.status),
        "termId": job.term_id,
        "attempts": job.attempts,
        "maxAttempts": job.max_attempts,
        "lastErrorKind": job.last_error_kind.map(error_kind_str),
        "createdAtMs": job.created_at_ms,
        "updatedAtMs": job.updated_at_ms,
        "nextAttemptAtMs": job.next_attempt_at_ms,
        "completedAtMs": job.completed_at_ms,
        "createdAt": format_iso8601_ms(job.created_at_ms),
        "updatedAt": format_iso8601_ms(job.updated_at_ms),
        "nextAttemptAt": format_iso8601_ms(job.next_attempt_at_ms),
        "completedAt": job.completed_at_ms.map(format_iso8601_ms),
    })
}

fn run_list(args: QueueListArgs) -> ExitCode {
    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let key = match require_key("listar a fila durável de coletores") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let store = match CollectorQueueStore::for_workspace(&data_dir, &args.workspace, key) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("[falha] Não foi possível abrir a fila de coleta: {error}");
            return ExitCode::from(1);
        }
    };
    match store.list_jobs(None, None) {
        Ok(jobs) => {
            if args.json {
                let items: Vec<Value> = jobs.iter().map(job_to_json).collect();
                print_json(&json!({
                    "ok": true,
                    "workspace": store.workspace_id(),
                    "jobs": items,
                }));
            } else if jobs.is_empty() {
                println!(
                    "Nenhum job na fila do workspace '{}'.",
                    store.workspace_id()
                );
            } else {
                for job in jobs {
                    let err_kind = job.last_error_kind.map(error_kind_str).unwrap_or("-");
                    println!(
                        "jobId={}  portal={}  status={}  tentativas={}/{}  ultimoErro={}  criado={}  atualizado={}  proxima={}",
                        job.job_id,
                        job.portal.as_str(),
                        status_str(job.status),
                        job.attempts,
                        job.max_attempts,
                        err_kind,
                        format_iso8601_ms(job.created_at_ms),
                        format_iso8601_ms(job.updated_at_ms),
                        format_iso8601_ms(job.next_attempt_at_ms),
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("[falha] Não foi possível listar jobs da fila: {error}");
            ExitCode::from(1)
        }
    }
}

fn run_enqueue(args: QueueEnqueueArgs) -> ExitCode {
    let portal = match CollectorPortal::parse(&args.portal.trim().to_ascii_lowercase()) {
        Ok(portal) => portal,
        Err(_) => {
            eprintln!(
                "[falha] Portal inválido '{}'; use djen, datajud, eproc, pje ou domicilio.",
                args.portal
            );
            return ExitCode::from(1);
        }
    };
    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    if let Err(error) = validate_registry_workspace_id(&args.workspace) {
        eprintln!("[falha] Workspace inválido: {error}");
        return ExitCode::from(1);
    }
    let key = match require_key("enfileirar job na fila de coletores") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let _lock = match acquire_lock_creating(&data_dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let store = match CollectorQueueStore::for_workspace(&data_dir, &args.workspace, key) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("[falha] Não foi possível abrir a fila de coleta: {error}");
            return ExitCode::from(1);
        }
    };
    let mut request = EnqueueJobRequest::for_portal(portal);
    request.term_id = args.term_id;
    let now_ms = now_unix_ms();
    match store.enqueue_job(&request, now_ms) {
        Ok(job) => {
            if args.json {
                print_json(&json!({
                    "ok": true,
                    "workspace": store.workspace_id(),
                    "job": job_to_json(&job),
                }));
            } else {
                println!(
                    "Job enfileirado: jobId={}  portal={}  status={}  tentativas={}/{}  proxima={}",
                    job.job_id,
                    job.portal.as_str(),
                    status_str(job.status),
                    job.attempts,
                    job.max_attempts,
                    format_iso8601_ms(job.next_attempt_at_ms),
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("[falha] Não foi possível enfileirar job na fila: {error}");
            ExitCode::from(1)
        }
    }
}
