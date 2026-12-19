//! Testes de integração da fila durável e agenda de coletores judiciais
//! (dados 100% sintéticos).

use atrium_security::{encrypt_bytes, EncryptionKey, SecurityError};
use atrium_storage::{
    CaptureMode, CollectorErrorKind, CollectorJobStatus, CollectorPortal, CollectorQueueLimits,
    CollectorQueueStore, CollectorRunOutcome, EnqueueJobRequest, RunMetrics, StorageError,
    FIRST_CAPTURE_WINDOW_DAYS, MS_PER_DAY, ROUTINE_CAPTURE_WINDOW_DAYS,
};
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;

const KEY1_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const KEY2_B64: &str = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";
const T0: i64 = 1_767_225_600_000; // 2026-01-01T00:00:00.000Z

fn key1() -> EncryptionKey {
    EncryptionKey::from_base64(KEY1_B64).expect("key1")
}

fn key2() -> EncryptionKey {
    EncryptionKey::from_base64(KEY2_B64).expect("key2")
}

#[test]
fn janelas_isoladas_por_workspace_e_portal() {
    let dir = TempDir::new().expect("tempdir");
    let alpha = CollectorQueueStore::for_workspace(dir.path(), "ws-alpha", key1()).expect("alpha");
    let beta = CollectorQueueStore::for_workspace(dir.path(), "ws-beta", key1()).expect("beta");

    for portal in CollectorPortal::ALL {
        let win = alpha.plan_capture_window(portal, T0).expect("plan");
        assert_eq!(win.mode, CaptureMode::FirstCapture);
        assert_eq!(win.window_days, FIRST_CAPTURE_WINDOW_DAYS);
        assert_eq!(win.from_ms, T0 - 60 * MS_PER_DAY);
        assert_eq!(win.to_ms, T0);
    }

    // Enfileira e conclui somente ws-alpha + djen.
    let mut req = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
    req.term_id = Some("oab-rs-000001".to_string());
    let job = alpha.enqueue_job(&req, T0).expect("enqueue");
    assert_eq!(job.mode, CaptureMode::FirstCapture);

    let claimed = alpha
        .claim_next_due_job(
            "worker-alpha-1",
            Some(CollectorPortal::Djen),
            Some(60_000),
            T0,
        )
        .expect("claim")
        .expect("job");
    assert_eq!(claimed.job.job_id, job.job_id);
    assert_eq!(claimed.job.attempts, 1);

    let finished = alpha
        .complete_job(
            &claimed.job.job_id,
            claimed.lease_token(),
            RunMetrics {
                items_fetched: 12,
                items_ingested: 7,
                http_status: Some(200),
                advance_watermark_to_ms: Some(T0 + 5_000),
            },
            T0 + 10_000,
        )
        .expect("complete");
    assert_eq!(finished.status, CollectorJobStatus::Completed);

    // ws-alpha + djen agora é rotina (2 dias).
    let djen_win = alpha
        .plan_capture_window(CollectorPortal::Djen, T0 + 20_000)
        .expect("plan djen");
    assert_eq!(djen_win.mode, CaptureMode::Routine);
    assert_eq!(djen_win.window_days, ROUTINE_CAPTURE_WINDOW_DAYS);
    assert_eq!(djen_win.from_ms, T0 + 20_000 - 2 * MS_PER_DAY);

    // Outros portais de ws-alpha e djen de ws-beta permanecem na primeira captura!
    assert_eq!(
        alpha
            .plan_capture_window(CollectorPortal::Datajud, T0 + 20_000)
            .expect("plan datajud")
            .mode,
        CaptureMode::FirstCapture
    );
    let beta_djen_state = beta
        .portal_state(CollectorPortal::Djen)
        .expect("beta state");
    assert!(!beta_djen_state.first_capture_completed);
    assert!(beta_djen_state.watermark_ms.is_none());
    assert_eq!(
        beta.plan_capture_window(CollectorPortal::Djen, T0 + 20_000)
            .expect("beta plan")
            .mode,
        CaptureMode::FirstCapture
    );

    // Marca d'água é monotônica: concluir job com advance_watermark menor não recua.
    let job2 = alpha
        .enqueue_job(
            &EnqueueJobRequest::for_portal(CollectorPortal::Djen),
            T0 + 30_000,
        )
        .expect("enqueue 2");
    let claimed2 = alpha
        .claim_next_due_job(
            "worker-alpha-1",
            Some(CollectorPortal::Djen),
            None,
            T0 + 30_000,
        )
        .expect("claim 2")
        .expect("job2");
    alpha
        .complete_job(
            &job2.job_id,
            claimed2.lease_token(),
            RunMetrics {
                items_fetched: 2,
                items_ingested: 1,
                http_status: Some(200),
                advance_watermark_to_ms: Some(T0 - 1_000),
            },
            T0 + 35_000,
        )
        .expect("complete 2");
    assert_eq!(
        alpha
            .portal_state(CollectorPortal::Djen)
            .expect("state")
            .watermark_ms,
        Some(T0 + 5_000)
    );

    // Histórico sanitizado registra apenas contadores/timestamps/enums.
    let history = alpha
        .list_run_history(Some(CollectorPortal::Djen), 10)
        .expect("history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].outcome, CollectorRunOutcome::Succeeded);
    assert_eq!(history[0].items_fetched, 2);
    assert_eq!(history[1].items_fetched, 12);
}

#[test]
fn lease_exclusivo_por_portal_concorrencia_e_recuperacao_de_expiracao() {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(
        CollectorQueueStore::for_workspace(dir.path(), "ws-lease", key1()).expect("store"),
    );

    let mut r1 = EnqueueJobRequest::for_portal(CollectorPortal::Eproc);
    r1.term_id = Some("term-1".to_string());
    let mut r2 = EnqueueJobRequest::for_portal(CollectorPortal::Eproc);
    r2.term_id = Some("term-2".to_string());
    let mut r3 = EnqueueJobRequest::for_portal(CollectorPortal::Pje);
    r3.term_id = Some("term-3".to_string());

    let j1 = store.enqueue_job(&r1, T0).expect("j1");
    let j1_dup = store.enqueue_job(&r1, T0 + 1).expect("j1 dup");
    assert_eq!(j1.job_id, j1_dup.job_id);
    store.enqueue_job(&r2, T0 + 10).expect("j2");
    store.enqueue_job(&r3, T0 + 20).expect("j3");

    // Duas threads tentando claim simultâneo no eproc: apenas uma recebe o lease.
    let s1 = Arc::clone(&store);
    let s2 = Arc::clone(&store);
    let t1 = std::thread::spawn(move || {
        s1.claim_next_due_job("w-1", Some(CollectorPortal::Eproc), Some(30_000), T0 + 100)
            .expect("claim t1")
    });
    let t2 = std::thread::spawn(move || {
        s2.claim_next_due_job("w-2", Some(CollectorPortal::Eproc), Some(30_000), T0 + 100)
            .expect("claim t2")
    });
    let res1 = t1.join().expect("join t1");
    let res2 = t2.join().expect("join t2");
    assert_eq!(usize::from(res1.is_some()) + usize::from(res2.is_some()), 1);
    let claimed_eproc = res1.or(res2).expect("um vencedor");

    // Mesmo com outro job vencido no eproc, segundo claim no eproc retorna None.
    assert!(store
        .claim_next_due_job(
            "w-3",
            Some(CollectorPortal::Eproc),
            Some(30_000),
            T0 + 5_000
        )
        .expect("blocked")
        .is_none());

    // Mas portal diferente (pje) pode executar em paralelo!
    let claimed_pje = store
        .claim_next_due_job("w-3", Some(CollectorPortal::Pje), Some(30_000), T0 + 5_000)
        .expect("pje")
        .expect("pje job");
    assert_eq!(claimed_pje.job.portal, CollectorPortal::Pje);

    // Token de lease inválido falha com conflito (409).
    let wrong_token = store
        .complete_job(
            &claimed_eproc.job.job_id,
            "token-errado",
            RunMetrics::default(),
            T0 + 6_000,
        )
        .expect_err("token errado");
    assert_eq!(wrong_token.status_code(), 409);

    // Após expirar lease (T0 + 30_100), o lease é recuperado de forma justa:
    // j1 volta para Pending com erro Timeout e j2 (mais antigo na fila) é reservado primeiro.
    let reclaimed_next = store
        .claim_next_due_job(
            "w-4",
            Some(CollectorPortal::Eproc),
            Some(30_000),
            T0 + 31_000,
        )
        .expect("reclaim")
        .expect("job");
    assert_ne!(reclaimed_next.job.job_id, claimed_eproc.job.job_id);
    assert_eq!(reclaimed_next.job.attempts, 1);

    let j1_after = store
        .list_jobs(
            Some(CollectorJobStatus::Pending),
            Some(CollectorPortal::Eproc),
        )
        .expect("pending")
        .into_iter()
        .find(|job| job.job_id == claimed_eproc.job.job_id)
        .expect("j1 voltou para pending");
    assert_eq!(j1_after.attempts, 1);
    assert_eq!(j1_after.last_error_kind, Some(CollectorErrorKind::Timeout));

    // Lease antigo expirado não pode mais concluir.
    assert_eq!(
        store
            .complete_job(
                &claimed_eproc.job.job_id,
                claimed_eproc.lease_token(),
                RunMetrics::default(),
                T0 + 32_000
            )
            .expect_err("lease expirado")
            .status_code(),
        409
    );

    // Após concluir j2, j1 volta a ser reservado na tentativa 2.
    store
        .complete_job(
            &reclaimed_next.job.job_id,
            reclaimed_next.lease_token(),
            RunMetrics::default(),
            T0 + 32_500,
        )
        .expect("complete j2");
    let j1_retry = store
        .claim_next_due_job(
            "w-4",
            Some(CollectorPortal::Eproc),
            Some(30_000),
            T0 + 33_000,
        )
        .expect("j1 retry")
        .expect("j1");
    assert_eq!(j1_retry.job.job_id, claimed_eproc.job.job_id);
    assert_eq!(j1_retry.job.attempts, 2);
}

#[test]
fn backoff_retry_after_max_attempts_e_prune() {
    let dir = TempDir::new().expect("tempdir");
    let store = CollectorQueueStore::for_workspace(dir.path(), "ws-backoff", key1())
        .expect("store")
        .with_limits(CollectorQueueLimits {
            base_backoff_ms: 10_000,
            max_backoff_ms: 120_000,
            max_run_history: 4,
            ..CollectorQueueLimits::default()
        });

    let mut req = EnqueueJobRequest::for_portal(CollectorPortal::Domicilio);
    req.max_attempts = Some(3);
    let job = store.enqueue_job(&req, T0).expect("enqueue");

    // Tentativa 1: Retry-After (45s) > exponencial (10s) => espera 45s.
    let c1 = store
        .claim_next_due_job("w-1", None, Some(15_000), T0)
        .expect("c1")
        .expect("j1");
    let f1 = store
        .fail_job_with_backoff(
            &job.job_id,
            c1.lease_token(),
            CollectorErrorKind::RateLimited,
            Some(45_000),
            Some(429),
            T0 + 1_000,
        )
        .expect("f1");
    assert_eq!(f1.status, CollectorJobStatus::Pending);
    assert_eq!(f1.next_attempt_at_ms, T0 + 46_000);
    assert!(store
        .claim_next_due_job("w-1", None, None, T0 + 45_999)
        .expect("antes")
        .is_none());

    // Tentativa 2: Retry-After absurdo (999s) limitado a max_backoff_ms (120s).
    let c2 = store
        .claim_next_due_job("w-1", None, Some(15_000), T0 + 46_000)
        .expect("c2")
        .expect("j2");
    let f2 = store
        .fail_job_with_backoff(
            &job.job_id,
            c2.lease_token(),
            CollectorErrorKind::UpstreamUnavailable,
            Some(999_000),
            Some(503),
            T0 + 47_000,
        )
        .expect("f2");
    assert_eq!(f2.status, CollectorJobStatus::Pending);
    assert_eq!(f2.next_attempt_at_ms, T0 + 167_000);

    // Tentativa 3: esgota max_attempts => FailedPermanent.
    let c3 = store
        .claim_next_due_job("w-1", None, Some(15_000), T0 + 167_000)
        .expect("c3")
        .expect("j3");
    let f3 = store
        .fail_job_with_backoff(
            &job.job_id,
            c3.lease_token(),
            CollectorErrorKind::Timeout,
            None,
            None,
            T0 + 168_000,
        )
        .expect("f3");
    assert_eq!(f3.status, CollectorJobStatus::FailedPermanent);

    // Enfileira job pendente que não pode ser podado.
    let pending = store
        .enqueue_job(
            &EnqueueJobRequest::for_portal(CollectorPortal::Djen),
            T0 + 170_000,
        )
        .expect("pending");
    assert_eq!(store.list_jobs(None, None).expect("all").len(), 2);

    assert_eq!(
        store
            .prune_completed(T0 + 167_999, T0 + 171_000)
            .expect("p0"),
        0
    );
    assert_eq!(
        store
            .prune_completed(T0 + 168_000, T0 + 171_000)
            .expect("p1"),
        1
    );
    let remaining = store.list_jobs(None, None).expect("rem");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].job_id, pending.job_id);
}

#[test]
fn confidencialidade_em_disco_redacao_debug_e_rejeicao_de_segredos_em_ids() {
    let dir = TempDir::new().expect("tempdir");
    let store = CollectorQueueStore::for_workspace(dir.path(), "ws-privado", key1()).expect("s");

    // Rejeita strings parecidas com Bearer/cookie/credencial em term_id, dedup_key e worker_id.
    let mut bad_term = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
    bad_term.term_id = Some("Bearer token-sintetico".to_string());
    assert!(store.enqueue_job(&bad_term, T0).is_err());

    let mut bad_key = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
    bad_key.dedup_key = Some("cookie=sessao-sintetica".to_string());
    assert!(store.enqueue_job(&bad_key, T0).is_err());

    let mut req = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
    req.term_id = Some("OAB-TERMO-SECRETO-999".to_string());
    req.dedup_key = Some("CHAVE-DEDUP-SECRETA-888".to_string());
    store.enqueue_job(&req, T0).expect("enqueue");

    assert!(store
        .claim_next_due_job("worker com espaco", None, None, T0)
        .is_err());
    let claimed = store
        .claim_next_due_job("WORKER-ID-SECRETO-777", None, Some(60_000), T0)
        .expect("claim")
        .expect("job");

    // Redação em Debug.
    let claimed_dbg = format!("{claimed:?}");
    assert!(!claimed_dbg.contains(claimed.lease_token()));
    assert!(claimed_dbg.contains("[REDACTED]"));
    let store_dbg = format!("{store:?}");
    assert!(!store_dbg.contains(KEY1_B64));

    // Bytes crus em disco não vazam plaintext nem lease_token.
    let raw = fs::read_to_string(store.file_path()).expect("raw");
    for marker in [
        "OAB-TERMO-SECRETO-999",
        "CHAVE-DEDUP-SECRETA-888",
        "WORKER-ID-SECRETO-777",
        claimed.lease_token(),
        "djen",
    ] {
        assert!(!raw.contains(marker), "vazou marcador no disco: {marker}");
    }
    assert!(raw.contains("\"workspaceId\":\"ws-privado\""));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = fs::metadata(store.file_path())
            .expect("stat file")
            .permissions()
            .mode()
            & 0o777;
        let dir_mode = fs::metadata(store.file_path().parent().expect("parent"))
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
    }

    // Chave errada falha de forma genérica.
    let wrong_key_store =
        CollectorQueueStore::for_workspace(dir.path(), "ws-privado", key2()).expect("wrong");
    assert!(matches!(
        wrong_key_store.list_jobs(None, None),
        Err(StorageError::Security(SecurityError::DecryptionFailed))
    ));
}

#[test]
fn precedencia_estrita_workspace_mismatch_e_tetos_de_tamanho() {
    let dir = TempDir::new().expect("tempdir");
    let beta = CollectorQueueStore::for_workspace(dir.path(), "ws-beta", key1()).expect("beta");
    let beta_path = beta.file_path();
    fs::create_dir_all(beta_path.parent().expect("parent")).expect("mkdir");

    // 1. Teto de tamanho verificado antes de parsear/decifrar.
    let tiny = CollectorQueueStore::for_workspace(dir.path(), "ws-beta", key1())
        .expect("tiny")
        .with_limits(CollectorQueueLimits {
            max_envelope_bytes: 512,
            max_plaintext_bytes: 256,
            max_jobs: 2,
            ..CollectorQueueLimits::default()
        });
    fs::write(&beta_path, vec![b'!'; 513]).expect("oversized");
    assert_eq!(
        tiny.list_jobs(None, None).expect_err("413").status_code(),
        413
    );

    // 2. Pré-decifragem: cabeçalho com workspaceId divergente + versão/algoritmo/payload inválidos.
    let bad_header = json!({
        "version": "invalido",
        "algorithm": "none",
        "workspaceId": "ws-alpha",
        "extra": 123
    });
    fs::write(&beta_path, serde_json::to_vec(&bad_header).expect("json")).expect("write");
    let err = beta.list_jobs(None, None).expect_err("mismatch pre");
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.error_code(), Some("WORKSPACE_MISMATCH"));

    // 3. Pós-decifragem: cabeçalho diz ws-beta, payload diz ws-alpha com schema inválido.
    let inner_bad = json!({
        "schema": "schema-invalido",
        "workspaceId": "ws-alpha",
        "portalStates": {},
        "jobs": [],
        "runHistory": []
    });
    let encrypted =
        encrypt_bytes(&key1(), &serde_json::to_vec(&inner_bad).expect("inner")).expect("encrypt");
    let outer_ok = json!({
        "version": 1,
        "schema": "atrium-collector-queue-v1",
        "algorithm": "aes-256-gcm",
        "workspaceId": "ws-beta",
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "encrypted": encrypted
    });
    fs::write(&beta_path, serde_json::to_vec(&outer_ok).expect("json")).expect("write");
    let err = beta.list_jobs(None, None).expect_err("mismatch post");
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.error_code(), Some("WORKSPACE_MISMATCH"));

    // 4. Pós-decifragem: job individual pertencente a ws-alpha com schema inválido.
    let inner_job_mismatch = json!({
        "schema": "schema-errado",
        "workspaceId": "ws-beta",
        "portalStates": {},
        "jobs": [{ "workspaceId": "ws-alpha" }],
        "runHistory": []
    });
    let enc2 = encrypt_bytes(
        &key1(),
        &serde_json::to_vec(&inner_job_mismatch).expect("inner2"),
    )
    .expect("encrypt2");
    let outer2: Value = json!({
        "version": 1,
        "schema": "atrium-collector-queue-v1",
        "algorithm": "aes-256-gcm",
        "workspaceId": "ws-beta",
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "encrypted": enc2
    });
    fs::write(&beta_path, serde_json::to_vec(&outer2).expect("json")).expect("write");
    let err = beta.list_jobs(None, None).expect_err("mismatch job");
    assert_eq!(err.error_code(), Some("WORKSPACE_MISMATCH"));

    // 4b. Pós-decifragem: portalStates e runHistory pertencentes a ws-alpha com schema inválido.
    let inner_portal_mismatch = json!({
        "schema": "schema-errado",
        "workspaceId": "ws-beta",
        "portalStates": { "djen": { "workspaceId": "ws-alpha" } },
        "jobs": [],
        "runHistory": []
    });
    let enc_portal = encrypt_bytes(
        &key1(),
        &serde_json::to_vec(&inner_portal_mismatch).expect("inner_portal"),
    )
    .expect("enc_portal");
    fs::write(
        &beta_path,
        serde_json::to_vec(&json!({
            "version": 1,
            "schema": "atrium-collector-queue-v1",
            "algorithm": "aes-256-gcm",
            "workspaceId": "ws-beta",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "encrypted": enc_portal
        }))
        .expect("json"),
    )
    .expect("write");
    assert_eq!(
        beta.list_jobs(None, None)
            .expect_err("mismatch portalState")
            .error_code(),
        Some("WORKSPACE_MISMATCH")
    );

    let inner_run_mismatch = json!({
        "schema": "schema-errado",
        "workspaceId": "ws-beta",
        "portalStates": {},
        "jobs": [],
        "runHistory": [{ "workspaceId": "ws-alpha" }]
    });
    let enc_run = encrypt_bytes(
        &key1(),
        &serde_json::to_vec(&inner_run_mismatch).expect("inner_run"),
    )
    .expect("enc_run");
    fs::write(
        &beta_path,
        serde_json::to_vec(&json!({
            "version": 1,
            "schema": "atrium-collector-queue-v1",
            "algorithm": "aes-256-gcm",
            "workspaceId": "ws-beta",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "encrypted": enc_run
        }))
        .expect("json"),
    )
    .expect("write");
    assert_eq!(
        beta.list_jobs(None, None)
            .expect_err("mismatch runHistory")
            .error_code(),
        Some("WORKSPACE_MISMATCH")
    );

    // 5. Teto de escrita impede gravar acima do próprio teto de leitura.
    let _ = fs::remove_file(&beta_path);
    assert!(tiny
        .enqueue_job(&EnqueueJobRequest::for_portal(CollectorPortal::Djen), T0)
        .is_err());
    assert!(!beta_path.exists());

    // 5b. Teto de max_plaintext_bytes verificado antes de sobrescrever arquivo válido.
    let valid_path = dir
        .path()
        .join("workspaces")
        .join("ws-plaincap")
        .join("collector-queue.enc.json");
    let plain_ok =
        CollectorQueueStore::for_workspace(dir.path(), "ws-plaincap", key1()).expect("plain_ok");
    plain_ok
        .enqueue_job(&EnqueueJobRequest::for_portal(CollectorPortal::Djen), T0)
        .expect("seed");
    let original_bytes = fs::read(&valid_path).expect("orig");
    let plain_tiny = CollectorQueueStore::for_workspace(dir.path(), "ws-plaincap", key1())
        .expect("plain_tiny")
        .with_limits(CollectorQueueLimits {
            max_plaintext_bytes: 128,
            ..CollectorQueueLimits::default()
        });
    assert_eq!(
        plain_tiny
            .enqueue_job(&EnqueueJobRequest::for_portal(CollectorPortal::Pje), T0 + 1)
            .expect_err("413 plaintext")
            .status_code(),
        413
    );
    assert_eq!(fs::read(&valid_path).expect("unchanged"), original_bytes);

    // 6. Symlink recusado.
    #[cfg(unix)]
    {
        let other = TempDir::new().expect("other");
        let target = other.path().join("x.json");
        fs::write(&target, b"{}").expect("target");
        std::os::unix::fs::symlink(&target, &beta_path).expect("symlink");
        assert!(beta.list_jobs(None, None).is_err());
    }
}

#[test]
fn regressao_b2_symlinks_em_diretorios_ancestrais_nas_leituras() {
    #[cfg(unix)]
    {
        let dir = TempDir::new().expect("tempdir");
        let outside = TempDir::new().expect("outside");

        // Caso 1: store construído antes de workspaces/ existir; depois workspaces/ vira symlink.
        let before_ws =
            CollectorQueueStore::for_workspace(dir.path(), "ws-anc-1", key1()).expect("store");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("workspaces"))
            .expect("symlink workspaces");
        assert!(matches!(
            before_ws.list_jobs(None, None),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            before_ws.plan_capture_window(CollectorPortal::Djen, T0),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            before_ws.portal_state(CollectorPortal::Djen),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            before_ws.enqueue_job(&EnqueueJobRequest::for_portal(CollectorPortal::Djen), T0),
            Err(StorageError::InvalidWorkspacePath(_))
        ));

        // Caso 2: workspaces/<id> vira symlink após construção (e via WorkspacePaths::resolve + new).
        let dir2 = TempDir::new().expect("tempdir2");
        let ws_root = dir2.path().join("workspaces");
        fs::create_dir_all(&ws_root).expect("mkdir workspaces");
        let uuid_ws = "ws-12345678-1234-1234-1234-123456789012";
        let resolved =
            atrium_storage::WorkspacePaths::resolve(dir2.path(), uuid_ws).expect("resolve");
        let store_via_resolve = CollectorQueueStore::new(resolved, key1());
        let before_child =
            CollectorQueueStore::for_workspace(dir2.path(), "ws-anc-2", key1()).expect("child");
        std::os::unix::fs::symlink(outside.path(), ws_root.join("ws-anc-2")).expect("sym child");
        std::os::unix::fs::symlink(outside.path(), ws_root.join(uuid_ws)).expect("sym uuid");
        assert!(matches!(
            before_child.list_jobs(None, None),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            store_via_resolve.list_jobs(None, None),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            store_via_resolve.list_run_history(None, 10),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
    }
}

#[test]
fn regressao_b3_dois_handles_distintos_mantem_exclusividade_de_lease() {
    let dir = TempDir::new().expect("tempdir");
    let seed =
        CollectorQueueStore::for_workspace(dir.path(), "ws-two-handles", key1()).expect("seed");
    seed.enqueue_job(&EnqueueJobRequest::for_portal(CollectorPortal::Djen), T0)
        .expect("enqueue");

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let path = dir.path().to_path_buf();
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let p1 = path.clone();
    let p2 = path;

    let t1 = std::thread::spawn(move || {
        let s1 =
            CollectorQueueStore::for_workspace(&p1, "ws-two-handles", key1()).expect("handle 1");
        b1.wait();
        s1.claim_next_due_job("worker-h1", Some(CollectorPortal::Djen), Some(60_000), T0)
            .expect("claim 1")
    });
    let t2 = std::thread::spawn(move || {
        let s2 =
            CollectorQueueStore::for_workspace(&p2, "ws-two-handles", key1()).expect("handle 2");
        b2.wait();
        s2.claim_next_due_job("worker-h2", Some(CollectorPortal::Djen), Some(60_000), T0)
            .expect("claim 2")
    });
    let r1 = t1.join().expect("join 1");
    let r2 = t2.join().expect("join 2");
    assert_eq!(usize::from(r1.is_some()) + usize::from(r2.is_some()), 1);
}

#[test]
fn regressao_i2_i3_s1_enqueue_recupera_lease_teto_pre_decrypt_e_term_longo() {
    let dir = TempDir::new().expect("tempdir");
    let store = CollectorQueueStore::for_workspace(dir.path(), "ws-i2", key1()).expect("store");

    // S-1: term_id de 128 chars com dedup_key automático cabe dentro de MAX_JOB_KEY_CHARS.
    let long_term = "t".repeat(atrium_storage::MAX_TERM_ID_CHARS);
    let mut long_req = EnqueueJobRequest::for_portal(CollectorPortal::Domicilio);
    long_req.term_id = Some(long_term);
    let long_job = store.enqueue_job(&long_req, T0).expect("long term");
    assert!(long_job.dedup_key.len() <= atrium_storage::MAX_JOB_KEY_CHARS);
    let long_dup = store.enqueue_job(&long_req, T0 + 1).expect("long dup");
    assert_eq!(long_job.job_id, long_dup.job_id);

    // I-2 (caso max_attempts == 1): lease expirado transiciona para FailedPermanent e permite novo job.
    let mut req = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
    req.term_id = Some("term-exp-1".to_string());
    req.max_attempts = Some(1);
    let dead_job = store.enqueue_job(&req, T0).expect("dead job");
    let _claimed = store
        .claim_next_due_job("w-crash", Some(CollectorPortal::Djen), Some(10_000), T0)
        .expect("claim")
        .expect("job");
    let fresh_job = store.enqueue_job(&req, T0 + 15_000).expect("fresh job");
    assert_ne!(fresh_job.job_id, dead_job.job_id);
    assert_eq!(fresh_job.status, CollectorJobStatus::Pending);
    let failed_jobs = store
        .list_jobs(
            Some(CollectorJobStatus::FailedPermanent),
            Some(CollectorPortal::Djen),
        )
        .expect("failed");
    assert_eq!(failed_jobs.len(), 1);
    assert_eq!(failed_jobs[0].job_id, dead_job.job_id);

    // I-2 (caso attempts < max_attempts): enqueue_job recupera Running -> Pending e persiste.
    let mut req2 = EnqueueJobRequest::for_portal(CollectorPortal::Pje);
    req2.term_id = Some("term-exp-2".to_string());
    req2.max_attempts = Some(3);
    let retriable = store.enqueue_job(&req2, T0).expect("retriable");
    let _c2 = store
        .claim_next_due_job("w-crash", Some(CollectorPortal::Pje), Some(10_000), T0)
        .expect("c2")
        .expect("job2");
    let recovered = store.enqueue_job(&req2, T0 + 15_000).expect("recovered");
    assert_eq!(recovered.job_id, retriable.job_id);
    assert_eq!(recovered.status, CollectorJobStatus::Pending);
    assert_eq!(recovered.last_error_kind, Some(CollectorErrorKind::Timeout));
    let persisted = store
        .list_jobs(
            Some(CollectorJobStatus::Pending),
            Some(CollectorPortal::Pje),
        )
        .expect("persisted");
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].job_id, retriable.job_id);

    // I-3: envelope dentro de max_envelope_bytes, mas ciphertext decodificado > max_plaintext_bytes
    // falha com 413 antes de chamar decrypt_bytes (mesmo com tag inválida).
    let limited = CollectorQueueStore::for_workspace(dir.path(), "ws-i3", key1())
        .expect("i3")
        .with_limits(CollectorQueueLimits {
            max_plaintext_bytes: 64,
            max_envelope_bytes: 4096,
            ..CollectorQueueLimits::default()
        });
    fs::create_dir_all(limited.file_path().parent().expect("parent")).expect("mkdir");
    let fake_large_ct = "QUFB".repeat(32); // 128 chars base64 = 96 bytes > 64 bytes max_plaintext
    let fake_env = json!({
        "version": 1,
        "schema": "atrium-collector-queue-v1",
        "algorithm": "aes-256-gcm",
        "workspaceId": "ws-i3",
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "encrypted": {
            "iv": "AAAAAAAAAAAAAAAA",
            "tag": "AAAAAAAAAAAAAAAAAAAAAA==",
            "ciphertext": fake_large_ct
        }
    });
    fs::write(
        limited.file_path(),
        serde_json::to_vec(&fake_env).expect("json"),
    )
    .expect("write");
    assert_eq!(
        limited
            .list_jobs(None, None)
            .expect_err("413 pre-decrypt")
            .status_code(),
        413
    );
}
