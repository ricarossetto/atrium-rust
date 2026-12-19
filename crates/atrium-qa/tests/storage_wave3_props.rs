//! Testes de propriedades e contratos Wave 3 para `atrium-storage`:
//! - `WorkspaceRegistry`: validação de IDs, isolamento entre workspaces,
//!   persistência atômica, permissões 0600 e bloqueio de symlinks/corrupção.
//! - `CollectorQueueStore`: enfileiramento, lease exclusivo por portal e
//!   workspace, retry/backoff, expiração de lease, idempotência e concorrência
//!   multi-handle real (múltiplas instâncias em threads sobre o mesmo diretório).
//! - `DocumentsStore` e `CommunicationsStore`: criptografia AES-256-GCM em
//!   disco, round-trip de blobs versionados, rejeição de chave errada, workspace
//!   errado e symlink, limites de cota, dedup/paginação e redação de `Debug`/erros.
//!
//! Todos os dados são 100% sintéticos.

use std::collections::HashSet;
use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;

use atrium_core::entities::TreatmentStatus;
use atrium_qa::wave3_fixtures::WAVE3_NOW_MS;
use atrium_security::{sha256_hex, EncryptionKey};
use atrium_storage::{
    compute_communication_dedup_key, validate_document_id, validate_registry_workspace_id,
    CaptureMode, CollectorErrorKind, CollectorJobStatus, CollectorPortal, CollectorQueueLimits,
    CollectorQueueStore, CommunicationSource, CommunicationsLimits, CommunicationsQuery,
    CommunicationsStore, DocumentsLimits, DocumentsStore, EnqueueJobRequest,
    InformationalDeadlineRef, NewCommunication, PutDocumentInput, RunMetrics, VisibilityScope,
    WorkspacePaths, WorkspaceRegistry, WorkspaceStatus, DEFAULT_WORKSPACE_ID, DOCUMENT_BLOB_SCHEMA,
    MAX_PAGE_LIMIT, WORKSPACES_DIR_NAME,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use tempfile::TempDir;

const KEY_A_BYTES: [u8; 32] = [0x11; 32];
const KEY_B_BYTES: [u8; 32] = [0x22; 32];

fn key_a() -> EncryptionKey {
    EncryptionKey::from_bytes(KEY_A_BYTES)
}

fn key_b() -> EncryptionKey {
    EncryptionKey::from_bytes(KEY_B_BYTES)
}

fn arb_valid_ws_id() -> impl Strategy<Value = String> {
    ("[a-z0-9]", "[a-z0-9_-]{2,20}").prop_map(|(head, tail)| format!("ws-{head}{tail}"))
}

fn arb_valid_doc_id() -> impl Strategy<Value = String> {
    ("[a-z0-9]", "[a-z0-9_-]{2,20}").prop_map(|(head, tail)| format!("doc-{head}{tail}"))
}

fn arb_portal() -> impl Strategy<Value = CollectorPortal> {
    prop_oneof![
        Just(CollectorPortal::Djen),
        Just(CollectorPortal::Datajud),
        Just(CollectorPortal::Eproc),
        Just(CollectorPortal::Pje),
        Just(CollectorPortal::Domicilio),
    ]
}

fn arb_comm_source() -> impl Strategy<Value = CommunicationSource> {
    prop_oneof![
        Just(CommunicationSource::Djen),
        Just(CommunicationSource::Domicilio),
        Just(CommunicationSource::Eproc),
    ]
}

fn arb_error_kind() -> impl Strategy<Value = CollectorErrorKind> {
    prop_oneof![
        Just(CollectorErrorKind::RateLimited),
        Just(CollectorErrorKind::Timeout),
        Just(CollectorErrorKind::NetworkError),
        Just(CollectorErrorKind::UpstreamUnavailable),
        Just(CollectorErrorKind::AuthRequired),
        Just(CollectorErrorKind::CertificateError),
        Just(CollectorErrorKind::InvalidResponse),
        Just(CollectorErrorKind::InternalError),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn workspace_registry_valida_ids_isola_e_persiste_atomicamente(
        ws_a in arb_valid_ws_id(),
        ws_b in arb_valid_ws_id(),
        bad_suffix in "[^a-z0-9_-]{1,8}",
    ) {
        prop_assume!(ws_a != ws_b && ws_a != DEFAULT_WORKSPACE_ID && ws_b != DEFAULT_WORKSPACE_ID);
        let dir = TempDir::new().expect("tempdir");
        let reg = WorkspaceRegistry::new(dir.path());

        let bad_ws_id = format!("{ws_a}{bad_suffix}");
        prop_assert!(validate_registry_workspace_id(&ws_a).is_ok());
        prop_assert!(validate_registry_workspace_id(&bad_ws_id).is_err());

        let rec_a = reg.register(&ws_a, "Escritório Alfa QA", WAVE3_NOW_MS).expect("reg A");
        let rec_b = reg.register(&ws_b, "Escritório Beta QA", WAVE3_NOW_MS + 100).expect("reg B");
        prop_assert_eq!(rec_a.status, WorkspaceStatus::Active);
        prop_assert_eq!(rec_b.status, WorkspaceStatus::Active);

        // Arquivar ws_a não afeta ws_b.
        let archived = reg.archive(&ws_a, WAVE3_NOW_MS + 200).expect("archive A");
        prop_assert_eq!(archived.status, WorkspaceStatus::Archived);
        prop_assert!(reg.resolve_paths(&ws_a, true).is_err());
        let paths_b = reg.resolve_paths(&ws_b, true).expect("paths B");
        prop_assert!(paths_b.workspace_directory().starts_with(dir.path().join(WORKSPACES_DIR_NAME)));

        // Reabertura via novo handle vê exatamente o mesmo estado persistido.
        let reopened = WorkspaceRegistry::new(dir.path());
        prop_assert_eq!(
            reopened.get(&ws_a).expect("get A").expect("some A").status,
            WorkspaceStatus::Archived
        );
        prop_assert_eq!(
            reopened.get(&ws_b).expect("get B").expect("some B").status,
            WorkspaceStatus::Active
        );
        let active_ids: Vec<String> = reopened
            .list(false)
            .expect("list active")
            .into_iter()
            .map(|r| r.workspace_id)
            .collect();
        prop_assert!(active_ids.contains(&DEFAULT_WORKSPACE_ID.to_string()));
        prop_assert!(active_ids.contains(&ws_b));
        prop_assert!(!active_ids.contains(&ws_a));

        // Sem arquivos temporários residuais (.tmp-) e modo 0600 no Unix.
        let leftovers = fs::read_dir(dir.path())
            .expect("readdir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .count();
        prop_assert_eq!(leftovers, 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(reg.registry_path())
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            prop_assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn collector_queue_idempotencia_backoff_e_expiracao(
        portal in arb_portal(),
        term in "[a-z0-9_-]{3,16}",
        err_kind in arb_error_kind(),
        retry_after_secs in 1i64..=120,
    ) {
        let dir = TempDir::new().expect("tempdir");
        let store = CollectorQueueStore::for_workspace(dir.path(), "ws-q-prop", key_a())
            .expect("queue store")
            .with_limits(CollectorQueueLimits {
                base_backoff_ms: 2_000,
                max_backoff_ms: 60_000,
                default_lease_ms: 10_000,
                ..CollectorQueueLimits::default()
            });

        let mut req = EnqueueJobRequest::for_portal(portal);
        req.term_id = Some(term.clone());
        req.max_attempts = Some(3);

        // Idempotência: enfileirar o mesmo pedido retorna o mesmo job_id.
        let first = store.enqueue_job(&req, WAVE3_NOW_MS).expect("enqueue 1");
        let second = store.enqueue_job(&req, WAVE3_NOW_MS + 5).expect("enqueue 2");
        prop_assert_eq!(first.job_id.as_str(), second.job_id.as_str());
        prop_assert_eq!(first.mode, CaptureMode::FirstCapture);

        // Lease único: reservar impede segundo claim no mesmo portal.
        let claimed = store
            .claim_next_due_job("worker-1", Some(portal), Some(10_000), WAVE3_NOW_MS + 10)
            .expect("claim")
            .expect("some job");
        prop_assert_eq!(claimed.job.job_id.as_str(), first.job_id.as_str());
        prop_assert!(
            store
                .claim_next_due_job("worker-2", Some(portal), Some(10_000), WAVE3_NOW_MS + 20)
                .expect("second claim")
                .is_none()
        );

        // Retry/backoff: falha tipada respeita retry_after (limitado a max_backoff_ms) e libera lease.
        let retried = store
            .fail_job_with_backoff(
                &claimed.job.job_id,
                claimed.lease_token(),
                err_kind,
                Some(retry_after_secs * 1_000),
                Some(429),
                WAVE3_NOW_MS + 100,
            )
            .expect("fail_job_with_backoff");
        prop_assert_eq!(retried.status, CollectorJobStatus::Pending);
        prop_assert_eq!(retried.attempts, 1);
        let expected_floor = (WAVE3_NOW_MS + 100) + (retry_after_secs * 1_000).min(60_000);
        prop_assert!(retried.next_attempt_at_ms >= expected_floor);

        // Antes de next_attempt_at_ms o job não pode ser reservado.
        prop_assert!(
            store
                .claim_next_due_job("worker-1", Some(portal), Some(10_000), retried.next_attempt_at_ms - 1)
                .expect("early claim")
                .is_none()
        );

        // Reclaim após expiração de lease invalida o token antigo com 409.
        let reclaimed = store
            .claim_next_due_job("worker-2", Some(portal), Some(5_000), retried.next_attempt_at_ms)
            .expect("reclaim")
            .expect("job ready");
        let after_exp = store
            .claim_next_due_job("worker-3", Some(portal), Some(5_000), retried.next_attempt_at_ms + 5_001)
            .expect("after exp")
            .expect("reclaimed after timeout");
        prop_assert_eq!(after_exp.job.attempts, 3);
        let stale_err = store
            .complete_job(
                &reclaimed.job.job_id,
                reclaimed.lease_token(),
                RunMetrics::default(),
                retried.next_attempt_at_ms + 5_002,
            )
            .expect_err("stale token must fail");
        prop_assert_eq!(stale_err.status_code(), 409);

        // Falha na última tentativa (3/3) vira FailedPermanent.
        let permanent = store
            .fail_job_with_backoff(
                &after_exp.job.job_id,
                after_exp.lease_token(),
                err_kind,
                None,
                Some(503),
                retried.next_attempt_at_ms + 5_010,
            )
            .expect("final fail");
        prop_assert_eq!(permanent.status, CollectorJobStatus::FailedPermanent);
    }

    #[test]
    fn documents_store_cifra_roundtrip_rejeita_chave_errada_e_redige(
        doc_id in arb_valid_doc_id(),
        secret_title in "TITULO-[A-Za-z0-9]{12,24}",
        secret_proc in "PROC-[A-Za-z0-9]{10,20}",
        secret_owner in "USER-[A-Za-z0-9]{8,16}",
        payload in proptest::collection::vec(any::<u8>(), 1..=512),
    ) {
        let dir = TempDir::new().expect("tempdir");
        let store = DocumentsStore::for_workspace(dir.path(), "ws-doc-prop", key_a())
            .expect("docs store");

        let meta = store
            .put(
                PutDocumentInput {
                    id: &doc_id,
                    process_id: Some(&secret_proc),
                    title: &secret_title,
                    mime_type: "application/PDF",
                    visibility_scope: VisibilityScope::Private,
                    owner_user_id: Some(&secret_owner),
                    bytes: &payload,
                },
                WAVE3_NOW_MS,
            )
            .expect("put doc");
        let expected_sha = sha256_hex(&payload);
        prop_assert_eq!(meta.sha256.as_str(), expected_sha.as_str());
        prop_assert_eq!(meta.size_bytes, payload.len() as u64);

        let loaded = store.get(&doc_id).expect("get ok").expect("some doc");
        prop_assert_eq!(&loaded.bytes, &payload);
        prop_assert_eq!(&loaded.metadata, &meta);

        // Redação de Debug em metadados/documento.
        let dbg_loaded = format!("{loaded:?}");
        prop_assert!(!dbg_loaded.contains(&secret_title));
        prop_assert!(!dbg_loaded.contains(&secret_proc));
        prop_assert!(!dbg_loaded.contains(&secret_owner));

        // Blob versionado e ausência de plaintext em disco.
        let blob_name = meta.blob_file_name.expect("blob_file_name");
        let blob_path = store.documents_dir().join(&blob_name);
        let blob_raw = fs::read_to_string(&blob_path).expect("blob json");
        let blob_json: Value = serde_json::from_str(&blob_raw).expect("parse blob");
        prop_assert_eq!(blob_json["schema"].as_str(), Some(DOCUMENT_BLOB_SCHEMA));
        prop_assert!(!blob_raw.contains(&secret_title));
        prop_assert!(!blob_raw.contains(&secret_proc));
        prop_assert!(!blob_raw.contains(&secret_owner));

        // Chave errada deve falhar fechada sem vazar segredos.
        let wrong_key_store = DocumentsStore::for_workspace(dir.path(), "ws-doc-prop", key_b())
            .expect("wrong key store");
        let err = wrong_key_store.get(&doc_id).expect_err("wrong key must fail");
        let err_text = format!("{err} | {err:?}");
        prop_assert!(!err_text.contains(&secret_title));
        prop_assert!(!err_text.contains(&secret_owner));

        // Workspace diferente não enxerga documento (isolamento).
        let other_ws = DocumentsStore::for_workspace(dir.path(), "ws-other-prop", key_a())
            .expect("other ws");
        prop_assert!(other_ws.get(&doc_id).expect("get other").is_none());
    }

    #[test]
    fn communications_store_dedup_cifra_e_redacao(
        source in arb_comm_source(),
        ext_id in "[a-z0-9-]{6,18}",
        secret_body in "CORPO-SIGILO-[A-Za-z0-9]{12,24}",
        secret_proc in "000[0-9]{4}-11\\.2025\\.8\\.21\\.0001",
    ) {
        let dir = TempDir::new().expect("tempdir");
        let store = CommunicationsStore::for_workspace(dir.path(), "ws-comm-prop", key_a())
            .expect("comm store");

        let item = NewCommunication {
            source,
            external_id: Some(ext_id.clone()),
            process_number: Some(secret_proc.clone()),
            organ: Some("1ª Vara Sintética".to_string()),
            published_at: Some("2026-01-10".to_string()),
            summary: format!("Resumo {secret_body}"),
            body: Some(format!("Texto {secret_body}")),
            deadline_ref: Some(InformationalDeadlineRef {
                notice_date_ref: Some("2026-01-20".to_string()),
                portal_deadline_ref: None,
                source_note: None,
            }),
        };
        let key1 = compute_communication_dedup_key(
            item.source,
            item.external_id.as_deref(),
            item.process_number.as_deref(),
            item.published_at.as_deref(),
            &item.summary,
        );
        let key2 = compute_communication_dedup_key(
            item.source,
            item.external_id.as_deref(),
            item.process_number.as_deref(),
            item.published_at.as_deref(),
            &item.summary,
        );
        prop_assert_eq!(key1, key2);

        let first = store.upsert_batch(std::slice::from_ref(&item), WAVE3_NOW_MS).expect("upsert 1");
        let second = store.upsert_batch(std::slice::from_ref(&item), WAVE3_NOW_MS + 10).expect("upsert 2");
        prop_assert_eq!(first.inserted, 1);
        prop_assert_eq!(second.inserted, 0);
        prop_assert_eq!(second.deduplicated, 1);
        prop_assert_eq!(store.count().expect("count"), 1);

        // Nada em claro no arquivo cifrado.
        let disk_raw = fs::read_to_string(store.file_path()).expect("disk");
        prop_assert!(!disk_raw.contains(&secret_body));
        prop_assert!(!disk_raw.contains(&secret_proc));

        // Redação de Debug.
        let rec = store
            .list_page(&CommunicationsQuery {
                source: Some(source),
                offset: 0,
                limit: 10,
                ..CommunicationsQuery::default()
            })
            .expect("page")
            .items
            .into_iter()
            .next()
            .expect("item");
        let dbg = format!("{rec:?}");
        prop_assert!(!dbg.contains(&secret_body));
        prop_assert!(!dbg.contains(&secret_proc));

        // Chave errada falha fechada.
        let wrong = CommunicationsStore::for_workspace(dir.path(), "ws-comm-prop", key_b())
            .expect("wrong");
        prop_assert!(wrong.count().is_err());

        // Outro workspace permanece isolado.
        let other = CommunicationsStore::for_workspace(dir.path(), "ws-comm-other", key_a())
            .expect("other");
        prop_assert_eq!(other.count().expect("other count"), 0);
    }
}

#[test]
fn collector_queue_concorrencia_multi_handle_sobre_mesmo_diretorio() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path().to_path_buf();
    let handles_count = 6usize;

    // Enfileira 6 jobs distintos usando 6 handles independentes em paralelo.
    let barrier_enq = Arc::new(Barrier::new(handles_count));
    let mut enq_threads = Vec::new();
    for idx in 0..handles_count {
        let root_c = root.clone();
        let barrier_c = Arc::clone(&barrier_enq);
        enq_threads.push(thread::spawn(move || {
            let store = CollectorQueueStore::for_workspace(&root_c, "ws-race", key_a())
                .expect("handle enq");
            let mut req = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
            req.term_id = Some(format!("term-race-{idx}"));
            barrier_c.wait();
            store
                .enqueue_job(&req, WAVE3_NOW_MS + idx as i64)
                .expect("enqueue")
                .job_id
        }));
    }
    let job_ids: HashSet<String> = enq_threads
        .into_iter()
        .map(|h| h.join().expect("join enq"))
        .collect();
    assert_eq!(
        job_ids.len(),
        handles_count,
        "cada thread precisa retornar um job_id distinto"
    );
    // REV-QA-WAVE3 B-2: relê a fila em disco via novo handle para comprovar ausência de lost update.
    let reader =
        CollectorQueueStore::for_workspace(&root, "ws-race", key_a()).expect("handle reader");
    let persisted_ids: HashSet<String> = reader
        .list_jobs(None, None)
        .expect("list_jobs pós-enqueue")
        .into_iter()
        .map(|job| job.job_id)
        .collect();
    assert_eq!(
        persisted_ids, job_ids,
        "todos os 6 jobs precisam sobreviver em disco sem lost update"
    );

    // 6 handles independentes disputam o lease exclusivo do portal DJEN ao mesmo tempo.
    let barrier_claim = Arc::new(Barrier::new(handles_count));
    let mut claim_threads = Vec::new();
    for idx in 0..handles_count {
        let root_c = root.clone();
        let barrier_c = Arc::clone(&barrier_claim);
        claim_threads.push(thread::spawn(move || {
            let store = CollectorQueueStore::for_workspace(&root_c, "ws-race", key_a())
                .expect("handle claim");
            barrier_c.wait();
            store
                .claim_next_due_job(
                    &format!("worker-{idx}"),
                    Some(CollectorPortal::Djen),
                    Some(30_000),
                    WAVE3_NOW_MS + 1_000,
                )
                .expect("claim")
        }));
    }
    let winners: Vec<_> = claim_threads
        .into_iter()
        .filter_map(|h| h.join().expect("join claim"))
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "apenas um handle pode deter o lease do portal"
    );

    // Chave errada e outro workspace sobre o mesmo diretório.
    let wrong_key =
        CollectorQueueStore::for_workspace(&root, "ws-race", key_b()).expect("wrong key");
    assert!(wrong_key.list_jobs(None, None).is_err());
    let other_ws =
        CollectorQueueStore::for_workspace(&root, "ws-race-other", key_a()).expect("other ws");
    assert!(other_ws
        .list_jobs(None, None)
        .expect("other list")
        .is_empty());

    // Zero temporários residuais no diretório do workspace.
    let ws_dir = WorkspacePaths::for_workspace(&root, "ws-race")
        .expect("paths")
        .workspace_directory()
        .to_path_buf();
    let leftovers = fs::read_dir(&ws_dir)
        .expect("readdir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .count();
    assert_eq!(leftovers, 0);
}

#[test]
fn documents_e_communications_cotas_symlinks_workspace_errado_e_paginacao() {
    let dir = TempDir::new().expect("tempdir");
    let outside = TempDir::new().expect("outside");

    // 1. Cotas de DocumentsStore (max_document_bytes, max_workspace_total_bytes, max_documents_count).
    let docs = DocumentsStore::for_workspace(dir.path(), "ws-quota", key_a())
        .expect("docs")
        .with_limits(DocumentsLimits {
            max_document_bytes: 32,
            max_workspace_total_bytes: 40,
            max_documents_count: 2,
            ..DocumentsLimits::default()
        });
    assert!(docs
        .put(
            PutDocumentInput {
                id: "doc-big",
                process_id: None,
                title: "Grande",
                mime_type: "text/plain",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: &[b'x'; 33],
            },
            WAVE3_NOW_MS,
        )
        .is_err());
    docs.put(
        PutDocumentInput {
            id: "doc-1",
            process_id: None,
            title: "Um",
            mime_type: "text/plain",
            visibility_scope: VisibilityScope::Workspace,
            owner_user_id: None,
            bytes: &[b'a'; 24],
        },
        WAVE3_NOW_MS,
    )
    .expect("doc-1");
    assert!(docs
        .put(
            PutDocumentInput {
                id: "doc-2",
                process_id: None,
                title: "Dois excede cota",
                mime_type: "text/plain",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: &[b'b'; 24],
            },
            WAVE3_NOW_MS + 1,
        )
        .is_err());
    docs.put(
        PutDocumentInput {
            id: "doc-2-ok",
            process_id: None,
            title: "Dois OK",
            mime_type: "text/plain",
            visibility_scope: VisibilityScope::Workspace,
            owner_user_id: None,
            bytes: &[b'b'; 16],
        },
        WAVE3_NOW_MS + 2,
    )
    .expect("doc-2-ok");
    // 3o documento bloqueado por max_documents_count = 2.
    assert!(docs
        .put(
            PutDocumentInput {
                id: "doc-3",
                process_id: None,
                title: "Três",
                mime_type: "text/plain",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: b"",
            },
            WAVE3_NOW_MS + 3,
        )
        .is_err());

    // ID traversal sempre recusado.
    assert!(validate_document_id("../escape").is_err());

    // 2. CommunicationsStore: cota de itens, paginação e marcação de leitura/tratamento.
    let comms = CommunicationsStore::for_workspace(dir.path(), "ws-quota", key_a())
        .expect("comms")
        .with_limits(CommunicationsLimits {
            max_items: 2,
            ..CommunicationsLimits::default()
        });
    let mk = |ext: &str| NewCommunication {
        source: CommunicationSource::Djen,
        external_id: Some(ext.to_string()),
        process_number: None,
        organ: None,
        published_at: Some("2026-01-12".to_string()),
        summary: format!("Item {ext}"),
        body: None,
        deadline_ref: None,
    };
    comms
        .upsert_batch(&[mk("ext-1"), mk("ext-2")], WAVE3_NOW_MS)
        .expect("upsert 2");
    assert!(comms
        .upsert_batch(&[mk("ext-3")], WAVE3_NOW_MS + 1)
        .is_err());
    let page = comms
        .list_page(&CommunicationsQuery {
            offset: 0,
            limit: MAX_PAGE_LIMIT + 50,
            ..CommunicationsQuery::default()
        })
        .expect("list clamped");
    assert_eq!(page.items.len(), 2);
    let target_id = page.items[0].id.clone();
    let updated = comms
        .mark_read(&target_id, true, Some("qa-user"), WAVE3_NOW_MS + 2)
        .expect("mark_read")
        .expect("some rec");
    assert!(updated.read);
    let treated = comms
        .mark_treatment(
            &target_id,
            TreatmentStatus::Treated,
            Some("qa-user"),
            WAVE3_NOW_MS + 3,
        )
        .expect("mark_treatment")
        .expect("some treated");
    assert_eq!(treated.treatment_status, TreatmentStatus::Treated);

    // 3. Rejeição de workspace_id adulterado no envelope em disco.
    let comm_raw: Value =
        serde_json::from_slice(&fs::read(comms.file_path()).expect("read comm")).expect("json");
    let mut tampered = comm_raw.clone();
    tampered["workspaceId"] = json!("ws-outro");
    fs::write(
        comms.file_path(),
        serde_json::to_vec(&tampered).expect("ser"),
    )
    .expect("write tampered");
    assert!(comms.count().is_err());

    // 4. Bloqueio de symlinks (Unix) em registry, fila, documentos e comunicações.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let fake = outside.path().join("fake.json");
        fs::write(&fake, b"{}").expect("fake");

        let ws_sym = dir.path().join("ws-sym");
        let reg = WorkspaceRegistry::new(ws_sym.as_path());
        fs::create_dir_all(&ws_sym).expect("mkdir ws_sym");
        symlink(&fake, reg.registry_path()).expect("sym reg");
        assert!(reg.list(true).is_err());

        let q_dir = dir.path().join("ws-q-sym");
        let q_paths = WorkspacePaths::for_workspace(&q_dir, "ws-sym-1").expect("q paths");
        q_paths.ensure_workspace_dir().expect("ensure q");
        let q_store = CollectorQueueStore::new(q_paths, key_a());
        symlink(&fake, q_store.file_path()).expect("sym queue");
        assert!(q_store.list_jobs(None, None).is_err());

        let d_dir = dir.path().join("ws-d-sym");
        let d_paths = WorkspacePaths::for_workspace(&d_dir, "ws-sym-2").expect("d paths");
        d_paths.ensure_workspace_dir().expect("ensure d");
        let d_store = DocumentsStore::new(d_paths, key_a());
        symlink(outside.path(), d_store.documents_dir()).expect("sym docs dir");
        assert!(d_store.list(None).is_err());

        let c_dir = dir.path().join("ws-c-sym");
        let c_paths = WorkspacePaths::for_workspace(&c_dir, "ws-sym-3").expect("c paths");
        c_paths.ensure_workspace_dir().expect("ensure c");
        let c_store = CommunicationsStore::new(c_paths, key_a());
        symlink(&fake, c_store.file_path()).expect("sym comms");
        assert!(c_store.count().is_err());
    }
}
