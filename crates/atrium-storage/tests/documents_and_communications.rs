//! Testes de integração de `DocumentsStore` e `CommunicationsStore`
//! (dados 100% sintéticos).

use atrium_core::entities::TreatmentStatus;
use atrium_security::{encrypt_bytes, sha256_hex, EncryptionKey, SecurityError};
use atrium_storage::{
    compute_communication_dedup_key, validate_document_id, CommunicationSource,
    CommunicationsLimits, CommunicationsQuery, CommunicationsStore, DocumentsLimits,
    DocumentsStore, InformationalDeadlineRef, NewCommunication, PutDocumentInput, StorageError,
    VisibilityScope, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_ENVELOPE_BYTES, MAX_PAGE_LIMIT,
};
use serde_json::json;
use std::fs;
use tempfile::TempDir;

const KEY1_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const KEY2_B64: &str = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";
const T0: i64 = 1_767_225_600_000;

fn key1() -> EncryptionKey {
    EncryptionKey::from_base64(KEY1_B64).expect("key1")
}

fn key2() -> EncryptionKey {
    EncryptionKey::from_base64(KEY2_B64).expect("key2")
}

// =========================================================================
// DocumentsStore
// =========================================================================

#[test]
fn documentos_ciclo_completo_cifragem_em_disco_e_permissoes() {
    assert_eq!(MAX_DOCUMENT_BYTES, 16 * 1024 * 1024);
    assert!(MAX_DOCUMENT_ENVELOPE_BYTES >= MAX_DOCUMENT_BYTES.div_ceil(3) * 4);

    let dir = TempDir::new().expect("tempdir");
    let store = DocumentsStore::for_workspace(dir.path(), "ws-docs", key1()).expect("store");
    let payload = b"\x00\x01PDF-SINTETICO-CONTEUDO-SIGILOSO-123\xff";

    // Documento privado sem owner_user_id é recusado (fail-closed).
    assert!(store
        .put(
            PutDocumentInput {
                id: "doc-priv-sem-dono",
                process_id: Some("proc-001"),
                title: "Petição",
                mime_type: "application/pdf",
                visibility_scope: VisibilityScope::Private,
                owner_user_id: None,
                bytes: payload,
            },
            T0,
        )
        .is_err());

    let meta = store
        .put(
            PutDocumentInput {
                id: "doc-001",
                process_id: Some("PROC-SIGILO-99"),
                title: "TITULO-CONFIDENCIAL-88",
                mime_type: "application/PDF",
                visibility_scope: VisibilityScope::Private,
                owner_user_id: Some("USUARIO-DONO-77"),
                bytes: payload,
            },
            T0,
        )
        .expect("put");
    assert_eq!(meta.mime_type, "application/pdf");
    assert_eq!(meta.size_bytes, payload.len() as u64);
    assert_eq!(meta.sha256, sha256_hex(payload));
    assert_eq!(meta.workspace_id, "ws-docs");

    let loaded = store.get("doc-001").expect("get").expect("doc");
    assert_eq!(loaded.bytes, payload);
    assert_eq!(loaded.metadata, meta);

    // Redação em Debug.
    let loaded_dbg = format!("{loaded:?}");
    assert!(!loaded_dbg.contains("TITULO-CONFIDENCIAL-88"));
    assert!(!loaded_dbg.contains("PROC-SIGILO-99"));
    assert!(!loaded_dbg.contains("USUARIO-DONO-77"));
    assert!(!loaded_dbg.contains("PDF-SINTETICO"));
    assert!(loaded_dbg.contains("[REDACTED"));

    // Zero vazamento de plaintext nos arquivos em disco e permissões 0700/0600.
    let idx_raw = fs::read_to_string(store.index_file_path()).expect("idx");
    let blob_name = meta.blob_file_name.clone().expect("blob_file_name");
    let blob_path = store.documents_dir().join(&blob_name);
    let blob_raw = fs::read_to_string(&blob_path).expect("blob");
    for secret in [
        "TITULO-CONFIDENCIAL-88",
        "PROC-SIGILO-99",
        "USUARIO-DONO-77",
        "PDF-SINTETICO-CONTEUDO-SIGILOSO-123",
    ] {
        assert!(!idx_raw.contains(secret), "vazou no índice: {secret}");
        assert!(!blob_raw.contains(secret), "vazou no blob: {secret}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(store.documents_dir())
                .expect("stat dir")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(store.index_file_path())
                .expect("stat idx")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&blob_path)
                .expect("stat blob")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // Listagem com filtro por processo e remoção.
    assert_eq!(store.list(Some("PROC-SIGILO-99")).expect("list").len(), 1);
    assert_eq!(store.list(Some("outro")).expect("list empty").len(), 0);
    assert_eq!(store.total_bytes().expect("total"), payload.len() as u64);
    assert!(store.delete("doc-001", T0 + 1_000).expect("delete"));
    assert!(!store.delete("doc-001", T0 + 2_000).expect("delete again"));
    assert!(store.get("doc-001").expect("absent").is_none());
    assert!(!blob_path.exists());
    assert_eq!(store.total_bytes().expect("total 0"), 0);
}

#[test]
fn documentos_integridade_sha256_traversal_e_tetos() {
    let dir = TempDir::new().expect("tempdir");
    let store = DocumentsStore::for_workspace(dir.path(), "ws-int", key1()).expect("store");

    for bad in [
        "",
        ".",
        "..",
        "../secret",
        "a/b",
        "a\\b",
        "a%2fb",
        "a\0b",
        ".hidden",
        "doc.pdf",
        "-flag",
        "_bad",
        "Doc-1",
        "ABC",
        "con",
        "nul",
        "com1",
        "lpt1",
    ] {
        assert!(validate_document_id(bad).is_err(), "aceitou id: {bad:?}");
        assert!(store.get(bad).is_err(), "get aceitou id: {bad:?}");
        assert!(store.delete(bad, T0).is_err(), "delete aceitou id: {bad:?}");
    }

    let meta_a = store
        .put(
            PutDocumentInput {
                id: "doc-a",
                process_id: None,
                title: "Doc A",
                mime_type: "text/plain",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: b"conteudo-a",
            },
            T0,
        )
        .expect("put a");
    let meta_b = store
        .put(
            PutDocumentInput {
                id: "doc-b",
                process_id: None,
                title: "Doc B",
                mime_type: "text/plain",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: b"conteudo-b",
            },
            T0 + 1,
        )
        .expect("put b");

    // Trocar blobs válidos entre doc-a e doc-b deve ser detectado!
    let blob_a = store
        .documents_dir()
        .join(meta_a.blob_file_name.as_deref().expect("blob_a"));
    let blob_b = store
        .documents_dir()
        .join(meta_b.blob_file_name.as_deref().expect("blob_b"));
    let saved_a = fs::read(&blob_a).expect("read a");
    let saved_b = fs::read(&blob_b).expect("read b");
    fs::write(&blob_a, &saved_b).expect("swap");
    assert!(store.get("doc-a").is_err());
    fs::write(&blob_a, &saved_a).expect("restore");
    assert_eq!(
        store.get("doc-a").expect("ok").expect("doc").bytes,
        b"conteudo-a"
    );

    // Adulteração do sha256 no índice cifrado é detectada na leitura.
    let meta_a = store.get_metadata("doc-a").expect("meta").expect("doc-a");
    let tampered_index = json!({
        "schema": "atrium-documents-index-v1",
        "workspaceId": "ws-int",
        "documents": [{
            "id": meta_a.id,
            "workspaceId": meta_a.workspace_id,
            "processId": meta_a.process_id,
            "title": meta_a.title,
            "mimeType": meta_a.mime_type,
            "sizeBytes": meta_a.size_bytes,
            "sha256": "0".repeat(64),
            "createdAt": meta_a.created_at,
            "visibilityScope": "workspace",
            "ownerUserId": null,
            "blobFileName": meta_a.blob_file_name
        }]
    });
    let saved_idx = fs::read(store.index_file_path()).expect("saved idx");
    let enc_tampered =
        encrypt_bytes(&key1(), &serde_json::to_vec(&tampered_index).expect("json")).expect("enc");
    fs::write(
        store.index_file_path(),
        serde_json::to_vec(&json!({
            "version": 1,
            "schema": "atrium-documents-index-v1",
            "algorithm": "aes-256-gcm",
            "workspaceId": "ws-int",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "encrypted": enc_tampered
        }))
        .expect("json"),
    )
    .expect("write tampered idx");
    assert!(store.get("doc-a").is_err());
    fs::write(store.index_file_path(), &saved_idx).expect("restore idx");
    assert_eq!(
        store.get("doc-a").expect("ok").expect("doc").bytes,
        b"conteudo-a"
    );

    // Se o índice não couber no teto de envelope, nenhum blob órfão é gravado.
    let idx_tiny = DocumentsStore::for_workspace(dir.path(), "ws-idxcap", key1())
        .expect("idxcap")
        .with_limits(DocumentsLimits {
            max_index_envelope_bytes: 128,
            ..DocumentsLimits::default()
        });
    assert_eq!(
        idx_tiny
            .put(
                PutDocumentInput {
                    id: "orphan-check",
                    process_id: None,
                    title: "Sem órfão",
                    mime_type: "text/plain",
                    visibility_scope: VisibilityScope::Workspace,
                    owner_user_id: None,
                    bytes: b"abc",
                },
                T0,
            )
            .expect_err("413 index")
            .status_code(),
        413
    );
    let orphan_entries: Vec<String> = fs::read_dir(idx_tiny.documents_dir())
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        orphan_entries.is_empty(),
        "nenhum blob órfão esperado: {orphan_entries:?}"
    );

    // Teto por documento, teto total por workspace e substituição sem dupla contagem.
    let limited = DocumentsStore::for_workspace(dir.path(), "ws-lim", key1())
        .expect("lim")
        .with_limits(DocumentsLimits {
            max_document_bytes: 10,
            max_document_envelope_bytes: 1_024,
            max_workspace_total_bytes: 15,
            max_documents_count: 2,
            ..DocumentsLimits::default()
        });
    assert_eq!(
        limited
            .put(
                PutDocumentInput {
                    id: "big",
                    process_id: None,
                    title: "Grande",
                    mime_type: "application/octet-stream",
                    visibility_scope: VisibilityScope::Workspace,
                    owner_user_id: None,
                    bytes: &[1u8; 11],
                },
                T0,
            )
            .expect_err("413 doc")
            .status_code(),
        413
    );
    limited
        .put(
            PutDocumentInput {
                id: "one",
                process_id: None,
                title: "Um",
                mime_type: "application/octet-stream",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: &[1u8; 10],
            },
            T0,
        )
        .expect("one");
    // Substituir "one" por 10 bytes não estoura o teto total de 15.
    limited
        .put(
            PutDocumentInput {
                id: "one",
                process_id: None,
                title: "Um v2",
                mime_type: "application/octet-stream",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: &[2u8; 10],
            },
            T0 + 1,
        )
        .expect("replace");
    // Segundo documento de 6 bytes estoura o teto total de 15 (10 + 6 > 15).
    assert_eq!(
        limited
            .put(
                PutDocumentInput {
                    id: "two",
                    process_id: None,
                    title: "Dois",
                    mime_type: "application/octet-stream",
                    visibility_scope: VisibilityScope::Workspace,
                    owner_user_id: None,
                    bytes: &[3u8; 6],
                },
                T0 + 2,
            )
            .expect_err("413 total")
            .status_code(),
        413
    );
    let two_blobs: Vec<String> = fs::read_dir(limited.documents_dir())
        .expect("readdir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("two."))
        .collect();
    assert!(
        two_blobs.is_empty(),
        "nenhum blob de two esperado: {two_blobs:?}"
    );

    // Chave errada falha na leitura.
    let wrong = DocumentsStore::for_workspace(dir.path(), "ws-int", key2()).expect("wrong");
    assert!(matches!(
        wrong.get("doc-a"),
        Err(StorageError::Security(SecurityError::DecryptionFailed))
    ));
}

#[test]
fn documentos_workspace_mismatch_e_symlink() {
    let dir = TempDir::new().expect("tempdir");
    let beta = DocumentsStore::for_workspace(dir.path(), "ws-beta", key1()).expect("beta");
    fs::create_dir_all(beta.documents_dir()).expect("mkdir");

    // Pré-decifragem com header corrompido mas workspaceId divergente.
    let bad_idx = json!({
        "version": 999,
        "workspaceId": "ws-alpha",
        "algorithm": "broken"
    });
    fs::write(
        beta.index_file_path(),
        serde_json::to_vec(&bad_idx).expect("json"),
    )
    .expect("write");
    let err = beta.list(None).expect_err("mismatch");
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.error_code(), Some("WORKSPACE_MISMATCH"));

    // Pós-decifragem: entrada do índice pertence a ws-alpha com schema inválido.
    let inner = json!({
        "schema": "errado",
        "workspaceId": "ws-beta",
        "documents": [{ "workspaceId": "ws-alpha" }]
    });
    let enc = encrypt_bytes(&key1(), &serde_json::to_vec(&inner).expect("inner")).expect("enc");
    let outer = json!({
        "version": 1,
        "schema": "atrium-documents-index-v1",
        "algorithm": "aes-256-gcm",
        "workspaceId": "ws-beta",
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "encrypted": enc
    });
    fs::write(
        beta.index_file_path(),
        serde_json::to_vec(&outer).expect("json"),
    )
    .expect("write");
    assert_eq!(
        beta.list(None).expect_err("post mismatch").error_code(),
        Some("WORKSPACE_MISMATCH")
    );

    // Blob com precedência estrita de WorkspaceMismatch (pré e pós-decifragem).
    let _ = fs::remove_file(beta.index_file_path());
    let mm_meta = beta
        .put(
            PutDocumentInput {
                id: "doc-mm",
                process_id: None,
                title: "Mismatch",
                mime_type: "text/plain",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: b"ok",
            },
            T0,
        )
        .expect("put mm");
    let mm_blob = beta
        .documents_dir()
        .join(mm_meta.blob_file_name.as_deref().expect("mm blob"));
    // Pré-decifragem: header inválido + workspaceId divergente.
    fs::write(
        &mm_blob,
        serde_json::to_vec(&json!({ "version": "bad", "workspaceId": "ws-alpha" })).expect("json"),
    )
    .expect("write");
    assert_eq!(
        beta.get("doc-mm")
            .expect_err("blob pre mismatch")
            .error_code(),
        Some("WORKSPACE_MISMATCH")
    );
    // Pós-decifragem: header externo ws-beta, header interno do blob ws-alpha.
    let inner_hdr = serde_json::to_vec(&json!({
        "workspaceId": "ws-alpha",
        "documentId": "doc-outro",
        "extra": true
    }))
    .expect("hdr");
    let mut framed = Vec::new();
    framed.extend_from_slice(&(inner_hdr.len() as u32).to_be_bytes());
    framed.extend_from_slice(&inner_hdr);
    framed.extend_from_slice(b"ok");
    let enc_blob = encrypt_bytes(&key1(), &framed).expect("enc blob");
    fs::write(
        &mm_blob,
        serde_json::to_vec(&json!({
            "version": 1,
            "schema": "atrium-document-blob-v1",
            "algorithm": "aes-256-gcm",
            "workspaceId": "ws-beta",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "encrypted": enc_blob
        }))
        .expect("json"),
    )
    .expect("write");
    assert_eq!(
        beta.get("doc-mm")
            .expect_err("blob post mismatch")
            .error_code(),
        Some("WORKSPACE_MISMATCH")
    );

    // Symlink em documents/ bloqueado.
    #[cfg(unix)]
    {
        let other = TempDir::new().expect("other");
        let gamma = DocumentsStore::for_workspace(dir.path(), "ws-gamma", key1()).expect("gamma");
        fs::create_dir_all(gamma.documents_dir().parent().expect("ws")).expect("mkdir ws");
        std::os::unix::fs::symlink(other.path(), gamma.documents_dir()).expect("sym");
        assert!(gamma.list(None).is_err());
    }
}

// =========================================================================
// CommunicationsStore
// =========================================================================

fn sample_comm(
    source: CommunicationSource,
    external_id: Option<&str>,
    process_number: Option<&str>,
    published_at: Option<&str>,
    summary: &str,
) -> NewCommunication {
    NewCommunication {
        source,
        external_id: external_id.map(str::to_string),
        process_number: process_number.map(str::to_string),
        organ: Some("1ª Vara Cível Sintética".to_string()),
        published_at: published_at.map(str::to_string),
        summary: summary.to_string(),
        body: Some("Corpo integral confidencial sintético".to_string()),
        deadline_ref: Some(InformationalDeadlineRef {
            notice_date_ref: Some("2026-01-02".to_string()),
            portal_deadline_ref: Some("15 dias úteis (informativo)".to_string()),
            source_note: Some("Referência da publicação, não é prazo fatal.".to_string()),
        }),
    }
}

#[test]
fn comunicacoes_dedup_paginacao_leitura_tratamento_e_sem_fatal_deadline() {
    // Imunidade contra colisão de delimitadores na chave de deduplicação.
    let k1 = compute_communication_dedup_key(
        CommunicationSource::Djen,
        None,
        Some("a;b"),
        Some("2026-01-01"),
        "c",
    );
    let k2 = compute_communication_dedup_key(
        CommunicationSource::Djen,
        None,
        Some("a"),
        Some("2026-01-01"),
        "b;c",
    );
    assert_ne!(k1, k2);

    let dir = TempDir::new().expect("tempdir");
    let store = CommunicationsStore::for_workspace(dir.path(), "ws-comm", key1()).expect("store");

    let batch = vec![
        sample_comm(
            CommunicationSource::Djen,
            Some("EXT-001"),
            Some("0000001-00.2026.8.21.0001"),
            Some("2026-01-03"),
            "Intimação DJEN sintética",
        ),
        // Duplicata no mesmo lote com variação de espaço/caixa no external_id.
        sample_comm(
            CommunicationSource::Djen,
            Some("  ext-001 "),
            Some("00000010020268210001"),
            Some("2026-01-03"),
            "Intimação DJEN sintética",
        ),
        sample_comm(
            CommunicationSource::Domicilio,
            None,
            Some("0000002-00.2026.8.21.0001"),
            Some("2026-01-05"),
            "Citação Domicílio sintética",
        ),
        sample_comm(
            CommunicationSource::Eproc,
            Some("EPROC-9"),
            Some("0000003-00.2026.8.21.0001"),
            Some("2026-01-04"),
            "Despacho eproc sintético",
        ),
    ];

    let out = store.upsert_batch(&batch, T0).expect("upsert");
    assert_eq!(out.inserted, 3);
    assert_eq!(out.deduplicated, 1);
    assert_eq!(out.total, 3);

    let djen_id = out.records[0].id.clone();
    let dom_id = out.records[2].id.clone();

    // Marca leitura sem alterar tratamento nem deadline_ref.
    let read_rec = store
        .mark_read(&djen_id, true, Some("ana"), T0 + 10_000)
        .expect("mark read")
        .expect("exists");
    assert!(read_rec.read);
    assert_eq!(read_rec.treatment_status, TreatmentStatus::Untreated);
    assert_eq!(
        read_rec
            .deadline_ref
            .as_ref()
            .and_then(|d| d.portal_deadline_ref.as_deref()),
        Some("15 dias úteis (informativo)")
    );

    // Marca tratamento sem alterar leitura nem deadline_ref.
    let treated_rec = store
        .mark_treatment(&djen_id, TreatmentStatus::Treated, Some("bia"), T0 + 20_000)
        .expect("mark treatment")
        .expect("exists");
    assert!(treated_rec.read);
    assert_eq!(treated_rec.treatment_status, TreatmentStatus::Treated);
    assert_eq!(treated_rec.treated_by_user_id.as_deref(), Some("bia"));

    // Reingerir duplicata (sem external_id, só pontuação/espaço diferente) preserva estado.
    let reingest = store
        .upsert_batch(
            &[
                sample_comm(
                    CommunicationSource::Djen,
                    Some("EXT-001"),
                    Some("0000001-00.2026.8.21.0001"),
                    Some("2026-01-03"),
                    "Intimação DJEN sintética",
                ),
                sample_comm(
                    CommunicationSource::Domicilio,
                    None,
                    Some("00000020020268210001"),
                    Some("2026-01-05"),
                    "Citação   Domicílio  sintética",
                ),
            ],
            T0 + 30_000,
        )
        .expect("reingest");
    assert_eq!(reingest.inserted, 0);
    assert_eq!(reingest.deduplicated, 2);
    let after = store.get(&djen_id).expect("get").expect("djen");
    assert!(after.read);
    assert_eq!(after.treatment_status, TreatmentStatus::Treated);
    assert_eq!(reingest.records[1].id, dom_id);

    // Serialização JSON do registro nunca emite fatalDeadline.
    let serialized = serde_json::to_string(&after).expect("serialize");
    assert!(!serialized.contains("fatalDeadline"));

    // Paginação ordenada (mais recente primeiro: 01-05, 01-04, 01-03).
    let p1 = store
        .list_page(&CommunicationsQuery {
            offset: 0,
            limit: 2,
            ..CommunicationsQuery::default()
        })
        .expect("p1");
    assert_eq!(p1.total, 3);
    assert_eq!(p1.items.len(), 2);
    assert!(p1.has_more);
    assert_eq!(p1.items[0].published_at.as_deref(), Some("2026-01-05"));
    assert_eq!(p1.items[1].published_at.as_deref(), Some("2026-01-04"));

    let p2 = store
        .list_page(&CommunicationsQuery {
            offset: 2,
            limit: 999, // limitado a MAX_PAGE_LIMIT
            ..CommunicationsQuery::default()
        })
        .expect("p2");
    assert_eq!(p2.limit, MAX_PAGE_LIMIT);
    assert_eq!(p2.items.len(), 1);
    assert!(!p2.has_more);

    // Filtro por processo normalizado.
    let by_proc = store
        .list_page(&CommunicationsQuery {
            process_number: Some("00000010020268210001".to_string()),
            ..CommunicationsQuery::default()
        })
        .expect("by proc");
    assert_eq!(by_proc.total, 1);
    assert_eq!(by_proc.items[0].id, djen_id);

    // Zero vazamento em disco e redação em Debug.
    let raw = fs::read_to_string(store.file_path()).expect("raw");
    for marker in [
        "Intimação DJEN sintética",
        "Corpo integral confidencial sintético",
        "0000001-00.2026.8.21.0001",
        "15 dias úteis (informativo)",
        "fatalDeadline",
    ] {
        assert!(!raw.contains(marker), "vazou no disco: {marker}");
    }
    let dbg = format!("{after:?}");
    assert!(!dbg.contains("Intimação DJEN sintética"));
    assert!(dbg.contains("[REDACTED]"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(store.file_path())
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn comunicacoes_tetos_fatal_deadline_rejeitado_e_workspace_mismatch() {
    let dir = TempDir::new().expect("tempdir");
    let store = CommunicationsStore::for_workspace(dir.path(), "ws-c1", key1())
        .expect("store")
        .with_limits(CommunicationsLimits {
            max_items: 1,
            max_plaintext_bytes: 2048,
            max_envelope_bytes: 4096,
        });

    store
        .upsert_batch(
            &[sample_comm(
                CommunicationSource::Djen,
                Some("ID-1"),
                None,
                Some("2026-01-01"),
                "Primeiro item",
            )],
            T0,
        )
        .expect("ok 1");
    assert!(store
        .upsert_batch(
            &[sample_comm(
                CommunicationSource::Djen,
                Some("ID-2"),
                None,
                Some("2026-01-02"),
                "Segundo item acima do teto",
            )],
            T0 + 1,
        )
        .is_err());

    // Isolamento entre workspaces.
    let other = CommunicationsStore::for_workspace(dir.path(), "ws-c2", key1()).expect("other");
    assert_eq!(other.count().expect("empty"), 0);

    // Pré-decifragem WorkspaceMismatch com cabeçalho corrompido.
    fs::create_dir_all(other.file_path().parent().expect("parent")).expect("mkdir");
    fs::write(
        other.file_path(),
        serde_json::to_vec(&json!({
            "version": 77,
            "workspaceId": "ws-c1"
        }))
        .expect("json"),
    )
    .expect("write");
    assert_eq!(
        other.count().expect_err("mismatch pre").error_code(),
        Some("WORKSPACE_MISMATCH")
    );

    // Pós-decifragem WorkspaceMismatch antes de erro de schema.
    let inner_mismatch = json!({
        "schema": "errado",
        "workspaceId": "ws-c2",
        "items": [{ "workspaceId": "ws-c1" }]
    });
    let enc = encrypt_bytes(
        &key1(),
        &serde_json::to_vec(&inner_mismatch).expect("inner"),
    )
    .expect("enc");
    fs::write(
        other.file_path(),
        serde_json::to_vec(&json!({
            "version": 1,
            "schema": "atrium-communications-v1",
            "algorithm": "aes-256-gcm",
            "workspaceId": "ws-c2",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "encrypted": enc
        }))
        .expect("json"),
    )
    .expect("write");
    assert_eq!(
        other.count().expect_err("mismatch post").error_code(),
        Some("WORKSPACE_MISMATCH")
    );

    // Injeção de fatalDeadline em envelope no disco é recusada fail-closed.
    let inner_fatal = json!({
        "schema": "atrium-communications-v1",
        "workspaceId": "ws-c2",
        "items": [{
            "id": "comm-1",
            "workspaceId": "ws-c2",
            "source": "djen",
            "externalId": null,
            "processNumber": null,
            "organ": null,
            "publishedAt": null,
            "summary": "Teste",
            "body": null,
            "dedupKey": "0".repeat(64),
            "deadlineRef": {
                "noticeDateRef": "2026-01-01",
                "portalDeadlineRef": null,
                "sourceNote": null,
                "fatalDeadline": "2026-01-20"
            },
            "read": false,
            "readAt": null,
            "readByUserId": null,
            "treatmentStatus": "untreated",
            "treatedAt": null,
            "treatedByUserId": null,
            "ingestedAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-01-01T00:00:00.000Z"
        }]
    });
    let enc_fatal =
        encrypt_bytes(&key1(), &serde_json::to_vec(&inner_fatal).expect("fatal")).expect("enc");
    fs::write(
        other.file_path(),
        serde_json::to_vec(&json!({
            "version": 1,
            "schema": "atrium-communications-v1",
            "algorithm": "aes-256-gcm",
            "workspaceId": "ws-c2",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "encrypted": enc_fatal
        }))
        .expect("json"),
    )
    .expect("write");
    assert!(other.count().is_err());

    // Arquivo acima do teto de leitura -> 413 antes de parsear/decifrar.
    let tiny = CommunicationsStore::for_workspace(dir.path(), "ws-c2", key1())
        .expect("tiny")
        .with_limits(CommunicationsLimits {
            max_items: 10,
            max_plaintext_bytes: 512,
            max_envelope_bytes: 256,
        });
    fs::write(tiny.file_path(), vec![b'{'; 257]).expect("big");
    assert_eq!(tiny.count().expect_err("413").status_code(), 413);

    // Symlink em communications.enc.json recusado.
    #[cfg(unix)]
    {
        let ext = TempDir::new().expect("ext");
        let fake = ext.path().join("fake.json");
        fs::write(&fake, b"{}").expect("fake");
        let _ = fs::remove_file(other.file_path());
        std::os::unix::fs::symlink(&fake, other.file_path()).expect("sym");
        assert!(other.count().is_err());
    }
}

#[test]
fn regressao_b2_b3_b4_s5_documentos_e_comunicacoes() {
    // S-5: Debug de CommunicationsQuery redige process_number.
    let q_dbg = format!(
        "{:?}",
        CommunicationsQuery {
            process_number: Some("0000123-45.2026.8.21.0001".to_string()),
            ..CommunicationsQuery::default()
        }
    );
    assert!(!q_dbg.contains("0000123-45.2026.8.21.0001"));
    assert!(q_dbg.contains("[REDACTED]"));

    // B-2: symlinks em workspaces/ e workspaces/<id>/ recusados nas leituras após construção.
    #[cfg(unix)]
    {
        let dir = TempDir::new().expect("tempdir");
        let outside = TempDir::new().expect("outside");
        let docs_before =
            DocumentsStore::for_workspace(dir.path(), "ws-docs-anc", key1()).expect("docs");
        let comms_before =
            CommunicationsStore::for_workspace(dir.path(), "ws-comm-anc", key1()).expect("comms");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("workspaces")).expect("sym ws");
        assert!(matches!(
            docs_before.list(None),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            docs_before.get("doc-1"),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            docs_before.total_bytes(),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            comms_before.count(),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            comms_before.list_page(&CommunicationsQuery::default()),
            Err(StorageError::InvalidWorkspacePath(_))
        ));

        // Filho workspaces/<id> virando symlink após WorkspacePaths::resolve + ::new.
        let dir2 = TempDir::new().expect("tempdir2");
        fs::create_dir_all(dir2.path().join("workspaces")).expect("mkdir");
        let uuid_ws = "ws-abcdef12-1234-1234-1234-123456789012";
        let resolved =
            atrium_storage::WorkspacePaths::resolve(dir2.path(), uuid_ws).expect("resolve");
        let docs_res = DocumentsStore::new(resolved.clone(), key1());
        let comms_res = CommunicationsStore::new(resolved, key1());
        std::os::unix::fs::symlink(outside.path(), dir2.path().join("workspaces").join(uuid_ws))
            .expect("sym child");
        assert!(matches!(
            docs_res.list(None),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(matches!(
            comms_res.count(),
            Err(StorageError::InvalidWorkspacePath(_))
        ));

        // B-4: delete com symlink no blob falha com InvalidWorkspacePath sem mutar o índice.
        let dir3 = TempDir::new().expect("tempdir3");
        let ds = DocumentsStore::for_workspace(dir3.path(), "ws-del-sym", key1()).expect("ds");
        let meta = ds
            .put(
                PutDocumentInput {
                    id: "doc-sym",
                    process_id: None,
                    title: "Alvo",
                    mime_type: "text/plain",
                    visibility_scope: VisibilityScope::Workspace,
                    owner_user_id: None,
                    bytes: b"seguro",
                },
                T0,
            )
            .expect("put");
        let blob_path = ds
            .documents_dir()
            .join(meta.blob_file_name.as_deref().expect("blob_file_name"));
        let external = outside.path().join("externo.bin");
        fs::write(&external, b"nao-apagar").expect("ext");
        fs::remove_file(&blob_path).expect("rm real");
        std::os::unix::fs::symlink(&external, &blob_path).expect("sym blob");
        assert!(matches!(
            ds.delete("doc-sym", T0 + 1),
            Err(StorageError::InvalidWorkspacePath(_))
        ));
        assert!(ds.get_metadata("doc-sym").expect("meta").is_some());
        assert_eq!(fs::read(&external).expect("ext intact"), b"nao-apagar");
    }

    // B-3: múltiplos handles independentes de DocumentsStore e CommunicationsStore sem lost updates.
    let dir = TempDir::new().expect("tempdir");
    let mut doc_threads = Vec::new();
    for idx in 0..6 {
        let p = dir.path().to_path_buf();
        doc_threads.push(std::thread::spawn(move || {
            let ds = DocumentsStore::for_workspace(&p, "ws-conc", key1()).expect("ds");
            ds.put(
                PutDocumentInput {
                    id: &format!("doc-{idx}"),
                    process_id: None,
                    title: "Concorrente",
                    mime_type: "text/plain",
                    visibility_scope: VisibilityScope::Workspace,
                    owner_user_id: None,
                    bytes: b"abcd",
                },
                T0 + idx,
            )
            .expect("put conc");
        }));
    }
    for t in doc_threads {
        t.join().expect("join doc");
    }
    let check_ds = DocumentsStore::for_workspace(dir.path(), "ws-conc", key1()).expect("check ds");
    assert_eq!(check_ds.list(None).expect("list").len(), 6);
    assert_eq!(check_ds.total_bytes().expect("bytes"), 24);

    let mut comm_threads = Vec::new();
    for idx in 0..6 {
        let p = dir.path().to_path_buf();
        comm_threads.push(std::thread::spawn(move || {
            let cs = CommunicationsStore::for_workspace(&p, "ws-conc", key1()).expect("cs");
            cs.upsert_batch(
                &[sample_comm(
                    CommunicationSource::Djen,
                    Some(&format!("EXT-CONC-{idx}")),
                    None,
                    Some("2026-01-01"),
                    "Item concorrente",
                )],
                T0 + idx,
            )
            .expect("upsert conc");
        }));
    }
    for t in comm_threads {
        t.join().expect("join comm");
    }
    let check_cs =
        CommunicationsStore::for_workspace(dir.path(), "ws-conc", key1()).expect("check cs");
    assert_eq!(check_cs.count().expect("count"), 6);
}
