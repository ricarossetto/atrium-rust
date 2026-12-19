//! Testes de propriedades e contratos Wave 3 para `atrium-judicial`:
//! - Decodificador BER PKCS#12 (`a1.rs`): fuzz/proptest estruturado de
//!   envelopes BER aleatórios/mutados (indefinite-length `0x80`, constructed
//!   `0x24`/`0xa0`, EOC faltando/extra, profundidade excessiva) garantindo zero
//!   pânico, zero OOM e zero vazamento de senha/bytes; além de round-trip de
//!   PFX sintético BER válido (`0x24` com MAC e `0x24`+`0xa0` chunked `-nomac`).
//! - `sidecar.rs` e `collector_runner.rs`: normalização adversarial de URL/path
//!   (`%25`, NFD, camelCase, snake_case, `%00`, traversal, verbos mutantes),
//!   rejeição de hosts não-loopback, redação recursiva de `DomicilioIntimation`
//!   e `collection.items`, e preservação de `next_djen_marker` sob truncamento.
//!
//! Todos os dados são 100% sintéticos e apenas loopback local é usado.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use atrium_judicial::a1::{inspect_a1_pfx, load_a1_identity, A1ErrorKind, A1ValidityStatus};
use atrium_judicial::collector_runner::{
    run_read_only_collection_round, CollectionRoundClients, CollectionRoundPlan,
    CollectorSourceConfig, CollectorSourceStatus, DjenRoundSource, DomicilioSidecarRoundSource,
};
use atrium_judicial::dates::DateOnly;
use atrium_judicial::djen::{DjenMarker, DjenWorkspaceCollectionOptions, DjenWorkspaceTerm};
use atrium_judicial::http::{HttpClient, HttpRequest, HttpResponse, TransportError};
use atrium_judicial::sidecar::{
    collect_domicilio_via_sidecar_read_only, fetch_pje_via_sidecar_read_only, is_loopback_host,
    validate_loopback_sidecar_url, validate_pje_sidecar_read_only_request,
    DomicilioSidecarCollectOptions, LoopbackSidecarClient, PjeSidecarFetchRequest, SidecarConfig,
    SidecarErrorCode,
};
use atrium_qa::wave2_fixtures::synthetic_cnj;
use atrium_qa::wave3_fixtures::{
    adversarial_ber_pfx, ber_octet_24_indef, generate_synthetic_der_pfx, reencode_pfx_der_to_ber,
    synthetic_domicilio_items_with_secrets, tlv_indef, SYNTHETIC_PFX_PASSWORD, WAVE3_NOW_SECS,
};
use atrium_qa::DeterministicRng;
use proptest::prelude::*;
use serde_json::{json, Value};

struct LocalMockSidecar {
    origin: String,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalMockSidecar {
    fn start(session_body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local_addr");
        let origin = format!("http://{addr}");
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_bg = Arc::clone(&hits);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{session_body}",
                            session_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            origin,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for LocalMockSidecar {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct MockHttpClient {
    body: String,
    status: u16,
}

impl HttpClient for MockHttpClient {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        Ok(HttpResponse {
            status: self.status,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: self.body.clone(),
            final_url: Some(request.url.clone()),
            hops: 0,
        })
    }

    fn execute_no_redirect(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.execute(request)
    }

    fn transport_id(&self) -> &str {
        "qa-wave3-mock"
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn a1_ber_envelopes_adversariais_nunca_panicam_nem_vazam_senha(
        seed in any::<u64>(),
        password in "SENHA-BER-[A-Za-z0-9]{10,20}",
        raw in proptest::collection::vec(any::<u8>(), 0..=256),
        depth in 16usize..=160,
        chunk_size in 1usize..=16,
        drop_eoc in any::<bool>(),
    ) {
        let mut rng = DeterministicRng::new(seed);
        let generated = adversarial_ber_pfx(&mut rng);

        // Bomba explícita combinando 0x30 0x80, 0x24 0x80 e 0xa0 0x80 com crescimento linear.
        let mut nested = ber_octet_24_indef(&raw, chunk_size);
        for step in 0..depth {
            nested = match step % 3 {
                0 => tlv_indef(0x30, &nested),
                1 => tlv_indef(0xa0, &nested),
                _ => tlv_indef(0x24, &nested),
            };
        }
        if drop_eoc && nested.len() >= 2 {
            nested.truncate(nested.len() - 2);
        }

        for candidate in [&generated, &raw, &nested] {
            let err = inspect_a1_pfx(candidate, &password, WAVE3_NOW_SECS)
                .expect_err("envelope BER adversarial não deve abrir");
            let rendered = format!("{err} | {err:?}");
            prop_assert!(!rendered.contains(&password));
            if raw.len() >= 16 {
                let raw_hex: String = raw.iter().take(16).map(|b| format!("{b:02x}")).collect();
                prop_assert!(!rendered.contains(&raw_hex));
            }
        }
    }

    #[test]
    fn sidecar_bloqueia_hosts_nao_loopback_e_normalizacao_mutante(
        host in prop_oneof![
            Just("localhost".to_string()),
            Just("0.0.0.0".to_string()),
            Just("[::]".to_string()),
            Just("127.0.0.2".to_string()),
            Just("10.0.0.1".to_string()),
            Just("192.168.1.1".to_string()),
            Just("169.254.169.254".to_string()),
            Just("127.0.0.1.evil.test".to_string()),
            Just("[::ffff:127.0.0.1]".to_string()),
            "[a-z]{3,10}\\.example\\.test",
        ],
        scheme in prop_oneof![Just("http"), Just("https"), Just("ws"), Just("file"), Just("gopher")],
        mutating_query in prop_oneof![
            Just("acao=dar_ciencia"),
            Just("acao=darCiencia"),
            Just("acao=registrar%20ci%65%CC%82ncia"),
            Just("acao=registrar%2520ci%2565%25CC%2582ncia"),
            Just("op=signDoc"),
            Just("op=sign_doc"),
            Just("op=assinarDocumento"),
            Just("op=protocolar_peticao"),
            Just("op=juntarDocumento"),
            Just("op=renunciar"),
            Just("op=excluir"),
            Just("op=transmitir"),
            Just("x=ok%00&y=1"),
            Just("x=1\0y=2"),
            Just("next=https://evil.test/"),
            Just("a=1#frag"),
            Just("a=1\\b=2"),
        ],
        method in prop_oneof![Just("POST"), Just("PUT"), Just("PATCH"), Just("DELETE")],
    ) {
        let cfg_url = format!("{scheme}://{host}:8800");
        prop_assert!(!is_loopback_host(&host));
        let url = format!("{scheme}://{host}:8800/pjeoffice/status");
        prop_assert!(validate_loopback_sidecar_url(&url).is_err());
        prop_assert!(SidecarConfig::new(cfg_url, "tok-qa-sintetico").is_err());

        // Verbo mutante sempre bloqueado antes de qualquer rede.
        let method_err = validate_pje_sidecar_read_only_request(
            "pje-trt4-1g",
            "expedientes",
            method,
            None,
            "",
        )
        .expect_err("verbo mutante deve falhar");
        prop_assert_eq!(method_err.code, SidecarErrorCode::ReadOnlyViolation);

        // Query mutante/ofuscada (%25, NFD, camelCase, snake_case, %00) bloqueada.
        let query_err = validate_pje_sidecar_read_only_request(
            "pje-trt4-1g",
            "expedientes",
            "GET",
            Some(mutating_query),
            "",
        )
        .expect_err("query adversarial deve falhar");
        prop_assert_eq!(query_err.code, SidecarErrorCode::ReadOnlyViolation);
    }

    #[test]
    fn collector_runner_preserva_next_djen_marker_sob_truncamento(
        total_items in 3usize..=12,
        max_items in 1usize..=2,
        marker_date_day in 1u8..=20,
        last_id in 100u64..=999,
    ) {
        let initial_marker = DjenMarker {
            initial_capture_completed_at: Some(format!("2026-01-{marker_date_day:02}")),
            last_successful_sync_at: Some(format!("2026-01-{marker_date_day:02}T10:00:00.000Z")),
            term_cursor: Some((last_id % 5) as usize),
        };
        let items: Vec<Value> = (0..total_items)
            .map(|idx| {
                json!({
                    "id": format!("djen-new-{idx}"),
                    "numeroProcesso": synthetic_cnj(500 + idx as u32),
                    "texto": format!("Publicação sintética {idx}"),
                    "dataDisponibilizacao": "2026-01-25",
                    "tipoComunicacao": "Intimação"
                })
            })
            .collect();
        let client = MockHttpClient {
            body: json!({ "status": "success", "count": total_items, "items": items }).to_string(),
            status: 200,
        };
        let end_date = DateOnly::parse_iso("2026-01-31").expect("end_date");
        let mut plan = CollectionRoundPlan::new(
            "ws-trunc-qa",
            "round-trunc-1",
            "2026-01-31T12:00:00.000Z",
            end_date,
            WAVE3_NOW_SECS as u64,
        );
        plan.max_total_items = max_items;
        let mut opts = DjenWorkspaceCollectionOptions::new(end_date, "2026-01-31T12:00:00.000Z");
        opts.term_budget = Some(5);
        opts.page_size = 20;
        opts.max_pages = 1;
        opts.max_items_per_term = 50;
        opts.inter_page_delay = Duration::ZERO;
        opts.inter_term_delay = Duration::ZERO;
        plan.sources.push(CollectorSourceConfig::Djen(DjenRoundSource {
            endpoint: Some("https://comunicaapi.pje.jus.br/api/v1/comunicacao".to_string()),
            terms: vec![DjenWorkspaceTerm::oab("term-1", "000001", "RS")],
            marker: Some(initial_marker.clone()),
            options: opts,
        }));

        let mut clients = CollectionRoundClients {
            djen: Some(&client),
            ..CollectionRoundClients::default()
        };
        let report = run_read_only_collection_round(&plan, &mut clients);
        prop_assert!(report.read_only);
        prop_assert!(report.partial);
        prop_assert!(report.truncated_by_item_limit);
        prop_assert_eq!(report.total_items_collected, max_items);
        let djen_summary = &report.source_results[0];
        prop_assert_eq!(djen_summary.status, CollectorSourceStatus::Partial);
        prop_assert_eq!(
            djen_summary.next_djen_marker.as_ref(),
            Some(&initial_marker),
            "truncamento nunca pode avançar o marcador DJEN"
        );
    }
}

#[test]
fn a1_roundtrip_ber_valido_com_mac_e_chunked_24_a0() {
    let der_mac = generate_synthetic_der_pfx(SYNTHETIC_PFX_PASSWORD, false).expect("der mac");
    let der_meta =
        inspect_a1_pfx(&der_mac, SYNTHETIC_PFX_PASSWORD, WAVE3_NOW_SECS).expect("inspect der mac");
    assert_eq!(der_meta.validity_status, A1ValidityStatus::Valid);

    // BER indefinido com 0x24 chunked preservando macData válido.
    let ber_mac = reencode_pfx_der_to_ber(&der_mac, 64, false).expect("ber mac");
    let ber_mac_meta =
        inspect_a1_pfx(&ber_mac, SYNTHETIC_PFX_PASSWORD, WAVE3_NOW_SECS).expect("inspect ber mac");
    assert_eq!(
        ber_mac_meta.sha256_fingerprint_masked,
        der_meta.sha256_fingerprint_masked
    );
    assert_eq!(ber_mac_meta.serial_masked, der_meta.serial_masked);
    assert_eq!(ber_mac_meta.key_algorithm, der_meta.key_algorithm);
    assert_eq!(ber_mac_meta.chain_len, der_meta.chain_len);
    assert!(load_a1_identity(&ber_mac, SYNTHETIC_PFX_PASSWORD, WAVE3_NOW_SECS).is_ok());

    // Senha errada falha como WrongPassword sem vazar a senha errada.
    let wrong_pw = "Senha-Errada-BER-ZZZ-8877!";
    let err = inspect_a1_pfx(&ber_mac, wrong_pw, WAVE3_NOW_SECS).expect_err("senha errada");
    assert_eq!(err.kind, A1ErrorKind::WrongPassword);
    assert!(!format!("{err} | {err:?}").contains(wrong_pw));

    // BER indefinido com 0x24 E [0] implícito construído 0xa0 chunked (via -nomac -certpbe AES-256-CBC).
    let der_nomac = generate_synthetic_der_pfx(SYNTHETIC_PFX_PASSWORD, true).expect("der nomac");
    let ber_24_a0 = reencode_pfx_der_to_ber(&der_nomac, 32, true).expect("ber 0x24+0xa0");
    assert!(
        ber_24_a0.windows(3).any(|w| w == [0x24, 0x80, 0x04]),
        "ber_24_a0 precisa conter OCTET STRING construído chunked (0x24 0x80 0x04)"
    );
    assert!(
        ber_24_a0.windows(3).any(|w| w == [0xa0, 0x80, 0x04]),
        "ber_24_a0 precisa conter [0] implícito construído chunked (0xa0 0x80 0x04)"
    );
    let ber_24_a0_meta = inspect_a1_pfx(&ber_24_a0, SYNTHETIC_PFX_PASSWORD, WAVE3_NOW_SECS)
        .expect("inspect ber 0x24+0xa0");
    assert_eq!(ber_24_a0_meta.validity_status, A1ValidityStatus::Valid);
    assert_eq!(ber_24_a0_meta.key_algorithm, der_meta.key_algorithm);
    assert_eq!(ber_24_a0_meta.chain_len, der_meta.chain_len);

    // Truncar o EOC final do BER válido deve falhar fechado sem pânico.
    let truncated = &ber_mac[..ber_mac.len() - 2];
    assert!(inspect_a1_pfx(truncated, SYNTHETIC_PFX_PASSWORD, WAVE3_NOW_SECS).is_err());
}

#[test]
fn sidecar_redacao_recursiva_domicilio_items_e_zero_hit_em_bloqueio() {
    let sidecar_token = "tok-sidecar-segredo-wave3-AA11";
    let bearer_token = "bearer-domicilio-segredo-BB22";
    let tenant_id = "tenant-domicilio-segredo-CC33";

    let session_json = json!({
        "accessToken": bearer_token,
        "tenantId": tenant_id,
        "expiresIn": 900
    })
    .to_string();
    let mock_sidecar = LocalMockSidecar::start(session_json);
    let sidecar_client = LoopbackSidecarClient::new(
        SidecarConfig::new(&mock_sidecar.origin, sidecar_token).expect("cfg"),
    )
    .expect("sidecar client");

    // 1a. Bloqueio de traversal em sidecar_path (com query limpa) -> 0 hits HTTP.
    let blocked_path = fetch_pje_via_sidecar_read_only(
        &sidecar_client,
        &PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "expedientes".to_string(),
            query_suffix: Some("pagina=1".to_string()),
            sidecar_path: Some("/pjeoffice/read-only/../admin".to_string()),
        },
    )
    .expect_err("traversal em sidecar_path deve bloquear");
    assert_eq!(blocked_path.code, SidecarErrorCode::ReadOnlyViolation);
    assert_eq!(mock_sidecar.hits(), 0, "bloqueio de path exige 0 hits");

    // 1b. Bloqueio de query_suffix mutante/%25 (com sidecar_path padrão) -> 0 hits HTTP.
    let blocked_query = fetch_pje_via_sidecar_read_only(
        &sidecar_client,
        &PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "expedientes".to_string(),
            query_suffix: Some("acao=dar%255Fciencia".to_string()),
            sidecar_path: None,
        },
    )
    .expect_err("query mutante/%25 deve bloquear");
    assert_eq!(blocked_query.code, SidecarErrorCode::ReadOnlyViolation);
    assert_eq!(mock_sidecar.hits(), 0, "bloqueio de query exige 0 hits");

    // 2. Redação recursiva em DomicilioIntimation e collection.items (incluindo chaves).
    let api_body =
        synthetic_domicilio_items_with_secrets(&[sidecar_token, bearer_token, tenant_id])
            .to_string();
    let api_client = MockHttpClient {
        body: api_body,
        status: 200,
    };
    let allowed = vec!["http://127.0.0.1:9999".to_string()];
    let collection = collect_domicilio_via_sidecar_read_only(
        &sidecar_client,
        &api_client,
        &DomicilioSidecarCollectOptions {
            session_path: None,
            api_base_url: "http://127.0.0.1:9999/api/v1/comunicacao",
            allowed_origins: &allowed,
            allow_loopback_http_for_tests: true,
            uf_oab: "RS",
            numero_oab: "000001",
            data_inicio: "2026-01-25",
            data_fim: "2026-01-31",
            max_pages: 1,
            collected_at: "2026-01-31T12:00:00.000Z",
            now_unix: WAVE3_NOW_SECS as u64,
            max_session_ttl_secs: Some(900),
        },
    )
    .expect("domicilio collect");

    assert!(
        !collection.items.is_empty(),
        "fixture de Domicílio precisa retornar ao menos 1 item para validar redação"
    );
    assert!(
        !collection.normalized.intimations.is_empty(),
        "fixture de Domicílio precisa normalizar ao menos 1 intimação"
    );
    let serialized_col = serde_json::to_string(&collection).expect("ser collection");
    for secret in [sidecar_token, bearer_token, tenant_id] {
        assert!(
            !serialized_col.contains(secret),
            "segredo vazou em DomicilioCentralCollection: {secret}"
        );
    }

    // 3. Redação também no relatório unificado do collector_runner.
    let end_date = DateOnly::parse_iso("2026-01-31").expect("end_date");
    let mut plan = CollectionRoundPlan::new(
        "ws-dom-round",
        "round-dom-1",
        "2026-01-31T12:00:00.000Z",
        end_date,
        WAVE3_NOW_SECS as u64,
    );
    plan.sources.push(CollectorSourceConfig::DomicilioSidecar(
        DomicilioSidecarRoundSource {
            session_path: None,
            api_base_url: "http://127.0.0.1:9999/api/v1/comunicacao".to_string(),
            allowed_origins: allowed,
            allow_loopback_http_for_tests: true,
            uf_oab: "RS".to_string(),
            numero_oab: "000001".to_string(),
            data_inicio: "2026-01-25".to_string(),
            data_fim: "2026-01-31".to_string(),
            max_pages: 1,
            max_session_ttl_secs: Some(900),
        },
    ));
    let mut clients = CollectionRoundClients {
        domicilio_sidecar: Some((&sidecar_client, &api_client)),
        ..CollectionRoundClients::default()
    };
    let round_report = run_read_only_collection_round(&plan, &mut clients);
    assert!(round_report.read_only);
    assert_eq!(
        round_report.source_results[0].status,
        CollectorSourceStatus::Ok,
        "rodada Domicílio sidecar precisa concluir com Ok para validar redação"
    );
    assert!(
        round_report.total_items_collected >= 1,
        "rodada Domicílio sidecar precisa coletar ao menos 1 item"
    );
    let serialized_round = serde_json::to_string(&round_report).expect("ser round");
    for secret in [sidecar_token, bearer_token, tenant_id] {
        assert!(
            !serialized_round.contains(secret),
            "segredo vazou em CollectionRoundReport: {secret}"
        );
    }
}
