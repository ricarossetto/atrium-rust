use atrium_installer::{is_forbidden_ip, validate_release_url};
use std::net::IpAddr;

#[test]
fn ssrf_bloqueia_matriz_completa_ipv4_e_ipv6_e_permite_ips_publicos() {
    let forbidden = [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "::127.0.0.1",
        "::10.0.0.1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:0:127.0.0.1",
        "::ffff:0:10.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::1",
        "100::1",
        "2001::1",
        "2001:db8::1",
        "2002:7f00:0001::",
        "fc00::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
    ];
    for raw in forbidden {
        let ip: IpAddr = raw.parse().expect("ip válido");
        assert!(is_forbidden_ip(ip), "IP {raw} deveria ser bloqueado");
    }

    for raw in ["1.1.1.1", "8.8.8.8", "2606:4700::1", "2001:4860:4860::8888"] {
        let ip: IpAddr = raw.parse().expect("ip público válido");
        assert!(!is_forbidden_ip(ip), "IP público {raw} deveria ser aceito");
    }
}

#[test]
fn validate_release_url_bloqueia_ips_privados_e_hosts_locais_em_producao() {
    let blocked_urls = [
        "https://127.0.0.1/feed.json",
        "https://10.0.0.1/feed.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/feed.json",
        "https://[::1]/feed.json",
        "https://[::127.0.0.1]/feed.json",
        "https://[::ffff:127.0.0.1]/feed.json",
        "https://[::ffff:0:127.0.0.1]/feed.json",
        "https://[64:ff9b::127.0.0.1]/feed.json",
        "https://[2002:7f00:0001::]/feed.json",
        "https://[fc00::1]/feed.json",
        "https://[fe80::1]/feed.json",
        "https://localhost/feed.json",
        "https://api.localhost/feed.json",
        "https://printer.local/feed.json",
    ];
    for url in blocked_urls {
        assert!(
            validate_release_url(url, false).is_err(),
            "URL {url} deveria ser bloqueada em produção"
        );
    }

    assert!(validate_release_url("https://github.com/org/repo/releases/latest", false).is_ok());
    assert!(validate_release_url("https://1.1.1.1/feed.json", false).is_ok());
    assert!(validate_release_url("https://[2606:4700::1]/feed.json", false).is_ok());
    assert!(validate_release_url("http://127.0.0.1:8080/feed.json", true).is_ok());
    assert!(validate_release_url("http://[::1]:8080/feed.json", true).is_ok());
    assert!(
        validate_release_url("http://localhost:8080/feed.json", true).is_err(),
        "loopback só vale para literal 127.0.0.1/::1, nunca hostname"
    );
    assert!(
        validate_release_url("https://localhost/feed.json", true).is_err(),
        "localhost em HTTPS também não é loopback literal"
    );
}

fn spawn_single_response_server_on(
    bind_addr: &str,
    status_line: &'static str,
    extra_headers: String,
    body: Vec<u8>,
) -> u16 {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind(bind_addr).expect("bind servidor sintético");
    let port = listener.local_addr().expect("local_addr").port();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf);
            let header = format!(
                "HTTP/1.1 {status_line}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });
    port
}

fn spawn_single_response_server(
    status_line: &'static str,
    extra_headers: String,
    body: Vec<u8>,
) -> u16 {
    spawn_single_response_server_on("127.0.0.1:0", status_line, extra_headers, body)
}

fn build_signed_test_feed(artifact_url: String) -> (Vec<u8>, atrium_installer::TrustedPublicKey) {
    use atrium_installer::{
        generate_release_keypair, sign_manifest, ArtifactEntry, ReleaseManifest, TargetPlatform,
        TrustedPublicKey, MANIFEST_SCHEMA_VERSION,
    };
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use std::collections::BTreeMap;

    let kp = generate_release_keypair().expect("gera keypair");
    let pkcs8 = BASE64_STANDARD
        .decode(&kp.private_pkcs8_base64)
        .expect("decodifica pkcs8");
    let platform = TargetPlatform::current().expect("plataforma atual");
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        platform.id().to_string(),
        ArtifactEntry {
            url: artifact_url,
            sha256: "a".repeat(64),
            size_bytes: 128,
            binary_rel_path: "bin/atrium".to_string(),
            ui_dir_rel_path: "ui-dist".to_string(),
        },
    );
    let manifest = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        channel: "stable".to_string(),
        version: "9.9.9".to_string(),
        published_at: "2026-04-01T12:00:00Z".to_string(),
        release_notes: "Teste redirect".to_string(),
        min_updater_version: None,
        artifacts,
        desktop_windows_x64: None,
    };
    let signed = sign_manifest(&manifest, &pkcs8, &kp.key_id).expect("assina manifesto");
    let body = serde_json::to_vec(&signed).expect("serializa envelope assinado");
    let trusted = TrustedPublicKey {
        key_id: kp.key_id,
        public_key_base64: kp.public_key_base64,
    };
    (body, trusted)
}

#[test]
fn redirect_cross_host_e_bloqueado_fail_closed_com_allowlist_vazia() {
    use atrium_installer::{download_artifact_bytes, InstallerError};

    for target_location in [
        "https://evil.example.com/bundle.zip".to_string(),
        "https://outro.example.com/bundle.zip".to_string(),
    ] {
        let port = spawn_single_response_server(
            "302 Found",
            format!("Location: {target_location}\r\n"),
            Vec::new(),
        );
        let initial_url = format!("http://127.0.0.1:{port}/bundle.zip");
        let err = download_artifact_bytes(&initial_url, 16, true).expect_err(
            "redirect cross-host deve ser bloqueado quando allowed_release_hosts está vazio",
        );
        match err {
            InstallerError::Network { reason, .. } => {
                assert!(
                    reason.contains("allowlist"),
                    "esperado bloqueio por allowlist para '{target_location}', obtido: {reason}"
                );
            }
            other => panic!("esperado InstallerError::Network, obtido {other:?}"),
        }
    }
}

#[test]
fn redirect_com_allowlist_explicita_permite_host_autorizado_e_bloqueia_nao_autorizado() {
    use atrium_installer::{
        check_for_update, InstallerError, TargetPlatform, UpdateCheckResult, UpdaterConfig,
    };
    use std::path::PathBuf;

    let (feed_body, trusted) = build_signed_test_feed("http://127.0.0.1:9/bundle.zip".to_string());

    // 1. Redirect 127.0.0.1 -> [::1] permitido quando ambos estão na allowlist explícita.
    let target_port = spawn_single_response_server_on(
        "[::1]:0",
        "200 OK",
        "Content-Type: application/json\r\n".to_string(),
        feed_body,
    );
    let redirect_port = spawn_single_response_server(
        "302 Found",
        format!("Location: http://[::1]:{target_port}/feed.json\r\n"),
        Vec::new(),
    );

    let cfg_allowed = UpdaterConfig {
        install_dir: PathBuf::from("/tmp/atrium-test-unused"),
        feed_url: format!("http://127.0.0.1:{redirect_port}/feed.json"),
        channel: "stable".to_string(),
        trusted_public_keys: vec![trusted.clone()],
        auto_update_enabled: false,
        check_interval_minutes: 60,
        allow_insecure_loopback_for_tests: true,
        updater_version: None,
        allowed_release_hosts: vec!["127.0.0.1".to_string(), "::1".to_string()],
    };
    let platform = TargetPlatform::current().expect("plataforma atual");
    let res = check_for_update("1.0.0", platform, &cfg_allowed)
        .expect("redirect autorizado na allowlist explícita deve funcionar");
    assert!(matches!(res, UpdateCheckResult::UpdateAvailable { .. }));

    // 2. Redirect 127.0.0.1 -> [::1] bloqueado quando apenas 127.0.0.1 está na allowlist explícita.
    let blocked_redirect_port = spawn_single_response_server(
        "302 Found",
        format!("Location: http://[::1]:{target_port}/feed.json\r\n"),
        Vec::new(),
    );
    let cfg_blocked = UpdaterConfig {
        feed_url: format!("http://127.0.0.1:{blocked_redirect_port}/feed.json"),
        allowed_release_hosts: vec!["127.0.0.1".to_string()],
        ..cfg_allowed
    };
    let err = check_for_update("1.0.0", platform, &cfg_blocked)
        .expect_err("redirect para host fora da allowlist explícita deve ser bloqueado");
    match err {
        InstallerError::Network { reason, .. } => {
            assert!(
                reason.contains("allowlist"),
                "esperado bloqueio por allowlist explícita, obtido: {reason}"
            );
        }
        other => panic!("esperado InstallerError::Network, obtido {other:?}"),
    }
}
