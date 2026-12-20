//! Testes de integração e segurança ponta a ponta do crate `atrium-installer`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use atrium_installer::{
    apply_update, check_for_update, default_binary_health_probe, extract_bundle_with_limits,
    extract_verified_bundle, generate_release_keypair, install, load_install_state,
    pack_release_bundle_with_version, render_os_integration, rollback_to_previous, sha256_hex,
    sign_manifest, uninstall, verify_signed_manifest, verify_signed_manifest_with_options,
    ArtifactEntry, InstallConfig, InstallSource, InstallerError, IntegrationSpec, PlatformPaths,
    ReleaseManifest, TargetPlatform, TrustedPublicKey, UpdateCheckResult, UpdaterConfig,
    VerifyOptions, MANIFEST_SCHEMA_VERSION,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use tempfile::TempDir;
use zip::write::FileOptions;
use zip::{CompressionMethod, ZipWriter};

fn sample_ui_dist(root: &Path) -> PathBuf {
    let ui = root.join("ui-dist-src");
    fs::create_dir_all(ui.join("assets")).unwrap();
    fs::write(
        ui.join("index.html"),
        "<!doctype html><html><body>ATRIUM</body></html>",
    )
    .unwrap();
    fs::write(ui.join("assets").join("app.js"), "console.log('atrium');").unwrap();
    ui
}

fn real_compiled_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_atrium-installer"))
}

fn isolated_paths(root: &Path, platform: TargetPlatform) -> PlatformPaths {
    platform.default_paths_from_home(&root.join("home"), Some(&root.join("local")))
}

fn sample_manifest(
    version: &str,
    url: &str,
    sha256: &str,
    size_bytes: u64,
    platform: TargetPlatform,
) -> ReleaseManifest {
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        platform.id().to_string(),
        ArtifactEntry {
            url: url.to_string(),
            sha256: sha256.to_string(),
            size_bytes,
            binary_rel_path: platform.default_binary_rel_path(),
            ui_dir_rel_path: "ui-dist".to_string(),
        },
    );
    ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        channel: "stable".to_string(),
        version: version.to_string(),
        published_at: "2026-12-20T20:00:00Z".to_string(),
        release_notes: format!("Release {version}"),
        min_updater_version: Some("0.1.0".to_string()),
        artifacts,
    }
}

/// Servidor HTTP loopback minimalista para testes E2E sem dependências extras.
struct LoopbackServer {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LoopbackServer {
    fn start(routes: BTreeMap<String, Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut req_buf = [0u8; 4096];
                        if let Ok(n) = stream.read(&mut req_buf) {
                            let req = String::from_utf8_lossy(&req_buf[..n]);
                            let path = req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/");
                            if let Some(body) = routes.get(path) {
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(header.as_bytes());
                                let _ = stream.write_all(body);
                            } else {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                                );
                            }
                            let _ = stream.flush();
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn ed25519_manifest_verification_fail_closed_matrix() {
    let kp = generate_release_keypair().unwrap();
    let pkcs8 = BASE64_STANDARD.decode(&kp.private_pkcs8_base64).unwrap();
    let trusted = vec![TrustedPublicKey {
        key_id: kp.key_id.clone(),
        public_key_base64: kp.public_key_base64.clone(),
    }];

    let valid_sha = "a".repeat(64);
    let manifest = sample_manifest(
        "0.2.0",
        "https://releases.atrium.adv.br/atrium-0.2.0-linux-x64.zip",
        &valid_sha,
        1024,
        TargetPlatform::LinuxX64,
    );
    let signed = sign_manifest(&manifest, &pkcs8, &kp.key_id).unwrap();

    // 1. Assinatura válida passa.
    let verified = verify_signed_manifest(&signed, &trusted).unwrap();
    assert_eq!(verified.version, "0.2.0");

    // 2. Payload adulterado rejeitado.
    let mut tampered_payload = signed.clone();
    tampered_payload.manifest_json = tampered_payload.manifest_json.replace("0.2.0", "0.2.1");
    assert!(verify_signed_manifest(&tampered_payload, &trusted).is_err());

    // 3. Assinatura adulterada rejeitada.
    let mut tampered_sig = signed.clone();
    let mut raw_sig = BASE64_STANDARD
        .decode(&tampered_sig.signature_base64)
        .unwrap();
    raw_sig[0] ^= 0xff;
    tampered_sig.signature_base64 = BASE64_STANDARD.encode(raw_sig);
    assert!(verify_signed_manifest(&tampered_sig, &trusted).is_err());

    // 4. key_id desconhecido rejeitado.
    let mut unknown_key = signed.clone();
    unknown_key.key_id = "deadbeefcafebabe".to_string();
    assert!(verify_signed_manifest(&unknown_key, &trusted).is_err());

    // 5. Lista de chaves confiáveis vazia rejeitada (fail-closed).
    assert!(verify_signed_manifest(&signed, &[]).is_err());

    // 6. URL HTTP não-loopback rejeitada mesmo com flag de teste ativada.
    let http_manifest = sample_manifest(
        "0.2.0",
        "http://releases.atrium.adv.br/atrium-0.2.0.zip",
        &valid_sha,
        1024,
        TargetPlatform::LinuxX64,
    );
    let signed_http = sign_manifest(&http_manifest, &pkcs8, &kp.key_id).unwrap();
    assert!(verify_signed_manifest(&signed_http, &trusted).is_err());
    assert!(verify_signed_manifest_with_options(
        &signed_http,
        &trusted,
        VerifyOptions {
            allow_insecure_loopback_for_tests: true,
        }
    )
    .is_err());
}

#[test]
fn archive_security_sha256_zip_slip_symlink_and_zip_bomb() {
    let tmp = TempDir::new().unwrap();
    let ui_src = sample_ui_dist(tmp.path());
    let zip_path = tmp.path().join("release.zip");
    let platform = TargetPlatform::current().unwrap();

    let packed = pack_release_bundle_with_version(
        &real_compiled_binary(),
        &ui_src,
        &zip_path,
        platform,
        Some("0.1.0"),
    )
    .unwrap();
    let zip_bytes = fs::read(&zip_path).unwrap();

    // 1. Extração válida.
    let ok_dir = tmp.path().join("ok");
    let extracted = extract_verified_bundle(&zip_bytes, &packed.sha256, &ok_dir).unwrap();
    assert!(extracted.root_dir.join(&packed.binary_rel_path).is_file());
    assert!(extracted.root_dir.join("ui-dist/index.html").is_file());

    // 2. SHA-256 adulterado rejeitado ANTES de extrair qualquer byte.
    let bad_hash_dir = tmp.path().join("bad-hash");
    let wrong_sha = "0".repeat(64);
    assert!(extract_verified_bundle(&zip_bytes, &wrong_sha, &bad_hash_dir).is_err());
    assert!(!bad_hash_dir.exists());

    // 3. Ataque Zip-Slip (`../../evil.txt`) bloqueado.
    let mut slip_cursor = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut slip_cursor);
        w.start_file("../../evil.txt", FileOptions::default())
            .unwrap();
        w.write_all(b"pwn").unwrap();
        w.finish().unwrap();
    }
    let slip_bytes = slip_cursor.into_inner();
    let slip_sha = sha256_hex(&slip_bytes);
    let slip_dir = tmp.path().join("slip");
    assert!(extract_verified_bundle(&slip_bytes, &slip_sha, &slip_dir).is_err());
    assert!(!tmp.path().join("evil.txt").exists());

    // 4. Ataque symlink dentro do .zip (`S_IFLNK = 0o120777` no cabeçalho central) bloqueado.
    let mut sym_cursor = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut sym_cursor);
        let opts = FileOptions::default().unix_permissions(0o777);
        w.start_file("bin/link", opts).unwrap();
        w.write_all(b"/etc/passwd").unwrap();
        w.finish().unwrap();
    }
    let mut sym_bytes = sym_cursor.into_inner();
    // zip 0.6 força S_IFREG em FileOptions::unix_permissions; ajustamos o campo
    // external_file_attributes (offset +38 do Central Directory Header `PK\x01\x02`)
    // para simular um .zip real com entrada symlink (0o120777 << 16).
    let cd_pos = sym_bytes
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    let symlink_attr = (0o120777u32 << 16).to_le_bytes();
    sym_bytes[cd_pos + 38..cd_pos + 42].copy_from_slice(&symlink_attr);
    let sym_sha = sha256_hex(&sym_bytes);
    let sym_dir = tmp.path().join("sym");
    assert!(extract_verified_bundle(&sym_bytes, &sym_sha, &sym_dir).is_err());

    // 5. Zip-bomb bloqueada por limite de bytes descomprimidos.
    let mut bomb_cursor = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut bomb_cursor);
        let opts = FileOptions::default().compression_method(CompressionMethod::Deflated);
        w.start_file("ui-dist/huge.txt", opts).unwrap();
        w.write_all(&vec![b'A'; 64 * 1024]).unwrap();
        w.finish().unwrap();
    }
    let bomb_bytes = bomb_cursor.into_inner();
    let bomb_sha = sha256_hex(&bomb_bytes);
    let bomb_dir = tmp.path().join("bomb");
    assert!(extract_bundle_with_limits(&bomb_bytes, &bomb_sha, &bomb_dir, 64, 4 * 1024).is_err());
}

#[test]
fn end_to_end_install_reinstall_autoupdate_rollback_and_uninstall() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let paths = isolated_paths(tmp.path(), platform);
    let ui_src = sample_ui_dist(tmp.path());

    // Empacota v0.1.0, v0.2.0 e v0.3.0 usando o próprio binário Rust compilado.
    let v1_zip = tmp.path().join("atrium-0.1.0.zip");
    let v2_zip = tmp.path().join("atrium-0.2.0.zip");
    let v3_zip = tmp.path().join("atrium-0.3.0.zip");

    let p1 = pack_release_bundle_with_version(
        &real_compiled_binary(),
        &ui_src,
        &v1_zip,
        platform,
        Some("0.1.0"),
    )
    .unwrap();
    let p2 = pack_release_bundle_with_version(
        &real_compiled_binary(),
        &ui_src,
        &v2_zip,
        platform,
        Some("0.2.0"),
    )
    .unwrap();
    let p3 = pack_release_bundle_with_version(
        &real_compiled_binary(),
        &ui_src,
        &v3_zip,
        platform,
        Some("0.3.0"),
    )
    .unwrap();

    let kp = generate_release_keypair().unwrap();
    let pkcs8 = BASE64_STANDARD.decode(&kp.private_pkcs8_base64).unwrap();
    let trusted = vec![TrustedPublicKey {
        key_id: kp.key_id.clone(),
        public_key_base64: kp.public_key_base64.clone(),
    }];

    // --- Instalação inicial v0.1.0 ---
    let cfg = InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path: v1_zip.clone(),
            expected_sha256: Some(p1.sha256.clone()),
            version: Some("0.1.0".to_string()),
        },
        paths: paths.clone(),
        channel: "stable".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: trusted.clone(),
        check_interval_minutes: 360,
        create_shortcuts: true,
        install_service: true,
    };

    let report = install(&cfg).unwrap();
    assert_eq!(report.version, "0.1.0");
    assert!(report.env_file_created);
    assert!(report.binary_path.is_file());
    assert!(report.ui_index_path.is_file());
    assert!(!report.managed_files.is_empty());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let data_mode = fs::metadata(&paths.data_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(data_mode, 0o700);
        let env_mode = fs::metadata(&report.env_file_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(env_mode, 0o600);
    }

    // Simula dados sensíveis do cofre do advogado em data_dir.
    let vault_sentinel = paths.data_dir.join("vault-sentinel.json");
    fs::write(
        &vault_sentinel,
        r#"{"processo":"5001234-56.2026.8.21.0001"}"#,
    )
    .unwrap();
    let original_env = fs::read_to_string(&report.env_file_path).unwrap();

    // --- Reinstalação preserva atrium.env e dados do cofre ---
    let reinstall_report = install(&cfg).unwrap();
    assert!(!reinstall_report.env_file_created);
    assert_eq!(
        fs::read_to_string(&reinstall_report.env_file_path).unwrap(),
        original_env
    );
    assert!(vault_sentinel.is_file());

    // --- Auto-update E2E sobre servidor HTTP loopback real ---
    let v2_bytes = fs::read(&v2_zip).unwrap();
    let v3_bytes = fs::read(&v3_zip).unwrap();

    let mut routes_v2 = BTreeMap::new();
    // Placeholder será substituído após bind para conhecer a porta real.
    let server_v2_placeholder = TcpListener::bind("127.0.0.1:0").unwrap();
    drop(server_v2_placeholder);

    // Inicia servidor para v0.2.0 (usa rota relativa construída com URL real após start).
    let mut artifact_routes = BTreeMap::new();
    artifact_routes.insert("/bundles/atrium-0.2.0.zip".to_string(), v2_bytes.clone());
    artifact_routes.insert("/bundles/atrium-0.3.0.zip".to_string(), v3_bytes.clone());
    let artifact_server = LoopbackServer::start(artifact_routes);

    let m2 = sample_manifest(
        "0.2.0",
        &format!("{}/bundles/atrium-0.2.0.zip", artifact_server.base_url),
        &p2.sha256,
        p2.size_bytes,
        platform,
    );
    let signed_m2 = sign_manifest(&m2, &pkcs8, &kp.key_id).unwrap();
    let m3 = sample_manifest(
        "0.3.0",
        &format!("{}/bundles/atrium-0.3.0.zip", artifact_server.base_url),
        &p3.sha256,
        p3.size_bytes,
        platform,
    );
    let signed_m3 = sign_manifest(&m3, &pkcs8, &kp.key_id).unwrap();
    let m_downgrade = sample_manifest(
        "0.1.0",
        &format!("{}/bundles/atrium-0.2.0.zip", artifact_server.base_url),
        &p2.sha256,
        p2.size_bytes,
        platform,
    );
    let signed_downgrade = sign_manifest(&m_downgrade, &pkcs8, &kp.key_id).unwrap();

    routes_v2.insert(
        "/feed-v2.json".to_string(),
        serde_json::to_vec(&signed_m2).unwrap(),
    );
    routes_v2.insert(
        "/feed-v3.json".to_string(),
        serde_json::to_vec(&signed_m3).unwrap(),
    );
    routes_v2.insert(
        "/feed-downgrade.json".to_string(),
        serde_json::to_vec(&signed_downgrade).unwrap(),
    );
    let feed_server = LoopbackServer::start(routes_v2);

    // Cenário 1: check_for_update -> apply_update v0.1.0 -> v0.2.0 com health_probe real (--version)
    let updater_v2 = UpdaterConfig {
        install_dir: paths.install_dir.clone(),
        feed_url: format!("{}/feed-v2.json", feed_server.base_url),
        channel: "stable".to_string(),
        trusted_public_keys: trusted.clone(),
        auto_update_enabled: true,
        check_interval_minutes: 360,
        allow_insecure_loopback_for_tests: true,
        updater_version: Some("0.1.0".to_string()),
    };

    let check_v2 = check_for_update("0.1.0", platform, &updater_v2).unwrap();
    assert!(matches!(
        check_v2,
        UpdateCheckResult::UpdateAvailable { ref new_version, .. } if new_version == "0.2.0"
    ));

    let apply_v2 = apply_update(&check_v2, &updater_v2, default_binary_health_probe).unwrap();
    assert_eq!(apply_v2.previous_version, "0.1.0");
    assert_eq!(apply_v2.active_version, "0.2.0");
    let state_after_v2 = load_install_state(&paths.install_dir).unwrap();
    assert_eq!(state_after_v2.active_version, "0.2.0");
    assert_eq!(state_after_v2.previous_version.as_deref(), Some("0.1.0"));
    // Cofre intocado!
    assert_eq!(
        fs::read_to_string(&report.env_file_path).unwrap(),
        original_env
    );
    assert!(vault_sentinel.is_file());

    // Anti-downgrade: feed com v0.1.0 quando atual é v0.2.0 retorna UpToDate.
    let mut updater_down = updater_v2.clone();
    updater_down.feed_url = format!("{}/feed-downgrade.json", feed_server.base_url);
    let down_check = check_for_update("0.2.0", platform, &updater_down).unwrap();
    assert!(matches!(down_check, UpdateCheckResult::UpToDate { .. }));

    // Cenário 2: health_probe falha na v0.3.0 -> rollback automático mantém v0.2.0 ativa e registra erro!
    let mut updater_v3 = updater_v2.clone();
    updater_v3.feed_url = format!("{}/feed-v3.json", feed_server.base_url);
    let check_v3 = check_for_update("0.2.0", platform, &updater_v3).unwrap();
    let failing_probe = |_bin: &Path| -> atrium_installer::Result<()> {
        Err(InstallerError::HealthProbeFailed {
            version: "0.3.0".to_string(),
            reason: "falha simulada no boot da v0.3.0".to_string(),
        })
    };
    let err = apply_update(&check_v3, &updater_v3, failing_probe).unwrap_err();
    assert!(matches!(err, InstallerError::HealthProbeFailed { .. }));

    let state_after_fail = load_install_state(&paths.install_dir).unwrap();
    assert_eq!(state_after_fail.active_version, "0.2.0");
    assert_eq!(state_after_fail.rolled_back_from.as_deref(), Some("0.3.0"));
    assert!(state_after_fail.last_error.is_some());

    // Cenário 3: rollback manual explícito v0.2.0 -> v0.1.0.
    let rb = rollback_to_previous(&paths.install_dir, Some("reversão manual de teste")).unwrap();
    assert_eq!(rb.rolled_back_from, "0.2.0");
    assert_eq!(rb.restored_version, "0.1.0");
    let state_after_rb = load_install_state(&paths.install_dir).unwrap();
    assert_eq!(state_after_rb.active_version, "0.1.0");

    // Cenário 4a: uninstall SEM --purge-data remove app/atalhos e preserva data_dir.
    let uninst_keep = uninstall(&paths.install_dir, false).unwrap();
    assert!(uninst_keep.removed_install_dir);
    assert!(!uninst_keep.data_purged);
    assert!(!paths.install_dir.exists());
    assert!(paths.data_dir.exists());
    assert!(vault_sentinel.is_file());

    // Cenário 4b: reinstala e depois faz uninstall COM --purge-data -> remove tudo.
    let _ = install(&cfg).unwrap();
    let uninst_purge = uninstall(&paths.install_dir, true).unwrap();
    assert!(uninst_purge.removed_install_dir);
    assert!(uninst_purge.data_purged);
    assert!(!paths.install_dir.exists());
    assert!(!paths.data_dir.exists());
}

#[test]
fn os_integration_renders_deterministically_for_all_six_platforms() {
    let home = Path::new("/tmp/atrium-test-home");
    let local = Path::new("/tmp/atrium-test-local");

    for platform in TargetPlatform::ALL {
        let paths = platform.default_paths_from_home(home, Some(local));
        let spec = IntegrationSpec {
            platform,
            version: "0.2.0".to_string(),
            paths,
            create_shortcuts: true,
            install_service: true,
        };
        let files = render_os_integration(&spec);
        assert!(
            !files.is_empty(),
            "nenhum arquivo de integração gerado para {platform}"
        );

        let rendered_names: Vec<String> =
            files.iter().map(|f| f.path.display().to_string()).collect();
        let all_content: String = files.iter().map(|f| f.content.as_str()).collect();

        match platform {
            TargetPlatform::LinuxX64 | TargetPlatform::LinuxArm64 => {
                assert!(rendered_names.iter().any(|p| p.ends_with("/atrium")));
                assert!(rendered_names.iter().any(|p| p.ends_with("atrium.desktop")));
                assert!(rendered_names.iter().any(|p| p.ends_with("atrium.service")));
                assert!(all_content.contains("[Desktop Entry]"));
                assert!(all_content.contains("Restart=on-failure"));
                assert!(all_content.contains("127.0.0.1"));
            }
            TargetPlatform::MacosArm64 | TargetPlatform::MacosX64 => {
                assert!(rendered_names.iter().any(|p| p.ends_with("Info.plist")));
                assert!(rendered_names
                    .iter()
                    .any(|p| p.ends_with("atrium-launcher")));
                assert!(rendered_names
                    .iter()
                    .any(|p| p.ends_with("br.adv.atrium.rust.plist")));
                assert!(all_content.contains("CFBundleIdentifier"));
                assert!(all_content.contains("br.adv.atrium.rust"));
            }
            TargetPlatform::WindowsX64 | TargetPlatform::WindowsArm64 => {
                assert!(rendered_names
                    .iter()
                    .any(|p| p.ends_with("atrium-start.cmd")));
                assert!(rendered_names
                    .iter()
                    .any(|p| p.ends_with("uninstall-atrium.cmd")));
                assert!(rendered_names
                    .iter()
                    .any(|p| p.ends_with("register-windows-integration.ps1")));
                assert!(rendered_names
                    .iter()
                    .any(|p| p.ends_with("register-windows-autostart.ps1")));
                assert!(all_content.contains("HKCU:"));
                assert!(all_content.contains("atrium.exe"));
            }
        }
    }
}
