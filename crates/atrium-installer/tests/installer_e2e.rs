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
    apply_update, check_for_update, default_binary_health_probe, download_artifact_bytes,
    extract_bundle_unchecked_hash, extract_bundle_with_limits, extract_verified_bundle,
    generate_release_keypair, install, load_install_state, pack_release_bundle_with_version,
    render_os_integration, rollback_to_previous, sha256_hex, sign_manifest, uninstall,
    validate_release_url, verify_signed_manifest, verify_signed_manifest_with_options,
    ArtifactEntry, InstallConfig, InstallSource, InstallerError, IntegrationKind, IntegrationSpec,
    PlatformPaths, ReleaseManifest, TargetPlatform, TrustedPublicKey, UpdateCheckResult,
    UpdaterConfig, VerifyOptions, MANIFEST_SCHEMA_VERSION,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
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
        desktop_windows_x64: None,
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
        w.start_file("../../evil.txt", SimpleFileOptions::default())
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
        let opts = SimpleFileOptions::default().unix_permissions(0o777);
        w.start_file("bin/link", opts).unwrap();
        w.write_all(b"/etc/passwd").unwrap();
        w.finish().unwrap();
    }
    let mut sym_bytes = sym_cursor.into_inner();
    // zip força S_IFREG em SimpleFileOptions::unix_permissions; ajustamos o campo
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
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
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
            allow_unverified: false,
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
        allowed_release_hosts: Vec::new(),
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
    // Pasta 0.3.0 já existente (ex.: sobra de rollback anterior) deve ser preservada se a sonda falhar.
    let release_v3_antiga = paths.install_dir.join("releases").join("0.3.0");
    fs::create_dir_all(&release_v3_antiga).unwrap();
    fs::write(
        release_v3_antiga.join("marca-versao-anterior.txt"),
        "anterior",
    )
    .unwrap();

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
    assert_eq!(
        fs::read_to_string(release_v3_antiga.join("marca-versao-anterior.txt")).unwrap(),
        "anterior",
        "pasta substituída deve ser restaurada quando a sonda falha"
    );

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

    // Cenário 4b: a reinstalação usa o cofre que ficou, mas o estado que provava a posse
    // saiu com o aplicativo: `--purge-data` é recusado e nada é apagado.
    let reinstalled = install(&cfg).unwrap();
    assert!(!reinstalled.env_file_created);
    let uninst_purge = uninstall(&paths.install_dir, true).unwrap();
    assert!(uninst_purge.removed_install_dir && !uninst_purge.data_purged);
    assert!(uninst_purge
        .warnings
        .iter()
        .any(|line| line.contains("posse")));
    assert!(vault_sentinel.is_file() && paths.data_dir.join("atrium.env").is_file());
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
        let files = render_os_integration(&spec).unwrap();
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
                assert!(rendered_names
                    .iter()
                    .any(|p| p.ends_with("atrium-senda.desktop")));
                assert!(rendered_names
                    .iter()
                    .any(|p| p.ends_with("atrium-senda.service")));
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
                assert!(
                    !all_content.contains("enabledelayedexpansion"),
                    "atrium-start.cmd não deve usar enabledelayedexpansion"
                );
                assert!(
                    !all_content.contains("%%A:~0,1%%"),
                    "atrium-start.cmd não deve usar sintaxe inválida %%A:~0,1%%"
                );
                assert!(all_content.contains("eol=#"));
            }
        }
    }
}

/// O launcher precisa devolver o código exato do `atrium.exe` (inclusive 1 da trava de
/// instância) e continuar com a chamada e a saída na mesma linha, para poder ser trocado
/// atomicamente enquanto o servidor roda. `exit /b` sem argumento zera o ERRORLEVEL.
#[test]
fn windows_start_cmd_preserva_codigo_de_saida_do_atrium() {
    for platform in [TargetPlatform::WindowsX64, TargetPlatform::WindowsArm64] {
        let paths = platform.default_paths_from_home(Path::new("C:\\Users\\Ana!"), None);
        let files = render_os_integration(&IntegrationSpec {
            platform,
            version: "0.2.0".to_string(),
            paths,
            create_shortcuts: true,
            install_service: true,
        })
        .unwrap();
        let start = files
            .iter()
            .find(|file| file.path.ends_with("atrium-start.cmd"))
            .expect("atrium-start.cmd gerado");
        let content = &start.content;
        assert!(content.contains("setlocal DisableDelayedExpansion\r\n"));
        assert!(content.contains("Ana!"));
        assert!(!content
            .to_ascii_lowercase()
            .contains("enabledelayedexpansion"));

        // Chamada e saída na mesma linha, que é a última lida pelo cmd.exe.
        let last = content.lines().last().expect("última linha");
        assert!(
            last.contains(r#"releases\%ACTIVE_VER%\bin\atrium.exe" %*"#),
            "{last}"
        );
        assert!(
            last.ends_with(" & call exit /b %%errorlevel%%"),
            "código de saída deve vir da segunda expansão via call: {last}"
        );
        assert!(!last.contains("!errorlevel!"), "{last}");
        assert_eq!(
            content
                .lines()
                .filter(|line| line.contains("atrium.exe"))
                .count(),
            1,
            "a chamada do executável não pode se espalhar em mais de uma linha"
        );

        // Nenhum `exit /b` pode ficar sem código: isso zera o ERRORLEVEL no cmd.exe.
        for line in content.lines() {
            let mut rest = line;
            while let Some(pos) = rest.find("exit /b") {
                let after = &rest[pos + "exit /b".len()..];
                let next = after.trim_start().chars().next();
                assert!(
                    next.is_some_and(|c| !matches!(c, '&' | '|' | ')')),
                    "`exit /b` sem código em: {line}"
                );
                rest = after;
            }
        }
    }
}

/// Servidor HTTP loopback com suporte a respostas customizadas (ex.: 302 Redirect).
enum TestHttpResponse {
    Ok(Vec<u8>),
    Redirect(u16, String),
}

struct RedirectLoopbackServer {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RedirectLoopbackServer {
    fn start(routes: BTreeMap<String, TestHttpResponse>) -> Self {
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
                            match routes.get(path) {
                                Some(TestHttpResponse::Ok(body)) => {
                                    let header = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        body.len()
                                    );
                                    let _ = stream.write_all(header.as_bytes());
                                    let _ = stream.write_all(body);
                                }
                                Some(TestHttpResponse::Redirect(code, loc)) => {
                                    let header = format!(
                                        "HTTP/1.1 {code} Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    );
                                    let _ = stream.write_all(header.as_bytes());
                                }
                                None => {
                                    let _ = stream.write_all(
                                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                                    );
                                }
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

impl Drop for RedirectLoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn b2_updater_follows_safe_redirects_and_blocks_unsafe_or_loop_redirects() {
    let payload = b"atrium-redirect-ok-payload".to_vec();
    let mut routes = BTreeMap::new();
    routes.insert(
        "/releases/download/v0.2.0/atrium.zip".to_string(),
        TestHttpResponse::Redirect(302, "/cdn/objects/atrium.zip".to_string()),
    );
    routes.insert(
        "/cdn/objects/atrium.zip".to_string(),
        TestHttpResponse::Ok(payload.clone()),
    );
    routes.insert(
        "/evil-http-redirect".to_string(),
        TestHttpResponse::Redirect(302, "http://evil.example/bundle.zip".to_string()),
    );
    routes.insert(
        "/evil-scheme-redirect".to_string(),
        TestHttpResponse::Redirect(302, "file:///etc/passwd".to_string()),
    );
    routes.insert(
        "/evil-creds-redirect".to_string(),
        TestHttpResponse::Redirect(302, "https://user:pass@evil.example/x.zip".to_string()),
    );
    for hop in 0..=6 {
        routes.insert(
            format!("/loop-{hop}"),
            TestHttpResponse::Redirect(302, format!("/loop-{}", hop + 1)),
        );
    }
    routes.insert("/loop-7".to_string(), TestHttpResponse::Ok(payload.clone()));

    let srv = RedirectLoopbackServer::start(routes);

    // (a) Redirect 302 válido -> 200 funciona (modelo GitHub Releases -> CDN).
    let downloaded = download_artifact_bytes(
        &format!("{}/releases/download/v0.2.0/atrium.zip", srv.base_url),
        payload.len() as u64,
        true,
    )
    .unwrap();
    assert_eq!(downloaded, payload);

    // (b) Redirect para host não-loopback em HTTP é rejeitado fail-closed.
    assert!(download_artifact_bytes(
        &format!("{}/evil-http-redirect", srv.base_url),
        payload.len() as u64,
        true,
    )
    .is_err());

    // (c) Redirect para esquema inválido (`file://`) é rejeitado fail-closed.
    assert!(download_artifact_bytes(
        &format!("{}/evil-scheme-redirect", srv.base_url),
        payload.len() as u64,
        true,
    )
    .is_err());

    // (d) Redirect para URL com credenciais embutidas (`@`) é rejeitado fail-closed.
    assert!(download_artifact_bytes(
        &format!("{}/evil-creds-redirect", srv.base_url),
        payload.len() as u64,
        true,
    )
    .is_err());

    // (e) Loop > 5 saltos é rejeitado fail-closed.
    assert!(download_artifact_bytes(
        &format!("{}/loop-0", srv.base_url),
        payload.len() as u64,
        true,
    )
    .is_err());
}

#[test]
fn b5_validate_release_url_rejects_userinfo_and_malformed_authorities() {
    // Casos obrigatórios de rejeição (com allow_loopback = false e true).
    let bad_urls = [
        "https://user:pass@evil.com/x.zip",
        "http://127.0.0.1:pass@evil.com/x.zip",
        "http://localhost:x@evil.com/x.zip",
        "https://@evil.com/",
        "https://[invalid/",
        "https://host:99999/",
        "https://host:0/x.zip",
        "https://host:abc/x.zip",
        "https://evil.com\\path/x.zip",
        "https://[::1]extra/x.zip",
        "https:///no-host",
    ];
    for url in bad_urls {
        assert!(
            validate_release_url(url, false).is_err(),
            "deveria rejeitar (loopback=false): {url}"
        );
        assert!(
            validate_release_url(url, true).is_err(),
            "deveria rejeitar (loopback=true): {url}"
        );
    }

    // URLs válidas.
    assert!(validate_release_url(
        "https://github.com/org/repo/releases/download/v0.2.0/a.zip",
        false
    )
    .is_ok());
    assert!(
        validate_release_url("https://releases.atrium.adv.br:443/manifest.json", false).is_ok()
    );
    assert!(validate_release_url("http://127.0.0.1:8080/feed.json", true).is_ok());
    assert!(
        validate_release_url("http://localhost:8080/feed.json", true).is_err(),
        "loopback só para literal 127.0.0.1/::1"
    );
    assert!(validate_release_url("http://[::1]:8080/feed.json", true).is_ok());
    assert!(validate_release_url("http://127.0.0.1:8080/feed.json", false).is_err());
}

#[test]
fn b4_and_i7_os_integration_escapes_metacharacters_and_rejects_control_chars() {
    let weird = "/tmp/dir with spaces $HOME `id` 'q' \"dq\" & | % ;";
    let weird_paths = PlatformPaths {
        install_dir: PathBuf::from(format!("{weird}/install")),
        data_dir: PathBuf::from(format!("{weird}/Application Support/ATRIUM/data")),
        bin_dir: PathBuf::from(format!("{weird}/bin")),
        applications_dir: PathBuf::from(format!("{weird}/apps")),
        service_dir: PathBuf::from(format!("{weird}/services")),
    };

    for platform in TargetPlatform::ALL {
        // 1. Rejeição de caracteres de controle (\n, \r, \0).
        for ctrl in ["\n", "\r", "\0"] {
            let mut bad_paths = weird_paths.clone();
            bad_paths.data_dir = PathBuf::from(format!("/tmp/evil{ctrl}ExecStartPost=/bin/sh"));
            let bad_spec = IntegrationSpec {
                platform,
                version: "0.2.0".to_string(),
                paths: bad_paths,
                create_shortcuts: true,
                install_service: true,
            };
            assert!(
                matches!(
                    render_os_integration(&bad_spec),
                    Err(InstallerError::UnsafePath { .. })
                ),
                "controle {ctrl:?} deveria ser rejeitado em {platform}"
            );
        }

        // 2. Escaping correto de metacaracteres nos 6 alvos.
        let spec = IntegrationSpec {
            platform,
            version: "0.2.0".to_string(),
            paths: weird_paths.clone(),
            create_shortcuts: true,
            install_service: true,
        };
        let files = render_os_integration(&spec).unwrap();
        match platform {
            TargetPlatform::LinuxX64 | TargetPlatform::LinuxArm64 => {
                let wrapper = files
                    .iter()
                    .find(|f| f.kind == IntegrationKind::CliWrapper)
                    .unwrap();
                assert!(wrapper
                    .content
                    .contains("INSTALL_DIR='/tmp/dir with spaces $HOME `id` '\\''q'\\''"));
                assert!(wrapper
                    .content
                    .contains("export ATRIUM_INSTALL_DIR=\"$INSTALL_DIR\""));
                assert!(!wrapper.content.contains(". \"$DATA_DIR/atrium.env\""));

                let desktop = files
                    .iter()
                    .find(|f| f.kind == IntegrationKind::DesktopShortcut)
                    .unwrap();
                assert!(desktop.content.contains("Exec=\"/tmp/dir with spaces \\\\$HOME \\\\`id\\\\` 'q' \\\\\"dq\\\\\" & | %% ;/bin/atrium\" serve"));

                let unit = files
                    .iter()
                    .find(|f| f.kind == IntegrationKind::UserService)
                    .unwrap();
                assert!(unit.content.contains("Environment=\"ATRIUM_INSTALL_DIR="));
                assert!(unit.content.contains("Environment=\"ATRIUM_DATA_DIR="));
                assert!(unit.content.contains("%%"));
                assert!(unit.content.contains("\\\"dq\\\""));
            }
            TargetPlatform::MacosArm64 | TargetPlatform::MacosX64 => {
                let app_launcher = files
                    .iter()
                    .find(|f| f.path.ends_with("atrium-launcher"))
                    .unwrap();
                assert!(app_launcher
                    .content
                    .contains("export ATRIUM_INSTALL_DIR=\"$INSTALL_DIR\""));
                assert!(app_launcher.content.contains("if [ \"$#\" -eq 0 ]; then"));
                assert!(app_launcher.content.contains("exec \"$BIN\" serve"));

                // I-7: mesmo com create_shortcuts = false, LaunchAgent aponta para wrapper_path existente.
                let no_shortcut_spec = IntegrationSpec {
                    platform,
                    version: "0.2.0".to_string(),
                    paths: weird_paths.clone(),
                    create_shortcuts: false,
                    install_service: true,
                };
                let ns_files = render_os_integration(&no_shortcut_spec).unwrap();
                let plist = ns_files
                    .iter()
                    .find(|f| f.kind == IntegrationKind::UserService)
                    .unwrap();
                assert!(plist.content.contains("<key>ATRIUM_INSTALL_DIR</key>"));
                assert!(plist.content.contains("/bin/atrium</string>"));
                assert!(!plist.content.contains("atrium-launcher"));
            }
            TargetPlatform::WindowsX64 | TargetPlatform::WindowsArm64 => {
                let start_cmd = files
                    .iter()
                    .find(|f| f.kind == IntegrationKind::CliWrapper)
                    .unwrap();
                assert!(start_cmd
                    .content
                    .contains("set \"ATRIUM_INSTALL_DIR=%INSTALL_DIR%\""));
                // Entre aspas só `%` é especial; `^` viraria parte do caminho.
                assert!(start_cmd.content.contains(
                    "set \"DATA_DIR=\\tmp\\dir with spaces $HOME `id` 'q' \"dq\" & | %% ;\\Application Support"
                ));
                for file in files
                    .iter()
                    .filter(|f| f.path.extension().unwrap() == "cmd")
                {
                    assert!(!file.content.contains('^'), "{}", file.content);
                    let ascii_head = file.content.split("chcp 65001").next().unwrap();
                    assert!(ascii_head.is_ascii() && !file.content.starts_with('\u{feff}'));
                }
                for file in files
                    .iter()
                    .filter(|f| f.path.extension().unwrap() == "ps1")
                {
                    assert!(
                        file.content.starts_with('\u{feff}'),
                        "PowerShell 5.1 exige BOM"
                    );
                }

                let ps = files
                    .iter()
                    .find(|f| f.kind == IntegrationKind::DesktopShortcut)
                    .unwrap();
                assert!(ps.content.contains("\"dq\""));
                assert!(ps.content.contains("''q''"));
                assert!(!ps.content.contains("\\\"dq\\\""));
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn b3_posix_wrapper_executes_cleanly_with_spaces_in_data_dir_and_no_shell_eval() {
    use std::process::Command;

    let tmp = TempDir::new().unwrap();
    let install_dir = tmp.path().join("ATRIUM App");
    let data_dir = tmp
        .path()
        .join("Library")
        .join("Application Support")
        .join("ATRIUM")
        .join("data");
    let bin_dir = tmp.path().join("bin");
    let rel_bin = install_dir.join("releases/0.2.0/bin/atrium");
    fs::create_dir_all(rel_bin.parent().unwrap()).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    fs::write(install_dir.join("current-version.txt"), "0.2.0\n").unwrap();
    // Binário de teste que imprime variáveis carregadas e argumentos.
    fs::write(
        &rel_bin,
        "#!/bin/sh\nprintf 'INSTALL=%s|DATA=%s|CUSTOM=%s|ARG1=%s' \"${ATRIUM_INSTALL_DIR:-}\" \"$ATRIUM_DATA_DIR\" \"${ATRIUM_CUSTOM:-}\" \"${1:-}\"\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&rel_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let sentinel_pwn = tmp.path().join("pwned-by-env");
    fs::write(
        data_dir.join("atrium.env"),
        format!(
            "# Comentário com espaços\n\
             \n\
             ATRIUM_DATA_DIR={}\n\
             ATRIUM_CUSTOM=\"$(touch {})\"\n\
             INVALID-KEY=ignored\n",
            data_dir.display(),
            sentinel_pwn.display()
        ),
    )
    .unwrap();

    let paths = PlatformPaths {
        install_dir: install_dir.clone(),
        data_dir: data_dir.clone(),
        bin_dir: bin_dir.clone(),
        applications_dir: tmp.path().join("apps"),
        service_dir: tmp.path().join("services"),
    };
    let spec = IntegrationSpec {
        platform: TargetPlatform::MacosArm64,
        version: "0.2.0".to_string(),
        paths,
        create_shortcuts: false,
        install_service: false,
    };
    let files = render_os_integration(&spec).unwrap();
    let wrapper = files
        .iter()
        .find(|f| f.kind == IntegrationKind::CliWrapper)
        .unwrap();
    fs::write(&wrapper.path, &wrapper.content).unwrap();

    let out = Command::new("sh")
        .arg(&wrapper.path)
        .arg("--version")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "wrapper falhou: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout,
        format!(
            "INSTALL={}|DATA={}|CUSTOM=$(touch {})|ARG1=--version",
            install_dir.display(),
            data_dir.display(),
            sentinel_pwn.display()
        )
    );
    assert!(
        !sentinel_pwn.exists(),
        "atrium.env jamais pode executar substituição de shell!"
    );
}

#[cfg(unix)]
#[test]
fn b6_parent_dir_symlink_traversal_is_rejected() {
    use atrium_installer::fs_safe::ensure_dir_no_symlink;
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let real_target = tmp.path().join("alvo");
    fs::create_dir_all(&real_target).unwrap();
    let link_path = tmp.path().join("link");
    symlink(&real_target, &link_path).unwrap();

    let attack = tmp
        .path()
        .join("inexistente")
        .join("..")
        .join("link")
        .join("sub");
    let res = ensure_dir_no_symlink(&attack, None);
    assert!(matches!(res, Err(InstallerError::UnsafePath { .. })));
    assert!(!real_target.join("sub").exists());
}

fn zip_stored_entry(name: &str, payload: &[u8]) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        w.start_file(name, opts).unwrap();
        w.write_all(payload).unwrap();
        w.finish().unwrap();
    }
    cur.into_inner()
}

#[test]
fn b6_bundle_meta_traversal_rejected() {
    let tmp = TempDir::new().unwrap();

    // bundle-meta.json com binary_rel_path "../../../bin/sh" é rejeitado.
    let mut cur = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut cur);
        w.start_file("bundle-meta.json", SimpleFileOptions::default())
            .unwrap();
        w.write_all(
            br#"{"platform":"linux-x64","version":"0.2.0","binary_rel_path":"../../../bin/sh","ui_dir_rel_path":"ui-dist"}"#,
        )
        .unwrap();
        w.finish().unwrap();
    }
    let bad_meta_zip = cur.into_inner();
    let bad_meta_sha = sha256_hex(&bad_meta_zip);
    let err = extract_verified_bundle(&bad_meta_zip, &bad_meta_sha, &tmp.path().join("bad-meta"))
        .unwrap_err();
    assert!(matches!(err, InstallerError::UnsafePath { .. }));
}

#[test]
fn s2_duplicate_zip_entries_rejected() {
    let tmp = TempDir::new().unwrap();

    // S-2: entradas duplicadas no .zip são rejeitadas.
    // zip 9.x já recusa duplicatas no ZipWriter; forjamos o .zip com duas
    // entradas de mesmo tamanho e renomeamos a segunda nos cabeçalhos local e central.
    let mut dup_cur = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut dup_cur);
        w.start_file("ui-dist/index.html", SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"v1").unwrap();
        w.start_file("ui-dist/ind2x.html", SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"v2").unwrap();
        w.finish().unwrap();
    }
    let mut dup_zip = dup_cur.into_inner();
    let needle = b"ui-dist/ind2x.html";
    let replacement = b"ui-dist/index.html";
    let mut patched = 0usize;
    for idx in 0..=dup_zip.len().saturating_sub(needle.len()) {
        if &dup_zip[idx..idx + needle.len()] == needle {
            dup_zip[idx..idx + needle.len()].copy_from_slice(replacement);
            patched += 1;
        }
    }
    assert_eq!(patched, 2);
    let dup_sha = sha256_hex(&dup_zip);
    let dup_err = extract_verified_bundle(&dup_zip, &dup_sha, &tmp.path().join("dup")).unwrap_err();
    assert!(matches!(dup_err, InstallerError::Archive(_)));
}

#[test]
fn zip_cloaking_dual_header_name_mismatch_rejected() {
    let tmp = TempDir::new().unwrap();

    // Regressão CVE-2026-115905 (Zip Cloaking): divergência entre nome no
    // cabeçalho local (`PK\x03\x04`) e cabeçalho central (`PK\x01\x02`) é rejeitada
    // sem extrair nenhum arquivo.
    let mut cloak_cur = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut cloak_cur);
        w.start_file("bin/evil-x.bin", SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"payload").unwrap();
        w.finish().unwrap();
    }
    let mut cloak_zip = cloak_cur.into_inner();
    let cd_pos = cloak_zip
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    assert_eq!(&cloak_zip[cd_pos + 46..cd_pos + 60], b"bin/evil-x.bin");
    cloak_zip[cd_pos + 46..cd_pos + 60].copy_from_slice(b"ui-dist/ok.txt");
    let cloak_sha = sha256_hex(&cloak_zip);
    let cloak_verified_dir = tmp.path().join("cloak-verified");
    let cloak_err =
        extract_verified_bundle(&cloak_zip, &cloak_sha, &cloak_verified_dir).unwrap_err();
    assert!(matches!(cloak_err, InstallerError::Archive(_)));
    assert!(!cloak_verified_dir.join("ui-dist/ok.txt").exists());
    assert!(!cloak_verified_dir.join("bin/evil-x.bin").exists());

    let cloak_unchecked_dir = tmp.path().join("cloak-unchecked");
    let cloak_unchecked_err =
        extract_bundle_unchecked_hash(&cloak_zip, &cloak_unchecked_dir).unwrap_err();
    assert!(matches!(cloak_unchecked_err, InstallerError::Archive(_)));
    assert!(!cloak_unchecked_dir.join("ui-dist/ok.txt").exists());
    assert!(!cloak_unchecked_dir.join("bin/evil-x.bin").exists());
}

#[test]
fn zip_global_unlisted_local_header_and_overlap_rejected() {
    let tmp = TempDir::new().unwrap();

    // 1. Entrada local oculta fora do diretório central (em gap antes do CD).
    let base_zip = zip_stored_entry("ui-dist/index.html", b"<!doctype html>");
    let eocd = base_zip.len() - 22;
    assert_eq!(&base_zip[eocd..eocd + 4], b"PK\x05\x06");
    let cd_offset = u32::from_le_bytes(base_zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let hidden_zip = zip_stored_entry("bin/oculto", b"hidden");
    let hidden_cd = hidden_zip
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    let hidden_lfh = &hidden_zip[..hidden_cd];
    let mut with_hidden = Vec::with_capacity(base_zip.len() + hidden_lfh.len());
    with_hidden.extend_from_slice(&base_zip[..cd_offset]);
    with_hidden.extend_from_slice(hidden_lfh);
    with_hidden.extend_from_slice(&base_zip[cd_offset..]);
    let new_eocd = with_hidden.len() - 22;
    let new_cd_offset = (cd_offset + hidden_lfh.len()) as u32;
    with_hidden[new_eocd + 16..new_eocd + 20].copy_from_slice(&new_cd_offset.to_le_bytes());
    let hidden_sha = sha256_hex(&with_hidden);
    let hidden_dir = tmp.path().join("hidden");
    let hidden_err = extract_verified_bundle(&with_hidden, &hidden_sha, &hidden_dir).unwrap_err();
    assert!(matches!(hidden_err, InstallerError::Archive(_)));
    assert!(!hidden_dir.join("ui-dist/index.html").exists());

    // 2. Entradas com faixas sobrepostas (entrada interna aninhada no payload Stored da externa).
    let inner_zip = zip_stored_entry("ui-dist/interna.txt", b"interno");
    let inner_cd = inner_zip
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    let inner_eocd = inner_zip.len() - 22;
    let inner_lfh = &inner_zip[..inner_cd];
    let mut inner_cdfh = inner_zip[inner_cd..inner_eocd].to_vec();

    let prefix = b"PREFIXO:";
    let mut outer_payload = Vec::with_capacity(prefix.len() + inner_lfh.len());
    outer_payload.extend_from_slice(prefix);
    outer_payload.extend_from_slice(inner_lfh);
    let outer_zip = zip_stored_entry("ui-dist/externa.txt", &outer_payload);
    let outer_cd = outer_zip
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    let outer_eocd = outer_zip.len() - 22;
    let outer_lfh = &outer_zip[..outer_cd];
    let mut outer_cdfh = outer_zip[outer_cd..outer_eocd].to_vec();

    let outer_lfh_len = 30
        + u16::from_le_bytes([outer_zip[26], outer_zip[27]]) as usize
        + u16::from_le_bytes([outer_zip[28], outer_zip[29]]) as usize;
    outer_cdfh[42..46].copy_from_slice(&0u32.to_le_bytes());
    inner_cdfh[42..46].copy_from_slice(&((outer_lfh_len + prefix.len()) as u32).to_le_bytes());

    let mut overlap_zip = Vec::new();
    overlap_zip.extend_from_slice(outer_lfh);
    let overlap_cd_offset = overlap_zip.len() as u32;
    overlap_zip.extend_from_slice(&outer_cdfh);
    overlap_zip.extend_from_slice(&inner_cdfh);
    let overlap_cd_size = (outer_cdfh.len() + inner_cdfh.len()) as u32;
    let mut overlap_eocd = outer_zip[outer_eocd..].to_vec();
    overlap_eocd[8..10].copy_from_slice(&2u16.to_le_bytes());
    overlap_eocd[10..12].copy_from_slice(&2u16.to_le_bytes());
    overlap_eocd[12..16].copy_from_slice(&overlap_cd_size.to_le_bytes());
    overlap_eocd[16..20].copy_from_slice(&overlap_cd_offset.to_le_bytes());
    overlap_zip.extend_from_slice(&overlap_eocd);

    let overlap_sha = sha256_hex(&overlap_zip);
    let overlap_dir = tmp.path().join("overlap");
    let overlap_err =
        extract_verified_bundle(&overlap_zip, &overlap_sha, &overlap_dir).unwrap_err();
    assert!(matches!(overlap_err, InstallerError::Archive(_)));
    assert!(!overlap_dir.join("ui-dist/externa.txt").exists());
}

#[test]
fn zip_false_declared_uncompressed_size_rejected() {
    let tmp = TempDir::new().unwrap();

    // Constrói um .zip deflate cujo payload real tem 64 KiB.
    let mut cur = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        w.start_file("ui-dist/falso.txt", opts).unwrap();
        w.write_all(&vec![b'A'; 64 * 1024]).unwrap();
        w.finish().unwrap();
    }
    let original = cur.into_inner();
    let cd_pos = original
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();

    // 1. Divergência de tamanho declarado apenas no LFH (LFH != CDFH).
    let mut lfh_mismatch = original.clone();
    lfh_mismatch[22..26].copy_from_slice(&16u32.to_le_bytes());
    let lfh_sha = sha256_hex(&lfh_mismatch);
    let lfh_dir = tmp.path().join("lfh-size");
    let lfh_err = extract_verified_bundle(&lfh_mismatch, &lfh_sha, &lfh_dir).unwrap_err();
    assert!(matches!(lfh_err, InstallerError::Archive(_)));
    assert!(!lfh_dir.join("ui-dist/falso.txt").exists());

    // 2. Tamanho declarado falsamente pequeno (16 bytes) em AMBOS LFH e CDFH,
    // enquanto a descompressão real produz 64 KiB (acima do declarado e do teto de 4 KiB).
    let mut both_forged = original;
    both_forged[22..26].copy_from_slice(&16u32.to_le_bytes());
    both_forged[cd_pos + 24..cd_pos + 28].copy_from_slice(&16u32.to_le_bytes());
    let forged_sha = sha256_hex(&both_forged);
    let forged_dir = tmp.path().join("forged-size");
    let forged_err =
        extract_bundle_with_limits(&both_forged, &forged_sha, &forged_dir, 64, 4 * 1024)
            .unwrap_err();
    assert!(matches!(forged_err, InstallerError::Archive(_)));
    assert!(!forged_dir.join("ui-dist/falso.txt").exists());
}

#[test]
fn i4_prerelease_on_stable_min_updater_remote_and_duplicate_key_id_rejected() {
    let kp = generate_release_keypair().unwrap();
    let pkcs8 = BASE64_STANDARD.decode(&kp.private_pkcs8_base64).unwrap();
    let trusted_one = TrustedPublicKey {
        key_id: kp.key_id.clone(),
        public_key_base64: kp.public_key_base64.clone(),
    };

    // 1. Pré-release no canal "stable" é rejeitada; no canal "beta" é aceita.
    let valid_sha = "b".repeat(64);
    let pre_stable = sample_manifest(
        "0.2.0-rc.1",
        "https://releases.atrium.adv.br/a.zip",
        &valid_sha,
        1024,
        TargetPlatform::LinuxX64,
    );
    let signed_pre_stable = sign_manifest(&pre_stable, &pkcs8, &kp.key_id).unwrap();
    assert!(
        verify_signed_manifest(&signed_pre_stable, std::slice::from_ref(&trusted_one)).is_err()
    );

    let mut pre_beta = pre_stable;
    pre_beta.channel = "beta".to_string();
    let signed_pre_beta = sign_manifest(&pre_beta, &pkcs8, &kp.key_id).unwrap();
    assert!(verify_signed_manifest(&signed_pre_beta, std::slice::from_ref(&trusted_one)).is_ok());

    // 2. key_id duplicado em trusted_public_keys é rejeitado.
    let ok_manifest = sample_manifest(
        "0.2.0",
        "https://releases.atrium.adv.br/a.zip",
        &valid_sha,
        1024,
        TargetPlatform::LinuxX64,
    );
    let signed_ok = sign_manifest(&ok_manifest, &pkcs8, &kp.key_id).unwrap();
    let dup_keys = vec![trusted_one.clone(), trusted_one.clone()];
    assert!(verify_signed_manifest(&signed_ok, &dup_keys).is_err());

    // 3. min_updater_version em install() remoto é validado.
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let mut high_min = sample_manifest(
        "0.2.0",
        "http://127.0.0.1:9/unused.zip",
        &valid_sha,
        1024,
        platform,
    );
    high_min.min_updater_version = Some("99.0.0".to_string());
    let signed_high_min = sign_manifest(&high_min, &pkcs8, &kp.key_id).unwrap();
    let mut routes = BTreeMap::new();
    routes.insert(
        "/feed.json".to_string(),
        serde_json::to_vec(&signed_high_min).unwrap(),
    );
    let feed_srv = LoopbackServer::start(routes);

    let cfg = InstallConfig {
        platform,
        source: InstallSource::RemoteManifest {
            feed_url: format!("{}/feed.json", feed_srv.base_url),
            trusted_public_keys: vec![trusted_one],
            allow_insecure_loopback_for_tests: true,
        },
        paths: isolated_paths(tmp.path(), platform),
        channel: "stable".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    };
    let err = install(&cfg).unwrap_err();
    assert!(matches!(err, InstallerError::InvalidManifest(_)));
}

#[test]
fn install_configures_atrium_install_dir_in_env_and_wrapper_with_spaces() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let ui_src = sample_ui_dist(tmp.path());
    let zip_path = tmp.path().join("atrium-bundle.zip");
    let packed = pack_release_bundle_with_version(
        &real_compiled_binary(),
        &ui_src,
        &zip_path,
        platform,
        Some("0.1.0-beta.2"),
    )
    .unwrap();

    let install_dir = tmp.path().join("ATRIUM App Dir").join("app");
    let data_dir = tmp.path().join("ATRIUM Data Dir").join("data");
    let bin_dir = tmp.path().join("ATRIUM Bin Dir");
    let paths = PlatformPaths {
        install_dir: install_dir.clone(),
        data_dir: data_dir.clone(),
        bin_dir: bin_dir.clone(),
        applications_dir: tmp.path().join("apps"),
        service_dir: tmp.path().join("services"),
    };

    let report = install(&InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path,
            expected_sha256: Some(packed.sha256),
            allow_unverified: false,
            version: Some("0.1.0-beta.2".to_string()),
        },
        paths,
        channel: "beta".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    })
    .unwrap();

    assert!(report.env_file_created);
    let env_content = fs::read_to_string(&report.env_file_path).unwrap();
    assert!(
        env_content
            .lines()
            .any(|line| line == format!("ATRIUM_INSTALL_DIR={}", install_dir.display())),
        "atrium.env deve conter ATRIUM_INSTALL_DIR exato:\n{env_content}"
    );
    assert!(
        env_content
            .lines()
            .any(|line| line == format!("ATRIUM_DATA_DIR={}", data_dir.display())),
        "atrium.env deve conter ATRIUM_DATA_DIR exato:\n{env_content}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let wrapper_path = bin_dir.join("atrium");
        let wrapper_content = fs::read_to_string(&wrapper_path).unwrap();
        assert!(wrapper_content.contains("export ATRIUM_INSTALL_DIR=\"$INSTALL_DIR\""));

        fs::write(
            &report.binary_path,
            "#!/bin/sh\nprintf '%s|%s' \"$ATRIUM_INSTALL_DIR\" \"$ATRIUM_DATA_DIR\"\n",
        )
        .unwrap();
        fs::set_permissions(&report.binary_path, fs::Permissions::from_mode(0o755)).unwrap();

        let out = Command::new("sh").arg(&wrapper_path).output().unwrap();
        assert!(
            out.status.success(),
            "wrapper falhou: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{}|{}", install_dir.display(), data_dir.display())
        );
    }
}
