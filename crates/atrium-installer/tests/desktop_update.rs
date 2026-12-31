//! Testes do atualizador do aplicativo desktop Windows x64: manifesto assinado
//! Ed25519 com campo aditivo `desktop_windows_x64`, anti-downgrade, feed
//! inválido, SHA-256/tamanho do instalador e escrita atômica em diretório seguro.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use atrium_installer::{
    check_for_desktop_update, desktop_channel_for_version, fetch_and_verify_manifest,
    generate_release_keypair, parse_latest_release_manifest_url, resolve_desktop_update_feed_url,
    resolve_desktop_update_feed_url_with_api, resolve_latest_release_manifest_url_from_api,
    sha256_hex, sign_manifest, stage_desktop_installer, validate_release_url,
    verify_signed_manifest, verify_signed_manifest_with_options, with_embedded_release_keys,
    ArtifactEntry, DesktopArtifact, DesktopUpdateCheck, DesktopUpdaterConfig, InstallerError,
    ReleaseManifest, SignedReleaseManifest, TrustedPublicKey, VerifyOptions,
    DESKTOP_INSTALLER_FILE_NAME, EMBEDDED_RELEASE_PUBLIC_KEYS, MANIFEST_SCHEMA_VERSION,
    MAX_ARTIFACT_BYTES,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use tempfile::TempDir;

type Routes = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

struct ReleaseServer {
    base_url: String,
    routes: Routes,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ReleaseServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let routes: Routes = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (served, stopping) = (Arc::clone(&routes), Arc::clone(&stop));
        let handle = thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = answer(stream, &served);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            routes,
            stop,
            handle: Some(handle),
        }
    }

    fn publish(&self, path: &str, body: Vec<u8>) -> String {
        self.routes.lock().unwrap().insert(path.to_string(), body);
        format!("{}{path}", self.base_url)
    }
}

fn answer(mut stream: TcpStream, routes: &Routes) -> std::io::Result<()> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        request.extend_from_slice(&chunk[..read]);
    }
    let request = String::from_utf8_lossy(&request).into_owned();
    let path = request.split_whitespace().nth(1).unwrap_or("/");
    let body = routes.lock().unwrap().get(path).cloned();
    let (status, body) = match body {
        Some(body) => ("200 OK", body),
        None => ("404 Not Found", Vec::new()),
    };
    let length = body.len();
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    )?;
    stream.write_all(&body)
}

impl Drop for ReleaseServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct Signer {
    pkcs8: Vec<u8>,
    trusted: TrustedPublicKey,
}

impl Signer {
    fn new() -> Self {
        let pair = generate_release_keypair().unwrap();
        Self {
            pkcs8: BASE64_STANDARD.decode(&pair.private_pkcs8_base64).unwrap(),
            trusted: TrustedPublicKey {
                key_id: pair.key_id.clone(),
                public_key_base64: pair.public_key_base64.clone(),
            },
        }
    }

    fn sign(&self, manifest: &ReleaseManifest) -> SignedReleaseManifest {
        sign_manifest(manifest, &self.pkcs8, &self.trusted.key_id).unwrap()
    }
}

fn cli_artifact() -> ArtifactEntry {
    ArtifactEntry {
        url: "https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.4/atrium-windows-x64.zip"
            .to_string(),
        sha256: "a".repeat(64),
        size_bytes: 1,
        binary_rel_path: "bin/atrium.exe".to_string(),
        ui_dir_rel_path: "ui-dist".to_string(),
    }
}

fn manifest(
    version: &str,
    channel: &str,
    desktop_windows_x64: Option<DesktopArtifact>,
) -> ReleaseManifest {
    ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        channel: channel.to_string(),
        version: version.to_string(),
        published_at: "2026-12-31T03:00:00Z".to_string(),
        release_notes: format!("ATRIUM v{version} ({channel})"),
        min_updater_version: None,
        artifacts: BTreeMap::from([("windows-x64".to_string(), cli_artifact())]),
        desktop_windows_x64,
    }
}

fn desktop_artifact(base_url: &str, bytes: &[u8]) -> DesktopArtifact {
    DesktopArtifact {
        url: format!("{base_url}/atrium-desktop-windows-x64-setup.exe"),
        sha256: sha256_hex(bytes),
        size_bytes: bytes.len() as u64,
    }
}

fn config(feed_url: &str, channel: &str, signer: &Signer) -> DesktopUpdaterConfig {
    DesktopUpdaterConfig {
        feed_url: feed_url.to_string(),
        channel: channel.to_string(),
        trusted_public_keys: vec![signer.trusted.clone()],
        allow_insecure_loopback_for_tests: true,
        updater_version: Some("0.1.0-beta.4".to_string()),
    }
}

fn loopback_options() -> VerifyOptions {
    VerifyOptions {
        allow_insecure_loopback_for_tests: true,
    }
}

#[test]
fn campo_desktop_e_aditivo_e_manifesto_antigo_continua_compativel() {
    let signer = Signer::new();
    let server = ReleaseServer::start();
    let installer = b"instalador sintetico";
    let desktop_url = format!("{}/atrium-desktop-windows-x64-setup.exe", server.base_url);
    let artifact = DesktopArtifact {
        url: desktop_url.clone(),
        sha256: sha256_hex(installer),
        size_bytes: installer.len() as u64,
    };
    let signed = signer.sign(&manifest("0.2.0", "stable", Some(artifact.clone())));
    let verified = verify_signed_manifest_with_options(
        &signed,
        std::slice::from_ref(&signer.trusted),
        loopback_options(),
    )
    .expect("manifesto com desktop válido");
    assert_eq!(verified.desktop_windows_x64, Some(artifact));

    let raw: serde_json::Value = serde_json::from_str(&signed.manifest_json).unwrap();
    assert_eq!(
        raw["desktop_windows_x64"]["url"],
        serde_json::Value::String(desktop_url)
    );

    // Cliente CLI antigo ignora o campo novo (serde default não nega campos desconhecidos).
    #[derive(serde::Deserialize)]
    struct LegacyManifest {
        schema_version: u32,
        channel: String,
        version: String,
        published_at: String,
        release_notes: String,
        artifacts: BTreeMap<String, ArtifactEntry>,
    }
    let legacy: LegacyManifest = serde_json::from_str(&signed.manifest_json).unwrap();
    assert_eq!(legacy.schema_version, MANIFEST_SCHEMA_VERSION);
    assert_eq!(legacy.channel, "stable");
    assert_eq!(legacy.version, "0.2.0");
    assert_eq!(legacy.published_at, "2026-12-31T03:00:00Z");
    assert_eq!(legacy.release_notes, "ATRIUM v0.2.0 (stable)");
    assert_eq!(legacy.artifacts.len(), 1);

    // Manifesto antigo (sem o campo) continua serializando sem a chave e verificando.
    let old_signed = signer.sign(&manifest("0.1.0", "stable", None));
    assert!(!old_signed.manifest_json.contains("desktop_windows_x64"));
    let old_verified = verify_signed_manifest(&old_signed, std::slice::from_ref(&signer.trusted))
        .expect("manifesto antigo continua válido");
    assert_eq!(old_verified.desktop_windows_x64, None);
}

#[test]
fn verificacao_rejeita_desktop_com_url_sha_tamanho_ou_assinatura_invalidos() {
    let signer = Signer::new();
    let trusted = std::slice::from_ref(&signer.trusted);
    let valid = desktop_artifact(
        "https://github.com/ricarossetto/atrium-rust/releases/download/v0.2.0",
        b"ok",
    );

    let mut http = valid.clone();
    http.url = "http://example.com/setup.exe".to_string();
    let signed = signer.sign(&manifest("0.2.0", "stable", Some(http)));
    assert!(verify_signed_manifest_with_options(&signed, trusted, loopback_options()).is_err());

    let mut bad_sha = valid.clone();
    bad_sha.sha256 = "xyz".to_string();
    let signed = signer.sign(&manifest("0.2.0", "stable", Some(bad_sha)));
    assert!(verify_signed_manifest_with_options(&signed, trusted, loopback_options()).is_err());

    let mut zero_size = valid.clone();
    zero_size.size_bytes = 0;
    let signed = signer.sign(&manifest("0.2.0", "stable", Some(zero_size)));
    assert!(verify_signed_manifest_with_options(&signed, trusted, loopback_options()).is_err());

    let mut huge = valid.clone();
    huge.size_bytes = MAX_ARTIFACT_BYTES + 1;
    let signed = signer.sign(&manifest("0.2.0", "stable", Some(huge)));
    assert!(verify_signed_manifest_with_options(&signed, trusted, loopback_options()).is_err());

    // Adulteração do instalador dentro do payload assinado invalida a assinatura.
    let signed = signer.sign(&manifest("0.2.0", "stable", Some(valid)));
    let mut tampered = signed.clone();
    tampered.manifest_json = tampered
        .manifest_json
        .replace("0.2.0", "0.2.1")
        .replace("setup.exe", "setup-2.exe");
    assert!(verify_signed_manifest_with_options(&tampered, trusted, loopback_options()).is_err());
    assert!(verify_signed_manifest(&signed, trusted).is_ok());
}

#[test]
fn check_for_desktop_update_verifica_assinatura_versao_canal_e_feed() {
    let signer = Signer::new();
    let server = ReleaseServer::start();
    let installer = b"nsis setup sintetico";
    let artifact = desktop_artifact(&server.base_url, installer);
    let feed_url = server.publish(
        "/manifest.signed.json",
        serde_json::to_vec(&signer.sign(&manifest("0.2.0", "stable", Some(artifact.clone()))))
            .unwrap(),
    );

    let available = check_for_desktop_update("0.1.0", &config(&feed_url, "stable", &signer))
        .expect("feed assinado válido");
    match available {
        DesktopUpdateCheck::UpdateAvailable {
            current_version,
            new_version,
            artifact: got,
            ..
        } => {
            assert_eq!(current_version, "0.1.0");
            assert_eq!(new_version, "0.2.0");
            assert_eq!(got, artifact);
        }
        other => panic!("esperado UpdateAvailable, obtido {other:?}"),
    }

    // Anti-downgrade: igual ou inferior => UpToDate.
    for current in ["0.2.0", "0.3.0"] {
        let check =
            check_for_desktop_update(current, &config(&feed_url, "stable", &signer)).unwrap();
        assert!(
            matches!(check, DesktopUpdateCheck::UpToDate { .. }),
            "versão {current} não deve atualizar: {check:?}"
        );
    }

    // Canal beta aceita estável; estável não aceita beta.
    let beta_feed = server.publish(
        "/beta.json",
        serde_json::to_vec(&signer.sign(&manifest("0.3.0-beta.1", "beta", Some(artifact))))
            .unwrap(),
    );
    assert!(matches!(
        check_for_desktop_update("0.2.0", &config(&beta_feed, "beta", &signer)).unwrap(),
        DesktopUpdateCheck::UpdateAvailable { .. }
    ));
    assert!(check_for_desktop_update("0.2.0", &config(&beta_feed, "stable", &signer)).is_err());

    // Sem o instalador desktop no manifesto => falha fechada.
    let no_desktop = server.publish(
        "/sem-desktop.json",
        serde_json::to_vec(&signer.sign(&manifest("0.2.0", "stable", None))).unwrap(),
    );
    let err = check_for_desktop_update("0.1.0", &config(&no_desktop, "stable", &signer))
        .expect_err("manifesto sem desktop deve falhar");
    assert!(err.to_string().contains("desktop_windows_x64"), "{err}");

    // Assinatura adulterada.
    let mut bad = signer.sign(&manifest("0.2.0", "stable", None));
    bad.manifest_json = bad.manifest_json.replace("0.2.0", "9.9.9");
    let tampered_feed = server.publish("/adulterado.json", serde_json::to_vec(&bad).unwrap());
    assert!(check_for_desktop_update("0.1.0", &config(&tampered_feed, "stable", &signer)).is_err());

    // JSON inválido no feed.
    let bad_json_feed = server.publish("/invalido.json", b"{nao-json".to_vec());
    assert!(check_for_desktop_update("0.1.0", &config(&bad_json_feed, "stable", &signer)).is_err());

    // Feed HTTP fora de loopback é recusado antes de qualquer rede.
    let err = check_for_desktop_update(
        "0.1.0",
        &config("http://example.com/manifest.signed.json", "stable", &signer),
    )
    .expect_err("HTTP fora de loopback deve falhar");
    assert!(matches!(err, InstallerError::InvalidManifest(_)), "{err:?}");

    // min_updater_version maior que o app atual.
    let mut future = manifest("0.2.0", "stable", None);
    future.min_updater_version = Some("9.0.0".to_string());
    let future_feed = server.publish(
        "/futuro.json",
        serde_json::to_vec(&signer.sign(&future)).unwrap(),
    );
    let err = check_for_desktop_update("0.1.0", &config(&future_feed, "stable", &signer))
        .expect_err("min_updater_version deve ser exigido");
    assert!(err.to_string().contains("mínimo exigido"), "{err}");

    // Estável não aceita pré-release.
    let pre_stable = manifest("0.2.0-beta.1", "stable", None);
    let pre_feed = server.publish(
        "/pre-stable.json",
        serde_json::to_vec(&signer.sign(&pre_stable)).unwrap(),
    );
    assert!(check_for_desktop_update("0.1.0", &config(&pre_feed, "stable", &signer)).is_err());
}

#[test]
fn stage_desktop_installer_confere_sha256_tamanho_e_grava_atomicamente() {
    let server = ReleaseServer::start();
    let bytes = b"conteudo sintetico do instalador NSIS";
    let artifact = desktop_artifact(&server.base_url, bytes);
    server.publish("/atrium-desktop-windows-x64-setup.exe", bytes.to_vec());
    let tmp = TempDir::new().unwrap();
    let dest = tmp.path().join("updates").join(DESKTOP_INSTALLER_FILE_NAME);

    let staged = stage_desktop_installer(&artifact, true, &dest).expect("staging válido");
    assert_eq!(staged, dest);
    assert_eq!(fs::read(&dest).unwrap(), bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = fs::metadata(dest.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    // SHA-256 divergente não deixa arquivo no destino.
    let wrong_sha_dest = tmp.path().join("updates").join("sha-errado.exe");
    let mut wrong_sha = artifact.clone();
    wrong_sha.sha256 = "b".repeat(64);
    let err = stage_desktop_installer(&wrong_sha, true, &wrong_sha_dest)
        .expect_err("SHA-256 divergente deve falhar");
    assert!(matches!(err, InstallerError::Archive(_)), "{err:?}");
    assert!(!wrong_sha_dest.exists());

    // Tamanho divergente do declarado no manifesto assinado.
    let wrong_size_dest = tmp.path().join("updates").join("tamanho-errado.exe");
    let mut wrong_size = artifact;
    wrong_size.size_bytes += 1;
    let err = stage_desktop_installer(&wrong_size, true, &wrong_size_dest)
        .expect_err("tamanho divergente deve falhar");
    assert!(matches!(err, InstallerError::Archive(_)), "{err:?}");
    assert!(!wrong_size_dest.exists());

    // URL loopback só é aceita quando explicitamente permitida em teste.
    let mut denied = wrong_sha;
    denied.sha256 = sha256_hex(bytes);
    assert!(stage_desktop_installer(&denied, false, &tmp.path().join("negado.exe")).is_err());
    assert!(!tmp.path().join("negado.exe").exists());
}

#[test]
fn canal_padrao_e_chave_embutida_sao_reaproveitados_do_cli() {
    assert_eq!(desktop_channel_for_version("0.2.0").unwrap(), "stable");
    assert_eq!(desktop_channel_for_version("0.1.0-beta.4").unwrap(), "beta");
    assert!(desktop_channel_for_version("nao-semver").is_err());
    assert_eq!(
        resolve_desktop_update_feed_url("0.2.0", false).unwrap(),
        "https://github.com/ricarossetto/atrium-rust/releases/latest/download/manifest.signed.json"
    );
    let keys = with_embedded_release_keys(Vec::new());
    assert_eq!(keys.len(), EMBEDDED_RELEASE_PUBLIC_KEYS.len());
    assert_eq!(keys[0].key_id, EMBEDDED_RELEASE_PUBLIC_KEYS[0].0);
    assert_eq!(keys[0].public_key_base64, EMBEDDED_RELEASE_PUBLIC_KEYS[0].1);
}

#[test]
fn resolvedor_movel_beta_escolhe_maior_semver_ignora_rascunhos_e_tags_invalidas() {
    let body = br#"[
        {"tag_name":"v0.1.0-beta.4","draft":false},
        {"tag_name":"v0.1.0-beta.10","draft":false},
        {"tag_name":"v0.1.0-beta.5","draft":false},
        {"tag_name":"v0.1.0-beta.99","draft":true},
        {"tag_name":"nao-semver","draft":false},
        {"tag_name":"0.2.0","draft":false}
    ]"#;
    assert_eq!(
        parse_latest_release_manifest_url(body).unwrap(),
        "https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.10/manifest.signed.json"
    );
    assert!(parse_latest_release_manifest_url(b"[]").is_err());
    assert!(parse_latest_release_manifest_url(b"{").is_err());

    let server = ReleaseServer::start();
    let api_url = server.publish(
        "/releases",
        br#"[{"tag_name":"v0.1.0-beta.4","draft":false},{"tag_name":"v0.1.0-beta.5","draft":false}]"#
            .to_vec(),
    );
    assert_eq!(
        resolve_desktop_update_feed_url_with_api("0.1.0-beta.4", &api_url, true).unwrap(),
        "https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.5/manifest.signed.json"
    );
    let err = resolve_latest_release_manifest_url_from_api(
        &server.publish("/empty", b"[]".to_vec()),
        true,
    )
    .expect_err("lista vazia deve falhar");
    assert!(err.to_string().contains("SemVer válida"), "{err}");
    assert!(resolve_latest_release_manifest_url_from_api(
        &server.publish("/quebrado", b"{".to_vec()),
        true
    )
    .is_err());
    assert!(
        resolve_latest_release_manifest_url_from_api("http://example.com/releases", true).is_err()
    );
}

#[test]
fn resolvedor_beta_pagina_listagem_volumosa_e_escolhe_maior_semver() {
    let server = ReleaseServer::start();
    // Cada página tem 5 releases completas (~600 KiB); a listagem total passa
    // do antigo limite de 512 KiB e só é encontrada paginando.
    let padding = "x".repeat(120_000);
    let page1 = serde_json::json!([
        {"tag_name": "v0.1.0-beta.4", "draft": false, "body": padding.clone()},
        {"tag_name": "v0.1.0-beta.3", "draft": false, "body": padding.clone()},
        {"tag_name": "v0.1.0-beta.2", "draft": false, "body": padding.clone()},
        {"tag_name": "v0.1.0-beta.1", "draft": false, "body": padding.clone()},
        {"tag_name": "v0.0.9", "draft": false, "body": padding.clone()}
    ])
    .to_string();
    assert!(
        page1.len() > 512 * 1024,
        "página 1 precisa exceder o limite antigo"
    );
    let page2 = serde_json::json!([
        {"tag_name": "v0.1.0-beta.5", "draft": false},
        {"tag_name": "v9.9.9", "draft": true}
    ])
    .to_string();
    server.publish("/releases?per_page=5", page1.into_bytes());
    server.publish("/releases?per_page=5&page=2", page2.into_bytes());
    let api_url = format!("{}/releases?per_page=5", server.base_url);
    assert_eq!(
        resolve_latest_release_manifest_url_from_api(&api_url, true).unwrap(),
        "https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.5/manifest.signed.json"
    );
}

#[test]
fn erro_de_rede_nao_expoe_query_fragmento_ou_userinfo() {
    let server = ReleaseServer::start();
    let feed_url = format!(
        "{}/manifest.signed.json?token=SEGREDO#frag",
        server.base_url
    );
    let err = fetch_and_verify_manifest(&feed_url, &[], true).expect_err("404 deve falhar");
    let text = err.to_string();
    assert!(text.contains("/manifest.signed.json"), "{text}");
    assert!(!text.contains("SEGREDO"), "{text}");
    assert!(!text.contains("frag"), "{text}");

    let userinfo = "https://user:senha@example.com/feed.json?token=SEGREDO#frag";
    let err = validate_release_url(userinfo, false).expect_err("userinfo/URL inválida");
    let text = err.to_string();
    assert!(!text.contains("senha"), "{text}");
    assert!(!text.contains("SEGREDO"), "{text}");
    assert!(!text.contains("frag"), "{text}");
}
