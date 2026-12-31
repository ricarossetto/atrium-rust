//! Item 196 (Madrugada 3): ciclo do cliente final `0.1.0-beta.1 -> 0.1.0-beta.2`.
//!
//! Instala o `.zip` pelo executável `atrium-installer` com o `SHA256SUMS.txt` ao
//! lado, atualiza por manifesto Ed25519 servido em loopback, tenta atualizações
//! adulteradas e reverte, conferindo o `data_dir` byte a byte em cada etapa.
//!
//! Só Unix: o aplicativo empacotado é um script `sh` que informa a versão e o
//! wrapper instalado é executado de verdade.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::SystemTime;

use atrium_installer::{
    apply_update, check_for_update, default_binary_health_probe, generate_release_keypair,
    load_install_state, pack_release_bundle_with_version, sign_manifest, ArtifactEntry,
    InstallerError, PackedArtifact, ReleaseManifest, SignedReleaseManifest, TargetPlatform,
    TrustedPublicKey, UpdateCheckResult, UpdaterConfig, MANIFEST_SCHEMA_VERSION,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use tempfile::TempDir;

const BETA_1: &str = "0.1.0-beta.1";
const BETA_2: &str = "0.1.0-beta.2";
const BETA_3: &str = "0.1.0-beta.3";

// ---------------------------------------------------------------------------
// Servidor de releases em loopback
// ---------------------------------------------------------------------------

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
        let addr = listener.local_addr().unwrap();
        let routes = Routes::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (served, stopping) = (Arc::clone(&routes), Arc::clone(&stop));
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.and_then(|stream| answer(stream, &served));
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
        let _ = TcpStream::connect(self.base_url.trim_start_matches("http://"));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Release sintética e chave de assinatura
// ---------------------------------------------------------------------------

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

/// Empacota um aplicativo que imprime a própria versão e o `data_dir` recebido.
fn pack(root: &Path, version: &str) -> (PathBuf, PackedArtifact) {
    let source = root.join(format!("fonte-{version}"));
    let ui = source.join("ui");
    fs::create_dir_all(&ui).unwrap();
    fs::write(ui.join("index.html"), format!("<!doctype html>{version}")).unwrap();
    let binary = source.join("atrium");
    fs::write(
        &binary,
        format!("#!/bin/sh\necho \"atrium {version} dados=${{ATRIUM_DATA_DIR:-}}\"\n"),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let bundles = root.join("downloads");
    fs::create_dir_all(&bundles).unwrap();
    let zip = bundles.join(format!("atrium-{version}.zip"));
    let platform = TargetPlatform::current().unwrap();
    let packed =
        pack_release_bundle_with_version(&binary, &ui, &zip, platform, Some(version)).unwrap();
    (zip, packed)
}

/// Mesmos campos que `release-installers.yml` publica.
fn manifest(version: &str, url: &str, packed: &PackedArtifact) -> ReleaseManifest {
    let platform = TargetPlatform::current().unwrap();
    ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        channel: "beta".to_string(),
        version: version.to_string(),
        published_at: "2026-12-22T03:00:00Z".to_string(),
        release_notes: format!("ATRIUM v{version} (beta)"),
        min_updater_version: None,
        artifacts: BTreeMap::from([(
            platform.id().to_string(),
            ArtifactEntry {
                url: url.to_string(),
                sha256: packed.sha256.clone(),
                size_bytes: packed.size_bytes,
                binary_rel_path: platform.default_binary_rel_path(),
                ui_dir_rel_path: "ui-dist".to_string(),
            },
        )]),
        desktop_windows_x64: None,
    }
}

// ---------------------------------------------------------------------------
// Instalação do cliente
// ---------------------------------------------------------------------------

/// Conteúdo, modo e data de modificação de um arquivo ou diretório.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    bytes: Option<Vec<u8>>,
    mode: u32,
    modified: SystemTime,
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Entry> {
    fn visit(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, Entry>) {
        let meta = fs::symlink_metadata(path).unwrap();
        out.insert(
            path.strip_prefix(root).unwrap().to_path_buf(),
            Entry {
                bytes: meta.is_file().then(|| fs::read(path).unwrap()),
                mode: meta.permissions().mode(),
                modified: meta.modified().unwrap(),
            },
        );
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                visit(root, &entry.unwrap().path(), out);
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(dir, dir, &mut out);
    out
}

struct Customer {
    install_dir: PathBuf,
    data_dir: PathBuf,
    bin_dir: PathBuf,
}

impl Customer {
    fn new(root: &Path) -> Self {
        Self {
            install_dir: root.join("ATRIUM App"),
            data_dir: root.join("dados do cofre"),
            bin_dir: root.join("bin"),
        }
    }

    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_atrium-installer"))
            .args(args)
            .arg("--install-dir")
            .arg(&self.install_dir)
            .output()
            .unwrap()
    }

    fn install(&self, zip: &Path) -> Output {
        self.cli(&[
            "install",
            "--bundle",
            zip.to_str().unwrap(),
            "--data-dir",
            self.data_dir.to_str().unwrap(),
            "--bin-dir",
            self.bin_dir.to_str().unwrap(),
            "--channel",
            "beta",
            "--no-shortcuts",
            "--no-service",
            "--yes",
        ])
    }

    /// Saída do comando `atrium` como o cliente o executa.
    fn run_app(&self) -> String {
        let output = Command::new(self.bin_dir.join("atrium"))
            .arg("--version")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    fn assert_active(&self, version: &str, step: &str) {
        let state = load_install_state(&self.install_dir).unwrap();
        assert_eq!(state.active_version, version, "{step}");
        let expected = format!("atrium {version} dados={}", self.data_dir.display());
        assert_eq!(self.run_app(), expected, "{step}");
    }

    fn releases(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.install_dir.join("releases"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn updater(&self, feed_url: String, trusted: &TrustedPublicKey) -> UpdaterConfig {
        UpdaterConfig {
            install_dir: self.install_dir.clone(),
            feed_url,
            channel: "beta".to_string(),
            trusted_public_keys: vec![trusted.clone()],
            auto_update_enabled: true,
            check_interval_minutes: 360,
            allow_insecure_loopback_for_tests: true,
            updater_version: None,
            allowed_release_hosts: Vec::new(),
        }
    }

    /// Verifica e aplica, como o atualizador real, a partir da versão ativa.
    fn update(&self, config: &UpdaterConfig) -> Result<String, InstallerError> {
        let state = load_install_state(&self.install_dir)?;
        let found = check_for_update(&state.active_version, state.platform, config)?;
        apply_update(&found, config, default_binary_health_probe)
            .map(|report| report.active_version)
    }
}

/// Bytes opacos com todos os valores possíveis, como um texto cifrado.
fn ciphertext(seed: u8, length: usize) -> Vec<u8> {
    let mut state = u32::from(seed) + 1;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

/// Cofre sintético: envelopes cifrados, anexos binários e subdiretórios.
fn write_vault(data_dir: &Path) {
    for (index, name) in [
        "app-state.json",
        "security.json",
        "judicial-credentials.json",
    ]
    .into_iter()
    .enumerate()
    {
        let seed = index as u8;
        let envelope = serde_json::json!({
            "version": 1,
            "algorithm": "aes-256-gcm",
            "iv": BASE64_STANDARD.encode(ciphertext(seed, 12)),
            "tag": BASE64_STANDARD.encode(ciphertext(seed + 10, 16)),
            "data": BASE64_STANDARD.encode(ciphertext(seed + 20, 40_000)),
        });
        write_private(&data_dir.join(name), envelope.to_string().as_bytes());
    }
    write_private(
        &data_dir.join("documents/ws/peça nº 1.bin"),
        &ciphertext(77, 200_000),
    );
    write_private(
        &data_dir.join("backups/antigo.json"),
        &ciphertext(78, 9_000),
    );
    write_private(&data_dir.join("vazio"), b"");
}

fn write_private(path: &Path, bytes: &[u8]) {
    let parent = path.parent().unwrap();
    if !parent.exists() {
        fs::create_dir_all(parent).unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn assert_ok(output: &Output) {
    assert!(output.status.success(), "{output:?}");
}

// ---------------------------------------------------------------------------
// Teste
// ---------------------------------------------------------------------------

#[test]
fn cliente_atualiza_de_beta_1_para_beta_2_e_reverte_sem_tocar_no_cofre() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let customer = Customer::new(root);
    let (zip_1, packed_1) = pack(root, BETA_1);
    let (zip_2, packed_2) = pack(root, BETA_2);
    let (zip_3, packed_3) = pack(root, BETA_3);
    let sums = zip_1.with_file_name("SHA256SUMS.txt");

    // 1. Instalação: sem SHA256SUMS.txt ou com digest errado, nada é instalado.
    let zip_name = zip_1.file_name().unwrap().to_str().unwrap().to_string();
    let refused = customer.install(&zip_1);
    assert!(!refused.status.success(), "{refused:?}");
    fs::write(&sums, format!("{}  {zip_name}\n", packed_2.sha256)).unwrap();
    let refused = customer.install(&zip_1);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(load_install_state(&customer.install_dir).is_err());
    fs::write(&sums, format!("{}  {zip_name}\n", packed_1.sha256)).unwrap();
    assert_ok(&customer.install(&zip_1));
    customer.assert_active(BETA_1, "instalação");

    // 2. Dados do cliente.
    write_vault(&customer.data_dir);
    let vault = snapshot(&customer.data_dir);
    assert!(vault.contains_key(Path::new("atrium.env")));
    assert_eq!(vault[Path::new("")].mode & 0o777, 0o700);

    // 3. Atualização assinada para a beta.2.
    let server = ReleaseServer::start();
    let signer = Signer::new();
    let zip_2_url = server.publish("/atrium-beta.2.zip", fs::read(&zip_2).unwrap());
    let manifest_2 = manifest(BETA_2, &zip_2_url, &packed_2);
    let publish = |name: &str, signed: &SignedReleaseManifest| {
        server.publish(name, serde_json::to_vec(signed).unwrap())
    };
    let feed_2 = publish("/beta.2.json", &signer.sign(&manifest_2));
    let config_2 = customer.updater(feed_2, &signer.trusted);
    let platform = TargetPlatform::current().unwrap();
    let found = check_for_update(BETA_1, platform, &config_2).unwrap();
    assert!(matches!(
        &found,
        UpdateCheckResult::UpdateAvailable { new_version, .. } if new_version == BETA_2
    ));
    assert_eq!(snapshot(&customer.data_dir), vault, "verificar não altera");
    customer.assert_active(BETA_1, "verificar não promove");

    let report = apply_update(&found, &config_2, default_binary_health_probe).unwrap();
    assert_eq!(report.previous_version, BETA_1);
    assert_eq!(report.active_version, BETA_2);
    assert_eq!(
        report.release_dir,
        customer.install_dir.join("releases").join(BETA_2)
    );
    customer.assert_active(BETA_2, "atualização");
    assert_eq!(customer.releases(), [BETA_1, BETA_2]);
    assert_eq!(snapshot(&customer.data_dir), vault, "cofre após atualizar");
    for older in [BETA_2, BETA_3, "0.1.0"] {
        let check = check_for_update(older, platform, &config_2).unwrap();
        assert!(
            matches!(check, UpdateCheckResult::UpToDate { .. }),
            "{older}"
        );
    }

    // 4. Atualizações adulteradas para a beta.3 falham fechado.
    let zip_3_bytes = fs::read(&zip_3).unwrap();
    let zip_3_url = server.publish("/atrium-beta.3.zip", zip_3_bytes.clone());
    let manifest_3 = manifest(BETA_3, &zip_3_url, &packed_3);
    let signed_3 = signer.sign(&manifest_3);
    let edited = |edit: &dyn Fn(&mut ArtifactEntry)| {
        let mut copy = manifest_3.clone();
        copy.artifacts.values_mut().for_each(edit);
        signer.sign(&copy)
    };

    let mut bad_signature = signed_3.clone();
    let mut raw = BASE64_STANDARD
        .decode(&bad_signature.signature_base64)
        .unwrap();
    raw[10] ^= 1;
    bad_signature.signature_base64 = BASE64_STANDARD.encode(raw);
    let mut bad_payload = signed_3.clone();
    bad_payload.manifest_json = bad_payload
        .manifest_json
        .replace(&packed_3.sha256, &packed_2.sha256);
    assert_ne!(bad_payload.manifest_json, signed_3.manifest_json);
    let mut forged = Signer::new();
    forged.trusted.key_id = signer.trusted.key_id.clone();
    let mut flipped = zip_3_bytes;
    let middle = flipped.len() / 2;
    flipped[middle] ^= 1;
    let flipped_url = server.publish("/adulterado.zip", flipped);
    let missing_url = format!("{}/sumiu.zip", server.base_url);
    let mut stable = manifest_3.clone();
    stable.channel = "stable".to_string();

    // (caso, manifesto, falha ainda na verificação?)
    let attacks = [
        ("assinatura adulterada", bad_signature, true),
        ("conteúdo assinado trocado", bad_payload, true),
        ("chave não confiável", forged.sign(&manifest_3), true),
        ("canal divergente", signer.sign(&stable), true),
        (
            "SHA-256 errado",
            edited(&|entry| entry.sha256 = "0".repeat(64)),
            false,
        ),
        (
            "pacote alterado no servidor",
            edited(&|entry| entry.url = flipped_url.clone()),
            false,
        ),
        (
            "tamanho divergente",
            edited(&|entry| entry.size_bytes += 1),
            false,
        ),
        (
            "pacote ausente",
            edited(&|entry| entry.url = missing_url.clone()),
            false,
        ),
    ];
    let installed = snapshot(&customer.install_dir.join("releases"));
    let state_file = customer.install_dir.join("install-state.json");
    let state_before = fs::read(&state_file).unwrap();
    for (index, (name, signed, at_check)) in attacks.iter().enumerate() {
        let feed = publish(&format!("/ataque-{index}.json"), signed);
        let config = customer.updater(feed, &signer.trusted);
        let check = check_for_update(BETA_2, platform, &config);
        assert_eq!(check.is_err(), *at_check, "{name}: {check:?}");
        let error = customer.update(&config).expect_err(name);
        customer.assert_active(BETA_2, name);
        assert_eq!(
            fs::read(&state_file).unwrap(),
            state_before,
            "{name}: {error}"
        );
        assert_eq!(
            snapshot(&customer.install_dir.join("releases")),
            installed,
            "{name}: releases intactas"
        );
        let staging = fs::read_dir(customer.install_dir.join("updates"));
        assert_eq!(
            staging.map_or(0, Iterator::count),
            0,
            "{name}: sobras em updates/"
        );
        assert_eq!(snapshot(&customer.data_dir), vault, "{name}: cofre");
    }

    // 5. Rollback pelo executável e nova atualização em seguida.
    assert_ok(&customer.cli(&["rollback", "--reason", "teste"]));
    customer.assert_active(BETA_1, "rollback");
    let state = load_install_state(&customer.install_dir).unwrap();
    assert_eq!(state.rolled_back_from.as_deref(), Some(BETA_2));
    assert_eq!(customer.releases(), [BETA_1, BETA_2]);
    assert_eq!(snapshot(&customer.data_dir), vault, "cofre após rollback");

    assert_eq!(customer.update(&config_2).unwrap(), BETA_2);
    customer.assert_active(BETA_2, "nova atualização");
    let config_3 = customer.updater(publish("/beta.3.json", &signed_3), &signer.trusted);
    assert_eq!(customer.update(&config_3).unwrap(), BETA_3);
    customer.assert_active(BETA_3, "beta.3 legítima");
    assert_eq!(customer.releases(), [BETA_2, BETA_3]);
    assert_eq!(snapshot(&customer.data_dir), vault, "cofre ao final");
}
