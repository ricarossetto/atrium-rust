//! E3/E4: SHA-256 obrigatório em pacote local e chave oficial embutida.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use atrium_installer::{
    compute_key_id, extract_verified_bundle, pack_release_bundle_with_version,
    resolve_local_bundle_sha256, sha256_hex, with_embedded_release_keys, TargetPlatform,
    TrustedPublicKey, EMBEDDED_RELEASE_PUBLIC_KEYS, SHA256SUMS_FILE,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use tempfile::TempDir;

const VERSION: &str = "0.1.0-beta.2";

struct Bundle {
    tmp: TempDir,
    zip: PathBuf,
    sha256: String,
}

impl Bundle {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let ui = tmp.path().join("ui");
        fs::create_dir_all(&ui).unwrap();
        fs::write(ui.join("index.html"), "<!doctype html>").unwrap();
        let pkg = tmp.path().join("pkg");
        fs::create_dir_all(&pkg).unwrap();
        let zip = pkg.join("atrium-teste.zip");
        let packed = pack_release_bundle_with_version(
            &PathBuf::from(env!("CARGO_BIN_EXE_atrium-installer")),
            &ui,
            &zip,
            TargetPlatform::current().unwrap(),
            Some(VERSION),
        )
        .unwrap();
        Self {
            tmp,
            zip,
            sha256: packed.sha256,
        }
    }

    fn write_sums(&self, text: &str) {
        fs::write(self.zip.with_file_name(SHA256SUMS_FILE), text).unwrap();
    }

    fn install_dir(&self) -> PathBuf {
        self.tmp.path().join("install")
    }

    fn install(&self, extra: &[&str]) -> Output {
        let home = self.tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        Command::new(env!("CARGO_BIN_EXE_atrium-installer"))
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("LOCALAPPDATA", &home)
            .arg("install")
            .arg("--bundle")
            .arg(&self.zip)
            .arg("--install-dir")
            .arg(self.install_dir())
            .arg("--data-dir")
            .arg(self.tmp.path().join("data"))
            .arg("--bin-dir")
            .arg(self.tmp.path().join("bin"))
            .args(["--no-shortcuts", "--no-service", "--yes", "--json"])
            .args(extra)
            .output()
            .unwrap()
    }

    fn installed(&self) -> bool {
        self.install_dir().join("install-state.json").is_file()
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn recusa_pacote_local_sem_sha256_e_so_aceita_com_escape_explicito() {
    let bundle = Bundle::new();
    let denied = bundle.install(&[]);
    assert!(!denied.status.success());
    assert!(stderr(&denied).contains("--sha256"), "{}", stderr(&denied));
    assert!(
        !bundle.install_dir().exists() && !bundle.tmp.path().join("data").exists(),
        "a recusa não pode tocar o disco"
    );

    // SHA256SUMS.txt presente, mas sem a entrada deste pacote.
    bundle.write_sums(&format!("{}  outro.zip\n", bundle.sha256));
    assert!(!bundle.install(&[]).status.success());
    assert!(!bundle.installed());

    let escaped = bundle.install(&["--allow-unverified-bundle"]);
    assert!(escaped.status.success(), "{}", stderr(&escaped));
    assert!(stderr(&escaped).contains("AVISO"));
    assert!(bundle.installed());
}

#[test]
fn aceita_sha256_explicito_e_recusa_divergente() {
    let bundle = Bundle::new();
    let wrong = "0".repeat(64);
    for bad in [wrong.as_str(), "abc", ""] {
        let denied = bundle.install(&["--sha256", bad]);
        assert!(!denied.status.success(), "digest '{bad}' deveria falhar");
        assert!(!bundle.installed());
    }
    let upper = bundle.sha256.to_ascii_uppercase();
    let ok = bundle.install(&["--sha256", &upper]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    assert!(bundle.installed());
}

#[test]
fn aceita_sha256sums_adjacente_e_recusa_quando_o_hash_nao_bate() {
    let bundle = Bundle::new();
    // O escape não vale quando existe um digest e ele diverge.
    bundle.write_sums(&format!("{}  atrium-teste.zip\n", "0".repeat(64)));
    for extra in [&[][..], &["--allow-unverified-bundle"][..]] {
        let denied = bundle.install(extra);
        assert!(!denied.status.success());
        assert!(
            stderr(&denied).contains("divergente"),
            "{}",
            stderr(&denied)
        );
        assert!(!bundle.installed());
    }

    bundle.write_sums(&format!(
        "{}  outro.zip\n{}  atrium-teste.zip\n",
        "1".repeat(64),
        bundle.sha256
    ));
    let ok = bundle.install(&[]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    assert!(bundle.installed());
}

#[test]
fn sha256sums_tolera_modo_binario_e_crlf_e_recusa_entradas_ambiguas() {
    let bundle = Bundle::new();
    let sha = &bundle.sha256;
    let resolve = || resolve_local_bundle_sha256(&bundle.zip, None, false);
    for line in [
        format!("{sha} *atrium-teste.zip\r\n"),
        format!("{sha}  ./atrium-teste.zip\n"),
        format!("{sha}  atrium-teste.zip"),
    ] {
        bundle.write_sums(&line);
        assert_eq!(resolve().unwrap().as_ref(), Some(sha), "{line:?}");
    }
    for text in [
        format!(
            "{sha}  atrium-teste.zip\n{}  atrium-teste.zip\n",
            "0".repeat(64)
        ),
        "nao-hex  atrium-teste.zip\n".to_string(),
        format!("{sha}  x-atrium-teste.zip\n"),
    ] {
        bundle.write_sums(&text);
        assert!(resolve().is_err(), "{text:?}");
    }
}

#[test]
fn chave_oficial_embutida_e_ed25519_valida_e_confere_com_o_key_id() {
    assert_eq!(EMBEDDED_RELEASE_PUBLIC_KEYS.len(), 1);
    let (key_id, public_key) = EMBEDDED_RELEASE_PUBLIC_KEYS[0];
    let raw: [u8; 32] = STANDARD.decode(public_key).unwrap().try_into().unwrap();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&raw).unwrap();
    assert!(!key.is_weak());
    assert_eq!(key_id, "8db4df2b017c9837");
    assert_eq!(compute_key_id(&raw), key_id);
}

#[test]
fn chave_embutida_se_soma_sem_sobrepor_as_configuradas() {
    let (key_id, public_key) = EMBEDDED_RELEASE_PUBLIC_KEYS[0];
    let keys = with_embedded_release_keys(Vec::new());
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].public_key_base64, public_key);
    assert_eq!(with_embedded_release_keys(keys).len(), 1);
    let custom = TrustedPublicKey {
        key_id: "outra".to_string(),
        public_key_base64: "x".to_string(),
    };
    let keys = with_embedded_release_keys(vec![custom.clone()]);
    assert_eq!(keys[0], custom);
    assert_eq!(keys[1].key_id, key_id);
}

#[test]
fn release_pack_inclui_licenca_e_avisos_na_raiz() {
    let tmp = TempDir::new().unwrap();
    let ui = tmp.path().join("ui");
    fs::create_dir_all(&ui).unwrap();
    fs::write(ui.join("index.html"), "<!doctype html>").unwrap();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo = manifest_dir.ancestors().nth(2).unwrap();
    let platform = TargetPlatform::current().unwrap();
    let pack = |out: &str, files: &[PathBuf]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_atrium-installer"));
        cmd.args(["release-pack", "--json", "--version", VERSION])
            .args(["--platform", platform.id()])
            .arg("--binary")
            .arg(env!("CARGO_BIN_EXE_atrium-installer"))
            .arg("--ui-dist")
            .arg(&ui)
            .arg("--out")
            .arg(tmp.path().join(out));
        for file in files {
            cmd.arg("--include-file").arg(file);
        }
        cmd.output().unwrap()
    };

    let legais = [repo.join("LICENSE"), repo.join("NOTICE.md")];
    let out = pack("ok.zip", &legais);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = fs::read(tmp.path().join("ok.zip")).unwrap();
    let dest = tmp.path().join("extraido");
    extract_verified_bundle(&bytes, &sha256_hex(&bytes), &dest).unwrap();
    for name in ["LICENSE", "NOTICE.md"] {
        assert_eq!(
            fs::read(dest.join(name)).unwrap(),
            fs::read(repo.join(name)).unwrap()
        );
    }

    // Nome repetido ou reservado é recusado sem gravar o pacote.
    let reservado = tmp.path().join("bundle-meta.json");
    fs::write(&reservado, "{}").unwrap();
    assert!(!pack("ruim.zip", &[reservado]).status.success());
    assert!(!tmp.path().join("ruim.zip").exists());
}
