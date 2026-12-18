//! Apoio de testes para geração sintética de PKI/PFX em `TempDir` via `openssl`
//! (zero arquivos `.pem`/`.key`/`.pfx` no repositório e zero crates extras).
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

pub const SYNTHETIC_PFX_PASSWORD: &str = "Senha-A1-Sintetica-9988!";
pub const SYNTHETIC_WRONG_PASSWORD: &str = "Senha-Errada-A1-0000!";
pub const SYNTHETIC_HOLDER_CPF: &str = "12345678901";

pub struct SyntheticPki {
    pub _temp: TempDir,
    pub ca_cert_pem: PathBuf,
    pub ca_cert_der: Vec<u8>,
    pub server_cert_pem: PathBuf,
    pub server_key_pem: PathBuf,
    pub client_pfx: Vec<u8>,
    pub client_pfx_nokeys: Vec<u8>,
    pub expired_pfx: Vec<u8>,
    pub large_pfx: Vec<u8>,
}

fn run_openssl(args: &[&str], envs: &[(&str, &str)], context: &str) {
    let mut cmd = Command::new("openssl");
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .unwrap_or_else(|err| panic!("falha ao executar openssl ({context}): {err}"));
    assert!(
        output.status.success(),
        "openssl falhou ({context}): {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("caminho UTF-8 temporário")
}

pub fn generate_synthetic_pki() -> SyntheticPki {
    let temp = tempfile::tempdir().expect("tempdir pki");
    let dir = temp.path();
    let ca_key = dir.join("ca.key");
    let ca_cert_pem = dir.join("ca.crt");
    let ca_cert_der_path = dir.join("ca.der");
    let ca_db = dir.join("index.txt");
    let ca_serial = dir.join("serial");
    let ca_newcerts = dir.join("newcerts");
    fs::create_dir_all(&ca_newcerts).expect("newcerts");
    fs::write(&ca_db, b"").expect("index");
    fs::write(&ca_serial, b"1000\n").expect("serial");

    let ca_cnf = dir.join("ca.cnf");
    fs::write(
        &ca_cnf,
        format!(
            "[ ca ]\n\
             default_ca = CA_default\n\
             [ CA_default ]\n\
             dir = {}\n\
             database = $dir/index.txt\n\
             new_certs_dir = $dir/newcerts\n\
             serial = $dir/serial\n\
             certificate = $dir/ca.crt\n\
             private_key = $dir/ca.key\n\
             default_md = sha256\n\
             policy = policy_any\n\
             copy_extensions = copy\n\
             unique_subject = no\n\
             [ policy_any ]\n\
             countryName = optional\n\
             organizationName = optional\n\
             commonName = supplied\n",
            path_str(dir)
        ),
    )
    .expect("ca.cnf");

    // CA raiz sintética (EC P-256).
    run_openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-out",
            path_str(&ca_key),
        ],
        &[],
        "gen ca key",
    );
    run_openssl(
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            path_str(&ca_key),
            "-sha256",
            "-days",
            "30",
            "-subj",
            "/CN=AC Raiz Sintetica ATRIUM/O=ATRIUM Testes/C=BR",
            "-out",
            path_str(&ca_cert_pem),
        ],
        &[],
        "self-sign ca",
    );
    run_openssl(
        &[
            "x509",
            "-in",
            path_str(&ca_cert_pem),
            "-outform",
            "DER",
            "-out",
            path_str(&ca_cert_der_path),
        ],
        &[],
        "ca der",
    );

    // Certificado servidor TLS com IP SAN 127.0.0.1.
    let server_key_pem = dir.join("server.key");
    let server_csr = dir.join("server.csr");
    let server_cert_pem = dir.join("server.crt");
    let server_ext = dir.join("server.ext");
    fs::write(
        &server_ext,
        "basicConstraints=CA:FALSE\n\
         keyUsage=digitalSignature,keyEncipherment\n\
         extendedKeyUsage=serverAuth\n\
         subjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .expect("server.ext");
    run_openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-out",
            path_str(&server_key_pem),
        ],
        &[],
        "gen server key",
    );
    run_openssl(
        &[
            "req",
            "-new",
            "-key",
            path_str(&server_key_pem),
            "-subj",
            "/CN=127.0.0.1/O=ATRIUM Testes/C=BR",
            "-out",
            path_str(&server_csr),
        ],
        &[],
        "server csr",
    );
    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            path_str(&server_csr),
            "-CA",
            path_str(&ca_cert_pem),
            "-CAkey",
            path_str(&ca_key),
            "-CAcreateserial",
            "-days",
            "30",
            "-sha256",
            "-extfile",
            path_str(&server_ext),
            "-out",
            path_str(&server_cert_pem),
        ],
        &[],
        "sign server cert",
    );

    // Certificado cliente A1 válido (EC P-256).
    let client_key = dir.join("client.key");
    let client_csr = dir.join("client.csr");
    let client_cert = dir.join("client.crt");
    let client_ext = dir.join("client.ext");
    fs::write(
        &client_ext,
        "basicConstraints=CA:FALSE\n\
         keyUsage=digitalSignature\n\
         extendedKeyUsage=clientAuth\n",
    )
    .expect("client.ext");
    let client_subj =
        format!("/CN=ADVOGADA SINTETICA TESTE:{SYNTHETIC_HOLDER_CPF}/O=ICP-Sintetico/C=BR");
    run_openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-out",
            path_str(&client_key),
        ],
        &[],
        "gen client key",
    );
    run_openssl(
        &[
            "req",
            "-new",
            "-key",
            path_str(&client_key),
            "-subj",
            &client_subj,
            "-out",
            path_str(&client_csr),
        ],
        &[],
        "client csr",
    );
    run_openssl(
        &[
            "ca",
            "-batch",
            "-config",
            path_str(&ca_cnf),
            "-startdate",
            "20240101000000Z",
            "-enddate",
            "20350101000000Z",
            "-extfile",
            path_str(&client_ext),
            "-in",
            path_str(&client_csr),
            "-out",
            path_str(&client_cert),
        ],
        &[],
        "sign client cert",
    );

    let client_pfx_path = dir.join("client.pfx");
    run_openssl(
        &[
            "pkcs12",
            "-export",
            "-inkey",
            path_str(&client_key),
            "-in",
            path_str(&client_cert),
            "-certfile",
            path_str(&ca_cert_pem),
            "-out",
            path_str(&client_pfx_path),
            "-passout",
            "env:PFX_PASS",
        ],
        &[("PFX_PASS", SYNTHETIC_PFX_PASSWORD)],
        "export client pfx",
    );

    // PFX sem chave privada.
    let nokeys_pfx_path = dir.join("nokeys.pfx");
    run_openssl(
        &[
            "pkcs12",
            "-export",
            "-nokeys",
            "-in",
            path_str(&client_cert),
            "-out",
            path_str(&nokeys_pfx_path),
            "-passout",
            "env:PFX_PASS",
        ],
        &[("PFX_PASS", SYNTHETIC_PFX_PASSWORD)],
        "export nokeys pfx",
    );

    // Certificado cliente expirado.
    let exp_cert = dir.join("expired.crt");
    let exp_pfx_path = dir.join("expired.pfx");
    run_openssl(
        &[
            "ca",
            "-batch",
            "-config",
            path_str(&ca_cnf),
            "-startdate",
            "20200101000000Z",
            "-enddate",
            "20200201000000Z",
            "-extfile",
            path_str(&client_ext),
            "-in",
            path_str(&client_csr),
            "-out",
            path_str(&exp_cert),
        ],
        &[],
        "sign expired client cert",
    );
    run_openssl(
        &[
            "pkcs12",
            "-export",
            "-inkey",
            path_str(&client_key),
            "-in",
            path_str(&exp_cert),
            "-certfile",
            path_str(&ca_cert_pem),
            "-out",
            path_str(&exp_pfx_path),
            "-passout",
            "env:PFX_PASS",
        ],
        &[("PFX_PASS", SYNTHETIC_PFX_PASSWORD)],
        "export expired pfx",
    );

    // PFX válido maior (RSA-2048) para exercitar recusa 413 com teto reduzido.
    let rsa_key = dir.join("large.key");
    let rsa_csr = dir.join("large.csr");
    let rsa_cert = dir.join("large.crt");
    let rsa_pfx_path = dir.join("large.pfx");
    run_openssl(
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            path_str(&rsa_key),
        ],
        &[],
        "gen rsa key",
    );
    run_openssl(
        &[
            "req",
            "-new",
            "-key",
            path_str(&rsa_key),
            "-subj",
            "/CN=ADVOGADO RSA TESTE:98765432100/O=ICP-Sintetico/C=BR",
            "-out",
            path_str(&rsa_csr),
        ],
        &[],
        "rsa csr",
    );
    run_openssl(
        &[
            "ca",
            "-batch",
            "-config",
            path_str(&ca_cnf),
            "-startdate",
            "20240101000000Z",
            "-enddate",
            "20350101000000Z",
            "-extfile",
            path_str(&client_ext),
            "-in",
            path_str(&rsa_csr),
            "-out",
            path_str(&rsa_cert),
        ],
        &[],
        "sign rsa cert",
    );
    run_openssl(
        &[
            "pkcs12",
            "-export",
            "-inkey",
            path_str(&rsa_key),
            "-in",
            path_str(&rsa_cert),
            "-certfile",
            path_str(&ca_cert_pem),
            "-out",
            path_str(&rsa_pfx_path),
            "-passout",
            "env:PFX_PASS",
        ],
        &[("PFX_PASS", SYNTHETIC_PFX_PASSWORD)],
        "export rsa pfx",
    );

    SyntheticPki {
        ca_cert_der: fs::read(&ca_cert_der_path).expect("ler ca der"),
        client_pfx: fs::read(&client_pfx_path).expect("ler client pfx"),
        client_pfx_nokeys: fs::read(&nokeys_pfx_path).expect("ler nokeys pfx"),
        expired_pfx: fs::read(&exp_pfx_path).expect("ler expired pfx"),
        large_pfx: fs::read(&rsa_pfx_path).expect("ler rsa pfx"),
        ca_cert_pem,
        server_cert_pem,
        server_key_pem,
        _temp: temp,
    }
}
