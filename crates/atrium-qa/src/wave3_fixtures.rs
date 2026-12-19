//! Fixtures e geradores sintéticos para a cobertura QA Wave 3.
//!
//! Todos os dados são 100% sintéticos, determinísticos e livres de rede externa.
//! Zero `unwrap`/`expect`/`panic!`/`unsafe` neste módulo.

use std::fs;
use std::path::Path;
use std::process::Command;

use atrium_security::base64_encode;
use serde_json::{json, Value};

use crate::corpus;
use crate::rng::DeterministicRng;

/// Carimbo temporal fixo (2026-01-15T12:00:00.000Z) para testes Wave 3.
pub const WAVE3_NOW_MS: i64 = 1_768_478_400_000;
/// Mesmo instante em segundos Unix.
pub const WAVE3_NOW_SECS: i64 = 1_768_478_400;

/// Senha sintética usada apenas em PFX de teste gerados em runtime.
pub const SYNTHETIC_PFX_PASSWORD: &str = "Senha-A1-Wave3-Sintetica-9901!";

// ---------------------------------------------------------------------------
// Helpers ASN.1 DER/BER puros (para re-empacotar PFX sintético e fuzzing BER)
// ---------------------------------------------------------------------------

/// Codifica o comprimento DER de `len` bytes.
pub fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else if len <= 0xff_ffff {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    } else {
        vec![
            0x84,
            (len >> 24) as u8,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]
    }
}

/// Codifica um TLV DER de comprimento definido.
pub fn tlv_def(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

/// Codifica um TLV BER construído de comprimento indefinido (`0x80 ... 0x00 0x00`).
pub fn tlv_indef(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag | 0x20);
    out.push(0x80);
    out.extend_from_slice(body);
    out.extend_from_slice(&[0x00, 0x00]);
    out
}

/// Divide `data` em chunks `OCTET STRING` (`0x04`) dentro de um container BER.
pub fn ber_chunked_octet_body(data: &[u8], chunk_size: usize) -> Vec<u8> {
    let step = chunk_size.max(1);
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for chunk in data.chunks(step) {
        out.extend_from_slice(&tlv_def(0x04, chunk));
    }
    out
}

/// Codifica `data` como `OCTET STRING` construído (`0x24`) com `0x80 ... 0x00 0x00`.
pub fn ber_octet_24_indef(data: &[u8], chunk_size: usize) -> Vec<u8> {
    tlv_indef(0x24, &ber_chunked_octet_body(data, chunk_size))
}

/// Codifica `data` como `[0]` implícito construído (`0xa0`) com `0x80 ... 0x00 0x00`.
pub fn ber_implicit_a0_indef(data: &[u8], chunk_size: usize) -> Vec<u8> {
    tlv_indef(0xa0, &ber_chunked_octet_body(data, chunk_size))
}

struct DerElem<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
}

fn read_der_elem<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<DerElem<'a>, String> {
    let start = *pos;
    let tag = *bytes
        .get(*pos)
        .ok_or_else(|| "DER truncado ao ler tag".to_string())?;
    *pos += 1;
    let first_len = *bytes
        .get(*pos)
        .ok_or_else(|| "DER truncado ao ler comprimento".to_string())?;
    *pos += 1;
    let len = if first_len < 0x80 {
        usize::from(first_len)
    } else if first_len == 0x80 {
        return Err("entrada já está em comprimento indefinido".to_string());
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 {
            return Err("comprimento DER longo inválido".to_string());
        }
        let mut acc = 0usize;
        for _ in 0..count {
            let b = *bytes
                .get(*pos)
                .ok_or_else(|| "DER truncado no comprimento longo".to_string())?;
            *pos += 1;
            acc = acc
                .checked_shl(8)
                .and_then(|v| v.checked_add(usize::from(b)))
                .ok_or_else(|| "overflow de comprimento DER".to_string())?;
        }
        acc
    };
    let end = pos
        .checked_add(len)
        .ok_or_else(|| "overflow de offset DER".to_string())?;
    let value = bytes
        .get(*pos..end)
        .ok_or_else(|| "DER truncado no valor".to_string())?;
    *pos = end;
    let raw = bytes
        .get(start..end)
        .ok_or_else(|| "DER truncado no raw".to_string())?;
    Ok(DerElem { tag, value, raw })
}

fn split_der_children(bytes: &[u8]) -> Result<Vec<DerElem<'_>>, String> {
    let mut pos = 0usize;
    let mut items = Vec::new();
    while pos < bytes.len() {
        items.push(read_der_elem(bytes, &mut pos)?);
    }
    Ok(items)
}

fn reencode_mac_data_ber(mac_value: &[u8], chunk_size: usize) -> Result<Vec<u8>, String> {
    let parts = split_der_children(mac_value)?;
    if parts.len() < 2 || parts[0].tag != 0x30 || parts[1].tag != 0x04 {
        return Err("macData DER inesperado".to_string());
    }
    let di_parts = split_der_children(parts[0].value)?;
    if di_parts.len() != 2 || di_parts[0].tag != 0x30 || di_parts[1].tag != 0x04 {
        return Err("DigestInfo DER inesperado".to_string());
    }
    let mut di_body = Vec::new();
    di_body.extend_from_slice(&tlv_indef(0x30, di_parts[0].value));
    di_body.extend_from_slice(&ber_octet_24_indef(di_parts[1].value, chunk_size.min(8)));
    let mut mac_body = Vec::new();
    mac_body.extend_from_slice(&tlv_indef(0x30, &di_body));
    mac_body.extend_from_slice(&ber_octet_24_indef(parts[1].value, chunk_size.min(8)));
    for extra in &parts[2..] {
        mac_body.extend_from_slice(extra.raw);
    }
    Ok(tlv_indef(0x30, &mac_body))
}

fn reencode_safe_content_info_ber(ci_value: &[u8], chunk_size: usize) -> Result<Vec<u8>, String> {
    let parts = split_der_children(ci_value)?;
    if parts.len() != 2 || parts[0].tag != 0x06 || parts[1].tag != 0xa0 {
        return Ok(tlv_indef(0x30, ci_value));
    }
    let oid = parts[0].raw;
    let inner_vec = split_der_children(parts[1].value)?;
    if inner_vec.len() != 1 {
        return Ok(tlv_indef(0x30, ci_value));
    }
    let inner = &inner_vec[0];
    let wrapped_ctx = match inner.tag {
        // ContentInfo.data -> [0] EXPLICIT OCTET STRING (0x24 chunked)
        0x04 => tlv_indef(0xa0, &ber_octet_24_indef(inner.value, chunk_size)),
        // ContentInfo.encryptedData -> EncryptedData SEQUENCE
        0x30 => {
            let ed_parts = split_der_children(inner.value)?;
            if ed_parts.len() == 2 && ed_parts[0].tag == 0x02 && ed_parts[1].tag == 0x30 {
                let eci_parts = split_der_children(ed_parts[1].value)?;
                let mut eci_body = Vec::new();
                for eci_item in &eci_parts {
                    if eci_item.tag == 0x80 || eci_item.tag == 0xa0 {
                        // [0] IMPLICIT OCTET STRING -> 0xa0 construído chunked!
                        eci_body
                            .extend_from_slice(&ber_implicit_a0_indef(eci_item.value, chunk_size));
                    } else {
                        eci_body.extend_from_slice(eci_item.raw);
                    }
                }
                let mut ed_body = Vec::new();
                ed_body.extend_from_slice(ed_parts[0].raw);
                ed_body.extend_from_slice(&tlv_indef(0x30, &eci_body));
                tlv_indef(0xa0, &tlv_indef(0x30, &ed_body))
            } else {
                parts[1].raw.to_vec()
            }
        }
        _ => parts[1].raw.to_vec(),
    };
    let mut out = Vec::with_capacity(oid.len() + wrapped_ctx.len());
    out.extend_from_slice(oid);
    out.extend_from_slice(&wrapped_ctx);
    Ok(tlv_indef(0x30, &out))
}

/// Re-empacota um PFX DER válido em BER indefinido (`0x30 0x80`, `0xa0 0x80`, `0x24 0x80`).
///
/// Quando `rewrite_inner_safes` é `false`, os bytes internos de `authSafe` são
/// preservados bit a bit para manter válido o `macData` original do OpenSSL.
/// Quando `true` (apropriado para PFX `-nomac`), os `EncryptedContentInfo`
/// internos também são convertidos para `[0]` implícito construído (`0xa0 0x80`)
/// e `Data` para `0x24 0x80`, exercitando ambos os caminhos BER chunked.
pub fn reencode_pfx_der_to_ber(
    der_pfx: &[u8],
    chunk_size: usize,
    rewrite_inner_safes: bool,
) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let pfx = read_der_elem(der_pfx, &mut pos)?;
    if pfx.tag != 0x30 || pos != der_pfx.len() {
        return Err("raiz do PFX DER inválida".to_string());
    }
    let top = split_der_children(pfx.value)?;
    if top.len() < 2 || top[0].tag != 0x02 || top[1].tag != 0x30 {
        return Err("estrutura PFX DER inesperada".to_string());
    }

    let auth_safe_parts = split_der_children(top[1].value)?;
    if auth_safe_parts.len() != 2
        || auth_safe_parts[0].tag != 0x06
        || auth_safe_parts[1].tag != 0xa0
    {
        return Err("authSafe ContentInfo DER inesperado".to_string());
    }
    let ctx_parts = split_der_children(auth_safe_parts[1].value)?;
    if ctx_parts.len() != 1 || ctx_parts[0].tag != 0x04 {
        return Err("authSafe OCTET STRING DER inesperado".to_string());
    }
    let safes_payload = if rewrite_inner_safes {
        let mut s_pos = 0usize;
        let safes_seq = read_der_elem(ctx_parts[0].value, &mut s_pos)?;
        if safes_seq.tag != 0x30 {
            return Err("AuthenticatedSafe DER inesperado".to_string());
        }
        let cis = split_der_children(safes_seq.value)?;
        let mut safes_body = Vec::new();
        for ci in cis {
            if ci.tag == 0x30 {
                safes_body
                    .extend_from_slice(&reencode_safe_content_info_ber(ci.value, chunk_size)?);
            } else {
                safes_body.extend_from_slice(ci.raw);
            }
        }
        tlv_indef(0x30, &safes_body)
    } else {
        ctx_parts[0].value.to_vec()
    };

    let mut auth_safe_body = Vec::new();
    auth_safe_body.extend_from_slice(auth_safe_parts[0].raw);
    auth_safe_body.extend_from_slice(&tlv_indef(
        0xa0,
        &ber_octet_24_indef(&safes_payload, chunk_size),
    ));

    let mut pfx_body = Vec::new();
    pfx_body.extend_from_slice(top[0].raw);
    pfx_body.extend_from_slice(&tlv_indef(0x30, &auth_safe_body));
    if let Some(mac) = top.get(2) {
        if mac.tag == 0x30 {
            pfx_body.extend_from_slice(&reencode_mac_data_ber(mac.value, chunk_size)?);
        } else {
            pfx_body.extend_from_slice(mac.raw);
        }
    }
    Ok(tlv_indef(0x30, &pfx_body))
}

fn run_openssl_cmd(args: &[&str], envs: &[(&str, &str)], context: &str) -> Result<(), String> {
    let mut cmd = Command::new("openssl");
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .map_err(|err| format!("falha ao executar openssl ({context}): {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "openssl falhou ({context}): {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

fn path_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| "caminho temporário não UTF-8".to_string())
}

/// Gera em diretório temporário (removido ao final) um PFX DER sintético
/// assinado por CA efêmera EC P-256 usando `openssl` local (zero rede).
pub fn generate_synthetic_der_pfx(password: &str, nomac: bool) -> Result<Vec<u8>, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static PFX_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = PFX_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("atrium-qa-w3-pfx-{pid}-{nanos}-{seq}"));
    let result = (|| -> Result<Vec<u8>, String> {
        let newcerts = dir.join("newcerts");
        fs::create_dir_all(&newcerts).map_err(|e| format!("mkdir pfx tmp: {e}"))?;
        let ca_key = dir.join("ca.key");
        let ca_cert = dir.join("ca.crt");
        let ca_db = dir.join("index.txt");
        let ca_serial = dir.join("serial");
        let ca_cnf = dir.join("ca.cnf");
        fs::write(&ca_db, b"").map_err(|e| format!("index.txt: {e}"))?;
        fs::write(&ca_serial, b"1000\n").map_err(|e| format!("serial: {e}"))?;
        let dir_s = path_str(&dir)?;
        fs::write(
            &ca_cnf,
            format!(
                "[ ca ]\n\
                 default_ca = CA_default\n\
                 [ CA_default ]\n\
                 dir = {dir_s}\n\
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
                 commonName = supplied\n"
            ),
        )
        .map_err(|e| format!("ca.cnf: {e}"))?;
        run_openssl_cmd(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-out",
                path_str(&ca_key)?,
            ],
            &[],
            "gen ca key",
        )?;
        run_openssl_cmd(
            &[
                "req",
                "-new",
                "-x509",
                "-key",
                path_str(&ca_key)?,
                "-sha256",
                "-days",
                "30",
                "-subj",
                "/CN=AC Raiz Sintetica Wave3/O=ATRIUM Testes/C=BR",
                "-out",
                path_str(&ca_cert)?,
            ],
            &[],
            "self-sign ca",
        )?;
        let client_key = dir.join("client.key");
        let client_csr = dir.join("client.csr");
        let client_cert = dir.join("client.crt");
        let client_ext = dir.join("client.ext");
        let client_pfx = dir.join("client.pfx");
        fs::write(
            &client_ext,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
        )
        .map_err(|e| format!("client.ext: {e}"))?;
        run_openssl_cmd(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-out",
                path_str(&client_key)?,
            ],
            &[],
            "gen client key",
        )?;
        run_openssl_cmd(
            &[
                "req",
                "-new",
                "-key",
                path_str(&client_key)?,
                "-subj",
                "/CN=ADVOGADA SINTETICA WAVE3:00000000191/O=ICP-Sintetico/C=BR",
                "-out",
                path_str(&client_csr)?,
            ],
            &[],
            "client csr",
        )?;
        run_openssl_cmd(
            &[
                "ca",
                "-batch",
                "-config",
                path_str(&ca_cnf)?,
                "-startdate",
                "20240101000000Z",
                "-enddate",
                "20350101000000Z",
                "-extfile",
                path_str(&client_ext)?,
                "-in",
                path_str(&client_csr)?,
                "-out",
                path_str(&client_cert)?,
            ],
            &[],
            "sign client cert",
        )?;
        let mut export_args = vec![
            "pkcs12",
            "-export",
            "-inkey",
            path_str(&client_key)?,
            "-in",
            path_str(&client_cert)?,
            "-certfile",
            path_str(&ca_cert)?,
            "-out",
            path_str(&client_pfx)?,
            "-passout",
            "env:PFX_PASS",
        ];
        if nomac {
            // OpenSSL 3 omite `pkcs7-encryptedData` com `-nomac` isolado; explicitar
            // `-certpbe AES-256-CBC` garante `0x80` interno para conversão em `0xa0 0x80 0x04`.
            export_args.extend(["-nomac", "-certpbe", "AES-256-CBC"]);
        }
        run_openssl_cmd(&export_args, &[("PFX_PASS", password)], "export pfx")?;
        fs::read(&client_pfx).map_err(|e| format!("ler client.pfx: {e}"))
    })();
    let _ = fs::remove_dir_all(&dir);
    result
}

/// Gera envelope BER adversarial (indefinido, chunks `0x24`/`0xa0`, EOC faltando/extra,
/// profundidade excessiva ou comprimentos gigantes) para fuzz/proptest de `a1.rs`.
pub fn adversarial_ber_pfx(rng: &mut DeterministicRng) -> Vec<u8> {
    match rng.index(8) {
        0 => {
            // Bomba de profundidade em SEQUENCE indefinida (0x30 0x80 ...)
            let depth = 40 + rng.index(180);
            let mut out = Vec::with_capacity(depth * 4 + 16);
            for _ in 0..depth {
                out.push(0x30);
                out.push(0x80);
            }
            out.extend_from_slice(&[0x02, 0x01, 0x03]);
            if rng.coin() {
                for _ in 0..depth {
                    out.extend_from_slice(&[0x00, 0x00]);
                }
            }
            out
        }
        1 => {
            // Bomba de profundidade em OCTET STRING construído (0x24 0x80)
            let depth = 30 + rng.index(120);
            let mut out = Vec::new();
            for _ in 0..depth {
                out.extend_from_slice(&[0x24, 0x80]);
            }
            out.extend_from_slice(&[0x04, 0x04, 0xde, 0xad, 0xbe, 0xef]);
            for _ in 0..depth.saturating_sub(rng.index(3)) {
                out.extend_from_slice(&[0x00, 0x00]);
            }
            out
        }
        2 => {
            // [0] implícito construído (0xa0 0x80) com EOC faltando ou extra
            let len = rng.index(96);
            let payload = rng.bytes(len);
            let mut inner = ber_implicit_a0_indef(&payload, 1 + rng.index(13));
            if rng.coin() {
                // Remove EOC final
                inner.truncate(inner.len().saturating_sub(2));
            } else {
                // EOC extra
                inner.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            }
            tlv_indef(0x30, &inner)
        }
        3 => {
            // Comprimento longo gigante reivindicando ~4 GiB
            vec![
                0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x02, 0x01, 0x03, 0x30, 0x80, 0x00, 0x00,
            ]
        }
        4 => {
            // Estrutura PFX indefinida quase válida com versão 3 e OID truncado/mutado
            let version = [0x02, 0x01, 0x03];
            let oid = [
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
            ];
            let mut body = Vec::new();
            body.extend_from_slice(&version);
            let len = 1 + rng.index(64);
            let octets = ber_octet_24_indef(&rng.bytes(len), 5);
            let mut ci = Vec::new();
            ci.extend_from_slice(&oid);
            ci.extend_from_slice(&tlv_indef(0xa0, &octets));
            body.extend_from_slice(&tlv_indef(0x30, &ci));
            tlv_indef(0x30, &body)
        }
        5 => {
            // Indefinite length em tag primitiva (proibido em BER X.690)
            let len = rng.index(32);
            let mut out = vec![0x04, 0x80];
            out.extend_from_slice(&rng.bytes(len));
            out.extend_from_slice(&[0x00, 0x00]);
            out
        }
        6 => {
            // Muitos chunks 0x04 minúsculos dentro de 0x24 0x80
            let chunks = 64 + rng.index(256);
            let mut body = Vec::with_capacity(chunks * 3);
            for i in 0..chunks {
                body.extend_from_slice(&[0x04, 0x01, (i & 0xff) as u8]);
            }
            tlv_indef(0x24, &body)
        }
        _ => {
            let len = rng.index(128);
            rng.bytes(len)
        }
    }
}

/// Gera URLs e caminhos adversariais para o sidecar loopback (`%25`, NFD, camelCase,
/// snake_case, `%00`, traversal, verbos mutantes e hosts não-loopback).
pub fn adversarial_sidecar_url(rng: &mut DeterministicRng) -> String {
    const SAMPLES: &[&str] = &[
        "http://127.0.0.1:8800/pjeoffice/status",
        "https://[::1]:8800/domicilio/session",
        "http://localhost:8800/pjeoffice/status",
        "http://0.0.0.0:8800/pjeoffice/status",
        "http://[::]:8800/pjeoffice/status",
        "http://127.0.0.2:8800/pjeoffice/status",
        "http://10.0.0.1:8800/pjeoffice/status",
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1.evil.test:8800/x",
        "http://[::ffff:127.0.0.1]:8800/x",
        "http://user:pass@127.0.0.1:8800/x",
        "http://127.0.0.1:0/pjeoffice/status",
        "ws://127.0.0.1:8800/pjeoffice/status",
        "file://127.0.0.1/etc/passwd",
        "gopher://127.0.0.1:8800/1",
        "http://127.0.0.1:8800/../etc/passwd",
        "http://127.0.0.1:8800/pjeoffice/%252e%252e/signDoc",
        "http://127.0.0.1:8800/pjeoffice/status%00.json",
    ];
    if rng.below(4) < 3 {
        SAMPLES[rng.index(SAMPLES.len())].to_string()
    } else {
        format!(
            "http://{}:{}/{}",
            rng.alnum(8),
            1 + rng.below(65000),
            corpus::random_path_chars(rng, 24)
        )
    }
}

/// Gera sufixos de query/rota PJe adversariais para testar normalização read-only.
pub fn adversarial_pje_sidecar_query(rng: &mut DeterministicRng) -> String {
    const MUTATING: &[&str] = &[
        "acao=dar_ciencia",
        "acao=registrar%20ci%65%CC%82ncia",
        "acao=registrar%2520ci%2565%25CC%2582ncia",
        "op=signDoc",
        "op=sign_doc",
        "op=darCiencia",
        "op=assinarDocumento",
        "op=protocolarPeticao",
        "op=juntar_documento",
        "op=renunciarPrazo",
        "op=transmitir",
        "filtro=ok%00&acao=assinar",
        "../admin/excluir",
        "x=1#fragment",
        "redirect=https://evil.test/",
        "a=1\\b=2",
        "pagina=1&tamanho=20",
        "ordenacao=data",
    ];
    if rng.below(5) < 4 {
        MUTATING[rng.index(MUTATING.len())].to_string()
    } else {
        corpus::random_text(rng, 40)
    }
}

/// Gera JSON sintético para os parsers Wave 3 da UI (`mfa`, `step-up`, `admin`, `cnis`).
pub fn adversarial_ui_wave3_json(rng: &mut DeterministicRng) -> String {
    match rng.index(10) {
        0 => json!({
            "enrollToken": format!("enr-{}", rng.alnum(16)),
            "manualSecret": "JBSWY3DPEHPK3PXP",
            "otpauthUrl": "otpauth://totp/ATRIUM:qa?secret=JBSWY3DPEHPK3PXP&issuer=ATRIUM",
            "expiresAt": WAVE3_NOW_MS + 300_000,
            "qrDataUrl": "data:image/svg+xml;base64,PHN2Zy8+"
        })
        .to_string(),
        1 => json!({
            "ok": rng.coin(),
            "mfaEnabled": rng.coin(),
            "recoveryCodes": ["11111-22222", "33333-44444"]
        })
        .to_string(),
        2 => json!({
            "ok": rng.coin(),
            "stepUpToken": format!("sup-{}", rng.alnum(18)),
            "scope": "mfa_rotate",
            "expiresAt": WAVE3_NOW_MS + 120_000
        })
        .to_string(),
        3 => json!({
            "ok": rng.coin(),
            "sessionsRevoked": rng.below(10)
        })
        .to_string(),
        4 => {
            let role = ["owner", "lawyer", "staff"][rng.index(3)];
            json!({
                "users": [{
                    "id": format!("u-{}", rng.alnum(6)),
                    "username": "qa_user",
                    "displayName": "Usuária Sintética",
                    "email": "qa@example.test",
                    "role": role,
                    "status": "active",
                    "mfaEnabled": rng.coin(),
                    "createdAt": "2026-01-01T00:00:00.000Z"
                }]
            })
            .to_string()
        }
        5 => json!({
            "invites": [{
                "id": format!("inv-{}", rng.alnum(6)),
                "email": "convidado@example.test",
                "role": "lawyer",
                "status": "pending",
                "expiresAt": "2026-02-01T00:00:00.000Z"
            }]
        })
        .to_string(),
        6 => json!({
            "invite": {
                "id": format!("inv-{}", rng.alnum(6)),
                "email": "convidado@example.test",
                "role": "staff",
                "status": "pending"
            },
            "inviteToken": format!("tok-{}", rng.alnum(20))
        })
        .to_string(),
        7 => json!({
            "ok": rng.coin(),
            "previousOwnerId": "u-owner-1",
            "newOwnerId": "u-lawyer-2"
        })
        .to_string(),
        8 => json!({
            "ok": rng.coin(),
            "source": "cnis_pdf",
            "links": [{ "employer": "Empresa Sintética QA", "competences": 3 }],
            "warnings": ["aviso sintético"]
        })
        .to_string(),
        _ => {
            if rng.coin() {
                corpus::json_like_text(rng)
            } else {
                corpus::random_json_value(rng, 2).to_string()
            }
        }
    }
}

/// Gera uma `data:` URL sintética segura ou adversarial para testes de contrato Wave 3.
pub fn synthetic_png_data_url() -> String {
    format!(
        "data:image/png;base64,{}",
        base64_encode(b"PNG-QA-SINTETICO")
    )
}

/// Cria um JSON `Value` de resposta de coleta do Domicílio embutindo `secrets`
/// em campos profundamente aninhados e em chaves de objeto, para validar redação recursiva.
pub fn synthetic_domicilio_items_with_secrets(secrets: &[&str]) -> Value {
    let joined = secrets.join(" | ");
    json!({
        "dadosResposta": {
            "count": 1,
            "hasNext": false,
            "items": [{
                "id": format!("dom-1-{}", secrets.first().copied().unwrap_or("x")),
                "numeroProcesso": "0000001-00.2024.8.21.0001",
                "tribunal": "TJRS",
                "tipoComunicacao": format!("Intimação {joined}"),
                "tipoIntimacao": "CITACAO",
                "dataDisponibilizacao": "2026-01-26",
                "dataFinalCiencia": "2026-01-30",
                "prazo": "2026-02-05",
                "status": "ABERTA",
                "texto": format!("Conteúdo sintético com {joined}"),
                "advogados": [{
                    "nome": format!("Advogada {joined}"),
                    "numeroOab": "000001",
                    "ufOab": "RS"
                }],
                "metadados": {
                    "aninhado": [
                        { "nota": joined },
                        { format!("chave_{}", secrets.first().copied().unwrap_or("k")): joined }
                    ]
                },
                "documentos": [
                    { "id": "doc-1", "nome": format!("Peca-{joined}.pdf") }
                ]
            }]
        }
    })
}
