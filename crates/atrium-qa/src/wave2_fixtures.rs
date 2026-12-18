//! Fixtures e geradores sintéticos para a cobertura QA Wave 2.
//!
//! Todos os dados são 100% sintéticos, determinísticos e livres de rede ou
//! dependências externas. Zero `unwrap`/`expect`/`panic!` neste módulo.

use atrium_calculos::previdenciario::{CompetenciaInput, PrevidenciarioInput};
use atrium_core::cnj::{compute_check_digits, format_cnj};
use atrium_core::projection::{AccessMode, PrincipalContext, PrincipalRole};
use atrium_security::judicial_credentials::{
    build_otpauth_uri, CertificateCredential, CertificateMetadata, JudicialCredential,
    JudicialCredentialVault, NewJudicialCredential, TotpCredential, BRAZILIAN_UFS,
    SUPPORTED_PORTALS,
};
use atrium_security::{base32_encode, base64_encode};
use serde_json::{json, Value};

use crate::corpus;
use crate::rng::DeterministicRng;

/// Data ISO fixa e sintética para testes, fuzz e benchmarks.
pub const SYNTHETIC_NOW_ISO: &str = "2026-01-15T12:00:00.000Z";
/// Carimbo temporal em ms compatível com `SYNTHETIC_NOW_ISO`.
pub const SYNTHETIC_NOW_MS: i64 = 1_768_478_400_000;

/// Monta um número CNJ sintético com dígitos verificadores válidos.
pub fn synthetic_cnj(sequential: u32) -> String {
    let seq = format!("{:07}", sequential % 10_000_000);
    let base = format!("{seq}20258210001");
    let check = compute_check_digits(&base).unwrap_or_else(|| "00".to_string());
    format_cnj(&format!("{seq}{check}20258210001"))
}

/// Estado sintético rico e parametrizável para projeção por principal,
/// isolamento multi-equipe/privado/`captureSuppressed`/financeiro e benchmarks.
pub fn build_projection_state(
    num_office_procs: usize,
    num_private_procs: usize,
    num_calculations: usize,
) -> Value {
    let mut processes = Vec::with_capacity(num_office_procs + num_private_procs + 2);
    let mut intimations = Vec::new();
    let mut tasks = Vec::new();
    let mut calculations = Vec::with_capacity(num_calculations);

    for index in 0..num_office_procs {
        let team = match index % 3 {
            0 => "team-civel",
            1 => "team-trabalhista",
            _ => "team-tributario",
        };
        let owner = match index % 3 {
            0 => "u-bob",
            1 => "u-carol",
            _ => "u-dave",
        };
        let proc_id = format!("proc-off-{index}");
        let number = synthetic_cnj(100 + index as u32);
        let suppressed = index == num_office_procs.saturating_sub(1) && num_office_procs >= 4;
        processes.push(json!({
            "id": proc_id,
            "number": number,
            "client": if suppressed {
                format!("Cliente Suprimido SEGREDO-SUP-{index}")
            } else {
                format!("Cliente Escritório Teste {index}")
            },
            "court": "TJRS",
            "status": "ativo",
            "scope": "office",
            "workspaceId": "ws-alpha",
            "responsibleUserIds": [owner],
            "assignedTeamIds": [team],
            "captureSuppressed": suppressed,
            "feeType": "fixo",
            "feeAmount": 5000 + (index as i64) * 100,
            "feeNotes": "Honorários sintéticos QA",
            "feeInstallments": [{ "id": format!("inst-{index}"), "amount": 2500 }],
            "receipts": [{ "id": format!("rec-{index}"), "amount": 2500 }],
            "expenses": [{ "id": format!("pexp-{index}"), "amount": 150 }],
            "financialSummary": { "total": 5000 },
            "apiKey": "sintetico-api-key-processo",
            "movements": [
                {
                    "id": format!("mov-off-{index}"),
                    "description": format!("Movimento público sintético {index}")
                },
                {
                    "id": format!("mov-priv-alice-{index}"),
                    "description": "SEGREDO-MOV-ALICE",
                    "scope": "private",
                    "privateOwnerUserId": "u-alice"
                },
                {
                    "id": format!("mov-sup-{index}"),
                    "description": "SEGREDO-MOV-SUP",
                    "captureSuppressed": true
                }
            ]
        }));
        if index < 8 {
            intimations.push(json!({
                "id": format!("pub-off-{index}"),
                "processId": proc_id,
                "process": number,
                "client": format!("Cliente Escritório Teste {index}"),
                "text": format!("Publicação sintética {index}"),
                "scope": "office",
                "workspaceId": "ws-alpha",
                "treatmentStatus": "untreated"
            }));
            tasks.push(json!({
                "id": format!("task-off-{index}"),
                "processId": proc_id,
                "title": format!("Tarefa sintética {index}"),
                "scope": "office",
                "workspaceId": "ws-alpha",
                "status": "todo"
            }));
        }
    }

    for index in 0..num_private_procs {
        let is_alice = index % 2 == 0;
        let owner = if is_alice { "u-alice" } else { "u-bob" };
        let marker = if is_alice {
            "SEGREDO-PRIV-ALICE"
        } else {
            "SEGREDO-PRIV-BOB"
        };
        let proc_id = format!("proc-priv-{index}");
        let number = synthetic_cnj(5_000 + index as u32);
        processes.push(json!({
            "id": proc_id,
            "number": number,
            "client": format!("Cliente Particular {marker}-{index}"),
            "court": "TJRS",
            "status": "ativo",
            "scope": "private",
            "privateOwnerUserId": owner,
            "ownerUserId": owner,
            "workspaceId": "ws-alpha",
            "feeAmount": 25000
        }));
        intimations.push(json!({
            "id": format!("pub-priv-{index}"),
            "processId": proc_id,
            "process": number,
            "client": marker,
            "text": format!("Intimação particular {marker}"),
            "scope": "private",
            "privateOwnerUserId": owner,
            "workspaceId": "ws-alpha",
            "treatmentStatus": "untreated"
        }));
    }

    // Processo explícito de outro workspace para checar isolamento.
    processes.push(json!({
        "id": "proc-other-ws",
        "number": synthetic_cnj(9_001),
        "client": "SEGREDO-OUTRO-WS",
        "court": "TJRS",
        "status": "ativo",
        "scope": "office",
        "workspaceId": "ws-beta",
        "responsibleUserIds": ["u-alice", "u-bob"]
    }));

    for index in 0..num_calculations {
        let is_hidden = index % 2 == 0;
        let owner = if is_hidden { "u-alice" } else { "u-bob" };
        calculations.push(json!({
            "id": format!("calc-{index}"),
            "externalId": format!("ext-calc-{index}"),
            "schemaVersion": 1,
            "tipo": "trabalhista",
            "titulo": if is_hidden {
                format!("SEGREDO-CALC-ALICE-{index}")
            } else {
                format!("Cálculo Bob {index}")
            },
            "scope": "private",
            "privateOwnerUserId": owner,
            "workspaceId": "ws-alpha",
            "promotedFromPrivateAt": "2026-01-01T00:00:00.000Z",
            "entrada": {},
            "resultado": { "total": 1000 + index }
        }));
    }

    json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "appVersion": "3.5.1",
        "settings": {
            "officeName": "Escritório Sintético QA",
            "deadlineMode": "manual",
            "suspensions": [],
            "apiKey": "sintetico-settings-secret",
            "smtpPassword": "sintetico-smtp-secret",
            "activityInboxAcknowledged": []
        },
        "sources": [{
            "id": "djen-cnj",
            "name": "DJEN Teste",
            "short": "CNJ",
            "method": "API pública oficial",
            "status": "ok",
            "lastCheck": SYNTHETIC_NOW_ISO,
            "detail": "Ativo",
            "bearerToken": "sintetico-bearer-token",
            "headers": { "authorization": "Bearer sintetico-header" }
        }],
        "terms": [
            {
                "id": "term-office",
                "name": "Advogado Escritório Teste",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "active": true
            },
            {
                "id": "term-priv-alice",
                "name": "SEGREDO-TERMO-ALICE",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha",
                "active": true
            }
        ],
        "processes": processes,
        "intimations": intimations,
        "communications": [{
            "id": "comm-priv-alice",
            "summary": "SEGREDO-COMM-ALICE",
            "scope": "private",
            "privateOwnerUserId": "u-alice",
            "workspaceId": "ws-alpha"
        }],
        "tasks": tasks,
        "agenda": [{
            "id": "ag-priv-alice",
            "title": "SEGREDO-AGENDA-ALICE",
            "scope": "private",
            "privateOwnerUserId": "u-alice",
            "workspaceId": "ws-alpha"
        }],
        "contacts": [{
            "id": "ct-off-1",
            "name": "Contato Teste Escritório",
            "workspaceId": "ws-alpha",
            "scope": "office",
            "feeTotal": 15000,
            "pendingAmount": 5000
        }],
        "documents": [{
            "id": "doc-priv-alice",
            "title": "SEGREDO-DOC-ALICE",
            "scope": "private",
            "privateOwnerUserId": "u-alice",
            "workspaceId": "ws-alpha"
        }],
        "calculations": calculations,
        "audit": [{
            "id": "aud-1",
            "action": "state.saved",
            "actor": "u-alice",
            "workspaceId": "ws-alpha",
            "createdAt": SYNTHETIC_NOW_ISO
        }],
        "officeExpenses": [{
            "id": "exp-1",
            "description": "SEGREDO-FIN-DESPESA",
            "amount": 1200,
            "status": "pendente",
            "workspaceId": "ws-alpha"
        }],
        "financialEntries": [{
            "id": "fin-1",
            "description": "SEGREDO-FIN-LANCAMENTO",
            "amount": 8500,
            "workspaceId": "ws-alpha"
        }],
        "officeRecurringExpenses": [{
            "id": "rec-exp-1",
            "description": "SEGREDO-FIN-RECORRENTE",
            "amount": 400,
            "dayOfMonth": 10,
            "startMonth": "2026-01",
            "active": true,
            "workspaceId": "ws-alpha"
        }],
        "officeImportRules": [{
            "id": "imp-1",
            "pattern": "SEGREDO-FIN-REGRA",
            "direction": "out",
            "linkId": "office",
            "workspaceId": "ws-alpha"
        }],
        "financialSummary": {
            "revenue": 99999,
            "marker": "SEGREDO-FIN-SUMMARY"
        }
    })
}

/// Constrói um principal sintético pertencente à equipe cível no workspace `ws-alpha`.
pub fn associate_bob_principal() -> PrincipalContext {
    PrincipalContext::from_role("u-bob", "bob", PrincipalRole::Associate)
        .with_workspace("ws-alpha")
        .with_teams(["team-civel"])
        .with_access_mode(AccessMode::Enforced)
        .with_now_ms(SYNTHETIC_NOW_MS)
}

/// Gera uma credencial judicial sintética válida (certificado, TOTP ou ambos).
pub fn synthetic_credential(
    id: &str,
    portal: &str,
    include_cert: bool,
    include_totp: bool,
    seed: u64,
) -> Result<JudicialCredential, String> {
    let mut rng = DeterministicRng::new(seed);
    let certificate = if include_cert {
        let pfx = format!("PFX-SINTETICO-{id}-{}", rng.alnum(24)).into_bytes();
        let password = format!("Senha-A1-Sintetica-{}", rng.alnum(12));
        Some(CertificateCredential::new(pfx, password).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let totp = if include_totp {
        let secret = base32_encode(&rng.bytes(20));
        let uri = build_otpauth_uri("ATRIUM-QA", &format!("conta-{id}"), &secret)
            .map_err(|e| e.to_string())?;
        Some(TotpCredential::from_otpauth_uri(&uri).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let oab_num = format!("{}", 100_000 + rng.below(899_999));
    let uf = BRAZILIAN_UFS[rng.index(BRAZILIAN_UFS.len())];
    JudicialCredential::create(NewJudicialCredential {
        id: id.to_string(),
        label: format!("Credencial Sintética {id}"),
        portal: portal.to_string(),
        oab_number: oab_num,
        oab_uf: uf.to_string(),
        holder_name: Some("Advogado Sintético Teste".to_string()),
        certificate,
        totp,
        metadata: CertificateMetadata {
            algorithm: Some("RSA-2048".to_string()),
            has_private_key: Some(include_cert),
            ..CertificateMetadata::default()
        },
        created_at: SYNTHETIC_NOW_ISO.to_string(),
        updated_at: SYNTHETIC_NOW_ISO.to_string(),
    })
    .map_err(|e| e.to_string())
}

/// Constrói um cofre sintético com `count` credenciais válidas.
pub fn synthetic_vault(
    workspace_id: &str,
    count: usize,
) -> Result<JudicialCredentialVault, String> {
    let mut vault = JudicialCredentialVault::new(workspace_id).map_err(|e| e.to_string())?;
    for index in 0..count {
        let portal = SUPPORTED_PORTALS[index % SUPPORTED_PORTALS.len()];
        let include_cert = index % 3 != 1;
        let include_totp = index % 3 != 0;
        let cred = synthetic_credential(
            &format!("cred-qa-{index}"),
            portal,
            include_cert,
            include_totp,
            1000 + index as u64,
        )?;
        vault
            .save(cred, SYNTHETIC_NOW_ISO)
            .map_err(|e| e.to_string())?;
    }
    Ok(vault)
}

/// Gera uma URI `otpauth://` ou payload de QR adversarial (mix de válidos e inválidos).
pub fn adversarial_otpauth_uri(rng: &mut DeterministicRng) -> String {
    let secret = base32_encode(&rng.bytes(10));
    match rng.index(10) {
        0 => format!("otpauth://totp/TJRS:teste?secret={secret}&issuer=TJRS&algorithm=SHA1&digits=6&period=30"),
        1 => format!("otpauth://hotp/TJRS:teste?secret={secret}&counter=1"),
        2 => format!("otpauth://totp/TJRS:teste?secret={secret}&issuer=OUTRO"),
        3 => format!("otpauth://totp/TJRS:teste?secret={secret}&digits=8&period=60"),
        4 => format!("otpauth://totp/TJRS:teste?secret={secret}&secret={secret}"),
        5 => format!("otpauth://totp/TJRS:teste?secret={secret}&extra=1"),
        6 => "otpauth-migration://offline?data=AAAA".to_string(),
        7 => format!("otpauth://totp/%ZZ?secret={secret}"),
        8 => secret,
        _ => corpus::random_text(rng, 96),
    }
}

/// Monta um PDF sintético mínimo válido com uma única página e as linhas informadas.
pub fn build_synthetic_pdf_bytes(lines: &[&str]) -> Vec<u8> {
    let mut stream = String::from("BT\n/F1 12 Tf\n72 720 Td\n");
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            stream.push_str("0 -14 Td\n");
        }
        let escaped = line
            .replace('\\', "\\\\")
            .replace('(', "\\(")
            .replace(')', "\\)");
        stream.push('(');
        stream.push_str(&escaped);
        stream.push_str(") Tj\n");
    }
    stream.push_str("ET\n");

    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets: Vec<usize> = vec![0];

    let objects = [
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
        "2 0 obj\n<< /Type /Pages /Kids [4 0 R] /Count 1 >>\nendobj\n".to_string(),
        "3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        "4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents 5 0 R >>\nendobj\n".to_string(),
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{stream}endstream\nendobj\n",
            stream.len()
        ),
    ];
    for object in &objects {
        offsets.push(pdf.len());
        pdf.extend_from_slice(object.as_bytes());
    }
    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes());
    for offset in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            offsets.len()
        )
        .as_bytes(),
    );
    pdf
}

/// Codifica o PDF sintético em base64 padrão.
pub fn build_synthetic_pdf_base64(lines: &[&str]) -> String {
    base64_encode(&build_synthetic_pdf_bytes(lines))
}

/// Gera entradas base64 adversariais para o extrator de PDF (tamanhos curtos e rápidos).
pub fn adversarial_pdf_base64(rng: &mut DeterministicRng) -> String {
    match rng.index(8) {
        0 => build_synthetic_pdf_base64(&[
            "Extrato Previdenciario CNIS sintetico",
            "Empresa Exemplo Alfa Ltda 01/2024 1.234,56 PEXT",
        ]),
        1 => {
            let mut bytes = build_synthetic_pdf_bytes(&["Linha sintetica QA"]);
            if !bytes.is_empty() {
                let idx = rng.index(bytes.len());
                bytes[idx] ^= 0xFF;
            }
            base64_encode(&bytes)
        }
        2 => {
            let mut bytes = build_synthetic_pdf_bytes(&["Linha truncada"]);
            bytes.truncate(rng.index(bytes.len().max(1)));
            base64_encode(&bytes)
        }
        3 => base64_encode(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n"),
        4 => base64_encode(b"%PDF-1.4\n1 0 obj\n<< /Type /Page /MediaBox [0 0] >>\nendobj\n"),
        5 => {
            let len = rng.index(180);
            let bytes = rng.bytes(len);
            base64_encode(&bytes)
        }
        6 => "UEsDBBQ=".to_string(),
        _ => corpus::random_text(rng, 40),
    }
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Constrói um arquivo ZIP não comprimido (método STORED = 0) em Rust puro,
/// sem dependências extras.
pub fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let offset = out.len() as u32;
        let crc = crc32_ieee(data);
        let len = data.len() as u32;

        // Cabeçalho local.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // STORED
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Entrada do diretório central.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // STORED
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);

    // Fim do diretório central.
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Constrói um XLSX sintético mínimo válido em base64 com linhas inlineStr.
pub fn build_synthetic_xlsx_base64(rows: &[Vec<String>]) -> String {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
    let root_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let workbook = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="CNIS" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let wb_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;

    let mut sheet = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
    );
    for (row_idx, cols) in rows.iter().enumerate() {
        let r = row_idx + 1;
        sheet.push_str(&format!("<row r=\"{r}\">"));
        for (col_idx, cell) in cols.iter().enumerate() {
            let col_letter = char::from(b'A' + (col_idx as u8).min(25));
            sheet.push_str(&format!(
                "<c r=\"{col_letter}{r}\" t=\"inlineStr\"><is><t>{}</t></is></c>",
                xml_escape(cell)
            ));
        }
        sheet.push_str("</row>");
    }
    sheet.push_str("</sheetData></worksheet>");

    let zip = build_stored_zip(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
    ]);
    base64_encode(&zip)
}

/// Linhas sintéticas padrão de uma planilha CNIS para testes e benchmarks.
pub fn default_cnis_xlsx_rows() -> Vec<Vec<String>> {
    vec![
        vec![
            "Competência".into(),
            "Remuneração".into(),
            "CNPJ".into(),
            "Empregador".into(),
            "Indicador".into(),
        ],
        vec![
            "01/2024".into(),
            "2.000,00".into(),
            "11.111.111/0001-11".into(),
            "Empresa Exemplo Alfa Ltda".into(),
            "".into(),
        ],
        vec![
            "02/2024".into(),
            "2.500,00".into(),
            "11.111.111/0001-11".into(),
            "Empresa Exemplo Alfa Ltda".into(),
            "PEXT".into(),
        ],
        vec![
            "03/2024".into(),
            "3.000,00".into(),
            "22.222.222/0001-22".into(),
            "Empresa Exemplo Beta S/A".into(),
            "".into(),
        ],
    ]
}

/// Gera payloads XLSX em base64 adversariais (válidos, mutados e malformados).
pub fn adversarial_xlsx_base64(rng: &mut DeterministicRng) -> String {
    match rng.index(8) {
        0 => build_synthetic_xlsx_base64(&default_cnis_xlsx_rows()),
        1 => base64_encode(&build_stored_zip(&[(
            "xl/worksheets/sheet1.xml",
            br#"<?xml version="1.0"?><worksheet><dimension ref="B2:A1"/><sheetData/></worksheet>"#,
        )])),
        2 => base64_encode(&build_stored_zip(&[(
            "xl/worksheets/sheet1.xml",
            br#"<?xml version="1.0"?><worksheet><dimension ref="A1:XFD1048576"/><sheetData/></worksheet>"#,
        )])),
        3 => base64_encode(&build_stored_zip(&[(
            "xl/worksheets/sheet1.xml",
            br#"<worksheet><sheetData><row r="1"><c r="A1">"#,
        )])),
        4 => base64_encode(&build_stored_zip(&[(
            "xl/worksheets/sheet1.xml",
            &[0xFF, 0xFE, 0x00, 0x3C],
        )])),
        5 => {
            let mut zip = build_stored_zip(&[("xl/worksheets/sheet1.xml", b"<worksheet/>")]);
            if !zip.is_empty() {
                let idx = rng.index(zip.len());
                zip[idx] ^= 0x55;
            }
            base64_encode(&zip)
        }
        6 => {
            let len = rng.index(128);
            base64_encode(&rng.bytes(len))
        }
        _ => corpus::random_text(rng, 40),
    }
}

/// Entrada sintética para `build_previdenciario_calculation`.
pub fn synthetic_previdenciario_input(months: usize) -> PrevidenciarioInput {
    let mut competencias = Vec::with_capacity(months);
    for index in 0..months {
        let year = 2018 + (index / 12);
        let month = (index % 12) + 1;
        competencias.push(CompetenciaInput {
            competencia: format!("{year:04}-{month:02}"),
            salario: format!("{:.2}", 2500.0 + (index as f64) * 25.0),
        });
    }
    PrevidenciarioInput {
        sexo: Some("feminino".to_string()),
        competencias,
        teto: Some("7786.02".to_string()),
        piso: Some("1412.00".to_string()),
        divisor_minimo: Some(true),
        data_nascimento: Some("1965-05-10".to_string()),
        data_referencia: Some("2025-01-15".to_string()),
        referencia_correcao: Some("2025-01".to_string()),
        corrigir_salarios: Some(false),
        descarte: Some(true),
    }
}

/// Caso LC 142 sintético mínimo válido para testes e benchmarks.
pub fn synthetic_lc142_case() -> Value {
    let policy = json!({
        "version": "rgps-core-observational-v1",
        "lc142": {
            "version": "lc142-constant-grade-v1",
            "apply_inss_overrides": true,
            "assumptions_confirmed": true,
            "calculation_date": "2020-04-01",
            "correction_month": "2020-04",
            "disability_all_periods": true,
            "disability_evidence": "Hipótese sintética de grau constante",
            "fill_missing_minimum": false,
            "historical_negative_policy": "preserve",
            "missing_salary_evidence": "",
            "ongoing_evidence": "Continuidade sintética",
            "project_at_known_ceiling": false,
            "project_open_links": true,
            "projection_evidence": "",
            "review_evidence": "Dados inteiramente sintéticos",
            "rgps_confirmed": true,
            "snapshot": {
                "limits": [
                    { "month": "2020-01", "ceiling": "10000.00", "minimum": "1000.00", "ceiling_source": "Fixture sintética", "minimum_source": "Fixture sintética" },
                    { "month": "2020-02", "ceiling": "10000.00", "minimum": "1000.00", "ceiling_source": "Fixture sintética", "minimum_source": "Fixture sintética" },
                    { "month": "2020-03", "ceiling": "10000.00", "minimum": "1000.00", "ceiling_source": "Fixture sintética", "minimum_source": "Fixture sintética" },
                    { "month": "2020-04", "ceiling": "10000.00", "minimum": "1000.00", "ceiling_source": "Fixture sintética", "minimum_source": "Fixture sintética" }
                ],
                "rates": [
                    { "month": "2020-01", "inpc": "0.01", "igpdi": null, "inpc_inss": null, "ipcr": null },
                    { "month": "2020-02", "inpc": "0", "igpdi": null, "inpc_inss": null, "ipcr": null },
                    { "month": "2020-03", "inpc": "0.02", "igpdi": null, "inpc_inss": null, "ipcr": null },
                    { "month": "2020-04", "inpc": "0", "igpdi": null, "inpc_inss": null, "ipcr": null }
                ],
                "response_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "retrieved_at": "2026-10-15T10:00:00Z",
                "source_url": "https://fabrica-de-calculos.app.trf3.jus.br/indices/api/v1/tabela",
                "through": "2020-04"
            }
        }
    });

    json!({
        "archived": false,
        "dib": "2020-04-01",
        "disability": "Moderada",
        "id": 0,
        "kind": "RGPS",
        "sex": "Masculino",
        "name": "SINTETICO QA LC142",
        "notes": "",
        "manual_links": [],
        "manual_salaries": [],
        "identity": { "birth_date": "1960-01-01" },
        "cnis": {
            "benefits": [],
            "findings": [],
            "warnings": [],
            "identity": { "birth_date": "1960-01-01" },
            "links": [{
                "sequence": 1,
                "affiliation": "Empregado",
                "raw_employer": "EMPREGADOR SINTETICO",
                "start_date": "1990-01-01",
                "end_date": null,
                "prpps": false,
                "indicators": [],
                "validation_status": "unvalidated",
                "excluded_from_validated_domain": false
            }],
            "salary_entries": [
                { "competence": "2020-01", "amount_centavos": 100000, "amount_kind": "remuneration", "indicators": [], "validation_status": "unvalidated", "excluded_from_validated_domain": false },
                { "competence": "2020-02", "amount_centavos": 200000, "amount_kind": "remuneration", "indicators": [], "validation_status": "unvalidated", "excluded_from_validated_domain": false },
                { "competence": "2020-03", "amount_centavos": 300000, "amount_kind": "remuneration", "indicators": [], "validation_status": "unvalidated", "excluded_from_validated_domain": false }
            ],
            "salary_months": {
                "2020-01": { "amount_sum_centavos": 100000, "count": 1, "entry_indices": [1], "contains_unresolved_prpps": false },
                "2020-02": { "amount_sum_centavos": 200000, "count": 1, "entry_indices": [2], "contains_unresolved_prpps": false },
                "2020-03": { "amount_sum_centavos": 300000, "count": 1, "entry_indices": [3], "contains_unresolved_prpps": false }
            },
            "metadata": {
                "extractor": "text / synthetic",
                "legal_validation_performed": false,
                "page_count": 1,
                "parsed_pages": 1
            }
        },
        "options": {
            "rule_policy": policy.to_string()
        }
    })
}

/// Resposta JSON sintética do contrato de diagnóstico do servidor para UI/bench.
pub fn synthetic_diagnose_json() -> String {
    json!({
        "ok": true,
        "readOnly": true,
        "portal": "djen",
        "status": "ok",
        "summary": "Diagnóstico sintético concluído sem escrita.",
        "checkedAt": SYNTHETIC_NOW_ISO,
        "itemsFound": 2,
        "credentialSummary": {
            "id": "cred-qa-0",
            "portal": "djen",
            "label": "Credencial Sintética",
            "hasCertificate": true,
            "hasTotp": true,
            "oabMasked": "OAB/RS ***001"
        },
        "diagnostics": [
            { "step": "config", "status": "ok", "detail": "Modo somente leitura ativo." },
            { "step": "auth", "status": "skipped", "detail": "Dry-run sem rede externa." }
        ]
    })
    .to_string()
}

/// Lista JSON sintética de metadados públicos de credenciais para UI/bench.
pub fn synthetic_credentials_json(count: usize) -> String {
    let items: Vec<Value> = (0..count)
        .map(|index| {
            json!({
                "id": format!("cred-qa-{index}"),
                "label": format!("Credencial QA {index}"),
                "portal": SUPPORTED_PORTALS[index % SUPPORTED_PORTALS.len()],
                "oab": format!("10000{index}"),
                "oabUf": "RS",
                "holderName": "Advogado Teste",
                "hasPfx": index % 2 == 0,
                "hasTotp": index % 2 == 1,
                "createdAt": SYNTHETIC_NOW_ISO,
                "updatedAt": SYNTHETIC_NOW_ISO
            })
        })
        .collect();
    json!({ "ok": true, "credentials": items }).to_string()
}

/// URL `data:` adversarial para testar `sanitize_qr_data_url`.
pub fn adversarial_qr_data_url(rng: &mut DeterministicRng) -> String {
    match rng.index(10) {
        0 => "data:image/png;base64,iVBORw0KGgo=".to_string(),
        1 => "data:image/jpeg;base64,/9j/4AAQ".to_string(),
        2 => "data:image/gif;base64,R0lGODlh".to_string(),
        3 => "data:image/webp;base64,UklGRh4=".to_string(),
        4 => "data:image/svg+xml;base64,PHN2Zz48c2NyaXB0Lz48L3N2Zz4=".to_string(),
        5 => "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==".to_string(),
        6 => "javascript:alert(1)".to_string(),
        7 => "data:image/png;charset=utf-8;base64,AAAA".to_string(),
        8 => "data:image/png;base64,ab-_cd".to_string(),
        _ => corpus::random_text(rng, 48),
    }
}

/// JSON adversarial direcionado aos parsers de contrato da UI.
pub fn adversarial_ui_json(rng: &mut DeterministicRng) -> String {
    match rng.index(8) {
        0 => synthetic_credentials_json(2),
        1 => json!({
            "id": "cred-alias",
            "label": 123,
            "portal": "tjrs",
            "oabNumber": "999888",
            "oabUf": "SP",
            "hasCertificate": true,
            "hasTotp": false
        })
        .to_string(),
        2 => json!({
            "key": "pub-legacy-1",
            "summary": "Resumo legado",
            "numeroProcesso": synthetic_cnj(77),
            "clientName": "Cliente Teste",
            "tribunal": "TJRS",
            "publicationDate": "2026-01-10",
            "unread": true,
            "scope": "private",
            "restricted": 1
        })
        .to_string(),
        3 => json!({ "ok": true, "valid": rng.coin(), "message": "ok" }).to_string(),
        4 => json!({ "ok": false, "message": "recusado" }).to_string(),
        5 => synthetic_diagnose_json(),
        6 => "<html><body>erro html bruto</body></html>".to_string(),
        _ => corpus::random_json_value(rng, 2).to_string(),
    }
}
