use atrium_calculos::cnis_planilha::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::io::{Cursor, Write};

const XLSX_MODELO: &str = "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";
const XLSX_NUM: &str = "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";
const XLSX_SEM_CAB: &str = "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";
const XLSX_VAZIA: &str = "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";

#[test]
fn planilha_xlsx_base64_com_modelo() {
    let planilha = parse_cnis_xlsx_base64(XLSX_MODELO).unwrap();
    assert_eq!(planilha.modo, "planilha");
    assert_eq!(planilha.vinculos.len(), 2);
    assert_eq!(planilha.resumo.competencias, 3);
    assert_eq!(planilha.vinculos[0].cnpj.as_deref(), Some("11111111000111"));
    assert_eq!(planilha.vinculos[1].cnpj.as_deref(), Some("22222222000122"));
    assert_eq!(planilha.vinculos[0].empregador, "Empresa Exemplo Alfa Ltda");
    assert_eq!(planilha.vinculos[0].competencias[0].salario, "2000.00");
    assert_eq!(planilha.vinculos[1].competencias[0].salario, "2500.00");
    assert!(planilha.vinculos[1]
        .competencias
        .iter()
        .any(|c| c.indicadores.contains(&"PEXT".to_string())));
    assert_eq!(planilha.indicadores.len(), 1);
    assert_eq!(planilha.indicadores[0].codigo, "PEXT");
    assert_eq!(
        planilha.resumo.primeira_competencia.as_deref(),
        Some("2024-01")
    );
    assert_eq!(
        planilha.resumo.ultima_competencia.as_deref(),
        Some("2024-03")
    );
}

#[test]
fn planilha_xlsx_com_celulas_numericas() {
    let planilha = parse_cnis_xlsx_base64(XLSX_NUM).unwrap();
    assert_eq!(planilha.resumo.competencias, 3);
    assert_eq!(planilha.competencias[0].competencia, "2024-01");
    assert_eq!(planilha.competencias[0].salario, "3000.00");
    assert_eq!(planilha.competencias[2].competencia, "2024-03");
    assert_eq!(planilha.competencias[2].salario, "3200.00");
    assert_eq!(planilha.vinculos.len(), 1);
    assert_eq!(planilha.vinculos[0].empregador, "Vínculo da planilha");
}

#[test]
fn planilha_xlsx_sem_cabecalho_e_aba_vazia() {
    assert!(parse_cnis_xlsx_base64(XLSX_SEM_CAB).is_err());
    assert!(parse_cnis_xlsx_base64(XLSX_VAZIA).is_err());
    assert!(parse_cnis_xlsx_base64("!!!").is_err());
    assert!(parse_cnis_xlsx_base64("UEsDBBQ=").is_err());
    assert!(parse_cnis_planilha_xlsx(&CnisPlanilhaInput::default()).is_err());
}

fn empacotar_xlsx(entradas: &[(&str, &str)]) -> String {
    let cursor = Cursor::new(Vec::new());
    let mut escritor = zip::ZipWriter::new(cursor);
    let opcoes = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (nome, conteudo) in entradas {
        escritor.start_file(*nome, opcoes).unwrap();
        escritor.write_all(conteudo.as_bytes()).unwrap();
    }
    let cursor = escritor.finish().unwrap();
    STANDARD.encode(cursor.into_inner())
}

#[test]
fn xlsx_com_dimensao_invertida_falha_sem_panic() {
    let xlsx = empacotar_xlsx(&[(
        "xl/worksheets/sheet1.xml",
        r#"<?xml version="1.0"?><worksheet><dimension ref="B2:A1"/><sheetData/></worksheet>"#,
    )]);
    let erro = parse_cnis_xlsx_base64(&xlsx).unwrap_err();
    assert!(erro.0.contains("invertida"));
}

#[test]
fn xlsx_com_celulas_extremas_falha_sem_oom() {
    let xlsx = empacotar_xlsx(&[(
        "xl/worksheets/sheet1.xml",
        r#"<?xml version="1.0"?><worksheet><sheetData><row r="1"><c r="A1"><v>1</v></c><c r="XFD1048576"><v>2</v></c></row></sheetData></worksheet>"#,
    )]);
    let erro = parse_cnis_xlsx_base64(&xlsx).unwrap_err();
    assert!(erro.0.contains("limite") || erro.0.contains("excede"));

    let xlsx = empacotar_xlsx(&[(
        "xl/worksheets/sheet1.xml",
        r#"<?xml version="1.0"?><worksheet><dimension ref="A1:XFD1048576"/><sheetData/></worksheet>"#,
    )]);
    assert!(parse_cnis_xlsx_base64(&xlsx).is_err());
}

#[test]
fn xlsx_com_shared_strings_abusivo_ou_zip_bomb_falha() {
    let mut shared = String::from("<sst>");
    for _ in 0..200_001 {
        shared.push_str("<si/>");
    }
    shared.push_str("</sst>");
    let xlsx = empacotar_xlsx(&[("xl/sharedStrings.xml", &shared)]);
    let erro = parse_cnis_xlsx_base64(&xlsx).unwrap_err();
    assert!(erro.0.contains("sharedStrings"));

    let mut grande = String::new();
    grande.push_str("<worksheet><sheetData>");
    for indice in 0..6000 {
        grande.push_str(&format!(
            "<row r=\"{}\"><c r=\"A{}\"><v>1</v></c></row>",
            indice + 1,
            indice + 1
        ));
    }
    grande.push_str("</sheetData></worksheet>");
    let xlsx = empacotar_xlsx(&[("xl/worksheets/sheet1.xml", &grande)]);
    let erro = parse_cnis_xlsx_base64(&xlsx).unwrap_err();
    assert!(erro.0.contains("limite") || erro.0.contains("excede"));
}

#[test]
fn xlsx_com_zip_bomb_de_entrada_rejeita_antes_do_calamine() {
    let bomb = "0".repeat(atrium_calculos::cnis_xlsx::MAX_BYTES_XLSX_DESCOMPRIMIDOS + 1);
    let xlsx = empacotar_xlsx(&[("xl/media/bomb.bin", &bomb)]);
    let erro = parse_cnis_xlsx_base64(&xlsx).unwrap_err();
    assert!(erro.0.contains("descompressão"));
}

#[test]
fn xlsx_aceita_base64_com_quebras_e_prefere_base64_sobre_content() {
    let com_quebras = format!("{}\n{}", &XLSX_MODELO[..20], &XLSX_MODELO[20..]);
    let planilha = parse_cnis_xlsx_base64(&com_quebras).unwrap();
    assert_eq!(planilha.resumo.competencias, 3);
    let input = CnisPlanilhaInput {
        content: Some("Competência;Remuneração\n01/2024;999,00".to_string()),
        base64: Some(XLSX_MODELO.to_string()),
    };
    let planilha = parse_cnis_planilha(&input, false).unwrap();
    assert_eq!(planilha.resumo.competencias, 3);
    assert_eq!(planilha.vinculos.len(), 2);
}

#[test]
fn xlsx_com_cabecalhos_local_e_central_divergentes_eh_rejeitado() {
    let original = STANDARD.decode(XLSX_MODELO).unwrap();
    assert!(parse_cnis_xlsx_base64(XLSX_MODELO).is_ok());

    // Altera apenas o nome da primeira entrada no Local File Header (`PK\x03\x04`,
    // offset +30), mantendo o Central Directory íntegro (Zip Cloaking / CVE-2026-115905).
    let mut divergente = original.clone();
    assert_eq!(&divergente[0..4], b"PK\x03\x04");
    let nome_len = u16::from_le_bytes([divergente[26], divergente[27]]) as usize;
    assert_eq!(&divergente[30..30 + nome_len], b"[Content_Types].xml");
    divergente[30..30 + nome_len].copy_from_slice(b"[Content_Tapes].xml");

    let erro = parse_cnis_xlsx_base64(&STANDARD.encode(&divergente)).unwrap_err();
    assert!(
        erro.0.contains("inconsistente") || erro.0.contains("XLSX válido"),
        "erro inesperado: {}",
        erro.0
    );

    // Compatibilidade com planilhas geradas pelo Excel cujo mtime do LFH difere do CDFH.
    let mut mtime_diff = original;
    mtime_diff[10] ^= 0x02;
    let planilha = parse_cnis_xlsx_base64(&STANDARD.encode(&mtime_diff)).unwrap();
    assert_eq!(planilha.resumo.competencias, 3);
}
