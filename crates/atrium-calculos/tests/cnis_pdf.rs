use atrium_calculos::cnis_pdf::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};

const PDF_BASE64: &str = "JVBERi0xLjQKJeLjz9MKMSAwIG9iago8PCAvVHlwZSAvQ2F0YWxvZyAvUGFnZXMgMiAwIFIgPj4KZW5kb2JqCjIgMCBvYmoKPDwgL1R5cGUgL1BhZ2VzIC9LaWRzIFs0IDAgUl0gL0NvdW50IDEgPj4KZW5kb2JqCjMgMCBvYmoKPDwgL1R5cGUgL0ZvbnQgL1N1YnR5cGUgL1R5cGUxIC9CYXNlRm9udCAvSGVsdmV0aWNhID4+CmVuZG9iago0IDAgb2JqCjw8IC9UeXBlIC9QYWdlIC9QYXJlbnQgMiAwIFIgL01lZGlhQm94IFswIDAgNjEyIDc5Ml0gL1Jlc291cmNlcyA8PCAvRm9udCA8PCAvRjEgMyAwIFIgPj4gPj4gL0NvbnRlbnRzIDUgMCBSID4+CmVuZG9iago1IDAgb2JqCjw8IC9MZW5ndGggODI5ID4+CnN0cmVhbQpCVAovRjEgMTIgVGYKNzIgNzIwIFRkCihFeHRyYXRvIFByZXZpZGVuY2lhcmlvIENOSVMgZml4dHVyZSBzaW50ZXRpY2EpIFRqCjAgLTE0IFRkCihFbXByZXNhIEV4ZW1wbG8gQWxmYSBMdGRhIDAxLzIwMjQgMS4yMzQsNTYgUEVYVCkgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKRVQKCmVuZHN0cmVhbQplbmRvYmoKeHJlZgowIDYKMDAwMDAwMDAwMCA2NTUzNSBmIAowMDAwMDAwMDE1IDAwMDAwIG4gCjAwMDAwMDAwNjQgMDAwMDAgbiAKMDAwMDAwMDEyMSAwMDAwMCBuIAowMDAwMDAwMTkxIDAwMDAwIG4gCjAwMDAwMDAzMTcgMDAwMDAgbiAKdHJhaWxlcgo8PCAvU2l6ZSA2IC9Sb290IDEgMCBSID4+CnN0YXJ0eHJlZgoxMTk3CiUlRU9GCg==";

fn montar_pdf(paginas: &[&str]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets: Vec<usize> = vec![0];
    let total_objetos = paginas.len() + 2;
    offsets.push(pdf.len());
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let kids = (0..paginas.len())
        .map(|indice| format!("{} 0 R", indice + 3))
        .collect::<Vec<_>>()
        .join(" ");
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        format!(
            "2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {} >>\nendobj\n",
            paginas.len()
        )
        .as_bytes(),
    );
    for (indice, extra) in paginas.iter().enumerate() {
        let id = indice + 3;
        offsets.push(pdf.len());
        pdf.extend_from_slice(
            format!("{id} 0 obj\n<< /Type /Page /Parent 2 0 R {extra} >>\nendobj\n").as_bytes(),
        );
    }
    let xref = pdf.len();
    pdf.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", total_objetos + 1).as_bytes(),
    );
    for offset in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            total_objetos + 1
        )
        .as_bytes(),
    );
    pdf
}

fn pdf_base64(paginas: &[&str]) -> String {
    STANDARD.encode(montar_pdf(paginas))
}

#[test]
fn extrair_texto_pdf_de_base64() {
    let extraido = extrair_texto_pdf_base64(PDF_BASE64).unwrap();
    assert!(extraido.total_paginas >= 1);
    assert!(extraido.texto.contains("01/2024"));
    assert!(extraido.texto.contains("1.234,56"));
    assert!(extraido.texto.contains("Empresa Exemplo Alfa Ltda"));
    let analisado = analisar_pdf_cnis_base64(PDF_BASE64).unwrap();
    assert_eq!(analisado.total_paginas, extraido.total_paginas);
    assert!(analisado.texto.contains("01/2024"));
    assert_eq!(
        analisado.modo_recomendado,
        analisado.qualidade.modo_recomendado
    );
}

#[test]
fn extrair_texto_pdf_erros_tipados() {
    assert!(extrair_texto_pdf_base64("").is_err());
    assert!(extrair_texto_pdf_base64("   ").is_err());
    assert!(extrair_texto_pdf_base64("!!!").is_err());
    assert!(extrair_texto_pdf_base64("UEsDBBQ=").is_err());
    assert!(analisar_pdf_cnis_base64("UEsDBBQ=").is_err());
}

#[test]
fn pdf_malformado_sem_mediabox_nao_panica() {
    let sem_mediabox = pdf_base64(&[""]);
    let erro = extrair_texto_pdf_base64(&sem_mediabox).unwrap_err();
    assert!(erro.0.contains("MediaBox"));
    let curta = pdf_base64(&["/MediaBox [0 0]"]);
    let erro = extrair_texto_pdf_base64(&curta).unwrap_err();
    assert!(erro.0.contains("MediaBox"));
    let pdf_quebrado = STANDARD.encode(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog");
    assert!(extrair_texto_pdf_base64(&pdf_quebrado).is_err());
}

#[test]
fn pdf_acima_do_limite_de_paginas_falha_antes_da_extracao() {
    let paginas = vec!["/MediaBox [0 0 612 792]"; MAX_PAGINAS_PDF + 1];
    let pdf = pdf_base64(&paginas);
    let erro = extrair_texto_pdf_base64(&pdf).unwrap_err();
    assert!(erro.0.contains(&MAX_PAGINAS_PDF.to_string()));
    let opcoes = OpcoesExtracaoPdf {
        max_bytes: MAX_BYTES_PDF,
        max_paginas: 0,
    };
    let erro = extrair_texto_pdf_base64_com_opcoes(PDF_BASE64, &opcoes).unwrap_err();
    assert!(erro.0.contains("0 páginas"));
}

#[test]
fn pdf_opcoes_de_tamanho_e_serializacao_camelcase() {
    let opcoes = OpcoesExtracaoPdf {
        max_bytes: 10,
        max_paginas: 400,
    };
    let erro = extrair_texto_pdf_base64_com_opcoes(PDF_BASE64, &opcoes).unwrap_err();
    assert!(erro.0.contains("limite"));
    let extrato = ExtratoPdfCnis {
        total_paginas: 1,
        texto: "x".to_string(),
    };
    let valor = serde_json::to_value(&extrato).unwrap();
    assert_eq!(valor["totalPages"], serde_json::json!(1));
    assert!(valor.get("total_paginas").is_none());
    let analisado = AnalisarPdfCnis {
        total_paginas: 1,
        texto: "x".to_string(),
        qualidade: avaliar_qualidade_texto(Some("x")),
        modo_recomendado: "ocr".to_string(),
    };
    let valor = serde_json::to_value(&analisado).unwrap();
    assert_eq!(valor["totalPages"], serde_json::json!(1));
    assert_eq!(valor["modoRecomendado"], serde_json::json!("ocr"));
    let desserializado: ExtratoPdfCnis =
        serde_json::from_value(serde_json::json!({"total_paginas": 2, "texto": "y"})).unwrap();
    assert_eq!(desserializado.total_paginas, 2);
}
