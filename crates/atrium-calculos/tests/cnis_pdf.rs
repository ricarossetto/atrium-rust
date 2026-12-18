use atrium_calculos::cnis_pdf::*;

const PDF_BASE64: &str = "JVBERi0xLjQKJeLjz9MKMSAwIG9iago8PCAvVHlwZSAvQ2F0YWxvZyAvUGFnZXMgMiAwIFIgPj4KZW5kb2JqCjIgMCBvYmoKPDwgL1R5cGUgL1BhZ2VzIC9LaWRzIFs0IDAgUl0gL0NvdW50IDEgPj4KZW5kb2JqCjMgMCBvYmoKPDwgL1R5cGUgL0ZvbnQgL1N1YnR5cGUgL1R5cGUxIC9CYXNlRm9udCAvSGVsdmV0aWNhID4+CmVuZG9iago0IDAgb2JqCjw8IC9UeXBlIC9QYWdlIC9QYXJlbnQgMiAwIFIgL01lZGlhQm94IFswIDAgNjEyIDc5Ml0gL1Jlc291cmNlcyA8PCAvRm9udCA8PCAvRjEgMyAwIFIgPj4gPj4gL0NvbnRlbnRzIDUgMCBSID4+CmVuZG9iago1IDAgb2JqCjw8IC9MZW5ndGggODI5ID4+CnN0cmVhbQpCVAovRjEgMTIgVGYKNzIgNzIwIFRkCihFeHRyYXRvIFByZXZpZGVuY2lhcmlvIENOSVMgZml4dHVyZSBzaW50ZXRpY2EpIFRqCjAgLTE0IFRkCihFbXByZXNhIEV4ZW1wbG8gQWxmYSBMdGRhIDAxLzIwMjQgMS4yMzQsNTYgUEVYVCkgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKRVQKCmVuZHN0cmVhbQplbmRvYmoKeHJlZgowIDYKMDAwMDAwMDAwMCA2NTUzNSBmIAowMDAwMDAwMDE1IDAwMDAwIG4gCjAwMDAwMDAwNjQgMDAwMDAgbiAKMDAwMDAwMDEyMSAwMDAwMCBuIAowMDAwMDAwMTkxIDAwMDAwIG4gCjAwMDAwMDAzMTcgMDAwMDAgbiAKdHJhaWxlcgo8PCAvU2l6ZSA2IC9Sb290IDEgMCBSID4+CnN0YXJ0eHJlZgoxMTk3CiUlRU9GCg==";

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
