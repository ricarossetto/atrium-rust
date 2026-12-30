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

fn montar_pdf_objetos(objetos: &[Vec<u8>], root: usize) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets: Vec<usize> = vec![0];
    for (indice, corpo) in objetos.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", indice + 1).as_bytes());
        pdf.extend_from_slice(corpo);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    let total = objetos.len() + 1;
    pdf.extend_from_slice(format!("xref\n0 {total}\n0000000000 65535 f \n").as_bytes());
    for offset in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size {total} /Root {root} 0 R >>\nstartxref\n{xref}\n%%EOF\n")
            .as_bytes(),
    );
    pdf
}

fn montar_pdf_com_stream(
    filtro: &str,
    conteudo: &[u8],
    decode_parms: &str,
    root: usize,
) -> Vec<u8> {
    let mut stream = format!(
        "<< /Length {} /Filter {} {} >>\nstream\n",
        conteudo.len(),
        filtro,
        decode_parms
    )
    .into_bytes();
    stream.extend_from_slice(conteudo);
    stream.extend_from_slice(b"\nendstream");
    let objetos = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> /Contents 4 0 R >>"
            .to_vec(),
        stream,
    ];
    montar_pdf_objetos(&objetos, root)
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    assert!(encoder.write_all(data).is_ok());
    encoder.finish().unwrap()
}

fn zlib_bomb(megabytes: usize) -> Vec<u8> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    let bloco = vec![0u8; 1024 * 1024];
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    for _ in 0..megabytes {
        assert!(encoder.write_all(&bloco).is_ok());
    }
    encoder.finish().unwrap()
}

fn ascii85_encode(bytes: &[u8]) -> Vec<u8> {
    let mut saida = Vec::new();
    for bloco in bytes.chunks(4) {
        let mut buf = [0u8; 4];
        buf[..bloco.len()].copy_from_slice(bloco);
        let mut valor = u32::from_be_bytes(buf);
        if bloco.len() == 4 && valor == 0 {
            saida.push(b'z');
            continue;
        }
        let mut digitos = [0u8; 5];
        for indice in (0..5).rev() {
            digitos[indice] = b'!' + (valor % 85) as u8;
            valor /= 85;
        }
        let quantos = if bloco.len() == 4 { 5 } else { bloco.len() + 1 };
        saida.extend_from_slice(&digitos[..quantos]);
    }
    saida.extend_from_slice(b"~>");
    saida
}

fn pdf_stream_base64(filtro: &str, conteudo: &[u8], decode_parms: &str) -> String {
    STANDARD.encode(montar_pdf_com_stream(filtro, conteudo, decode_parms, 1))
}

#[test]
fn pdf_com_filtros_compostos_e_objstm_bomb_falha_sem_oom() {
    let bomb = zlib_bomb(18);
    let composto = pdf_stream_base64("[/ASCII85Decode /FlateDecode]", &ascii85_encode(&bomb), "");
    let erro = extrair_texto_pdf_base64(&composto).unwrap_err();
    assert!(erro.0.contains("limite"));

    let duplo = pdf_stream_base64("[/FlateDecode /FlateDecode]", &zlib_compress(&bomb), "");
    let erro = extrair_texto_pdf_base64(&duplo).unwrap_err();
    assert!(erro.0.contains("limite"));

    let objstm_bomb = zlib_bomb(2);
    let stream_objstm = {
        let mut stream = format!(
            "<< /Type /ObjStm /N 0 /First 0 /Length {} /Filter /FlateDecode >>\nstream\n",
            objstm_bomb.len()
        )
        .into_bytes();
        stream.extend_from_slice(&objstm_bomb);
        stream.extend_from_slice(b"\nendstream");
        stream
    };
    let objetos = vec![
        stream_objstm,
        b"<< /Type /Catalog /Pages 3 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [4 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] /Resources << >> /Contents 5 0 R >>"
            .to_vec(),
        b"<< /Length 0 >>\nstream\n\nendstream".to_vec(),
    ];
    let objstm = STANDARD.encode(montar_pdf_objetos(&objetos, 2));
    let erro = extrair_texto_pdf_base64(&objstm).unwrap_err();
    assert!(erro.0.contains("limite"));
}

#[test]
fn pdf_lzw_predictor_abusivo_e_cifrado_sao_recusados() {
    let lzw = pdf_stream_base64("/LZWDecode", b"abc", "");
    let erro = extrair_texto_pdf_base64(&lzw).unwrap_err();
    assert!(erro.0.contains("LZWDecode"));

    let predictor = pdf_stream_base64(
        "/FlateDecode",
        &zlib_compress(b"texto"),
        "/DecodeParms << /Predictor 12 /Columns 1000000000 >>",
    );
    let erro = extrair_texto_pdf_base64(&predictor).unwrap_err();
    assert!(erro.0.contains("predictor") || erro.0.contains("DecodeParms"));

    let mut falso_cifrado = montar_pdf_com_stream("/FlateDecode", &zlib_compress(b"texto"), "", 1);
    let trailer_pos = falso_cifrado
        .windows(b"trailer\n<< ".len())
        .rposition(|janela| janela == b"trailer\n<< ")
        .unwrap();
    let posicao = trailer_pos + b"trailer\n<< ".len();
    falso_cifrado.splice(posicao..posicao, b"/Encrypt 9 0 R ".iter().copied());
    let cifrado = STANDARD.encode(falso_cifrado);
    let erro = extrair_texto_pdf_base64(&cifrado).unwrap_err();
    assert!(erro.0.contains("cifrado"));
}

#[test]
fn pdf_compresso_valido_extrai_texto_com_flate_e_filtro_composto() {
    let conteudo =
        b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56 Empresa Exemplo Alfa Ltda) Tj ET";
    let comprimido = zlib_compress(conteudo);
    for (filtro, dados) in [
        ("/FlateDecode", comprimido.clone()),
        ("[/ASCII85Decode /FlateDecode]", ascii85_encode(&comprimido)),
    ] {
        let mut stream =
            format!("<< /Length {} /Filter {filtro} >>\nstream\n", dados.len()).into_bytes();
        stream.extend_from_slice(&dados);
        stream.extend_from_slice(b"\nendstream");
        let objetos = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>".to_vec(),
            stream,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ];
        let base64 = STANDARD.encode(montar_pdf_objetos(&objetos, 1));
        let extraido = extrair_texto_pdf_base64(&base64).unwrap();
        assert!(extraido.texto.contains("01/2024"));
    }
}

fn montar_pdf_xref_cru(stream_dict: &str, conteudo: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let offset = pdf.len();
    pdf.extend_from_slice(
        format!(
            "1 0 obj\n<< {stream_dict} /Length {} >>\nstream\n",
            conteudo.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(conteudo);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");
    pdf.extend_from_slice(format!("startxref\n{offset}\n%%EOF\n").as_bytes());
    pdf
}

fn montar_pdf_xref_stream_valido(comprimir: bool) -> Vec<u8> {
    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let comprimido = zlib_compress(conteudo);
    let stream_conteudo = if comprimir {
        comprimido.as_slice()
    } else {
        conteudo.as_slice()
    };
    let mut objetos: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>".to_vec(),
    ];
    let filtro = if comprimir {
        " /Filter /FlateDecode"
    } else {
        ""
    };
    let mut stream =
        format!("<< /Length {}{filtro} >>\nstream\n", stream_conteudo.len()).into_bytes();
    stream.extend_from_slice(stream_conteudo);
    stream.extend_from_slice(b"\nendstream");
    objetos.push(stream);
    objetos.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let mut offsets = vec![0usize; objetos.len() + 2];
    for (indice, corpo) in objetos.iter().enumerate() {
        offsets[indice + 1] = pdf.len();
        pdf.extend_from_slice(format!("{} 0 obj\n", indice + 1).as_bytes());
        pdf.extend_from_slice(corpo);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref_id = objetos.len() + 1;
    offsets[xref_id] = pdf.len();
    let total = xref_id + 1;
    let mut xref_data = Vec::new();
    for (id, offset) in offsets.iter().enumerate().take(total) {
        if id == 0 {
            xref_data.push(0u8);
            xref_data.extend_from_slice(&0u32.to_be_bytes());
            xref_data.extend_from_slice(&65535u16.to_be_bytes());
        } else {
            xref_data.push(1u8);
            xref_data.extend_from_slice(&(*offset as u32).to_be_bytes());
            xref_data.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    let stream_data = if comprimir {
        zlib_compress(&xref_data)
    } else {
        xref_data
    };
    let filtro = if comprimir {
        " /Filter /FlateDecode"
    } else {
        ""
    };
    pdf.extend_from_slice(
        format!(
            "{xref_id} 0 obj\n<< /Type /XRef /Size {total} /Root 1 0 R /W [1 4 2]{filtro} /Length {} >>\nstream\n",
            stream_data.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&stream_data);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");
    pdf.extend_from_slice(format!("startxref\n{}\n%%EOF\n", offsets[xref_id]).as_bytes());
    pdf
}

#[test]
fn pdf_xref_stream_maliciosa_e_rejeitada() {
    let sem_type = STANDARD.encode(montar_pdf_xref_cru("/Size 1 /W [4294967295 0 0]", b""));
    let erro = extrair_texto_pdf_base64(&sem_type).unwrap_err();
    assert!(erro.0.contains("/Type /XRef"));

    let type_huge = STANDARD.encode(montar_pdf_xref_cru(
        "/Type /XRef /Size 1 /W [4294967295 0 0]",
        b"",
    ));
    let erro = extrair_texto_pdf_base64(&type_huge).unwrap_err();
    assert!(erro.0.contains("largura"));

    let size_huge = STANDARD.encode(montar_pdf_xref_cru(
        "/Type /XRef /Size 4294967295 /W [1 0 0]",
        b"",
    ));
    let erro = extrair_texto_pdf_base64(&size_huge).unwrap_err();
    assert!(erro.0.contains("limite de entradas de xref"));

    for dict in [
        "/Type /XRef /Size 50000 /W [0 0 0]",
        "/Type /XRef /Size 200000 /W [0 0 0] /Index [100000 100000]",
        "/Type /XRef /Size 50000000 /W [0 0 0] /Index [0 50000000]",
        "/Type /XRef /Size 4294967295 /W [0 0 0] /Index [0 4294967295]",
        "/Type /XRef /Size 1 /W [0 0 0] /Index [0 50000000]",
    ] {
        let pdf = STANDARD.encode(montar_pdf_xref_cru(dict, b""));
        let erro = extrair_texto_pdf_base64(&pdf).unwrap_err();
        assert!(
            erro.0.contains("xref") || erro.0.contains("limite"),
            "erro inesperado para {dict}: {}",
            erro.0
        );
        if dict.contains("/W [0 0 0]") && !dict.contains("/Index [0 50000000]") {
            assert!(
                erro.0.contains("largura"),
                "esperava rejeição de largura zero em {dict}, veio: {}",
                erro.0
            );
        }
    }
}

#[test]
fn pdf_xref_stream_valida_extrai_texto() {
    for comprimir in [false, true] {
        let pdf = STANDARD.encode(montar_pdf_xref_stream_valido(comprimir));
        let extraido = extrair_texto_pdf_base64(&pdf).unwrap();
        assert_eq!(extraido.total_paginas, 1);
        assert!(extraido.texto.contains("01/2024"));
    }
}

#[test]
fn pdf_length_indireto_valido_e_aceito() {
    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let comprimido = zlib_compress(conteudo);
    let mut stream = b"<< /Length 5 0 R /Filter /FlateDecode >>\nstream\n".to_vec();
    stream.extend_from_slice(&comprimido);
    stream.extend_from_slice(b"\nendstream");
    let objetos = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 6 0 R >> >> /Contents 4 0 R >>".to_vec(),
        stream,
        comprimido.len().to_string().into_bytes(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ];
    let pdf = STANDARD.encode(montar_pdf_objetos(&objetos, 1));
    let extraido = extrair_texto_pdf_base64(&pdf).unwrap();
    assert!(extraido.texto.contains("01/2024"));
}

#[test]
fn pdf_com_muitos_tokens_obj_tem_custo_linear() {
    use std::time::{Duration, Instant};

    fn medir_spam(tokens: usize) -> (String, Duration) {
        let mut spam = b"%PDF-1.4\n".to_vec();
        for _ in 0..tokens {
            spam.extend_from_slice(b"obj ");
        }
        let inicio = Instant::now();
        let erro = extrair_texto_pdf_base64(&STANDARD.encode(&spam)).unwrap_err();
        (erro.0, inicio.elapsed())
    }

    let (erro_50k, decorrido_50k) = medir_spam(50_000);
    assert!(
        !erro_50k.contains("tokens obj"),
        "50 mil tokens ainda estão abaixo do teto: {erro_50k}"
    );
    assert!(
        decorrido_50k < Duration::from_secs(2),
        "pré-scan lento demais em 50k tokens: {decorrido_50k:?}"
    );

    let (erro_150k, decorrido_150k) = medir_spam(150_000);
    assert!(
        erro_150k.contains("tokens obj"),
        "erro inesperado: {erro_150k}"
    );
    assert!(
        decorrido_150k < Duration::from_secs(2),
        "pré-scan lento demais no teto: {decorrido_150k:?}"
    );
    assert!(
        decorrido_150k < decorrido_50k.saturating_mul(12) + Duration::from_millis(200),
        "custo não parece linear: 50k={decorrido_50k:?}, 150k={decorrido_150k:?}"
    );
}

use std::collections::HashMap;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
static ULIMIT_ARQUIVO_SEQ: AtomicU64 = AtomicU64::new(0);
#[cfg(unix)]
const ULIMIT_ENV_ARQUIVO: &str = "CALCULOS_PDF_ULIMIT_ARQUIVO";
#[cfg(unix)]
const ULIMIT_ENV_ESPERADO: &str = "CALCULOS_PDF_ULIMIT_ESPERADO";

#[test]
fn auxiliar_ulimit_extrai_pdf_e_espera_erro() {
    #[cfg(unix)]
    {
        let Ok(arquivo) = std::env::var(ULIMIT_ENV_ARQUIVO) else {
            return;
        };
        let esperado = std::env::var(ULIMIT_ENV_ESPERADO).unwrap_or_default();
        let bytes = std::fs::read(&arquivo).unwrap();
        let erro = extrair_texto_pdf_base64(&STANDARD.encode(&bytes)).unwrap_err();
        assert!(
            erro.0.contains(&esperado),
            "erro inesperado sob ulimit: {} (esperado conter {:?})",
            erro.0,
            esperado
        );
    }
}

#[test]
fn auxiliar_ulimit_extrai_pdf_valido() {
    #[cfg(unix)]
    {
        let Ok(arquivo) = std::env::var(ULIMIT_ENV_ARQUIVO) else {
            return;
        };
        let bytes = std::fs::read(&arquivo).unwrap();
        let extraido = extrair_texto_pdf_base64(&STANDARD.encode(&bytes)).unwrap();
        assert!(extraido.total_paginas >= 1);
    }
}

#[cfg(unix)]
fn shell_quote(valor: &str) -> String {
    format!("'{}'", valor.replace('\'', "'\\''"))
}

#[cfg(unix)]
fn executar_sob_ulimit(bytes: &[u8], esperado: &str) {
    executar_sob_ulimit_com_limite(bytes, esperado, 400_000);
}

#[cfg(unix)]
fn executar_sob_ulimit_com_limite(bytes: &[u8], esperado: &str, limite_kb: u32) {
    use std::process::Command;

    let seq = ULIMIT_ARQUIVO_SEQ.fetch_add(1, Ordering::SeqCst);
    let caminho = std::env::temp_dir().join(format!(
        "atrium-calculos-ulimit-{}-{}.pdf",
        std::process::id(),
        seq
    ));
    std::fs::write(&caminho, bytes).unwrap();
    let exe = std::env::current_exe().unwrap();
    let comando = format!(
        "ulimit -v {}; exec {} --exact auxiliar_ulimit_extrai_pdf_e_espera_erro --test-threads=1",
        limite_kb,
        shell_quote(&exe.to_string_lossy())
    );
    let saida = Command::new("bash")
        .arg("-c")
        .arg(comando)
        .env(ULIMIT_ENV_ARQUIVO, &caminho)
        .env(ULIMIT_ENV_ESPERADO, esperado)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&caminho);
    assert!(
        saida.status.success(),
        "processo filho abortou/falhou sob ulimit -v {} (esperado {:?}): {:?}\nstdout={}\nstderr={}",
        limite_kb,
        esperado,
        saida.status,
        String::from_utf8_lossy(&saida.stdout),
        String::from_utf8_lossy(&saida.stderr)
    );
}

#[cfg(unix)]
fn executar_sob_ulimit_esperando_ok(bytes: &[u8], limite_kb: u32) {
    use std::process::Command;

    let seq = ULIMIT_ARQUIVO_SEQ.fetch_add(1, Ordering::SeqCst);
    let caminho = std::env::temp_dir().join(format!(
        "atrium-calculos-ulimit-ok-{}-{}.pdf",
        std::process::id(),
        seq
    ));
    std::fs::write(&caminho, bytes).unwrap();
    let exe = std::env::current_exe().unwrap();
    let comando = format!(
        "ulimit -v {}; exec {} --exact auxiliar_ulimit_extrai_pdf_valido --test-threads=1",
        limite_kb,
        shell_quote(&exe.to_string_lossy())
    );
    let saida = Command::new("bash")
        .arg("-c")
        .arg(comando)
        .env(ULIMIT_ENV_ARQUIVO, &caminho)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&caminho);
    assert!(
        saida.status.success(),
        "processo filho válido abortou/falhou sob ulimit -v {}: {:?}\nstdout={}\nstderr={}",
        limite_kb,
        saida.status,
        String::from_utf8_lossy(&saida.stdout),
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn anexar_objeto(pdf: &mut Vec<u8>, id: u32, corpo: &[u8]) -> usize {
    let offset = pdf.len();
    pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
    pdf.extend_from_slice(corpo);
    pdf.extend_from_slice(b"\nendobj\n");
    offset
}

fn corpo_stream_pdf(dict_extra: &str, dados: &[u8]) -> Vec<u8> {
    let mut corpo = format!("<< {dict_extra} /Length {} >>\nstream\n", dados.len()).into_bytes();
    corpo.extend_from_slice(dados);
    corpo.extend_from_slice(b"\nendstream");
    corpo
}

fn montar_xref_classica(
    pdf: &mut Vec<u8>,
    size: u32,
    entradas: &[(u32, usize, u32)],
    prev: Option<usize>,
    xrefstm: Option<usize>,
    root: Option<u32>,
) -> usize {
    let xref = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
    let mapa: HashMap<u32, (usize, u32)> = entradas
        .iter()
        .map(|&(id, offset, geracao)| (id, (offset, geracao)))
        .collect();
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for id in 1..size {
        if let Some(&(offset, geracao)) = mapa.get(&id) {
            pdf.extend_from_slice(format!("{offset:010} {geracao:05} n \n").as_bytes());
        } else {
            pdf.extend_from_slice(b"0000000000 65535 f \n");
        }
    }
    let mut trailer = format!("trailer\n<< /Size {size}");
    if let Some(root) = root {
        trailer.push_str(&format!(" /Root {root} 0 R"));
    }
    if let Some(prev) = prev {
        trailer.push_str(&format!(" /Prev {prev}"));
    }
    if let Some(xrefstm) = xrefstm {
        trailer.push_str(&format!(" /XRefStm {xrefstm}"));
    }
    trailer.push_str(&format!(" >>\nstartxref\n{xref}\n%%EOF\n"));
    pdf.extend_from_slice(trailer.as_bytes());
    xref
}

fn objetos_pdf_minimos() -> (Vec<u8>, Vec<(u32, usize)>) {
    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let comprimido = zlib_compress(conteudo);
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let mut offsets = Vec::new();
    offsets.push((
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    ));
    offsets.push((
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    ));
    offsets.push((
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        ),
    ));
    let stream = corpo_stream_pdf("/Filter /FlateDecode", &comprimido);
    offsets.push((4, anexar_objeto(&mut pdf, 4, &stream)));
    offsets.push((
        5,
        anexar_objeto(
            &mut pdf,
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ),
    ));
    (pdf, offsets)
}

fn montar_pdf_xref_oculta_em_payload(com_type: bool) -> Vec<u8> {
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let type_dict = if com_type { "/Type /XRef " } else { "" };
    let payload = format!(
        "2 0 obj\n<< {type_dict}/Size 1 /W [4294967295 0 0] /Length 0 >>\nstream\n\nendstream\nendobj\n"
    )
    .into_bytes();
    let mut outer = format!("<< /Length {} >>\nstream\n", payload.len()).into_bytes();
    let inicio_payload = pdf.len() + b"1 0 obj\n".len() + outer.len();
    outer.extend_from_slice(&payload);
    outer.extend_from_slice(b"\nendstream");
    anexar_objeto(&mut pdf, 1, &outer);
    pdf.extend_from_slice(format!("startxref\n{inicio_payload}\n%%EOF\n").as_bytes());
    pdf
}

fn montar_pdf_prev_dentro_de_payload() -> Vec<u8> {
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let offset1 = anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog >>");
    let payload = b"01234567890123456789012345678901";
    let mut outer = format!("<< /Length {} >>\nstream\n", payload.len()).into_bytes();
    let inicio_payload = pdf.len() + b"2 0 obj\n".len() + outer.len();
    outer.extend_from_slice(payload);
    outer.extend_from_slice(b"\nendstream");
    let offset2 = anexar_objeto(&mut pdf, 2, &outer);
    let xref = montar_xref_classica(
        &mut pdf,
        3,
        &[(1, offset1, 0), (2, offset2, 0)],
        Some(inicio_payload),
        None,
        Some(1),
    );
    assert!(xref > inicio_payload);
    pdf
}

fn montar_pdf_xrefstm_dentro_de_payload() -> Vec<u8> {
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let offset1 = anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
    let offset2 = anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [] /Count 0 >>");
    let payload =
        b"4 0 obj\n<< /Size 1 /W [4294967295 0 0] /Length 0 >>\nstream\n\nendstream\nendobj\n";
    let mut outer = format!("<< /Length {} >>\nstream\n", payload.len()).into_bytes();
    let inicio_payload = pdf.len() + b"3 0 obj\n".len() + outer.len();
    outer.extend_from_slice(payload);
    outer.extend_from_slice(b"\nendstream");
    let offset3 = anexar_objeto(&mut pdf, 3, &outer);
    // Tabela xref clássica com /Prev apontando para ela mesma e /XRefStm
    // apontando para dentro do payload do objeto 3.
    let xref_pos = pdf.len();
    pdf.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
    pdf.extend_from_slice(format!("{offset1:010} 00000 n \n").as_bytes());
    pdf.extend_from_slice(format!("{offset2:010} 00000 n \n").as_bytes());
    pdf.extend_from_slice(format!("{offset3:010} 00000 n \n").as_bytes());
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size 4 /Root 1 0 R /Prev {xref_pos} /XRefStm {inicio_payload} >>\nstartxref\n{xref_pos}\n%%EOF\n"
        )
        .as_bytes(),
    );
    pdf
}

fn montar_pdf_objstm_bomb_oculto(bomb_mb: usize) -> Vec<u8> {
    let bomb = zlib_bomb(bomb_mb);
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let payload = {
        let mut p = format!(
            "8 0 obj\n<< /Type /ObjStm /N 0 /First 0 /Length {} /Filter /FlateDecode >>\nstream\n",
            bomb.len()
        )
        .into_bytes();
        p.extend_from_slice(&bomb);
        p.extend_from_slice(b"\nendstream\nendobj\n");
        p
    };
    let mut outer = format!("<< /Length {} >>\nstream\n", payload.len()).into_bytes();
    let inicio_payload = pdf.len() + b"7 0 obj\n".len() + outer.len();
    outer.extend_from_slice(&payload);
    outer.extend_from_slice(b"\nendstream");
    mapa.insert(7, anexar_objeto(&mut pdf, 7, &outer));
    mapa.insert(8, inicio_payload);
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    let max_id = mapa.keys().copied().max().unwrap_or(1);
    montar_xref_classica(&mut pdf, max_id + 1, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_length_spoof_oculto(bomb_mb: usize) -> Vec<u8> {
    let bomb = zlib_bomb(bomb_mb);
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    // Objeto visível 5 0 obj 0, não referenciado pela xref.
    anexar_objeto(&mut pdf, 5, b"0");
    let hidden_len = format!("5 0 obj\n{}\nendobj\n", bomb.len()).into_bytes();
    let mut outer = format!("<< /Length {} >>\nstream\n", hidden_len.len()).into_bytes();
    let inicio_payload = pdf.len() + b"7 0 obj\n".len() + outer.len();
    outer.extend_from_slice(&hidden_len);
    outer.extend_from_slice(b"\nendstream");
    mapa.remove(&5);
    mapa.insert(5, inicio_payload);
    mapa.insert(7, anexar_objeto(&mut pdf, 7, &outer));
    let corpo8 = {
        let mut corpo =
            b"<< /Type /ObjStm /N 0 /First 0 /Length 5 0 R /Filter /FlateDecode >>\nstream\n"
                .to_vec();
        corpo.extend_from_slice(&bomb);
        corpo.extend_from_slice(b"\nendstream");
        corpo
    };
    mapa.insert(8, anexar_objeto(&mut pdf, 8, &corpo8));
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    let max_id = mapa.keys().copied().max().unwrap_or(1);
    montar_xref_classica(&mut pdf, max_id + 1, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_length_comprimido_em_objstm() -> Vec<u8> {
    montar_pdf_length_comprimido_em_objstm_com_predictor(false)
}

fn montar_pdf_length_comprimido_em_objstm_com_predictor(usar_predictor: bool) -> Vec<u8> {
    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let comprimido = zlib_compress(conteudo);
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let mut offsets = [0usize; 9];
    offsets[1] = anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
    offsets[2] = anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    offsets[3] = anexar_objeto(
        &mut pdf,
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
    );
    let mut stream4_dict = b"<< /Length 7 0 R /Filter /FlateDecode >>\nstream\n".to_vec();
    stream4_dict.extend_from_slice(&comprimido);
    stream4_dict.extend_from_slice(b"\nendstream");
    offsets[4] = anexar_objeto(&mut pdf, 4, &stream4_dict);
    offsets[5] = anexar_objeto(
        &mut pdf,
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );
    let objstm_content = format!("7 0 {}", comprimido.len()).into_bytes();
    let first = b"7 0 ".len();
    let objstm_dict = if usar_predictor {
        let columns = objstm_content.len();
        let mut png = Vec::with_capacity(columns + 1);
        png.push(0u8);
        png.extend_from_slice(&objstm_content);
        let comp_png = zlib_compress(&png);
        let mut corpo = format!(
            "<< /Type /ObjStm /N 1 /First {first} /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns {columns} /Colors 1 /BitsPerComponent 8 >> /Length {} >>\nstream\n",
            comp_png.len()
        )
        .into_bytes();
        corpo.extend_from_slice(&comp_png);
        corpo.extend_from_slice(b"\nendstream");
        corpo
    } else {
        let mut corpo = format!(
            "<< /Type /ObjStm /N 1 /First {first} /Length {} >>\nstream\n",
            objstm_content.len()
        )
        .into_bytes();
        corpo.extend_from_slice(&objstm_content);
        corpo.extend_from_slice(b"\nendstream");
        corpo
    };
    offsets[6] = anexar_objeto(&mut pdf, 6, &objstm_dict);
    offsets[8] = pdf.len();
    let total = 9usize;
    let mut xref_data = Vec::new();
    for (id, &offset) in offsets.iter().enumerate().take(total) {
        if id == 0 {
            xref_data.push(0u8);
            xref_data.extend_from_slice(&0u32.to_be_bytes());
            xref_data.extend_from_slice(&65535u16.to_be_bytes());
        } else if id == 7 {
            xref_data.push(2u8);
            xref_data.extend_from_slice(&6u32.to_be_bytes());
            xref_data.extend_from_slice(&0u16.to_be_bytes());
        } else {
            xref_data.push(1u8);
            xref_data.extend_from_slice(&(offset as u32).to_be_bytes());
            xref_data.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    let xref_dict = format!(
        "<< /Type /XRef /Size {total} /Root 1 0 R /W [1 4 2] /Length {} >>\nstream\n",
        xref_data.len()
    );
    let mut xref_body = xref_dict.into_bytes();
    xref_body.extend_from_slice(&xref_data);
    xref_body.extend_from_slice(b"\nendstream");
    let xref_offset = offsets[8];
    anexar_objeto(&mut pdf, 8, &xref_body);
    pdf.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
    pdf
}

fn montar_pdf_xref_stream_indireto(comprimir: bool) -> Vec<u8> {
    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let comprimido = zlib_compress(conteudo);
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let mut offsets = [0usize; 7];
    offsets[1] = anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
    offsets[2] = anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    offsets[3] = anexar_objeto(
        &mut pdf,
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
    );
    offsets[4] = anexar_objeto(
        &mut pdf,
        4,
        &corpo_stream_pdf("/Filter /FlateDecode", &comprimido),
    );
    offsets[5] = anexar_objeto(
        &mut pdf,
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );
    offsets[6] = pdf.len();
    let total = 7usize;
    let mut xref_data = Vec::new();
    for (id, &offset) in offsets.iter().enumerate().take(total) {
        if id == 0 {
            xref_data.push(0u8);
            xref_data.extend_from_slice(&0u32.to_be_bytes());
            xref_data.extend_from_slice(&65535u16.to_be_bytes());
        } else {
            xref_data.push(1u8);
            xref_data.extend_from_slice(&(offset as u32).to_be_bytes());
            xref_data.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    let (dados_xref, filtro) = if comprimir {
        (zlib_compress(&xref_data), " /Filter /FlateDecode")
    } else {
        (xref_data, "")
    };
    let xref_offset = offsets[6];
    let mut xref_body = format!(
        "<< /Type /XRef /Size {total} /Root 1 0 R /W [1 4 2]{filtro} /Length 7 0 R >>\nstream\n"
    )
    .into_bytes();
    xref_body.extend_from_slice(&dados_xref);
    xref_body.extend_from_slice(b"\nendstream");
    anexar_objeto(&mut pdf, 6, &xref_body);
    anexar_objeto(&mut pdf, 7, dados_xref.len().to_string().as_bytes());
    pdf.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
    pdf
}

fn montar_pdf_objstm_com_indice(
    streams: usize,
    pares_por_stream: usize,
    separador: &str,
) -> Vec<u8> {
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let mut entradas = Vec::new();
    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let comprimido = zlib_compress(conteudo);
    entradas.push((
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
        0,
    ));
    entradas.push((
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        0,
    ));
    entradas.push((
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        ),
        0,
    ));
    entradas.push((
        4,
        anexar_objeto(
            &mut pdf,
            4,
            &corpo_stream_pdf("/Filter /FlateDecode", &comprimido),
        ),
        0,
    ));
    entradas.push((
        5,
        anexar_objeto(
            &mut pdf,
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ),
        0,
    ));
    let mut max_id = 5u32;
    for i in 0..streams {
        let id = 10 + i as u32;
        max_id = max_id.max(id);
        let base_id = 1000usize + i * (pares_por_stream + 10);
        let mut prefixo = String::new();
        let mut corpo_indice = String::new();
        for indice in 0..pares_por_stream {
            let desloc = corpo_indice.len();
            prefixo.push_str(&format!(
                "{}{}{}{}",
                base_id + indice,
                separador,
                desloc,
                separador
            ));
            corpo_indice.push_str("0 ");
        }
        let first = prefixo.len();
        let mut content = prefixo.into_bytes();
        content.extend_from_slice(corpo_indice.as_bytes());
        let comp = zlib_compress(&content);
        let dict =
            format!("/Type /ObjStm /N {pares_por_stream} /First {first} /Filter /FlateDecode");
        let corpo = corpo_stream_pdf(&dict, &comp);
        let offset = anexar_objeto(&mut pdf, id, &corpo);
        entradas.push((id, offset, 0));
    }
    montar_xref_classica(&mut pdf, max_id + 1, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_xref_stream_livre(total: usize, index: Option<&[i64]>) -> Vec<u8> {
    let mut dados = Vec::with_capacity(total * 7);
    for _ in 0..total {
        dados.push(0u8);
        dados.extend_from_slice(&0u32.to_be_bytes());
        dados.extend_from_slice(&65535u16.to_be_bytes());
    }
    let mut dict = format!("/Type /XRef /Size {total} /W [1 4 2]");
    if let Some(index) = index {
        dict.push_str(" /Index [");
        for (i, valor) in index.iter().enumerate() {
            if i > 0 {
                dict.push(' ');
            }
            dict.push_str(&valor.to_string());
        }
        dict.push(']');
    }
    montar_pdf_xref_cru(&dict, &dados)
}

fn montar_pdf_xref_classica_grande(total: usize, normal: bool) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let xref = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {total}\n").as_bytes());
    let linha: &[u8] = if normal {
        b"0000000000 00000 n \n"
    } else {
        b"0000000000 65535 f \n"
    };
    for _ in 0..total {
        pdf.extend_from_slice(linha);
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size {total} >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    pdf
}

fn montar_pdf_xref_classica_com_objetos(total: usize) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::with_capacity(total.saturating_sub(1));
    for id in 1..total {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{id} 0 obj\n0\nendobj\n").as_bytes());
    }
    let xref = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {total}\n").as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size {total} >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    pdf
}

#[test]
fn pdf_xref_e_objstm_ocultos_em_payload_sao_rejeitados() {
    for com_type in [false, true] {
        let pdf = STANDARD.encode(montar_pdf_xref_oculta_em_payload(com_type));
        let erro = extrair_texto_pdf_base64(&pdf).unwrap_err();
        assert!(
            erro.0.contains("payload de stream"),
            "com_type={com_type}: {}",
            erro.0
        );
    }
    let prev = STANDARD.encode(montar_pdf_prev_dentro_de_payload());
    let erro = extrair_texto_pdf_base64(&prev).unwrap_err();
    assert!(erro.0.contains("payload de stream"), "{}", erro.0);

    let xrefstm = STANDARD.encode(montar_pdf_xrefstm_dentro_de_payload());
    let erro = extrair_texto_pdf_base64(&xrefstm).unwrap_err();
    assert!(erro.0.contains("payload de stream"), "{}", erro.0);

    let objstm = STANDARD.encode(montar_pdf_objstm_bomb_oculto(2));
    let erro = extrair_texto_pdf_base64(&objstm).unwrap_err();
    assert!(erro.0.contains("payload de stream"), "{}", erro.0);

    let spoof = STANDARD.encode(montar_pdf_length_spoof_oculto(2));
    let erro = extrair_texto_pdf_base64(&spoof).unwrap_err();
    assert!(erro.0.contains("payload de stream"), "{}", erro.0);
}

#[test]
fn pdf_length_comprimido_em_objstm_e_aceito() {
    let pdf = STANDARD.encode(montar_pdf_length_comprimido_em_objstm());
    let extraido = extrair_texto_pdf_base64(&pdf).unwrap();
    assert_eq!(extraido.total_paginas, 1);
    assert!(extraido.texto.contains("01/2024"));
}

#[test]
fn pdf_xref_stream_com_length_indireto_e_rejeitado_com_mensagem_coerente() {
    for comprimir in [false, true] {
        let pdf = STANDARD.encode(montar_pdf_xref_stream_indireto(comprimir));
        let erro = extrair_texto_pdf_base64(&pdf).unwrap_err();
        assert!(
            erro.0.contains("xref stream com /Length indireto"),
            "comprimir={comprimir}: {}",
            erro.0
        );
    }
}

#[test]
fn pdf_length_indireto_conflitante_ou_ausente_e_rejeitado() {
    // Conflito visível: dois objetos 5 0 com valores distintos.
    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let comp = zlib_compress(conteudo);
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offs = HashMap::new();
    for (id, corpo) in [
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 6 0 R >> >> /Contents 4 0 R >>".to_vec(),
        ),
        (5, comp.len().to_string().into_bytes()),
        (6, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec()),
    ] {
        offs.insert(id, anexar_objeto(&mut pdf, id, &corpo));
    }
    let mut stream = b"<< /Filter /FlateDecode /Length 5 0 R >>\nstream\n".to_vec();
    stream.extend_from_slice(&comp);
    stream.extend_from_slice(b"\nendstream");
    offs.insert(4, anexar_objeto(&mut pdf, 4, &stream));
    anexar_objeto(&mut pdf, 5, format!("{}", comp.len() + 7).as_bytes());
    let entradas: Vec<(u32, usize, u32)> =
        offs.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 7, &entradas, None, None, Some(1));
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&pdf)).unwrap_err();
    assert!(erro.0.contains("ambíguo ou conflitante"), "{}", erro.0);
}

#[test]
fn pdf_objstm_separadores_nbsp_e_unicode_sao_rejeitados() {
    let nbsp = STANDARD.encode(montar_pdf_objstm_com_indice(1, 22_500, "\u{00A0}"));
    let erro = extrair_texto_pdf_base64(&nbsp).unwrap_err();
    assert!(erro.0.contains("ObjStm"), "{}", erro.0);

    let em_space = STANDARD.encode(montar_pdf_objstm_com_indice(1, 22_500, "\u{2003}"));
    let erro = extrair_texto_pdf_base64(&em_space).unwrap_err();
    assert!(erro.0.contains("ObjStm"), "{}", erro.0);

    let ideografico = STANDARD.encode(montar_pdf_objstm_com_indice(1, 22_500, "\u{3000}"));
    let erro = extrair_texto_pdf_base64(&ideografico).unwrap_err();
    assert!(erro.0.contains("ObjStm"), "{}", erro.0);
}

#[test]
fn pdf_objstm_respeita_teto_por_stream_e_total() {
    let por_stream = STANDARD.encode(montar_pdf_objstm_com_indice(1, 2_500, " "));
    let erro = extrair_texto_pdf_base64(&por_stream).unwrap_err();
    assert!(erro.0.contains("limite de objetos em ObjStm"), "{}", erro.0);

    let total = STANDARD.encode(montar_pdf_objstm_com_indice(3, 2_000, " "));
    let erro = extrair_texto_pdf_base64(&total).unwrap_err();
    assert!(erro.0.contains("limite de objetos em ObjStm"), "{}", erro.0);
}

#[test]
fn pdf_decode_parms_em_array_ou_referencia_ignorado_sem_bypass_de_memoria() {
    use std::time::{Duration, Instant};

    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let comprimido = zlib_compress(conteudo);
    let montar_com_decode_parms = |decode_parms: &str, objetos_extra: Vec<Vec<u8>>| {
        let mut stream = format!(
            "<< /Length {} /Filter /FlateDecode{} >>\nstream\n",
            comprimido.len(),
            decode_parms
        )
        .into_bytes();
        stream.extend_from_slice(&comprimido);
        stream.extend_from_slice(b"\nendstream");
        let mut objetos = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>".to_vec(),
            stream,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ];
        objetos.extend(objetos_extra);
        STANDARD.encode(montar_pdf_objetos(&objetos, 1))
    };
    let inicio = Instant::now();
    let array = montar_com_decode_parms(
        " /DecodeParms [<< /Predictor 12 /Columns 1000000000 >>]",
        Vec::new(),
    );
    let extraido = extrair_texto_pdf_base64(&array).unwrap();
    assert!(extraido.texto.contains("01/2024"));
    assert!(inicio.elapsed() < Duration::from_secs(2));

    let referencia = montar_com_decode_parms(
        " /DecodeParms 6 0 R",
        vec![b"<< /Predictor 12 /Columns 1000000000 >>".to_vec()],
    );
    let extraido = extrair_texto_pdf_base64(&referencia).unwrap();
    assert!(extraido.texto.contains("01/2024"));
}

#[test]
fn pdf_trailer_repetido_malformado_tem_custo_linear() {
    use std::time::{Duration, Instant};

    fn medir(bytes_alvo: usize) -> (String, Duration) {
        let bloco = b"trailer<< /A (";
        let repeticoes = bytes_alvo / bloco.len();
        let mut pdf = b"%PDF-1.4\n".to_vec();
        for _ in 0..repeticoes {
            pdf.extend_from_slice(bloco);
        }
        let inicio = Instant::now();
        let erro = extrair_texto_pdf_base64(&STANDARD.encode(&pdf)).unwrap_err();
        (erro.0, inicio.elapsed())
    }

    let (erro_200k, tempo_200k) = medir(200_000);
    assert!(erro_200k.contains("trailer"), "{}", erro_200k);
    assert!(
        tempo_200k < Duration::from_secs(2),
        "trailer malformado lento em ~200 KB: {tempo_200k:?}"
    );
    let (erro_12mb, tempo_12mb) = medir(11_900_000);
    assert!(erro_12mb.contains("trailer"), "{}", erro_12mb);
    assert!(
        tempo_12mb < Duration::from_secs(5),
        "trailer malformado lento em ~12 MB: {tempo_12mb:?}"
    );
}

#[test]
fn pdf_prescan_de_trailers_bem_formados_e_linear_ate_12mb() {
    use std::time::{Duration, Instant};

    fn medir(bytes_alvo: usize) -> Duration {
        let bloco = b"trailer << /Size 1 >>\n";
        let repeticoes = bytes_alvo / bloco.len();
        let mut pdf = b"%PDF-1.4\n".to_vec();
        for _ in 0..repeticoes {
            pdf.extend_from_slice(bloco);
        }
        let inicio = Instant::now();
        let erro = extrair_texto_pdf_base64(&STANDARD.encode(&pdf)).unwrap_err();
        assert!(
            erro.0.contains("startxref") || erro.0.contains("%%EOF"),
            "erro inesperado: {}",
            erro.0
        );
        inicio.elapsed()
    }

    let tempo_200k = medir(200_000);
    let limite_200k = if cfg!(debug_assertions) {
        Duration::from_secs(4)
    } else {
        Duration::from_secs(2)
    };
    assert!(
        tempo_200k < limite_200k,
        "pré-scan lento em 200 KB: {tempo_200k:?}"
    );
    let tempo_12mb = medir(12_000_000);
    let limite_12mb = if cfg!(debug_assertions) {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(5)
    };
    assert!(
        tempo_12mb < limite_12mb,
        "pré-scan lento em 12 MB: {tempo_12mb:?}"
    );
    // 12 MB / 200 KB = 60x; crescimento linear fica bem abaixo de 240x (quadrático seria ~3600x).
    let razao = tempo_12mb.as_secs_f64() / tempo_200k.as_secs_f64().max(0.005);
    assert!(
        razao < 240.0,
        "pré-scan não linear (200 KB={tempo_200k:?}, 12 MB={tempo_12mb:?}, razão={razao:.1}x)"
    );
}

#[test]
fn pdf_xref_stream_e_classica_perto_do_teto_sao_rejeitadas_ou_limitadas() {
    let acima_stream = STANDARD.encode(montar_pdf_xref_stream_livre(MAX_XREF_ENTRIES + 1, None));
    let erro = extrair_texto_pdf_base64(&acima_stream).unwrap_err();
    assert!(erro.0.contains("limite de entradas de xref"), "{}", erro.0);

    let acima_index = STANDARD.encode(montar_pdf_xref_cru(
        "/Type /XRef /Size 200000 /W [1 4 2] /Index [0 200001]",
        b"",
    ));
    let erro = extrair_texto_pdf_base64(&acima_index).unwrap_err();
    assert!(
        erro.0.contains("limite") || erro.0.contains("truncado"),
        "{}",
        erro.0
    );

    let perto_stream = STANDARD.encode(montar_pdf_xref_stream_livre(MAX_XREF_ENTRIES, None));
    let erro = extrair_texto_pdf_base64(&perto_stream).unwrap_err();
    assert!(erro.0.contains("sem páginas legíveis"), "{}", erro.0);

    let perto_classica = STANDARD.encode(montar_pdf_xref_classica_grande(MAX_XREF_ENTRIES, false));
    let erro = extrair_texto_pdf_base64(&perto_classica).unwrap_err();
    assert!(erro.0.contains("sem páginas legíveis"), "{}", erro.0);

    let grande = STANDARD.encode(montar_pdf_xref_classica_grande(400_000, true));
    let erro = extrair_texto_pdf_base64(&grande).unwrap_err();
    assert!(erro.0.contains("limite de entradas de xref"), "{}", erro.0);
}

#[cfg(unix)]
#[test]
fn pdf_casos_maliciosos_e_limites_sob_ulimit_real() {
    executar_sob_ulimit(
        &montar_pdf_xref_oculta_em_payload(true),
        "payload de stream",
    );
    executar_sob_ulimit(&montar_pdf_prev_dentro_de_payload(), "payload de stream");
    executar_sob_ulimit(&montar_pdf_xrefstm_dentro_de_payload(), "payload de stream");
    executar_sob_ulimit(&montar_pdf_objstm_bomb_oculto(32), "payload de stream");
    executar_sob_ulimit(&montar_pdf_length_spoof_oculto(32), "payload de stream");
    executar_sob_ulimit(
        &montar_pdf_xref_cru("/Type /XRef /Size 50000 /W [0 0 0]", b""),
        "largura",
    );
    executar_sob_ulimit(
        &montar_pdf_xref_cru("/Type /XRef /Size 200000 /W [0 0 0]", b""),
        "largura",
    );
    executar_sob_ulimit(
        &montar_pdf_xref_stream_livre(MAX_XREF_ENTRIES, None),
        "sem páginas legíveis",
    );
    executar_sob_ulimit(
        &montar_pdf_xref_stream_livre(MAX_XREF_ENTRIES + 1, None),
        "limite de entradas de xref",
    );
    executar_sob_ulimit(
        &montar_pdf_xref_classica_grande(400_000, true),
        "limite de entradas de xref",
    );
    executar_sob_ulimit(
        &montar_pdf_xref_classica_grande(MAX_XREF_ENTRIES, false),
        "sem páginas legíveis",
    );
    executar_sob_ulimit(
        &montar_pdf_xref_classica_com_objetos(MAX_XREF_ENTRIES),
        "sem páginas legíveis",
    );
    executar_sob_ulimit(
        &montar_pdf_objstm_com_indice(1, 22_500, "\u{00A0}"),
        "ObjStm",
    );
    executar_sob_ulimit(
        &montar_pdf_objstm_com_indice(2, 22_500, "\u{00A0}"),
        "ObjStm",
    );
}

fn criar_padding_pdf(tamanho: usize, comentarios: bool) -> Vec<u8> {
    if comentarios {
        let mut padding = Vec::with_capacity(tamanho + 1);
        padding.push(b'%');
        padding.extend(std::iter::repeat_n(b'A', tamanho.saturating_sub(1)));
        padding.push(b'\n');
        padding
    } else {
        vec![b' '; tamanho]
    }
}

fn montar_pdf_stream_com_padding(
    eh_objstm: bool,
    antes_dict: bool,
    comentarios: bool,
    corte_token: bool,
    conteudo: &[u8],
) -> Vec<u8> {
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let dict = if eh_objstm {
        format!(
            "<< /Type /ObjStm /N 0 /First 0 /Filter /FlateDecode /Length {} >>",
            conteudo.len()
        )
    } else {
        format!("<< /Filter /FlateDecode /Length {} >>", conteudo.len())
    };
    let offset8 = pdf.len();
    let after_obj = offset8 + b"8 0 obj".len();
    let mut corpo = Vec::new();
    if antes_dict {
        corpo.extend_from_slice(&criar_padding_pdf(70 * 1024, comentarios));
        corpo.extend_from_slice(dict.as_bytes());
        corpo.extend_from_slice(b"stream\n");
    } else if corte_token {
        corpo.extend_from_slice(dict.as_bytes());
        let pos_apos_dict = offset8 + b"8 0 obj\n".len() + corpo.len();
        let limite = after_obj + 64 * 1024;
        let inicio_stream = limite.saturating_sub(2);
        let pad_len = inicio_stream.saturating_sub(pos_apos_dict);
        assert!(pad_len > 0);
        corpo.extend_from_slice(&vec![b' '; pad_len]);
        corpo.extend_from_slice(b"stream\n");
    } else {
        corpo.extend_from_slice(dict.as_bytes());
        corpo.extend_from_slice(&criar_padding_pdf(70 * 1024, comentarios));
        corpo.extend_from_slice(b"stream\n");
    }
    corpo.extend_from_slice(conteudo);
    corpo.extend_from_slice(b"\nendstream");
    pdf.extend_from_slice(b"8 0 obj\n");
    pdf.extend_from_slice(&corpo);
    pdf.extend_from_slice(b"\nendobj\n");
    mapa.insert(8, offset8);
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    let max_id = mapa.keys().copied().max().unwrap_or(1);
    montar_xref_classica(&mut pdf, max_id + 1, &entradas, None, None, Some(1));
    pdf
}

fn codificar_png_filtro_none(dados: &[u8], columns: usize) -> Vec<u8> {
    assert!(columns > 0 && dados.len().is_multiple_of(columns));
    let mut saida = Vec::with_capacity(dados.len() + dados.len() / columns);
    for linha in dados.chunks(columns) {
        saida.push(0u8);
        saida.extend_from_slice(linha);
    }
    saida
}

fn montar_pdf_xref_predictor_valido() -> Vec<u8> {
    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let comprimido = zlib_compress(conteudo);
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let mut offsets = [0usize; 7];
    offsets[1] = anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
    offsets[2] = anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    offsets[3] = anexar_objeto(
        &mut pdf,
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
    );
    offsets[4] = anexar_objeto(
        &mut pdf,
        4,
        &corpo_stream_pdf("/Filter /FlateDecode", &comprimido),
    );
    offsets[5] = anexar_objeto(
        &mut pdf,
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );
    offsets[6] = pdf.len();
    let total = 7usize;
    let mut xref_data = Vec::new();
    for (id, &offset) in offsets.iter().enumerate().take(total) {
        if id == 0 {
            xref_data.push(0u8);
            xref_data.extend_from_slice(&0u32.to_be_bytes());
            xref_data.extend_from_slice(&65535u16.to_be_bytes());
        } else {
            xref_data.push(1u8);
            xref_data.extend_from_slice(&(offset as u32).to_be_bytes());
            xref_data.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    let png = codificar_png_filtro_none(&xref_data, 7);
    let comp_png = zlib_compress(&png);
    let xref_offset = offsets[6];
    let mut xref_body = format!(
        "<< /Type /XRef /Size {total} /Root 1 0 R /W [1 4 2] /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 7 /Colors 1 /BitsPerComponent 8 >> /Length {} >>\nstream\n",
        comp_png.len()
    )
    .into_bytes();
    xref_body.extend_from_slice(&comp_png);
    xref_body.extend_from_slice(b"\nendstream");
    anexar_objeto(&mut pdf, 6, &xref_body);
    pdf.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
    pdf
}

fn montar_pdf_xref_predictor_malicioso(bomb: &[u8]) -> Vec<u8> {
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let payload = {
        let mut p = format!(
            "8 0 obj\n<< /Type /ObjStm /N 0 /First 0 /Length {} /Filter /FlateDecode >>\nstream\n",
            bomb.len()
        )
        .into_bytes();
        p.extend_from_slice(bomb);
        p.extend_from_slice(b"\nendstream\nendobj\n");
        p
    };
    let prefixo_outer = format!("<< /Length {} >>\nstream\n", payload.len()).into_bytes();
    let offset7 = pdf.len();
    let hidden_offset = offset7 + b"7 0 obj\n".len() + prefixo_outer.len();
    let mut outer = prefixo_outer;
    outer.extend_from_slice(&payload);
    outer.extend_from_slice(b"\nendstream");
    let offset7_real = anexar_objeto(&mut pdf, 7, &outer);
    assert_eq!(offset7, offset7_real);
    mapa.insert(7, offset7);
    mapa.insert(8, hidden_offset);
    let xref_id = 9u32;
    let xref_offset = pdf.len();
    mapa.insert(xref_id, xref_offset);
    let total = 10usize;
    let mut xref_data = Vec::new();
    for id in 0..total {
        if id == 0 || id == 6 {
            xref_data.push(0u8);
            xref_data.extend_from_slice(&0u32.to_be_bytes());
            xref_data.extend_from_slice(&65535u16.to_be_bytes());
        } else {
            let offset = mapa[&(id as u32)];
            xref_data.push(1u8);
            xref_data.extend_from_slice(&(offset as u32).to_be_bytes());
            xref_data.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    let png = codificar_png_filtro_none(&xref_data, 7);
    let comp_png = zlib_compress(&png);
    let xref_body = {
        let mut corpo = format!(
            "<< /Type /XRef /Size {total} /Root 1 0 R /W [1 4 2] /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 7 /Colors 1 /BitsPerComponent 8 >> /Length {} >>\nstream\n",
            comp_png.len()
        )
        .into_bytes();
        corpo.extend_from_slice(&comp_png);
        corpo.extend_from_slice(b"\nendstream");
        corpo
    };
    anexar_objeto(&mut pdf, xref_id, &xref_body);
    pdf.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
    pdf
}

fn montar_pdf_objstm_predictor_duplicado() -> Vec<u8> {
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let content = b"7 0 7 2 0 1".to_vec();
    let columns = content.len();
    let mut png = Vec::with_capacity(columns + 1);
    png.push(0u8);
    png.extend_from_slice(&content);
    let comp = zlib_compress(&png);
    let mut dict = format!(
        "<< /Type /ObjStm /N 2 /First 8 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns {columns} /Colors 1 /BitsPerComponent 8 >> /Length {} >>\nstream\n",
        comp.len()
    )
    .into_bytes();
    dict.extend_from_slice(&comp);
    dict.extend_from_slice(b"\nendstream");
    mapa.insert(6, anexar_objeto(&mut pdf, 6, &dict));
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    let max_id = mapa.keys().copied().max().unwrap_or(1);
    montar_xref_classica(&mut pdf, max_id + 1, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_objstm_duplicado_simples() -> Vec<u8> {
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let content = b"10 0 10 2 0 1".to_vec();
    let corpo = corpo_stream_pdf("/Type /ObjStm /N 2 /First 10", &content);
    mapa.insert(6, anexar_objeto(&mut pdf, 6, &corpo));
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    let max_id = mapa.keys().copied().max().unwrap_or(1);
    montar_xref_classica(&mut pdf, max_id + 1, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_objstm_duplicado_spoof(n_streams: usize, bomb: &[u8]) -> Vec<u8> {
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let mut container_content = b"7 0 7 2 10 ".to_vec();
    container_content.extend_from_slice(bomb.len().to_string().as_bytes());
    let corpo6 = corpo_stream_pdf("/Type /ObjStm /N 2 /First 8", &container_content);
    mapa.insert(6, anexar_objeto(&mut pdf, 6, &corpo6));
    for i in 0..n_streams {
        let id = 8 + i as u32;
        let mut corpo =
            b"<< /Type /ObjStm /N 0 /First 0 /Length 7 0 R /Filter /FlateDecode >>\nstream\n"
                .to_vec();
        corpo.extend_from_slice(bomb);
        corpo.extend_from_slice(b"\nendstream");
        mapa.insert(id, anexar_objeto(&mut pdf, id, &corpo));
    }
    let xref_id = 30u32;
    let xref_offset = pdf.len();
    mapa.insert(xref_id, xref_offset);
    let total = xref_id as usize + 1;
    let mut xref_data = Vec::new();
    for id in 0..total {
        if id == 0 {
            xref_data.push(0u8);
            xref_data.extend_from_slice(&0u32.to_be_bytes());
            xref_data.extend_from_slice(&65535u16.to_be_bytes());
        } else if id == 7 {
            xref_data.push(2u8);
            xref_data.extend_from_slice(&6u32.to_be_bytes());
            xref_data.extend_from_slice(&0u16.to_be_bytes());
        } else if let Some(&offset) = mapa.get(&(id as u32)) {
            xref_data.push(1u8);
            xref_data.extend_from_slice(&(offset as u32).to_be_bytes());
            xref_data.extend_from_slice(&0u16.to_be_bytes());
        } else {
            xref_data.push(0u8);
            xref_data.extend_from_slice(&0u32.to_be_bytes());
            xref_data.extend_from_slice(&65535u16.to_be_bytes());
        }
    }
    let xref_body = {
        let mut corpo = format!(
            "<< /Type /XRef /Size {total} /Root 1 0 R /W [1 4 2] /Length {} >>\nstream\n",
            xref_data.len()
        )
        .into_bytes();
        corpo.extend_from_slice(&xref_data);
        corpo.extend_from_slice(b"\nendstream");
        corpo
    };
    anexar_objeto(&mut pdf, xref_id, &xref_body);
    pdf.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
    pdf
}

fn montar_pdf_contents_repetido(conteudo_comprimido: &[u8], referencias: usize) -> Vec<u8> {
    let comprimido = conteudo_comprimido.to_vec();
    let lista = (0..referencias)
        .map(|_| "4 0 R")
        .collect::<Vec<_>>()
        .join(" ");
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1u32,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2u32,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    let pagina = format!(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents [{lista}] >>"
    );
    mapa.insert(3, anexar_objeto(&mut pdf, 3, pagina.as_bytes()));
    mapa.insert(
        4,
        anexar_objeto(
            &mut pdf,
            4,
            &corpo_stream_pdf("/Filter /FlateDecode", &comprimido),
        ),
    );
    mapa.insert(
        5,
        anexar_objeto(
            &mut pdf,
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 6, &entradas, None, None, Some(1));
    pdf
}

#[test]
fn pdf_padding_maior_que_64k_em_stream_e_objstm_e_rejeitado() {
    use std::time::{Duration, Instant};

    let bomb = zlib_bomb(8);
    let casos = [
        montar_pdf_stream_com_padding(true, true, false, false, &bomb),
        montar_pdf_stream_com_padding(true, true, true, false, &bomb),
        montar_pdf_stream_com_padding(true, false, false, false, &bomb),
        montar_pdf_stream_com_padding(true, false, true, false, &bomb),
        montar_pdf_stream_com_padding(false, true, false, false, &bomb),
        montar_pdf_stream_com_padding(false, false, true, false, &bomb),
        montar_pdf_stream_com_padding(true, false, false, true, &bomb),
    ];
    for (indice, pdf) in casos.iter().enumerate() {
        let inicio = Instant::now();
        let erro = extrair_texto_pdf_base64(&STANDARD.encode(pdf)).unwrap_err();
        assert!(
            erro.0.contains("limite de dicionário/stream"),
            "caso {indice}: {}",
            erro.0
        );
        assert!(
            inicio.elapsed() < Duration::from_secs(2),
            "caso {indice} lento demais: {:?}",
            inicio.elapsed()
        );
    }
}

#[test]
fn pdf_xref_e_objstm_com_predictor_valido_e_malicioso() {
    let valido = STANDARD.encode(montar_pdf_xref_predictor_valido());
    let extraido = extrair_texto_pdf_base64(&valido).unwrap();
    assert!(extraido.texto.contains("01/2024"));

    let objstm_valido = STANDARD.encode(montar_pdf_length_comprimido_em_objstm_com_predictor(true));
    let extraido = extrair_texto_pdf_base64(&objstm_valido).unwrap();
    assert!(extraido.texto.contains("01/2024"));

    let bomb = zlib_bomb(4);
    let malicioso = STANDARD.encode(montar_pdf_xref_predictor_malicioso(&bomb));
    let erro = extrair_texto_pdf_base64(&malicioso).unwrap_err();
    assert!(erro.0.contains("payload de stream"), "{}", erro.0);

    let predictor_duplicado = STANDARD.encode(montar_pdf_objstm_predictor_duplicado());
    let erro = extrair_texto_pdf_base64(&predictor_duplicado).unwrap_err();
    assert!(erro.0.contains("id duplicado"), "{}", erro.0);
}

#[test]
fn pdf_objstm_com_id_duplicado_e_rejeitado() {
    let simples = STANDARD.encode(montar_pdf_objstm_duplicado_simples());
    let erro = extrair_texto_pdf_base64(&simples).unwrap_err();
    assert!(erro.0.contains("id duplicado"), "{}", erro.0);

    let bomb = zlib_bomb(16);
    let spoof = STANDARD.encode(montar_pdf_objstm_duplicado_spoof(8, &bomb));
    let erro = extrair_texto_pdf_base64(&spoof).unwrap_err();
    assert!(erro.0.contains("id duplicado"), "{}", erro.0);
}

#[test]
fn pdf_contents_repetido_e_limitado_sem_bypass() {
    use std::time::{Duration, Instant};

    let conteudo = b"BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET";
    let pequeno = STANDARD.encode(montar_pdf_contents_repetido(&zlib_compress(conteudo), 2));
    let extraido = extrair_texto_pdf_base64(&pequeno).unwrap();
    assert!(extraido.texto.contains("01/2024"));

    let bomb = zlib_bomb(15);
    let repetido = montar_pdf_contents_repetido(&bomb, 40);
    assert!(repetido.len() < 25_000);
    let inicio = Instant::now();
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&repetido)).unwrap_err();
    assert!(
        erro.0.contains("limite de descompressão"),
        "erro inesperado: {}",
        erro.0
    );
    assert!(
        inicio.elapsed() < Duration::from_secs(3),
        "rejeição lenta: {:?}",
        inicio.elapsed()
    );
}

#[test]
fn pdf_predictor_bits_menor_que_8_com_columns_grande_e_rejeitado() {
    let pdf = pdf_stream_base64(
        "/FlateDecode",
        &zlib_compress(b"texto"),
        "/DecodeParms << /Predictor 12 /Columns 33000000 /Colors 1 /BitsPerComponent 1 >>",
    );
    let inicio = std::time::Instant::now();
    let erro = extrair_texto_pdf_base64(&pdf).unwrap_err();
    assert!(
        erro.0.contains("predictor") || erro.0.contains("DecodeParms"),
        "{}",
        erro.0
    );
    assert!(inicio.elapsed() < std::time::Duration::from_secs(2));
}

#[cfg(unix)]
#[test]
fn pdf_novos_casos_sob_ulimit_real() {
    let bomb8 = zlib_bomb(8);
    executar_sob_ulimit(
        &montar_pdf_stream_com_padding(true, true, false, false, &bomb8),
        "limite de dicionário/stream",
    );
    executar_sob_ulimit(
        &montar_pdf_stream_com_padding(true, false, false, false, &bomb8),
        "limite de dicionário/stream",
    );
    executar_sob_ulimit(
        &montar_pdf_stream_com_padding(false, true, false, false, &bomb8),
        "limite de dicionário/stream",
    );
    executar_sob_ulimit(
        &montar_pdf_stream_com_padding(true, false, false, true, &bomb8),
        "limite de dicionário/stream",
    );
    let bomb4 = zlib_bomb(4);
    executar_sob_ulimit(
        &montar_pdf_xref_predictor_malicioso(&bomb4),
        "payload de stream",
    );
    executar_sob_ulimit(&montar_pdf_objstm_predictor_duplicado(), "id duplicado");
    let bomb16 = zlib_bomb(16);
    executar_sob_ulimit(
        &montar_pdf_objstm_duplicado_spoof(8, &bomb16),
        "id duplicado",
    );
    let bomb15 = zlib_bomb(15);
    let contents = montar_pdf_contents_repetido(&bomb15, 40);
    executar_sob_ulimit_com_limite(&contents, "limite de descompressão", 400_000);
    executar_sob_ulimit_com_limite(&contents, "limite de descompressão", 1_000_000);
}

fn montar_pdf_objstm_race(bomb15: &[u8], referencias_grande: usize) -> Vec<u8> {
    let page = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> /Contents 10 0 R >>";
    let refs = (0..referencias_grande)
        .map(|_| "4 0 R")
        .collect::<Vec<_>>()
        .join(" ");
    let content6 = b"10 0 [4 0 R]".to_vec();
    let content7 = format!("10 0 [{refs}]").into_bytes();
    let corpo6 = corpo_stream_pdf("/Type /ObjStm /N 1 /First 5", &content6);
    let corpo7 = corpo_stream_pdf("/Type /ObjStm /N 1 /First 5", &content7);
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let mut mapa: HashMap<u32, usize> = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(3, anexar_objeto(&mut pdf, 3, page));
    mapa.insert(
        4,
        anexar_objeto(
            &mut pdf,
            4,
            &corpo_stream_pdf("/Filter /FlateDecode", bomb15),
        ),
    );
    mapa.insert(6, anexar_objeto(&mut pdf, 6, &corpo6));
    mapa.insert(7, anexar_objeto(&mut pdf, 7, &corpo7));
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 8, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_objstm_colisao_normal() -> Vec<u8> {
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let content = b"2 0 0".to_vec();
    let corpo = corpo_stream_pdf("/Type /ObjStm /N 1 /First 4", &content);
    mapa.insert(6, anexar_objeto(&mut pdf, 6, &corpo));
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 7, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_xobject_autorreferente() -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /X1 6 0 R >> >> /Contents 4 0 R >>",
        ),
    );
    let form_dict = b"<< /Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /X1 6 0 R >> >>";
    let mut form_corpo = form_dict.to_vec();
    form_corpo.extend_from_slice(b" /Length 6 >>\nstream\n/X1 Do\nendstream");
    mapa.insert(6, anexar_objeto(&mut pdf, 6, &form_corpo));
    let content = b"/X1 Do".to_vec();
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", &content)),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 7, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_xobject_repetido(repeticoes: usize, bomb15: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /X1 6 0 R >> >> /Contents 4 0 R >>",
        ),
    );
    let content = "/X1 Do\n".repeat(repeticoes).into_bytes();
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", &content)),
    );
    let form = corpo_stream_pdf(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Filter /FlateDecode",
        bomb15,
    );
    mapa.insert(6, anexar_objeto(&mut pdf, 6, &form));
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 7, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_fonte_repetida(bomb15: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 6 0 R /F2 6 0 R /F3 6 0 R /F4 6 0 R >> >> /Contents 4 0 R >>",
        ),
    );
    let content = b"BT /F1 12 Tf /F2 12 Tf /F3 12 Tf /F4 12 Tf ET".to_vec();
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", &content)),
    );
    mapa.insert(
        6,
        anexar_objeto(
            &mut pdf,
            6,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /FontDescriptor 7 0 R >>",
        ),
    );
    mapa.insert(
        7,
        anexar_objeto(
            &mut pdf,
            7,
            b"<< /Type /FontDescriptor /FontName /Helvetica /FontFile 8 0 R >>",
        ),
    );
    let font_file = corpo_stream_pdf("/Filter /FlateDecode", bomb15);
    mapa.insert(8, anexar_objeto(&mut pdf, 8, &font_file));
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 9, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_icc_repetido(bomb15: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /ColorSpace << /CS1 [ /ICCBased 6 0 R ] >> >> /Contents 4 0 R >>",
        ),
    );
    let content =
        b"q /CS1 cs 0 0 0 scn Q q /CS1 cs 0 0 0 scn Q q /CS1 cs 0 0 0 scn Q q /CS1 cs 0 0 0 scn Q"
            .to_vec();
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", &content)),
    );
    let icc = corpo_stream_pdf("/Filter /FlateDecode /N 3", bomb15);
    mapa.insert(6, anexar_objeto(&mut pdf, 6, &icc));
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 7, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_padding_fronteira_stream(exceder: bool) -> Vec<u8> {
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let dados = b"dados sinteticos";
    let dict = format!("<< /Length {} >>", dados.len());
    let offset8 = pdf.len();
    let header = b"8 0 obj\n";
    let after_obj = offset8 + b"8 0 obj".len();
    let limite = after_obj + 64 * 1024;
    let dict_end = offset8 + header.len() + dict.len();
    let pad_len = (limite - 6)
        .checked_sub(dict_end)
        .expect("espaço suficiente");
    let mut corpo = dict.into_bytes();
    let extra = usize::from(exceder);
    corpo.extend_from_slice(&vec![b' '; pad_len + extra]);
    corpo.extend_from_slice(b"stream\n");
    corpo.extend_from_slice(dados);
    corpo.extend_from_slice(b"\nendstream");
    pdf.extend_from_slice(header);
    pdf.extend_from_slice(&corpo);
    pdf.extend_from_slice(b"\nendobj\n");
    mapa.insert(8, offset8);
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 9, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_padding_fronteira_endobj(exceder: bool) -> Vec<u8> {
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let dict = b"<< /A 1 >>";
    let offset8 = pdf.len();
    let header = b"8 0 obj\n";
    let after_obj = offset8 + b"8 0 obj".len();
    let limite = after_obj + 64 * 1024;
    let dict_end = offset8 + header.len() + dict.len();
    let pad_len = (limite - 6)
        .checked_sub(dict_end)
        .expect("espaço suficiente");
    let extra = usize::from(exceder);
    pdf.extend_from_slice(header);
    pdf.extend_from_slice(dict);
    pdf.extend_from_slice(&vec![b' '; pad_len + extra]);
    pdf.extend_from_slice(b"endobj\n");
    mapa.insert(8, offset8);
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 9, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_objstm_predictor_fallback(conteudo: &[u8], filtro: &str, first: i64) -> Vec<u8> {
    let (mut pdf, offsets) = objetos_pdf_minimos();
    let mut mapa: HashMap<u32, usize> = offsets.into_iter().collect();
    let dict = format!(
        "/Type /ObjStm /N 1 /First {first} /Filter {filtro} /DecodeParms << /Predictor 12 /Columns 7 /Colors 1 /BitsPerComponent 8 >>"
    );
    let corpo = corpo_stream_pdf(&dict, conteudo);
    mapa.insert(6, anexar_objeto(&mut pdf, 6, &corpo));
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 7, &entradas, None, None, Some(1));
    pdf
}

#[test]
fn pdf_objstm_id_duplicado_entre_containers_e_rejeitado() {
    let bomb15 = zlib_bomb(15);
    let race = montar_pdf_objstm_race(&bomb15, 40);
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&race)).unwrap_err();
    assert!(
        erro.0.contains("duplicado entre containers ObjStm"),
        "{}",
        erro.0
    );

    let colisao = montar_pdf_objstm_colisao_normal();
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&colisao)).unwrap_err();
    assert!(
        erro.0.contains("duplicado entre ObjStm e objeto normal"),
        "{}",
        erro.0
    );
}

fn montar_pdf_com_imagem(imagem_comprimida: &[u8], largura: u32, altura: u32) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 6 0 R >> /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        ),
    );
    mapa.insert(
        4,
        anexar_objeto(
            &mut pdf,
            4,
            &corpo_stream_pdf(
                "",
                b"q 100 0 0 100 0 0 cm /Im1 Do Q\nBT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024 1.234,56) Tj ET",
            ),
        ),
    );
    mapa.insert(
        5,
        anexar_objeto(
            &mut pdf,
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ),
    );
    mapa.insert(
        6,
        anexar_objeto(
            &mut pdf,
            6,
            &corpo_stream_pdf(
                &format!(
                    "/Type /XObject /Subtype /Image /Width {largura} /Height {altura} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode"
                ),
                imagem_comprimida,
            ),
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 7, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_com_xobject_6(
    recursos_pagina: &str,
    conteudo_pagina: &[u8],
    dict_objeto_6: &str,
    conteudo_objeto_6: &[u8],
) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << {recursos_pagina} >> /Contents 4 0 R >>"
            )
            .as_bytes(),
        ),
    );
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", conteudo_pagina)),
    );
    mapa.insert(
        6,
        anexar_objeto(
            &mut pdf,
            6,
            &corpo_stream_pdf(dict_objeto_6, conteudo_objeto_6),
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 7, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_ciclo_form_imagem_form() -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /XA 6 0 R >> >> /Contents 4 0 R >>",
        ),
    );
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", b"/XA Do")),
    );
    mapa.insert(
        6,
        anexar_objeto(
            &mut pdf,
            6,
            &corpo_stream_pdf(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /Im 7 0 R /XA 6 0 R >> >>",
                b"/Im Do",
            ),
        ),
    );
    mapa.insert(
        7,
        anexar_objeto(
            &mut pdf,
            7,
            &corpo_stream_pdf(
                "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Resources << /XObject << /XA 6 0 R >> >>",
                b"/XA Do",
            ),
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 8, &entradas, None, None, Some(1));
    pdf
}

#[test]
fn pdf_xobject_imagem_autorreferente_e_rejeitado() {
    let pdf = montar_pdf_com_xobject_6(
        "/XObject << /X1 6 0 R >>",
        b"/X1 Do",
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Resources << /XObject << /X1 6 0 R >> >>",
        b"/X1 Do",
    );
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&pdf)).unwrap_err();
    assert!(erro.0.contains("ciclo de XObject"), "{}", erro.0);
}

#[test]
fn pdf_ciclo_indireto_form_imagem_form_e_rejeitado() {
    let pdf = montar_pdf_ciclo_form_imagem_form();
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&pdf)).unwrap_err();
    assert!(erro.0.contains("ciclo de XObject"), "{}", erro.0);
}

#[test]
fn pdf_xobject_sem_subtype_ou_subtype_invalido_e_rejeitado() {
    let sem_subtype = montar_pdf_com_xobject_6(
        "/XObject << /X1 6 0 R >>",
        b"/X1 Do",
        "/Type /XObject /Width 1 /Height 1",
        b"",
    );
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&sem_subtype)).unwrap_err();
    assert!(erro.0.contains("/Subtype"), "{}", erro.0);

    let invalido = montar_pdf_com_xobject_6(
        "/XObject << /X1 6 0 R >>",
        b"/X1 Do",
        "/Type /XObject /Subtype /Bogus /Width 1 /Height 1",
        b"",
    );
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&invalido)).unwrap_err();
    assert!(erro.0.contains("/Subtype inválido"), "{}", erro.0);
}

#[test]
fn pdf_imagem_com_operadores_pdf_nao_e_extraida_como_texto() {
    let pixels =
        b"BT /F1 12 Tf 72 720 Td (TEXTO FALSO DA IMAGEM) Tj ET\nq 1 0 0 1 0 0 cm Q\n/NaoExiste Do";
    let imagem = zlib_compress(pixels);
    let pdf = montar_pdf_com_imagem(&imagem, pixels.len() as u32, 1);
    let extraido = extrair_texto_pdf_base64(&STANDARD.encode(&pdf))
        .expect("imagem com bytes de operadores deve ser ignorada");
    assert!(extraido.texto.contains("01/2024"));
    assert!(extraido.texto.contains("1.234,56"));
    assert!(
        !extraido.texto.contains("TEXTO FALSO DA IMAGEM"),
        "conteúdo da imagem não pode virar texto: {}",
        extraido.texto
    );
}

#[test]
fn pdf_valido_com_imagem_xobject_e_aceito() {
    // Pixels 1000x401 em tons de cinza (401.000 bytes), comprimidos em Flate.
    // O conteúdo binário da imagem tem mais tokens que um stream de conteúdo
    // e não pode ser decodificado como operadores PDF.
    let imagem = zlib_compress(&b"A ".repeat(200_500));
    let pdf = montar_pdf_com_imagem(&imagem, 1000, 401);
    let extraido = extrair_texto_pdf_base64(&STANDARD.encode(&pdf))
        .expect("PDF legítimo com imagem deve ser aceito");
    assert!(extraido.texto.contains("01/2024"));
    assert!(extraido.texto.contains("1.234,56"));
}

#[test]
fn pdf_xobject_recursivo_e_repetido_sao_rejeitados() {
    use std::time::{Duration, Instant};

    let recursivo = montar_pdf_xobject_autorreferente();
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&recursivo)).unwrap_err();
    assert!(erro.0.contains("ciclo de XObject"), "{}", erro.0);

    let bomb15 = zlib_bomb(15);
    for (repeticoes, limite) in [(30usize, 3u64), (300, 3), (1000, 3)] {
        let pdf = montar_pdf_xobject_repetido(repeticoes, &bomb15);
        let inicio = Instant::now();
        let erro = extrair_texto_pdf_base64(&STANDARD.encode(&pdf)).unwrap_err();
        assert!(
            erro.0.contains("limite de descompressão"),
            "Do={repeticoes}: {}",
            erro.0
        );
        assert!(
            inicio.elapsed() < Duration::from_secs(limite),
            "Do={repeticoes} lento demais: {:?}",
            inicio.elapsed()
        );
    }
}

#[test]
fn pdf_fontes_e_icc_repetidos_sao_limitados_por_ocorrencia() {
    let bomb15 = zlib_bomb(15);
    let fonte = montar_pdf_fonte_repetida(&bomb15);
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&fonte)).unwrap_err();
    assert!(
        erro.0.contains("limite de descompressão"),
        "fonte: {}",
        erro.0
    );

    let icc = montar_pdf_icc_repetido(&bomb15);
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&icc)).unwrap_err();
    assert!(
        erro.0.contains("limite de descompressão"),
        "ICC: {}",
        erro.0
    );
}

#[test]
fn pdf_fronteira_exata_de_64k_aceita_stream_e_endobj_completos() {
    let exact_stream = montar_pdf_padding_fronteira_stream(false);
    let extraido = extrair_texto_pdf_base64(&STANDARD.encode(&exact_stream)).unwrap();
    assert!(extraido.texto.contains("01/2024"));

    let beyond_stream = montar_pdf_padding_fronteira_stream(true);
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&beyond_stream)).unwrap_err();
    assert!(erro.0.contains("limite de dicionário/stream"), "{}", erro.0);

    let exact_endobj = montar_pdf_padding_fronteira_endobj(false);
    let extraido = extrair_texto_pdf_base64(&STANDARD.encode(&exact_endobj)).unwrap();
    assert!(extraido.texto.contains("01/2024"));

    let beyond_endobj = montar_pdf_padding_fronteira_endobj(true);
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&beyond_endobj)).unwrap_err();
    assert!(erro.0.contains("limite de dicionário/stream"), "{}", erro.0);
}

#[test]
fn pdf_objstm_fallback_predictor_nao_utf8_e_utf8() {
    let png_invalido = zlib_compress(b"\x007 0 10");
    let nao_utf8 = montar_pdf_objstm_predictor_fallback(&png_invalido, "/FlateDecode", 4);
    let pdf_nao_utf8 = STANDARD.encode(&nao_utf8);
    let extraido = extrair_texto_pdf_base64(&pdf_nao_utf8).unwrap();
    assert!(extraido.texto.contains("01/2024"));

    let ascii85 = ascii85_encode(&png_invalido);
    let utf8 = montar_pdf_objstm_predictor_fallback(&ascii85, "[/ASCII85Decode /FlateDecode]", 4);
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&utf8)).unwrap_err();
    assert!(erro.0.contains("ObjStm"), "{}", erro.0);
}

#[test]
fn pdf_predictor_bits1_espec_valido_e_rejeitado_pela_limitacao() {
    let png_espec = vec![0u8, 0b1010_1010];
    let comp = zlib_compress(&png_espec);
    let pdf = pdf_stream_base64(
        "/FlateDecode",
        &comp,
        "/DecodeParms << /Predictor 12 /Columns 8 /Colors 1 /BitsPerComponent 1 >>",
    );
    let erro = extrair_texto_pdf_base64(&pdf).unwrap_err();
    assert!(
        erro.0.contains("predictor") || erro.0.contains("DecodeParms"),
        "{}",
        erro.0
    );
}

#[cfg(unix)]
#[test]
fn pdf_objetos_duplicados_xobject_e_conteudo_valido_sob_ulimit() {
    let bomb15 = zlib_bomb(15);
    let race = montar_pdf_objstm_race(&bomb15, 40);
    executar_sob_ulimit_com_limite(&race, "duplicado entre containers ObjStm", 1_000_000);
    executar_sob_ulimit_com_limite(&race, "duplicado entre containers ObjStm", 400_000);

    executar_sob_ulimit_com_limite(
        &montar_pdf_xobject_autorreferente(),
        "ciclo de XObject",
        400_000,
    );
    let xobject30 = montar_pdf_xobject_repetido(30, &bomb15);
    executar_sob_ulimit_com_limite(&xobject30, "limite de descompressão", 400_000);
    let xobject1000 = montar_pdf_xobject_repetido(1000, &bomb15);
    executar_sob_ulimit_com_limite(&xobject1000, "limite de descompressão", 400_000);

    for referencias in [1usize, 2] {
        let valido = montar_pdf_contents_repetido(&bomb15, referencias);
        executar_sob_ulimit_esperando_ok(&valido, 400_000);
        executar_sob_ulimit_esperando_ok(&valido, 1_000_000);
    }
}

fn montar_pdf_r7_xobject_loop(stream_conteudo: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /X_LOOP 6 0 R /X_SAFE 7 0 R >> >> /Contents 4 0 R >>",
        ),
    );
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", stream_conteudo)),
    );
    mapa.insert(
        6,
        anexar_objeto(
            &mut pdf,
            6,
            &corpo_stream_pdf(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /X_LOOP 6 0 R >> >>",
                b"/X_LOOP Do\n",
            ),
        ),
    );
    mapa.insert(
        7,
        anexar_objeto(
            &mut pdf,
            7,
            &corpo_stream_pdf("/Type /XObject /Subtype /Form /BBox [0 0 100 100]", b""),
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 8, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_r7_xobject_ciclo_indireto() -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /XA 6 0 R /XB 7 0 R >> >> /Contents 4 0 R >>",
        ),
    );
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", b"/XA Do\n")),
    );
    mapa.insert(
        6,
        anexar_objeto(
            &mut pdf,
            6,
            &corpo_stream_pdf(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /XB 7 0 R >> >>",
                b"/XB Do\n",
            ),
        ),
    );
    mapa.insert(
        7,
        anexar_objeto(
            &mut pdf,
            7,
            &corpo_stream_pdf(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /XA 6 0 R >> >>",
                b"/XA Do\n",
            ),
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 8, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_r7_xobject_bomb(stream_conteudo: &[u8], bomb15: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /X_BOMB 6 0 R /X_SAFE 7 0 R >> >> /Contents 4 0 R >>",
        ),
    );
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", stream_conteudo)),
    );
    mapa.insert(
        6,
        anexar_objeto(
            &mut pdf,
            6,
            &corpo_stream_pdf(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Filter /FlateDecode",
                bomb15,
            ),
        ),
    );
    mapa.insert(
        7,
        anexar_objeto(
            &mut pdf,
            7,
            &corpo_stream_pdf("/Type /XObject /Subtype /Form /BBox [0 0 100 100]", b""),
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 8, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_r7_cs_icc_bomb(repeticoes: usize, bomb15: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /ColorSpace << /CS_BOMB [ /ICCBased 6 0 R ] >> >> /Contents 4 0 R >>",
        ),
    );
    let content = "/CS_BOMB /DeviceRGB cs\n".repeat(repeticoes).into_bytes();
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", &content)),
    );
    mapa.insert(
        6,
        anexar_objeto(
            &mut pdf,
            6,
            &corpo_stream_pdf("/Filter /FlateDecode /N 3", bomb15),
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 7, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_r7_fontes_bomb(quantidade: usize, colado: bool, bomb15: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    let mut entradas_font = String::from("/F_SAFE 8 0 R");
    let mut content = String::from("BT\n");
    for i in 0..quantidade {
        entradas_font.push_str(&format!(" /FB{i} 6 0 R"));
        if colado {
            content.push_str(&format!("/FB{i} 12Tf\n"));
        } else {
            content.push_str(&format!("/FB{i} 12 /F_SAFE Tf\n"));
        }
    }
    content.push_str("ET\n");
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    let page = format!(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << {entradas_font} >> >> /Contents 4 0 R >>"
    );
    mapa.insert(3, anexar_objeto(&mut pdf, 3, page.as_bytes()));
    mapa.insert(
        4,
        anexar_objeto(&mut pdf, 4, &corpo_stream_pdf("", content.as_bytes())),
    );
    mapa.insert(
        6,
        anexar_objeto(
            &mut pdf,
            6,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /FontDescriptor 7 0 R >>",
        ),
    );
    mapa.insert(
        7,
        anexar_objeto(
            &mut pdf,
            7,
            b"<< /Type /FontDescriptor /FontName /Helvetica /FontFile 9 0 R >>",
        ),
    );
    mapa.insert(
        8,
        anexar_objeto(
            &mut pdf,
            8,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ),
    );
    mapa.insert(
        9,
        anexar_objeto(
            &mut pdf,
            9,
            &corpo_stream_pdf("/Filter /FlateDecode", bomb15),
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 10, &entradas, None, None, Some(1));
    pdf
}

fn montar_pdf_r7_conteudo_comprimido(conteudo: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut mapa = HashMap::new();
    mapa.insert(
        1,
        anexar_objeto(&mut pdf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
    );
    mapa.insert(
        2,
        anexar_objeto(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    );
    mapa.insert(
        3,
        anexar_objeto(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        ),
    );
    let comprimido = zlib_compress(conteudo);
    mapa.insert(
        4,
        anexar_objeto(
            &mut pdf,
            4,
            &corpo_stream_pdf("/Filter /FlateDecode", &comprimido),
        ),
    );
    mapa.insert(
        5,
        anexar_objeto(
            &mut pdf,
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ),
    );
    let entradas: Vec<(u32, usize, u32)> =
        mapa.iter().map(|(&id, &offset)| (id, offset, 0)).collect();
    montar_xref_classica(&mut pdf, 6, &entradas, None, None, Some(1));
    pdf
}

#[test]
fn pdf_r7_bypasses_de_parser_e_ciclos_sao_rejeitados() {
    use std::time::{Duration, Instant};

    let loops: [(&str, &[u8]); 5] = [
        ("multi_op_do", b"/X_LOOP /X_SAFE Do\n"),
        ("history_eviction", b"/X_LOOP 1 2 3 4 5 6 7 8 /X_SAFE Do\n"),
        ("glued_0do", b"/X_LOOP 0Do\n"),
        ("bi_prefix", b"0 BI /W 1 ID /X_LOOP Do EI\n"),
        (
            "bi_aei",
            b"BI /W 1 /H 1 /BPC 8 /CS /Gray ID AEI /X_LOOP Do EI\n",
        ),
    ];
    for (nome, stream) in loops {
        let pdf = montar_pdf_r7_xobject_loop(stream);
        let inicio = Instant::now();
        let erro = extrair_texto_pdf_base64(&STANDARD.encode(&pdf)).unwrap_err();
        assert!(
            erro.0.contains("ciclo de XObject"),
            "{nome}: erro inesperado: {}",
            erro.0
        );
        assert!(inicio.elapsed() < Duration::from_secs(2), "{nome} lento");
    }

    let indireto = montar_pdf_r7_xobject_ciclo_indireto();
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&indireto)).unwrap_err();
    assert!(erro.0.contains("ciclo de XObject"), "{}", erro.0);

    let bomb15 = zlib_bomb(15);
    let bombs = [
        (
            "multi_op_do_bomb300",
            montar_pdf_r7_xobject_bomb(&"/X_BOMB /X_SAFE Do\n".repeat(300).into_bytes(), &bomb15),
        ),
        (
            "glued_0do_bomb300",
            montar_pdf_r7_xobject_bomb(&"/X_BOMB 0Do\n".repeat(300).into_bytes(), &bomb15),
        ),
        (
            "multi_op_cs_icc300",
            montar_pdf_r7_cs_icc_bomb(300, &bomb15),
        ),
        (
            "multi_op_tf_100",
            montar_pdf_r7_fontes_bomb(100, false, &bomb15),
        ),
        (
            "glued_12tf_100",
            montar_pdf_r7_fontes_bomb(100, true, &bomb15),
        ),
    ];
    for (nome, pdf) in &bombs {
        let inicio = Instant::now();
        let erro = extrair_texto_pdf_base64(&STANDARD.encode(pdf)).unwrap_err();
        assert!(
            erro.0.contains("limite de descompressão"),
            "{nome}: erro inesperado: {}",
            erro.0
        );
        assert!(inicio.elapsed() < Duration::from_secs(5), "{nome} lento");
    }

    let inline_valido = montar_pdf_r7_conteudo_comprimido(
        b"BI /W 1 /H 1 /BPC 8 /CS /Gray ID A EI BT /F1 12 Tf 72 720 Td (Extrato CNIS 01/2024) Tj ET",
    );
    let extraido = extrair_texto_pdf_base64(&STANDARD.encode(&inline_valido)).unwrap();
    assert!(extraido.texto.contains("01/2024"));
}

#[test]
fn pdf_r7_explosao_de_operandos_e_rejeitada_antes_do_decode() {
    use std::time::{Duration, Instant};

    let mut payload_7m = "0 ".repeat(7_500_000).into_bytes();
    payload_7m.extend_from_slice(b"q\n");
    let casos = [
        ("operands_7m", payload_7m),
        (
            "array_250k",
            format!("[{}]", "0 ".repeat(250_000)).into_bytes(),
        ),
        ("strings_250k", "() ".repeat(250_000).into_bytes()),
        ("names_250k", "/A ".repeat(250_000).into_bytes()),
        (
            "inline_quote_250k",
            format!(
                "BI /W 1 /H 1 /BPC 8 /CS /Gray ID (EI {} q\n",
                "0 ".repeat(250_000)
            )
            .into_bytes(),
        ),
    ];
    for (nome, payload) in &casos {
        let pdf = montar_pdf_r7_conteudo_comprimido(payload);
        let inicio = Instant::now();
        let erro = extrair_texto_pdf_base64(&STANDARD.encode(&pdf)).unwrap_err();
        assert!(
            erro.0.contains("limite de tokens"),
            "{nome}: erro inesperado: {}",
            erro.0
        );
        assert!(
            inicio.elapsed() < Duration::from_secs(3),
            "{nome} lento demais: {:?}",
            inicio.elapsed()
        );
    }

    let mut op_5k = "0 ".repeat(5_000).into_bytes();
    op_5k.extend_from_slice(b"q\n");
    let pdf_op_5k = montar_pdf_r7_conteudo_comprimido(&op_5k);
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&pdf_op_5k)).unwrap_err();
    assert!(erro.0.contains("limite de operandos"), "{}", erro.0);
}

#[cfg(unix)]
#[test]
fn pdf_r7_bypasses_e_operandos_sob_ulimit() {
    let bomb15 = zlib_bomb(15);
    let loops: [&[u8]; 5] = [
        b"/X_LOOP /X_SAFE Do\n",
        b"/X_LOOP 1 2 3 4 5 6 7 8 /X_SAFE Do\n",
        b"/X_LOOP 0Do\n",
        b"0 BI /W 1 ID /X_LOOP Do EI\n",
        b"BI /W 1 /H 1 /BPC 8 /CS /Gray ID AEI /X_LOOP Do EI\n",
    ];
    for stream in loops {
        let pdf = montar_pdf_r7_xobject_loop(stream);
        executar_sob_ulimit_com_limite(&pdf, "ciclo de XObject", 400_000);
        executar_sob_ulimit_com_limite(&pdf, "ciclo de XObject", 1_000_000);
    }

    let bombs = [
        montar_pdf_r7_xobject_bomb(&"/X_BOMB /X_SAFE Do\n".repeat(300).into_bytes(), &bomb15),
        montar_pdf_r7_xobject_bomb(&"/X_BOMB 0Do\n".repeat(300).into_bytes(), &bomb15),
        montar_pdf_r7_cs_icc_bomb(300, &bomb15),
        montar_pdf_r7_fontes_bomb(100, false, &bomb15),
        montar_pdf_r7_fontes_bomb(100, true, &bomb15),
    ];
    for pdf in &bombs {
        executar_sob_ulimit_com_limite(pdf, "limite de descompressão", 400_000);
        executar_sob_ulimit_com_limite(pdf, "limite de descompressão", 1_000_000);
    }

    let mut payload_7m = "0 ".repeat(7_500_000).into_bytes();
    payload_7m.extend_from_slice(b"q\n");
    let oom_casos = [
        montar_pdf_r7_conteudo_comprimido(&payload_7m),
        montar_pdf_r7_conteudo_comprimido(format!("[{}]", "0 ".repeat(250_000)).as_bytes()),
        montar_pdf_r7_conteudo_comprimido("() ".repeat(250_000).as_bytes()),
        montar_pdf_r7_conteudo_comprimido("/A ".repeat(250_000).as_bytes()),
    ];
    for pdf in &oom_casos {
        executar_sob_ulimit_com_limite(pdf, "limite de tokens", 400_000);
        executar_sob_ulimit_com_limite(pdf, "limite de tokens", 1_000_000);
    }
}
