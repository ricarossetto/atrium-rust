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
fn pdf_xref_stream_maliciosa_e_rejeitada_sem_alocar() {
    let sem_type = STANDARD.encode(montar_pdf_xref_cru("/Size 1 /W [4294967295 0 0]", b""));
    let erro = extrair_texto_pdf_base64(&sem_type).unwrap_err();
    assert!(erro.0.contains("/Type /XRef"));

    let type_huge = STANDARD.encode(montar_pdf_xref_cru(
        "/Type /XRef /Size 1 /W [4294967295 0 0]",
        b"",
    ));
    let erro = extrair_texto_pdf_base64(&type_huge).unwrap_err();
    assert!(erro.0.contains("largura"));

    let size_huge = STANDARD.encode(montar_pdf_xref_cru("/Size 4294967295 /W [1 0 0]", b""));
    assert!(extrair_texto_pdf_base64(&size_huge).is_err());

    for dict in [
        "/Type /XRef /Size 50000000 /W [0 0 0] /Index [0 50000000]",
        "/Type /XRef /Size 4294967295 /W [0 0 0] /Index [0 4294967295]",
        "/Type /XRef /Size 1 /W [0 0 0] /Index [0 50000000]",
    ] {
        let pdf = STANDARD.encode(montar_pdf_xref_cru(dict, b""));
        let erro = extrair_texto_pdf_base64(&pdf).unwrap_err();
        assert!(erro.0.contains("xref") || erro.0.contains("limite"));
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

    let mut spam = b"%PDF-1.4\n".to_vec();
    for _ in 0..50_000 {
        spam.extend_from_slice(b"obj ");
    }
    assert_eq!(spam.len(), 200_009);
    let inicio = Instant::now();
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&spam)).unwrap_err();
    let decorrido = inicio.elapsed();
    assert!(!erro.0.is_empty());
    assert!(
        decorrido < Duration::from_secs(2),
        "pré-scan lento demais: {decorrido:?}"
    );

    let mut excessivo = b"%PDF-1.4\n".to_vec();
    for _ in 0..150_000 {
        excessivo.extend_from_slice(b"obj ");
    }
    let inicio = Instant::now();
    let erro = extrair_texto_pdf_base64(&STANDARD.encode(&excessivo)).unwrap_err();
    let decorrido = inicio.elapsed();
    assert!(erro.0.contains("tokens obj"));
    assert!(
        decorrido < Duration::from_secs(2),
        "pré-scan lento demais no teto: {decorrido:?}"
    );
}
