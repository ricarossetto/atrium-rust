//! Testes de propriedades e invariantes das novas superfícies de `atrium-calculos`:
//! PDF texto endurecido (`extrair_texto_pdf_base64`), leitor XLSX base64,
//! parsers da Fábrica/CNIS e determinismo de previdenciário/LC 142.
//! Somente dados 100% sintéticos e sem rede externa.

use atrium_calculos::cnis_extrato::parse_cnis_extrato;
use atrium_calculos::cnis_oficial::{
    forma_de_contagem, map_fabrica_cnis_result, merge_vinculos_extraidos, normalize_fabrica_date,
    normalize_fabrica_money,
};
use atrium_calculos::cnis_pdf::{
    analisar_pdf_cnis_base64, analisar_pdf_cnis_base64_com_opcoes, avaliar_qualidade_texto,
    extrair_texto_pdf_base64, extrair_texto_pdf_base64_com_opcoes, OpcoesExtracaoPdf,
};
use atrium_calculos::cnis_planilha::{
    competencia_de_celula, parse_cnis_planilha, parse_cnis_xlsx_base64, planilha_cnis_modelo,
    valor_de_celula, CnisPlanilhaInput,
};
use atrium_calculos::cnis_xlsx::{decodificar_base64, matriz_de_base64};
use atrium_calculos::fabrica::{
    build_query, describe_fabrica_error, join_url, read_fabrica_envelope, validar_indice,
    validar_tipo_documento, INDICADORES_PERMITIDOS, TIPOS_DOCUMENTO_PERMITIDOS,
};
use atrium_calculos::lc142::calculate_case;
use atrium_calculos::previdenciario::{
    build_previdenciario_calculation, coeficiente_progressivo, media_salarios, CompetenciaInput,
};
use atrium_qa::wave2_fixtures::{
    build_stored_zip, build_synthetic_pdf_base64, build_synthetic_pdf_bytes,
    build_synthetic_xlsx_base64, default_cnis_xlsx_rows, synthetic_lc142_case,
    synthetic_previdenciario_input,
};
use atrium_security::base64_encode;
use proptest::prelude::*;
use serde_json::{json, Map, Value};

fn arb_text() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..=80).prop_map(|chars| chars.into_iter().collect())
}

fn arb_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|v| json!(v)),
        arb_text().prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 32, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            proptest::collection::vec((arb_text(), inner), 0..5)
                .prop_map(|pairs| Value::Object(pairs.into_iter().collect::<Map<String, Value>>())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn pdf_base64_malformado_nunca_panica(
        raw_text in arb_text(),
        raw_bytes in proptest::collection::vec(any::<u8>(), 0..=256),
        flip_idx in any::<usize>(),
    ) {
        let opts = OpcoesExtracaoPdf {
            max_bytes: 64 * 1024,
            max_paginas: 16,
        };
        let _ = extrair_texto_pdf_base64_com_opcoes(&raw_text, &opts);
        let _ = analisar_pdf_cnis_base64_com_opcoes(&raw_text, &opts);

        let b64_random = base64_encode(&raw_bytes);
        let _ = extrair_texto_pdf_base64_com_opcoes(&b64_random, &opts);
        let _ = analisar_pdf_cnis_base64_com_opcoes(&b64_random, &opts);

        // Mutação de um byte em PDF sintético válido.
        let mut pdf = build_synthetic_pdf_bytes(&["CNIS sintetico QA 01/2024 2.000,00"]);
        let idx = flip_idx % pdf.len();
        pdf[idx] ^= 0x5A;
        let b64_mutated = base64_encode(&pdf);
        let _ = extrair_texto_pdf_base64_com_opcoes(&b64_mutated, &opts);

        // Qualidade textual é determinística e nunca panica.
        let q1 = avaliar_qualidade_texto(Some(&raw_text));
        let q2 = avaliar_qualidade_texto(Some(&raw_text));
        prop_assert_eq!(q1, q2);
    }

    #[test]
    fn xlsx_base64_malformado_nunca_panica(
        raw_text in arb_text(),
        raw_bytes in proptest::collection::vec(any::<u8>(), 0..=256),
        sheet_xml in arb_text(),
    ) {
        let _ = decodificar_base64(&raw_text);
        let _ = matriz_de_base64(&raw_text);
        let _ = parse_cnis_xlsx_base64(&raw_text);

        let b64_random = base64_encode(&raw_bytes);
        let _ = matriz_de_base64(&b64_random);
        let _ = parse_cnis_xlsx_base64(&b64_random);

        let zip = build_stored_zip(&[("xl/worksheets/sheet1.xml", sheet_xml.as_bytes())]);
        let b64_zip = base64_encode(&zip);
        let _ = matriz_de_base64(&b64_zip);
        let _ = parse_cnis_xlsx_base64(&b64_zip);
    }

    #[test]
    fn fabrica_e_cnis_parsers_nunca_panicam(
        text in arb_text(),
        other in arb_text(),
        value in arb_json(),
        status in 100u16..=599,
    ) {
        let _ = read_fabrica_envelope(&value);
        let _ = describe_fabrica_error(&value, status);
        let _ = join_url(&text, &other);
        let _ = build_query(&[(text.clone(), other.clone())]);

        let indice_ok = INDICADORES_PERMITIDOS.contains(&text.as_str());
        prop_assert_eq!(validar_indice(&text).is_ok(), indice_ok);
        let doc_ok = TIPOS_DOCUMENTO_PERMITIDOS.contains(&text.as_str());
        prop_assert_eq!(validar_tipo_documento(&text).is_ok(), doc_ok);

        let _ = forma_de_contagem(&text);
        let _ = normalize_fabrica_date(Some(&text));
        let _ = normalize_fabrica_money(Some(&value));
        let mapped = map_fabrica_cnis_result(&value);
        let _ = merge_vinculos_extraidos(&[], &mapped.vinculos);

        let _ = parse_cnis_extrato(&text, false);
        let _ = parse_cnis_extrato(&text, true);
        let _ = competencia_de_celula(&text);
        let _ = valor_de_celula(&text);
        let _ = parse_cnis_planilha(
            &CnisPlanilhaInput {
                content: Some(text.clone()),
                base64: None,
            },
            false,
        );
    }

    #[test]
    fn coeficiente_progressivo_e_monotonico(
        meses_a in 0i64..=480,
        meses_b in 0i64..=480,
        feminino in any::<bool>(),
    ) {
        let sexo = if feminino { "feminino" } else { "masculino" };
        let (lo, hi) = if meses_a <= meses_b {
            (meses_a, meses_b)
        } else {
            (meses_b, meses_a)
        };
        let c_lo = coeficiente_progressivo(sexo, lo)
            .map_err(|e| TestCaseError::fail(format!("coef lo: {e}")))?;
        let c_hi = coeficiente_progressivo(sexo, hi)
            .map_err(|e| TestCaseError::fail(format!("coef hi: {e}")))?;
        prop_assert!(
            c_hi.gte(&c_lo),
            "coeficiente regrediu de {lo}m ({c_lo}) para {hi}m ({c_hi})"
        );
    }
}

#[test]
fn pdf_sintetico_roundtrip_e_limite_de_tamanho() {
    let b64 = build_synthetic_pdf_base64(&[
        "Extrato Previdenciario CNIS sintetico",
        "Empresa Exemplo Alfa Ltda 01/2024 1.234,56 PEXT",
    ]);
    let extrato = extrair_texto_pdf_base64(&b64).expect("PDF sintético válido");
    assert_eq!(extrato.total_paginas, 1);
    assert!(extrato.texto.contains("01/2024"));
    assert!(extrato.texto.contains("1.234,56"));

    let analise = analisar_pdf_cnis_base64(&b64).expect("análise PDF sintético");
    assert_eq!(analise.total_paginas, 1);
    assert_eq!(analise.modo_recomendado, analise.qualidade.modo_recomendado);

    let tiny = OpcoesExtracaoPdf {
        max_bytes: 16,
        max_paginas: 10,
    };
    assert!(extrair_texto_pdf_base64_com_opcoes(&b64, &tiny).is_err());
    assert!(extrair_texto_pdf_base64("!!!").is_err());
    assert!(extrair_texto_pdf_base64("").is_err());
}

#[test]
fn xlsx_sintetico_roundtrip_e_erros_malformados() {
    let xlsx_b64 = build_synthetic_xlsx_base64(&default_cnis_xlsx_rows());
    let matriz = matriz_de_base64(&xlsx_b64).expect("matriz XLSX sintética");
    assert_eq!(matriz.len(), 4);

    let extrato = parse_cnis_xlsx_base64(&xlsx_b64).expect("XLSX CNIS sintético válido");
    assert_eq!(extrato.modo, "planilha");
    assert_eq!(extrato.resumo.competencias, 3);
    assert_eq!(extrato.vinculos.len(), 2);

    // Modelo embutido no crate mantém cabeçalho coerente.
    let modelo = planilha_cnis_modelo();
    assert_eq!(modelo.cabecalho.len(), 5);
    assert!(!modelo.linhas.is_empty());

    // Dimensão invertida e extremo XFD1048576 falham sem panic.
    let inverted = base64_encode(&build_stored_zip(&[(
        "xl/worksheets/sheet1.xml",
        br#"<?xml version="1.0"?><worksheet><dimension ref="B2:A1"/><sheetData/></worksheet>"#,
    )]));
    assert!(parse_cnis_xlsx_base64(&inverted).is_err());

    let extreme = base64_encode(&build_stored_zip(&[(
        "xl/worksheets/sheet1.xml",
        br#"<?xml version="1.0"?><worksheet><dimension ref="A1:XFD1048576"/><sheetData/></worksheet>"#,
    )]));
    assert!(parse_cnis_xlsx_base64(&extreme).is_err());
}

#[test]
fn previdenciario_e_lc142_sao_deterministicos() {
    let input = synthetic_previdenciario_input(24);
    let r1 = build_previdenciario_calculation(&input).expect("previdenciário 1");
    let r2 = build_previdenciario_calculation(&input).expect("previdenciário 2");
    assert_eq!(r1, r2);

    let media = media_salarios(&[
        CompetenciaInput {
            competencia: "2024-01".to_string(),
            salario: "2000.00".to_string(),
        },
        CompetenciaInput {
            competencia: "2024-02".to_string(),
            salario: "4000.00".to_string(),
        },
    ])
    .expect("média");
    assert_eq!(media.to_string(), "3000.00");

    let case = synthetic_lc142_case();
    let lc1 = calculate_case(&case).expect("LC 142 1");
    let lc2 = calculate_case(&case).expect("LC 142 2");
    assert_eq!(lc1, lc2);
    assert_eq!(lc1["legal_validation_performed"], json!(false));
    assert_eq!(lc1["status"], json!("experimental"));
}
