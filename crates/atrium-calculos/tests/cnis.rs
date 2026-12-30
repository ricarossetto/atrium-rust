use atrium_calculos::cnis::*;
use atrium_calculos::cnis_extrato::*;
use atrium_calculos::cnis_pdf::*;
use atrium_calculos::cnis_planilha::*;

#[test]
fn cnis_texto_matches_senda_vectors() {
    assert_eq!(normalizar_valor_monetario("1.234,56").unwrap(), "1234.56");
    assert_eq!(normalizar_valor_monetario("2.000,00").unwrap(), "2000.00");
    assert_eq!(normalizar_valor_monetario("1234,50").unwrap(), "1234.50");
    assert_eq!(normalizar_valor_monetario("1234.50").unwrap(), "1234.50");
    assert_eq!(
        normalizar_valor_monetario("R$ 3.500,00").unwrap(),
        "3500.00"
    );
    assert!(normalizar_valor_monetario("abc").is_err());

    let texto = [
        "Extrato Previdenciário (CNIS) — fixture sintética",
        "Empresa Exemplo Ltda — 01/2024 1.234,56 PEXT",
        "Empresa Exemplo Ltda — 02/2024 2.000,00",
        "03/2024 — sem remuneração informada",
        "Total: 3.234,56",
        "Empresa Exemplo Ltda — 01/2024 9.999,99",
        "Empresa Exemplo Ltda — DATA INVÁLIDA 500,00",
        "Empresa Exemplo Ltda — 04-2024 R$ 1.500,00",
    ]
    .join("\n");
    let parsed = parse_cnis_text(&texto).unwrap();
    assert_eq!(parsed.competencias.len(), 3);
    assert_eq!(parsed.competencias[0].competencia, "2024-01");
    assert_eq!(parsed.competencias[0].salario, "1234.56");
    assert_eq!(parsed.competencias[1].competencia, "2024-02");
    assert_eq!(parsed.competencias[1].salario, "2000.00");
    assert_eq!(parsed.competencias[2].competencia, "2024-04");
    assert_eq!(parsed.competencias[2].salario, "1500.00");
    assert_eq!(parsed.resumo.reconhecidas, 3);
    assert_eq!(parsed.resumo.ignoradas, 4);
    assert_eq!(parsed.resumo.duplicadas, 1);
    assert!(parsed.avisos.iter().any(|a| a.contains("nominais")));
    assert!(parsed.avisos.iter().any(|a| a.contains("ignoradas")));
    assert!(parsed.avisos.iter().any(|a| a.contains("duplicada")));
    assert!(serde_json::to_string(&parsed).is_ok());

    let simples = parse_cnis_text("01/2025 1.000,00").unwrap();
    assert_eq!(simples.competencias.len(), 1);
    assert_eq!(simples.resumo.duplicadas, 0);
    assert_eq!(simples.resumo.ignoradas, 0);

    assert!(parse_cnis_text("").is_err());
    assert!(parse_cnis_text("texto sem nenhuma linha reconhecível").is_err());
    assert!(parse_cnis_text(&"x".repeat(400_001)).is_err());
    let muitas = (0..601)
        .map(|index| {
            let mes = format!("{:02}", (index % 12) + 1);
            let ano = 1994 + index / 12;
            format!("{mes}/{ano} 1.000,00")
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(parse_cnis_text(&muitas).is_err());
}

#[test]
fn cnis_extrato_matches_senda_vectors() {
    let extrato_sintetico = [
        "Extrato Previdenciário (CNIS) — fixture sintética",
        "Dados Cadastrais",
        "Nome: Segurada Teste",
        "Relações Previdenciárias",
        "CNPJ 11.111.111/0001-11 Empresa Exemplo Alfa Ltda 01/03/2015 31/12/2019",
        "01/2019 2.000,00",
        "04/2019 2.500,00 PEXT",
        "Remunerações",
        "CNPJ 22.222.222/0001-22 Empresa Exemplo Beta S.A. 01/06/2018 31/12/2019",
        "01/2019 1.500,00",
        "03/2019 1.800,00 PREC",
        "Benefícios",
        "NB 123.456.789-0 01/02/2020 30/06/2020 1.045,00",
    ]
    .join("\n");
    let extrato = parse_cnis_extrato(&extrato_sintetico, false).unwrap();
    assert_eq!(extrato.vinculos.len(), 2);
    assert_eq!(extrato.vinculos[0].cnpj.as_deref(), Some("11111111000111"));
    assert!(extrato.vinculos[0]
        .empregador
        .contains("Empresa Exemplo Alfa"));
    assert_eq!(extrato.vinculos[0].inicio.as_deref(), Some("2015-03-01"));
    assert_eq!(extrato.vinculos[0].fim.as_deref(), Some("2019-12-31"));
    assert_eq!(extrato.vinculos[0].competencias.len(), 2);
    assert_eq!(extrato.vinculos[1].competencias.len(), 2);
    assert_eq!(extrato.resumo.competencias, 4);
    assert_eq!(
        extrato.resumo.primeira_competencia.as_deref(),
        Some("2019-01")
    );
    assert_eq!(
        extrato.resumo.ultima_competencia.as_deref(),
        Some("2019-04")
    );
    assert_eq!(extrato.resumo.beneficios, 1);
    assert_eq!(
        extrato.beneficios[0].numero.as_deref(),
        Some("123.456.789-0")
    );
    assert_eq!(extrato.beneficios[0].valor.as_deref(), Some("1045.00"));
    assert_eq!(extrato.indicadores.len(), 2);
    let mut codigos: Vec<&str> = extrato
        .indicadores
        .iter()
        .map(|i| i.codigo.as_str())
        .collect();
    codigos.sort();
    assert_eq!(codigos, vec!["PEXT", "PREC"]);
    assert_eq!(extrato.concomitancias.len(), 1);
    assert_eq!(extrato.concomitancias[0].competencia, "2019-01");
    assert_eq!(extrato.concomitancias[0].vinculos, vec![0, 1]);
    assert_eq!(extrato.lacunas, vec!["2019-02"]);
    assert!(extrato
        .avisos
        .iter()
        .any(|a| a.to_lowercase().contains("indicador")));
    assert!(extrato
        .avisos
        .iter()
        .any(|a| a.to_lowercase().contains("concomitante")));
    assert!(extrato
        .avisos
        .iter()
        .any(|a| a.to_lowercase().contains("sem contribuição")));
    assert!(serde_json::to_string(&extrato).is_ok());

    let com_ocr = parse_cnis_extrato(&extrato_sintetico, true).unwrap();
    assert_eq!(com_ocr.modo, "ocr");
    assert!(com_ocr.avisos[0].contains("OCR"));

    let sem_vinculo =
        parse_cnis_extrato("Remunerações\n05/2020 1.000,00\n06/2020 1.000,00", false).unwrap();
    assert_eq!(sem_vinculo.vinculos.len(), 1);
    assert!(sem_vinculo.vinculos[0]
        .empregador
        .contains("não identificado"));
    assert!(sem_vinculo
        .avisos
        .iter()
        .any(|a| a.contains("sem vínculo identificado")));

    let duplicada = parse_cnis_extrato(
        "CNPJ 33.333.333/0001-33 Empresa Gama 01/01/2020\n01/2020 1.000,00\n01/2020 1.000,00",
        false,
    )
    .unwrap();
    assert_eq!(duplicada.vinculos[0].competencias.len(), 1);
    assert!(duplicada.avisos.iter().any(|a| a.contains("duplicada")));

    assert!(parse_cnis_extrato("", false).is_err());
    assert!(parse_cnis_extrato("Texto sem nenhuma competência reconhecível", false).is_err());
    assert!(parse_cnis_extrato(&"x".repeat(800_001), false).is_err());

    let limpo = {
        let mut linhas = vec![
            "Relações Previdenciárias".to_string(),
            "CNPJ 11.111.111/0001-11 Empresa Exemplo Alfa Ltda 01/03/2015 31/12/2019".to_string(),
        ];
        for index in 0..24 {
            let mes = format!("{:02}", (index % 12) + 1);
            let ano = 2018 + index / 12;
            linhas.push(format!("{mes}/{ano} 2.000,00"));
        }
        linhas.join("\n")
    };
    let qualidade_limpa = avaliar_qualidade_texto(Some(&limpo));
    assert!(qualidade_limpa.utilizavel);
    assert_eq!(qualidade_limpa.modo_recomendado, "texto");
    let lixo =
        "\u{0001}\u{0002}\u{0003}\u{0004} >??\\B? \u{0005}\u{0006}\u{0007}\u{0008}".repeat(120);
    let qualidade_lixo = avaliar_qualidade_texto(Some(&lixo));
    assert!(!qualidade_lixo.utilizavel);
    assert_eq!(qualidade_lixo.modo_recomendado, "ocr");
    assert!(qualidade_lixo
        .motivos
        .iter()
        .any(|m| m.contains("controle")));
    assert!(qualidade_lixo
        .motivos
        .iter()
        .any(|m| m.contains("competência ou remuneração")));
    assert!(!avaliar_qualidade_texto(Some("")).utilizavel);
}

#[test]
fn cnis_planilha_csv_matches_senda_vectors() {
    let modelo = planilha_cnis_modelo();
    assert_eq!(modelo.cabecalho.len(), 5);
    assert_eq!(modelo.linhas.len(), 3);

    let csv = [
        "Competência;Remuneração;CNPJ;Empregador",
        "01/2019;1.234,56;33.333.333/0001-33;Empresa Gama",
        "02/2019;1234.56;;Empresa Gama",
        "03/2019;R$ 1.500,00;;Empresa Gama",
        "Total;;;",
    ]
    .join("\n");
    let por_csv = parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some(csv),
            base64: None,
        },
        false,
    )
    .unwrap();
    assert_eq!(por_csv.modo, "planilha");
    assert_eq!(por_csv.vinculos.len(), 1);
    assert_eq!(por_csv.resumo.competencias, 3);
    assert_eq!(por_csv.vinculos[0].cnpj.as_deref(), Some("33333333000133"));
    assert_eq!(por_csv.vinculos[0].competencias[1].salario, "1234.56");
    assert_eq!(por_csv.vinculos[0].competencias[2].salario, "1500.00");
    assert!(por_csv
        .avisos
        .iter()
        .any(|a| a.to_lowercase().contains("ignorada")));

    let csv_serial = [
        "Competência;Salário",
        "2024-01;3000,00",
        "2024-02;3.000,00",
        "202402;3100",
    ]
    .join("\n");
    let com_serial = parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some(csv_serial),
            base64: None,
        },
        false,
    )
    .unwrap();
    assert_eq!(com_serial.resumo.competencias, 2);
    assert_eq!(com_serial.competencias[0].competencia, "2024-01");
    assert_eq!(com_serial.competencias[1].competencia, "2024-02");
    assert!(com_serial.avisos.iter().any(|a| a.contains("duplicada")));
    assert_eq!(com_serial.vinculos[0].empregador, "Vínculo da planilha");

    let sem_cabecalho = parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some("a;b\nc;d".to_string()),
            base64: None,
        },
        false,
    );
    assert!(sem_cabecalho.is_err());
    assert!(parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some(String::new()),
            base64: None
        },
        false
    )
    .is_err());
    assert!(parse_cnis_planilha(&CnisPlanilhaInput::default(), false).is_err());
    assert!(parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some("Competência;Remuneração\n;".to_string()),
            base64: None
        },
        false
    )
    .is_err());
    // Base64 agora é lido (XLSX); este payload não é um ZIP válido.
    let xlsx = parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: None,
            base64: Some("UEsDBBQ=".to_string()),
        },
        false,
    );
    assert!(xlsx.is_err());

    // Funções de célula expostas.
    assert_eq!(competencia_de_celula("01/2024").as_deref(), Some("2024-01"));
    assert_eq!(
        competencia_de_celula("2024-01-15").as_deref(),
        Some("2024-01")
    );
    assert_eq!(competencia_de_celula("202401").as_deref(), Some("2024-01"));
    assert_eq!(valor_de_celula("R$ 1.500,00").as_deref(), Some("1500.00"));
    assert_eq!(valor_de_celula("1234.5").as_deref(), Some("1234.50"));
}

#[test]
fn regressao_multibyte_marcador_r_sem_panico() {
    // Regressão B1: to_lowercase() pode alterar o tamanho em bytes (İ -> i + combining);
    // o parser agora varre bytes ASCII da string original, sem fatiar por índice alheio.
    assert!(normalizar_valor_monetario("İİİR$ç10,00").is_err());
    assert!(normalizar_valor_monetario("İİİR$").is_err());
    assert_eq!(
        normalizar_valor_monetario("r$ 1.234,56").unwrap(),
        "1234.56"
    );
    assert_eq!(
        normalizar_valor_monetario("R$\t3.500,00").unwrap(),
        "3500.00"
    );

    assert_eq!(valor_de_celula("İİİR$ç10,00"), None);
    assert_eq!(valor_de_celula("r$ 10,00").as_deref(), Some("10.00"));

    // Caminho público parse_cnis_planilha: célula ofensiva não derruba o processo.
    let csv_ofensivo = [
        "Competência;Remuneração;CNPJ;Empregador",
        "01/2020;İİİR$ç10,00;33.333.333/0001-33;Empresa Ação",
    ]
    .join("\n");
    let resultado = parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some(csv_ofensivo),
            base64: None,
        },
        false,
    );
    assert!(resultado.is_err());

    let csv_valido = [
        "Competência;Remuneração;CNPJ;Empregador",
        "01/2020;R$ 1.234,56;33.333.333/0001-33;Empresa Ação",
    ]
    .join("\n");
    let valido = parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some(csv_valido),
            base64: None,
        },
        false,
    )
    .unwrap();
    assert_eq!(valido.vinculos[0].competencias[0].salario, "1234.56");
    assert_eq!(valido.vinculos[0].empregador, "Empresa Ação");
}

#[test]
fn cnis_planilha_mescla_competencias_quando_cnpj_aparece_apos_nome() {
    let csv = [
        "Competência;Remuneração;CNPJ;Empregador",
        "01/2024;1.000,00;11.111.111/0001-11;Empresa Alfa",
        "02/2024;2.000,00;;Beta",
        "03/2024;3.000,00;11.111.111/0001-11;Beta",
    ]
    .join("\n");
    let extrato = parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some(csv),
            base64: None,
        },
        false,
    )
    .unwrap();
    assert_eq!(extrato.vinculos.len(), 1, "{:?}", extrato.vinculos);
    let vinculo = &extrato.vinculos[0];
    assert_eq!(vinculo.cnpj.as_deref(), Some("11111111000111"));
    let competencias: Vec<&str> = vinculo
        .competencias
        .iter()
        .map(|item| item.competencia.as_str())
        .collect();
    assert_eq!(competencias, vec!["2024-01", "2024-02", "2024-03"]);
    assert_eq!(extrato.resumo.competencias, 3);
}

#[test]
fn cnis_planilha_deduplica_competencia_entre_grupo_nome_e_cnpj() {
    let csv = [
        "Competência;Remuneração;CNPJ;Empregador",
        "01/2024;1.000,00;11.111.111/0001-11;Empresa Alfa",
        "02/2024;2.000,00;;Beta",
        "02/2024;2.500,00;11.111.111/0001-11;Beta",
    ]
    .join("\n");
    let extrato = parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some(csv),
            base64: None,
        },
        false,
    )
    .unwrap();
    assert_eq!(extrato.vinculos.len(), 1);
    let vinculo = &extrato.vinculos[0];
    let competencias: Vec<(&str, &str)> = vinculo
        .competencias
        .iter()
        .map(|item| (item.competencia.as_str(), item.salario.as_str()))
        .collect();
    assert_eq!(
        competencias,
        vec![("2024-01", "1000.00"), ("2024-02", "2000.00")]
    );
    assert!(extrato
        .avisos
        .iter()
        .any(|aviso| aviso.contains("Competência duplicada 2024-02")));
}

#[test]
fn cnis_planilha_mesma_empresa_em_dois_cnpjs_mantem_competencias() {
    let csv = [
        "Competência;Remuneração;CNPJ;Empregador",
        "01/2024;1.000,00;;Gama",
        "02/2024;2.000,00;33.333.333/0001-33;Gama",
        "03/2024;3.000,00;;Gama",
        "04/2024;4.000,00;44.444.444/0001-44;Gama",
    ]
    .join("\n");
    let extrato = parse_cnis_planilha(
        &CnisPlanilhaInput {
            content: Some(csv),
            base64: None,
        },
        false,
    )
    .unwrap();
    assert_eq!(extrato.vinculos.len(), 2);
    let por_cnpj: Vec<(Option<&str>, Vec<&str>)> = extrato
        .vinculos
        .iter()
        .map(|vinculo| {
            (
                vinculo.cnpj.as_deref(),
                vinculo
                    .competencias
                    .iter()
                    .map(|item| item.competencia.as_str())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        por_cnpj,
        vec![
            (
                Some("33333333000133"),
                vec!["2024-01", "2024-02", "2024-03"]
            ),
            (Some("44444444000144"), vec!["2024-04"]),
        ]
    );
    assert_eq!(extrato.resumo.competencias, 4);
}

#[test]
fn cnis_pdf_metricas_unicode_utf16() {
    let emoji = "😀".repeat(300);
    let qualidade = avaliar_qualidade_texto(Some(&emoji));
    assert_eq!(qualidade.metricas.caracteres, 600);
}
