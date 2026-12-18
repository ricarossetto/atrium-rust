use atrium_calculos::cnis_oficial::*;
use serde_json::json;

#[test]
fn normaliza_data_da_fabrica() {
    assert_eq!(
        normalize_fabrica_date(Some("01/01/1980")),
        Some("1980-01-01".to_string())
    );
    assert_eq!(
        normalize_fabrica_date(Some("1980-01-01")),
        Some("1980-01-01".to_string())
    );
    assert_eq!(
        normalize_fabrica_date(Some("1980-01-01T00:00:00")),
        Some("1980-01-01".to_string())
    );
    assert_eq!(normalize_fabrica_date(Some("2024/01")), None);
    assert_eq!(normalize_fabrica_date(None), None);
}

#[test]
fn normaliza_valor_da_fabrica() {
    assert_eq!(
        normalize_fabrica_money(Some(&json!("R$ 1.234,56"))),
        "1234.56".to_string()
    );
    assert_eq!(
        normalize_fabrica_money(Some(&json!("1.234,56"))),
        "1234.56".to_string()
    );
    assert_eq!(
        normalize_fabrica_money(Some(&json!(3100))),
        "3100.00".to_string()
    );
    assert_eq!(normalize_fabrica_money(Some(&json!("abc"))), "".to_string());
    assert_eq!(normalize_fabrica_money(None), "".to_string());
}

#[test]
fn mapeia_cnis_oficial_da_fabrica() {
    let result = json!({
        "dadosSegurado": {"nome": "Segurado Sintetico", "cpf": "000.000.000-00", "nit": "000.00000.00-0", "nascimento": "01/01/1980", "mae": "Mae Teste"},
        "periodosContribuicao": [
            {"descricao": "Empresa Exemplo Alfa Ltda", "dataInicial": "01/2024", "dataFinal": "31/12/2025", "formaContagem": "EMPREGADO"},
            {"descricao": "Empresa Sem Data"},
            {"descricao": "Empresa Beta", "dataInicial": "2024-02-01", "dataFinal": "2024-02-28", "formaContagem": "FORMIGE"}
        ],
        "salarios": [
            {"competencia": "2024-01", "valor": "2.000,00"},
            {"competencia": "2024-02", "valor": 3100},
            {"competencia": "2024-13", "valor": "1.000,00"}
        ]
    });
    let mapeado = map_fabrica_cnis_result(&result);
    assert_eq!(mapeado.modo, "oficial");
    assert_eq!(mapeado.fonte, "fabrica");
    assert_eq!(mapeado.vinculos.len(), 2);
    assert_eq!(mapeado.vinculos[0].tipo, "empregado");
    assert_eq!(
        mapeado.vinculos[0].tipo_filiacao,
        Some("EMPREGADO".to_string())
    );
    assert_eq!(mapeado.vinculos[0].origem, "CNIS oficial");
    assert_eq!(mapeado.vinculos[0].empregador, "Empresa Exemplo Alfa Ltda");
    assert!(mapeado
        .avisos
        .iter()
        .any(|a| a.contains("Enquadramento não reconhecido (FORMIGE)")));
    assert!(mapeado
        .avisos
        .iter()
        .any(|a| a.contains("1 período sem data utilizável não entrou")));
    assert_eq!(mapeado.competencias.len(), 3);
    assert_eq!(mapeado.competencias[0].salario, "2000.00");
    assert_eq!(mapeado.competencias[1].salario, "3100.00");
    assert_eq!(mapeado.competencias[2].competencia, "2024-13");
    assert_eq!(mapeado.competencias[2].salario, "1000.00");
    assert_eq!(mapeado.resumo.vinculos, 2);
    assert_eq!(mapeado.resumo.competencias, 3);
    assert_eq!(
        mapeado.resumo.primeira_competencia.as_deref(),
        Some("2024-01")
    );
    assert_eq!(
        mapeado.resumo.ultima_competencia.as_deref(),
        Some("2024-13")
    );
    assert_eq!(mapeado.dados_segurado.nome, "Segurado Sintetico");
}

fn vinculo_existente() -> VinculoVinculo {
    VinculoVinculo {
        id: "v1".to_string(),
        inicio: "2024-01".to_string(),
        fim: "2024-02".to_string(),
        tipo: "empregado".to_string(),
        fator: String::new(),
        origem: "manual".to_string(),
    }
}

fn vinculo_extraido() -> VinculoOficial {
    VinculoOficial {
        cnpj: None,
        empregador: "Empresa X".to_string(),
        tipo_filiacao: None,
        tipo: "empregado".to_string(),
        inicio: Some("2024-01".to_string()),
        fim: Some("2024-02".to_string()),
        origem: "CNIS oficial".to_string(),
        competencias: Vec::new(),
    }
}

#[test]
fn merge_vinculos_extraidos_sem_duplicar() {
    let unido = merge_vinculos_extraidos(&[vinculo_existente()], &[vinculo_extraido()]);
    assert_eq!(unido.added, 0);
    assert_eq!(unido.vinculos.len(), 1);
}

#[test]
fn merge_vinculos_extraidos_adiciona_novo() {
    let mut novo = vinculo_extraido();
    novo.inicio = Some("2024-03".to_string());
    novo.fim = Some("2024-04".to_string());
    let unido = merge_vinculos_extraidos(&[vinculo_existente()], &[novo]);
    assert_eq!(unido.added, 1);
    assert_eq!(unido.vinculos.len(), 2);
}

#[test]
fn forma_de_contagem_domestico_e_empregado_domestico() {
    assert_eq!(forma_de_contagem("DOMESTICO"), Some("empregado_domestico"));
    assert_eq!(
        forma_de_contagem("EMPREGADO_DOMESTICO"),
        Some("empregado_domestico")
    );
    let result = json!({
        "periodosContribuicao": [
            {"descricao": "Casa Sintetica", "dataInicial": "01/2024", "dataFinal": "31/12/2024", "formaContagem": "DOMESTICO"}
        ],
        "salarios": [{"competencia": "2024-01", "valor": "1.000,00"}]
    });
    let mapeado = map_fabrica_cnis_result(&result);
    assert_eq!(mapeado.vinculos.len(), 1);
    assert_eq!(mapeado.vinculos[0].tipo, "empregado_domestico");
    assert_eq!(
        mapeado.vinculos[0].tipo_filiacao.as_deref(),
        Some("DOMESTICO")
    );
    assert!(!mapeado
        .avisos
        .iter()
        .any(|aviso| aviso.contains("Enquadramento não reconhecido")));
}

#[test]
fn normaliza_valor_moeda_com_marcador_minusculo_e_variantes() {
    assert_eq!(
        normalize_fabrica_money(Some(&json!("r$ 10,00"))),
        "10.00".to_string()
    );
    assert_eq!(
        normalize_fabrica_money(Some(&json!("R$10,00"))),
        "10.00".to_string()
    );
    assert_eq!(
        normalize_fabrica_money(Some(&json!(" r$  1.234,56 "))),
        "1234.56".to_string()
    );
    assert_eq!(normalize_fabrica_money(Some(&json!(""))), String::new());
    assert_eq!(normalize_fabrica_money(Some(&json!(0))), "0.00".to_string());
}

#[test]
fn texto_de_celula_trata_zero_false_e_utf16() {
    let emojis = "😀".repeat(150);
    let result = json!({
        "dadosSegurado": {
            "nome": emojis,
            "cpf": 0,
            "nit": false,
            "mae": true
        },
        "periodosContribuicao": [
            {"descricao": 0, "dataInicial": "01/01/2024", "dataFinal": "31/01/2024", "formaContagem": "EMPREGADO"}
        ],
        "salarios": []
    });
    let mapeado = map_fabrica_cnis_result(&result);
    assert_eq!(mapeado.dados_segurado.nome.encode_utf16().count(), 200);
    assert_eq!(mapeado.dados_segurado.cpf, "");
    assert_eq!(mapeado.dados_segurado.nit, "");
    assert_eq!(mapeado.dados_segurado.mae, "true");
    assert_eq!(
        mapeado.vinculos[0].empregador,
        "Vínculo extraído do CNIS oficial"
    );
}

#[test]
fn merge_vinculos_extraidos_aplica_defaults_de_tipo_e_origem() {
    let mut extraido = vinculo_extraido();
    extraido.tipo = String::new();
    extraido.origem = String::new();
    extraido.inicio = Some("2024-05".to_string());
    extraido.fim = Some("2024-06".to_string());
    let unido = merge_vinculos_extraidos(&[], &[extraido]);
    assert_eq!(unido.added, 1);
    assert_eq!(unido.vinculos[0].tipo, "empregado");
    assert_eq!(unido.vinculos[0].origem, "CNIS");
}
