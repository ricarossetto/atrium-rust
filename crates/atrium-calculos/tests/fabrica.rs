use atrium_calculos::fabrica::*;
use serde_json::json;
use std::cell::RefCell;
use std::rc::Rc;

struct FakeTransport {
    respostas: Vec<RespostaFabrica>,
    requisicoes: Rc<RefCell<Vec<RequisicaoFabrica>>>,
}

impl FabricaTransport for FakeTransport {
    fn requisitar(&mut self, requisicao: &RequisicaoFabrica) -> Result<RespostaFabrica, String> {
        self.requisicoes.borrow_mut().push(requisicao.clone());
        match self.respostas.first() {
            Some(r) => {
                let r = r.clone();
                self.respostas.remove(0);
                Ok(r)
            }
            None => Err("sem resposta".to_string()),
        }
    }
}

fn resposta(status: u16, corpo: serde_json::Value, headers: Vec<(&str, &str)>) -> RespostaFabrica {
    RespostaFabrica {
        status,
        headers: headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        corpo,
    }
}

fn sleeps() -> Rc<RefCell<Vec<u64>>> {
    Rc::new(RefCell::new(Vec::new()))
}

fn cliente(
    respostas: Vec<RespostaFabrica>,
    api_key: &str,
    max_retries: u32,
    sleeps: Rc<RefCell<Vec<u64>>>,
) -> (FabricaClient, Rc<RefCell<Vec<RequisicaoFabrica>>>) {
    let requisicoes = Rc::new(RefCell::new(Vec::new()));
    let opts = FabricaClienteOptions {
        api_key: api_key.to_string(),
        base_url: FABRICA_BASE_URL.to_string(),
        max_retries,
        sleep: Box::new(move |millis: u64| {
            sleeps.borrow_mut().push(millis);
        }),
    };
    let client = FabricaClient::create(
        Box::new(FakeTransport {
            respostas,
            requisicoes: requisicoes.clone(),
        }),
        opts,
    );
    (client, requisicoes)
}

fn query_indices() -> Vec<(String, String)> {
    vec![
        ("competenciaInicial".to_string(), "2024-01".to_string()),
        ("competenciaFinal".to_string(), "2024-01".to_string()),
        ("indice".to_string(), "ipca".to_string()),
    ]
}

#[test]
fn sem_chave_falha_fechada() {
    let (mut client, _) = cliente(vec![], "", 0, sleeps());
    let err = client.indices("tabela", None).unwrap_err();
    assert_eq!(err.code, "FABRICA_NOT_CONFIGURED");
    assert_eq!(err.status_code, 409);
}

#[test]
fn indices_get_com_query_e_headers() {
    let corpo = json!({"status": "ok", "code": "200", "messages": [], "result": {"2024-01": {"ipca": "0,44"}}});
    let (mut client, requisicoes) = cliente(
        vec![resposta(200, corpo, Vec::new())],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let envelope = client.indices("tabela", Some(&query_indices())).unwrap();
    assert!(envelope.ok);
    assert_eq!(envelope.result.unwrap()["2024-01"]["ipca"], json!("0,44"));
    let requisicao = requisicoes.borrow().last().unwrap().clone();
    assert_eq!(
        requisicao.url,
        format!("{FABRICA_BASE_URL}/indices/api/v1/tabela?competenciaInicial=2024-01&competenciaFinal=2024-01&indice=ipca")
    );
    assert!(requisicao
        .headers
        .iter()
        .any(|(k, v)| k == "x-api-key" && v == "chave-sintetica"));
}

#[test]
fn indices_por_indicador_usa_caminho_da_tabela() {
    let corpo = json!({"status": "ok", "messages": [], "result": {}});
    let (mut client, requisicoes) = cliente(
        vec![resposta(200, corpo, Vec::new())],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let envelope = client.indices("adiantamento", None).unwrap();
    assert!(envelope.ok);
    let requisicao = requisicoes.borrow().last().unwrap().clone();
    assert!(requisicao.url.ends_with("/indices/api/v1/adiantamento"));
}

#[test]
fn erro_401_mapeado() {
    let corpo = json!({"status": "error", "code": "401", "messages": ["Chave de API ausente, inválida ou desativada."]});
    let (mut client, _) = cliente(
        vec![resposta(401, corpo, Vec::new())],
        "chave-invalida",
        0,
        sleeps(),
    );
    let err = client.info().unwrap_err();
    assert_eq!(err.code, "FABRICA_UNAUTHORIZED");
    assert_eq!(err.status_code, 401);
    assert!(err.messages.iter().any(|m| m.contains("Chave de API")));
}

#[test]
fn erro_422_com_mensagens() {
    let corpo =
        json!({"status": "error", "code": "422", "messages": ["Documento acima do limite."]});
    let (mut client, _) = cliente(
        vec![resposta(422, corpo, Vec::new())],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let err = client.info().unwrap_err();
    assert_eq!(err.code, "FABRICA_UNPROCESSABLE");
    assert_eq!(err.status_code, 422);
    assert_eq!(err.messages, vec!["Documento acima do limite.".to_string()]);
}

#[test]
fn retry_429_respeita_retry_after() {
    let ok = resposta(
        200,
        json!({"status": "ok", "messages": [], "result": {"ok": true}}),
        Vec::new(),
    );
    let limitada = resposta(
        429,
        json!({"status": "error", "code": "429", "messages": ["Capacidade temporária atingida"]}),
        vec![("retry-after", "7")],
    );
    let sleeps = sleeps();
    let (mut client, _) = cliente(vec![limitada, ok], "chave-sintetica", 1, sleeps.clone());
    let envelope = client
        .calcular_rmi(json!({"dadosSegurado": {"sexo": "M"}}))
        .unwrap();
    assert!(envelope.ok);
    assert_eq!(*sleeps.borrow(), vec![7000]);
}

#[test]
fn sempre_429_com_max_retries_zero() {
    let corpo =
        json!({"status": "error", "code": "429", "messages": ["Capacidade temporária atingida"]});
    let sleeps = sleeps();
    let (mut client, _) = cliente(
        vec![resposta(429, corpo, vec![("retry-after", "3")])],
        "chave-sintetica",
        0,
        sleeps,
    );
    let err = client.info().unwrap_err();
    assert_eq!(err.code, "FABRICA_RATE_LIMITED");
    assert_eq!(err.status_code, 429);
    assert_eq!(err.retry_after_seconds, Some(3.0));
}

#[test]
fn info_sem_envelope_aceito_como_statusless() {
    let corpo = json!({"nomeServico": "Fabrica de Calculos", "descricao": "Servico oficial."});
    let (mut client, _) = cliente(
        vec![resposta(200, corpo, Vec::new())],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let envelope = client.info().unwrap();
    assert_eq!(envelope.status, "unknown");
    assert_eq!(
        envelope.result.unwrap()["nomeServico"],
        json!("Fabrica de Calculos")
    );
}

#[test]
fn job_in_progress_com_idempotencia() {
    let corpo = json!({"status": "in-progress", "codigo": "job-em-andamento"});
    let (mut client, requisicoes) = cliente(
        vec![resposta(200, corpo, Vec::new())],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let envelope = client
        .criar_job_rmi(
            json!({"dadosSegurado": {"sexo": "M"}}),
            Some("idem-1"),
            None,
        )
        .unwrap();
    assert!(envelope.in_progress);
    let requisicao = requisicoes.borrow().last().unwrap().clone();
    assert!(requisicao.url.ends_with("/rgps/api/v1/calculos-rmi/async"));
    assert!(requisicao.url.find("idempotenciaKey").is_none());
    assert!(requisicao
        .headers
        .iter()
        .any(|(k, v)| k == "idempotency-key" && v == "idem-1"));
}

#[test]
fn criar_job_rmi_com_numero_maximo_iteracoes() {
    let corpo = json!({"status": "ok", "messages": [], "result": {"jobId": "j1"}});
    let (mut client, requisicoes) = cliente(
        vec![resposta(200, corpo, Vec::new())],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let envelope = client
        .criar_job_rmi(json!({"dadosSegurado": {}}), None, Some(3))
        .unwrap();
    assert!(envelope.ok);
    let requisicao = requisicoes.borrow().last().unwrap().clone();
    assert!(requisicao
        .url
        .ends_with("/rgps/api/v1/calculos-rmi/async?numeroMaximoIteracoes=3"));
    assert!(requisicao
        .headers
        .iter()
        .all(|(k, _)| k != "idempotency-key"));
}

#[test]
fn metodos_get_metadata_com_urls() {
    let corpo = json!({"status": "ok", "messages": [], "result": {}});
    let (mut client, requisicoes) = cliente(
        vec![
            resposta(200, corpo.clone(), Vec::new()),
            resposta(200, corpo.clone(), Vec::new()),
            resposta(200, corpo, Vec::new()),
        ],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let _ = client.health("").unwrap();
    let _ = client.fundamentos().unwrap();
    let _ = client.documentos_legais(Some("contrato-x")).unwrap();
    let urls: Vec<String> = requisicoes.borrow().iter().map(|r| r.url.clone()).collect();
    assert!(urls[0].ends_with("/status/calculadoras/health"));
    assert!(urls[1].ends_with("/rgps/api/v1/fundamentos"));
    assert!(urls[2].ends_with("/apps/api/v1/documentos-legais/contrato-x"));
}

#[test]
fn funcoes_pure() {
    assert_eq!(join_url("https://x.app/", "/info"), "https://x.app/info");
    assert_eq!(
        build_query(&[("a".to_string(), "b c".to_string())]),
        "?a=b+c"
    );
    assert!(validar_indice("tabela").is_ok());
    assert!(validar_indice("tabela-x").is_err());
    assert!(validar_tipo_documento("cnis").is_ok());
    assert!(validar_tipo_documento("xxx").is_err());
    let env = read_fabrica_envelope(&json!({"status": "ok", "result": {"a": 1}}));
    assert!(env.ok);
    let err = describe_fabrica_error(
        &json!({"status": "error", "messages": ["Nenhum documento identificado."] }),
        422,
    );
    assert_eq!(err.code, "FABRICA_UNPROCESSABLE");
    assert_eq!(
        err.messages,
        vec!["Nenhum documento identificado.".to_string()]
    );
    let sum = summarize_fabrica_result(&FabricaEnvelope {
        status: "ok".to_string(),
        ok: true,
        in_progress: false,
        code: Some(json!("200")),
        error_code: None,
        messages: Vec::new(),
        result: Some(json!({"dadosSegurado": {"nome": "Fulana", "cpf": "000.000.000-00"}})),
        permalink: Some("https://fabrica/tc".to_string()),
    });
    let ser = serde_json::to_value(&sum).unwrap();
    let obj = ser.as_object().unwrap();
    let mut sorted: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
    sorted.sort();
    assert_eq!(
        sorted,
        vec!["code", "fields", "messages", "permalink", "status"]
    );
    assert!(!serde_json::to_string(&sum).unwrap().contains("Fulana"));
}

#[test]
fn display_e_message_do_fabrica_error_tem_fallback() {
    let erro = validar_indice("x").unwrap_err();
    assert_eq!(
        erro.message,
        "Tabela de índices desconhecida na Fábrica de Cálculos."
    );
    assert_eq!(erro.to_string(), erro.message);
    assert_eq!(erro.code, "FABRICA_INDEX_TABLE");

    let erro = validar_tipo_documento("x").unwrap_err();
    assert_eq!(
        erro.message,
        "Tipo de documento não suportado pela leitura oficial."
    );
    assert_eq!(erro.to_string(), erro.message);

    let erro = describe_fabrica_error(&json!({"messages": [""]}), 422);
    assert_eq!(erro.messages, vec!["".to_string()]);
    assert_eq!(
        erro.message,
        "A Fábrica de Cálculos não conseguiu processar o conteúdo enviado."
    );
    assert_eq!(erro.to_string(), erro.message);

    let erro = describe_fabrica_error(&json!({"messages": []}), 422);
    assert!(erro.messages.is_empty());
    assert!(!erro.message.is_empty());
    assert_eq!(erro.to_string(), erro.message);

    let erro = describe_fabrica_error(&json!({}), 500);
    assert_eq!(erro.status_code, 502);
    assert_eq!(erro.to_string(), "A Fábrica de Cálculos respondeu 500.");
}

#[test]
fn envelope_le_mensagens_escalares_e_campos_crus() {
    let envelope = read_fabrica_envelope(&json!({
        "status": false,
        "messages": [0, false, true, 42, null, "ok"],
        "code": 422,
        "errorCode": "E",
        "result": null
    }));
    assert_eq!(envelope.status, "unknown");
    assert_eq!(envelope.messages, vec!["", "", "true", "42", "", "ok"]);
    assert_eq!(envelope.code, Some(json!(422)));
    assert_eq!(envelope.error_code, Some(json!("E")));
    assert!(envelope.result.is_none());
    let envelope = read_fabrica_envelope(&json!({"status": 200, "result": {"x": 1}}));
    assert_eq!(envelope.status, "200");
    assert_eq!(envelope.result, Some(json!({"x": 1})));
}

#[test]
fn serde_camelcase_e_alias_snake_case() {
    let limites = serde_json::to_value(FABRICA_LIMITS).unwrap();
    assert_eq!(limites["publicPostsPerMinute"], json!(30));
    assert_eq!(limites["defaultUploadBytes"], json!(20 * 1024 * 1024));
    assert_eq!(limites["cnisMaxPages"], json!(5000));
    assert!(limites.get("public_posts_per_minute").is_none());
    let por_snake: FabricaLimites =
        serde_json::from_value(json!({"public_posts_per_minute": 1, "institutional_posts_per_minute": 2, "default_upload_bytes": 3, "judiciary_upload_bytes": 4, "cnis_max_pages": 5, "mcp_body_bytes": 6})).unwrap();
    assert_eq!(por_snake.public_posts_per_minute, 1);
    let por_camel: FabricaLimites = serde_json::from_value(limites).unwrap();
    assert_eq!(por_camel, FABRICA_LIMITS);

    let envelope = FabricaEnvelope {
        status: "in-progress".to_string(),
        ok: false,
        in_progress: true,
        code: Some(json!(200)),
        error_code: Some(json!("E")),
        messages: vec![],
        result: None,
        permalink: None,
    };
    let valor = serde_json::to_value(&envelope).unwrap();
    assert_eq!(valor["inProgress"], json!(true));
    assert_eq!(valor["errorCode"], json!("E"));
    assert!(valor.get("in_progress").is_none());
    assert!(valor.get("error_code").is_none());
    let por_alias: FabricaEnvelope = serde_json::from_value(json!({
        "status": "in-progress",
        "ok": false,
        "in_progress": true,
        "code": null,
        "error_code": "X",
        "messages": [],
        "result": null,
        "permalink": null
    }))
    .unwrap();
    assert!(por_alias.in_progress);
    assert_eq!(por_alias.error_code, Some(json!("X")));
}

#[test]
fn encoding_de_path_query_e_edges_de_url() {
    assert_eq!(
        build_query(&[
            ("a b".to_string(), "x y".to_string()),
            ("~!*'()".to_string(), "~!*'()".to_string()),
            (String::new(), "x".to_string()),
        ]),
        "?a+b=x+y&%7E%21*%27%28%29=%7E%21*%27%28%29&=x"
    );
    assert_eq!(
        build_query(&[("vazio".to_string(), String::new())]),
        String::new()
    );
    let corpo = json!({"status": "ok", "messages": [], "result": {}});
    let (mut client, requisicoes) = cliente(
        vec![
            resposta(200, corpo.clone(), Vec::new()),
            resposta(200, corpo.clone(), Vec::new()),
            resposta(200, corpo.clone(), Vec::new()),
            resposta(200, corpo, Vec::new()),
        ],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let _ = client.health("my service").unwrap();
    let _ = client.health(" ").unwrap();
    let _ = client.documentos_legais(Some("a b")).unwrap();
    let _ = client.documentos_legais(Some("")).unwrap();
    let urls: Vec<String> = requisicoes.borrow().iter().map(|r| r.url.clone()).collect();
    assert_eq!(
        urls[0],
        format!("{FABRICA_BASE_URL}/status/my%20service/health")
    );
    assert_eq!(urls[1], format!("{FABRICA_BASE_URL}/status/%20/health"));
    assert_eq!(
        urls[2],
        format!("{FABRICA_BASE_URL}/apps/api/v1/documentos-legais/a%20b")
    );
    assert_eq!(
        urls[3],
        format!("{FABRICA_BASE_URL}/apps/api/v1/documentos-legais")
    );
}

#[test]
fn todos_os_metodos_enviam_headers_completos_e_chave_trim() {
    let corpo = json!({"status": "ok", "messages": [], "result": {}});
    let respostas = (0..9)
        .map(|_| resposta(200, corpo.clone(), Vec::new()))
        .collect();
    let (mut client, requisicoes) = cliente(respostas, " chave-sintetica ", 0, sleeps());
    let _ = client.info().unwrap();
    let _ = client.health("").unwrap();
    let _ = client.fundamentos().unwrap();
    let _ = client.marcos_temporais().unwrap();
    let _ = client.calculadoras().unwrap();
    let _ = client.documentos_legais(None).unwrap();
    let _ = client.indices("tabela", None).unwrap();
    let _ = client.calcular_rmi(json!({})).unwrap();
    let _ = client
        .criar_job_rmi(json!({}), Some("idem"), Some(2))
        .unwrap();
    let requisicoes = requisicoes.borrow();
    assert_eq!(requisicoes.len(), 9);
    for requisicao in requisicoes.iter() {
        let header = |nome: &str| {
            requisicao
                .headers
                .iter()
                .find(|(k, _)| k == nome)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(header("user-agent"), Some(FABRICA_USER_AGENT));
        assert_eq!(header("accept-language"), Some(FABRICA_ACCEPT_LANGUAGE));
        assert_eq!(header("x-api-key"), Some("chave-sintetica"));
        assert_eq!(header("accept"), Some("application/json"));
    }
    assert_eq!(requisicoes[0].url, format!("{FABRICA_BASE_URL}/info"));
    assert_eq!(
        requisicoes[7]
            .headers
            .iter()
            .find(|(k, _)| k == "content-type"),
        Some(&("content-type".to_string(), "application/json".to_string()))
    );
}

#[test]
fn idempotencia_vazia_e_omitida_e_query_de_rmi() {
    let corpo = json!({"status": "ok", "messages": [], "result": {}});
    let (mut client, requisicoes) = cliente(
        vec![
            resposta(200, corpo.clone(), Vec::new()),
            resposta(200, corpo, Vec::new()),
        ],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let _ = client.criar_job_rmi(json!({}), Some(""), None).unwrap();
    let _ = client
        .calcular_rmi_com_query(
            json!({}),
            Some(&[("competencia".to_string(), "2024-01".to_string())]),
        )
        .unwrap();
    let requisicoes = requisicoes.borrow();
    assert!(requisicoes[0]
        .headers
        .iter()
        .all(|(k, _)| k != "idempotency-key"));
    assert_eq!(
        requisicoes[1].url,
        format!("{FABRICA_BASE_URL}/rgps/api/v1/calculos-rmi?competencia=2024-01")
    );
}

#[test]
fn retry_after_preserva_fracao_e_statusless_com_result_null() {
    let (mut client, _) = cliente(
        vec![resposta(
            500,
            json!({"status": "error", "messages": ["falha"]}),
            vec![("retry-after", "0.5")],
        )],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let erro = client.info().unwrap_err();
    assert_eq!(erro.retry_after_seconds, Some(0.5));

    let corpo = json!({"result": null, "nomeServico": "Fabrica", "descricao": "x"});
    let (mut client, _) = cliente(
        vec![resposta(200, corpo, Vec::new())],
        "chave-sintetica",
        0,
        sleeps(),
    );
    let envelope = client.info().unwrap();
    assert_eq!(envelope.status, "unknown");
    assert_eq!(envelope.result.unwrap()["nomeServico"], json!("Fabrica"));
}

#[test]
fn summarize_usa_fallback_de_status_e_permalink_vazio() {
    let envelope = FabricaEnvelope {
        status: String::new(),
        ok: false,
        in_progress: false,
        code: Some(json!(422)),
        error_code: None,
        messages: vec!["m".to_string()],
        result: Some(json!({"b": 1, "a": 2})),
        permalink: Some(String::new()),
    };
    let resumo = summarize_fabrica_result(&envelope);
    assert_eq!(resumo.status, "unknown");
    assert_eq!(resumo.code, Some(json!(422)));
    assert_eq!(resumo.permalink, None);
    assert_eq!(resumo.fields, Some(vec!["a".to_string(), "b".to_string()]));
    let valor = serde_json::to_value(&resumo).unwrap();
    assert!(valor.get("permalink").is_some());
}
