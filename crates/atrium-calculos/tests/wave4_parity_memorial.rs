//! Testes abrangentes da onda 4 de paridade pure-Rust em `atrium-calculos`:
//! - `conferencia_indices` (auditoria determinística de séries/lacunas/alertas);
//! - `calendar` 30/360 (`pad2`, `pad4`, `compare_iso`);
//! - `fabrica` (métodos puros restantes, `build_query_multi`, `preparar_envio_documento`);
//! - `lc142_profile`, `lc142_persistence` (SHA-256 pure-Rust + NIST), `lc142_snapshot_source`;
//! - `memorial` (JSON + HTML imprimível/CSP-safe/XSS-free para os 4 motores);
//! - invariantes preservados: fator previdenciário `0,31`/`0,26` sem +5 anos e LC 142 `34/34`.
//!
//! Exclusivamente dados sintéticos.

use atrium_calculos::calendar::{compare_iso, competence_of_lc142, pad2, pad4, DateParts};
use atrium_calculos::civel::{
    build_civel_calculation, CivelDeps, CivelInput, CivelItemInput, CorrecaoInput, EncargoInput,
    JurosInput,
};
use atrium_calculos::conferencia_indices::{
    conferir_indices_civel, conferir_indices_oficiais, detectar_lacunas_competencia,
    serie_oficial_config, ConferenciaOpcoes, SERIES_OFICIAIS,
};
use atrium_calculos::decimal::{parse_dec, Decimal};
use atrium_calculos::fabrica::{
    build_query_multi, preparar_envio_documento, read_fabrica_envelope_bruto, FabricaClient,
    FabricaClienteOptions, FabricaTransport, RequisicaoFabrica, RespostaFabrica, FABRICA_BASE_URL,
    FABRICA_BROWSER_HEADERS, FABRICA_LIMITS,
};
use atrium_calculos::indices::NormalizedPoint;
use atrium_calculos::lc142::calculate_case;
use atrium_calculos::lc142_persistence::{
    conferir_recalculo, deduplicar_snapshot, hash_ordenado, json_ordenado, politica_do_cenario,
    preparar_registro_lc142, reconstruir_cenario, resumir_registro_lc142, verificar_revisao,
    PrepararRegistroLc142Input, LC142_RECORD_VERSION, LC142_SCHEMA_VERSION,
};
use atrium_calculos::lc142_profile::{
    avisos_do_perfil, normalizar_texto, tempo_exigido_anos, LC142_BLOCKERS, LC142_BLOCKER_CODES,
    LC142_CARENCIA_MESES, LC142_COEFICIENTE, LC142_ENGINE_ID, LC142_LIMITS,
    LC142_SNAPSHOT_URL_PREFIX,
};
use atrium_calculos::lc142_snapshot::validate_snapshot;
use atrium_calculos::lc142_snapshot_source::{
    fracao_para_taxa, montar_snapshot_lc142, percentual_para_taxa, MontarSnapshotInput,
};
use atrium_calculos::memorial::{
    escape_html, format_br_decimal_str, format_br_pct_str, format_brl_from_str,
    format_competence_br, format_iso_date_br, gerar_memorial_civel, gerar_memorial_lc142,
    gerar_memorial_previdenciario, gerar_memorial_trabalhista, memorial_para_json,
    renderizar_memorial_html, ContextoEscritorio, ContextoProcesso, MemorialLimites,
    MemorialOpcoes, MotorMemorial, LC142_MANDATORY_WARNING,
};
use atrium_calculos::previdenciario::{
    build_previdenciario_calculation, CompetenciaInput, PrevidenciarioInput,
};
use atrium_calculos::retorno::fator_previdenciario;
use atrium_calculos::trabalhista::{
    build_trabalhista_calculation, DescontoInput, TrabalhistaInput, TributacaoInput,
};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

struct FakeFabricaTransport {
    respostas: Vec<RespostaFabrica>,
    requisicoes: Rc<RefCell<Vec<RequisicaoFabrica>>>,
}

impl FabricaTransport for FakeFabricaTransport {
    fn requisitar(&mut self, requisicao: &RequisicaoFabrica) -> Result<RespostaFabrica, String> {
        self.requisicoes.borrow_mut().push(requisicao.clone());
        if self.respostas.is_empty() {
            return Err("sem resposta sintética".to_string());
        }
        Ok(self.respostas.remove(0))
    }
}

struct FakeCivelDeps {
    series: BTreeMap<String, Vec<NormalizedPoint>>,
}

impl CivelDeps for FakeCivelDeps {
    fn series_rows(&self, key: &str) -> Result<Vec<NormalizedPoint>, String> {
        self.series
            .get(key)
            .cloned()
            .ok_or_else(|| format!("série ausente: {key}"))
    }
}

fn civel_result_sintetico() -> atrium_calculos::civel::CivelResult {
    let mut series = BTreeMap::new();
    let pontos = vec![
        NormalizedPoint {
            period: "2024-01".to_string(),
            date: "2024-01-01".to_string(),
            value: parse_dec("0.42").unwrap(),
        },
        NormalizedPoint {
            period: "2024-02".to_string(),
            date: "2024-02-01".to_string(),
            value: parse_dec("0.83").unwrap(),
        },
        NormalizedPoint {
            period: "2024-03".to_string(),
            date: "2024-03-01".to_string(),
            value: parse_dec("0.16").unwrap(),
        },
    ];
    series.insert("IPCA".to_string(), pontos);
    let deps = FakeCivelDeps { series };
    let input = CivelInput {
        atualizacao_ate: "2024-03-31".to_string(),
        itens: vec![
            CivelItemInput {
                id: "item-1".to_string(),
                especie: "debito".to_string(),
                descricao: Some("Principal contratual sintético".to_string()),
                data: "2024-01-15".to_string(),
                juros_de: Some("2024-01-15".to_string()),
                incide_juros: Some(true),
                valor: "1000.00".to_string(),
            },
            CivelItemInput {
                id: "item-2".to_string(),
                especie: "amortizacao".to_string(),
                descricao: Some("Abatimento parcial".to_string()),
                data: "2024-02-20".to_string(),
                juros_de: None,
                incide_juros: Some(false),
                valor: "200.00".to_string(),
            },
        ],
        correcao: Some(CorrecaoInput {
            tipo: None,
            serie: Some("IPCA".to_string()),
            timeline: None,
        }),
        juros: Some(JurosInput {
            tipo: "percentual-fixo".to_string(),
            percentual: Some("1".to_string()),
            serie: None,
            kind: None,
            capitalizacao: Some("simples".to_string()),
        }),
        juros_compensatorios: None,
        multa: Some(EncargoInput {
            percentual: "10".to_string(),
            base: Some("debitos-atualizados".to_string()),
        }),
        honorarios: Some(EncargoInput {
            percentual: "15".to_string(),
            base: Some("debitos-com-juros".to_string()),
        }),
        multa_contratual: None,
        art523: None,
        custas_finais: None,
    };
    build_civel_calculation(&input, &deps).unwrap()
}

fn tabela_oficial_sintetica() -> Value {
    json!({
        "2024-01": { "ipca": "0.0042", "inpc": "0.0057", "fatorSelic": "1.0097" },
        "2024-02": { "ipca": "0.0083", "inpc": "0.0081", "fatorSelic": "1.0080" },
        "2024-03": { "ipca": "0.0016", "inpc": "0.0019", "fatorSelic": "1.0083" }
    })
}

fn load_lc142_oracle_cases() -> Vec<Value> {
    let oracle: Value = serde_json::from_str(include_str!("fixtures/lc142-rust-oracle.json"))
        .expect("oráculo LC 142");
    oracle["cases"].as_array().cloned().unwrap()
}

fn find_lc142_case_experimental(elegivel_esperado: Option<bool>) -> (Value, Value) {
    let cases = load_lc142_oracle_cases();
    for entry in cases {
        if entry["expected"]["kind"] != "outcome" {
            continue;
        }
        let calc = entry["calculation"].clone();
        let res = calculate_case(&calc).unwrap();
        if res["status"] != "experimental" {
            continue;
        }
        if let Some(want) = elegivel_esperado {
            let got = res["data"]["native_result"]["pcd"]["tempo_atingido_no_cenario"]
                .as_bool()
                .unwrap_or(false);
            if got != want {
                continue;
            }
        }
        return (calc, res);
    }
    panic!("nenhum cenário experimental encontrado para elegivel={elegivel_esperado:?}");
}

/* --------------------- 1. conferencia_indices --------------------- */

#[test]
fn conferencia_indices_cobre_confere_divergente_lacunas_sem_fonte_e_ignorado() {
    assert_eq!(SERIES_OFICIAIS.len(), 8);
    assert!(serie_oficial_config("SELIC").unwrap().fator);
    assert_eq!(
        serie_oficial_config("taxa-legal (SGS 29543)")
            .unwrap()
            .coluna,
        "taxaLegal"
    );

    let calculo = json!({
        "fontes": [
            { "serie": "IPCA", "de": "2024-01", "ate": "2024-03" },
            { "serie": "SELIC", "de": "2024-01", "ate": "2024-02" },
            { "serie": "INPC", "de": "2024-01", "ate": "2024-04" },
            { "serie": "SERIE-DESCONHECIDA", "de": "2024-01", "ate": "2024-02" },
            { "serie": "IGP-M", "de": "2024-01", "ate": "2024-02" }
        ],
        "memoria": [
            {
                "tipo": "correcao",
                "segmentos": [
                    { "serie": "IPCA", "de": "2024-01", "ate": "2024-03", "fator": "1.014157" },
                    { "serie": "SELIC", "de": "2024-01", "ate": "2024-02", "fator": "1.050000" },
                    { "serie": "INPC", "de": "2024-01", "ate": "2024-04", "fator": "1.020000" }
                ]
            }
        ]
    });

    let tabela = json!({
        "2024-01": { "ipca": "0.0042", "inpc": "0.0057", "fatorSelic": "1.0097" },
        "2024-02": { "ipca": "0.0083", "fatorSelic": "1.0080" },
        "2024-03": { "ipca": "0.0016", "inpc": "" }
    });

    let opcoes = ConferenciaOpcoes {
        tolerancia: None,
        agora: Some("2026-12-19T05:00:00.000Z".to_string()),
    };
    let res = conferir_indices_oficiais(&calculo, &tabela, &opcoes).unwrap();
    assert!(res.disponivel);
    assert_eq!(res.tolerancia_percentual, "0.10");
    assert_eq!(res.ultima_competencia_oficial.as_deref(), Some("2024-03"));
    assert_eq!(res.gerado_em, "2026-12-19T05:00:00.000Z");
    assert_eq!(res.resumo.conferem, 1);
    assert_eq!(res.resumo.divergentes, 1);
    assert_eq!(res.resumo.sem_dado, 1);
    assert_eq!(res.resumo.sem_fonte, 1);
    assert_eq!(res.resumo.ignoradas, 1);

    assert_eq!(res.fontes[0].status, "confere");
    assert_eq!(res.fontes[1].status, "divergente");
    assert_eq!(res.fontes[2].status, "sem-dado");
    assert_eq!(res.fontes[2].faltante.as_deref(), Some("2024-02"));
    assert_eq!(res.fontes[2].lacunas, vec!["2024-02", "2024-03", "2024-04"]);
    assert_eq!(
        res.fontes[2].motivo.as_deref(),
        Some("Tabela oficial sem INPC para 2024-02.")
    );
    assert_eq!(res.fontes[3].status, "sem-fonte");
    assert_eq!(res.fontes[4].status, "ignorado");
    assert!(res
        .alertas
        .iter()
        .any(|a| a.contains("Divergência em SELIC")));
    assert!(res.alertas.iter().any(|a| a.contains("encerra em 2024-03")));

    // Valida erros determinísticos
    assert!(conferir_indices_oficiais(&calculo, &json!([]), &opcoes).is_err());
    assert!(conferir_indices_oficiais(
        &calculo,
        &tabela,
        &ConferenciaOpcoes {
            tolerancia: Some("-0.01".to_string()),
            agora: None
        }
    )
    .is_err());

    let lacunas = detectar_lacunas_competencia(&tabela, "2024-01", "2024-04", "inpc").unwrap();
    assert_eq!(lacunas, vec!["2024-02", "2024-03", "2024-04"]);
    assert!(detectar_lacunas_competencia(&tabela, "2024-04", "2024-01", "inpc").is_err());

    // Fator ATRIUM zero gera divergência segura (sem divisão por zero).
    let zero_calc = json!({
        "fontes": [{ "serie": "IPCA", "de": "2024-01", "ate": "2024-01" }],
        "memoria": [{ "tipo": "correcao", "segmentos": [{ "serie": "IPCA", "de": "2024-01", "ate": "2024-01", "fator": "0" }] }]
    });
    let zero_res = conferir_indices_oficiais(&zero_calc, &tabela, &opcoes).unwrap();
    assert_eq!(zero_res.fontes[0].status, "divergente");
    assert!(zero_res.fontes[0].diferenca_percentual.is_none());

    // Integração tipada com CivelResult real (2 itens -> 2 segmentos IPCA conferidos).
    let civel = civel_result_sintetico();
    let conf_civel = conferir_indices_civel(&civel, &tabela_oficial_sintetica(), &opcoes).unwrap();
    assert_eq!(conf_civel.fontes.len(), 2);
    assert_eq!(conf_civel.resumo.conferem, 2);
    assert_eq!(conf_civel.resumo.divergentes, 0);
}

/* --------------------- 2. calendar 30/360 --------------------- */

#[test]
fn calendar_30360_auxiliares_pad_e_compare() {
    assert_eq!(pad2(3), "03");
    assert_eq!(pad2(12), "12");
    assert_eq!(pad4(99), "0099");
    assert_eq!(pad4(2026), "2026");
    assert_eq!(compare_iso("2024-01-01", "2024-01-02"), -1);
    assert_eq!(compare_iso("2024-01-02", "2024-01-02"), 0);
    assert_eq!(compare_iso("2024-02-01", "2024-01-31"), 1);
    assert_eq!(
        competence_of_lc142(&DateParts {
            year: 2026,
            month: 7,
            day: 19
        }),
        "2026-07"
    );
}

/* --------------------- 3. fabrica novos métodos puros --------------------- */

#[test]
fn fabrica_novos_metodos_puros_e_upload_spec() {
    assert_eq!(FABRICA_BROWSER_HEADERS.len(), 2);
    assert_eq!(
        build_query_multi(&[
            (
                "indice".to_string(),
                vec!["ipca".to_string(), "inpc".to_string()]
            ),
            ("vazio".to_string(), vec!["".to_string()]),
        ]),
        "?indice=ipca&indice=inpc"
    );

    let spec = preparar_envio_documento(
        "cnis",
        Some(&"a".repeat(200)),
        Some(1024),
        None,
        Some(&json!({"apenasVinculos": true})),
    )
    .unwrap();
    assert_eq!(spec.path, "/rgps/api/v1/documentos/cnis/ler");
    assert_eq!(spec.content_type, "application/pdf");
    assert_eq!(spec.filename.chars().count(), 120);
    assert!(spec.opcoes_filtro_json.is_some());

    let txt_spec = preparar_envio_documento("carta", None, None, Some(50), None).unwrap();
    assert_eq!(txt_spec.filename, "carta.txt");
    assert_eq!(txt_spec.content_type, "text/plain");

    assert_eq!(
        preparar_envio_documento("invalido", None, Some(10), None, None)
            .unwrap_err()
            .code,
        "FABRICA_DOCUMENT_TYPE"
    );
    assert_eq!(
        preparar_envio_documento("cnis", None, None, None, None)
            .unwrap_err()
            .code,
        "FABRICA_DOCUMENT_MISSING"
    );
    assert_eq!(
        preparar_envio_documento(
            "cnis",
            None,
            Some((FABRICA_LIMITS.default_upload_bytes + 1) as usize),
            None,
            None
        )
        .unwrap_err()
        .code,
        "FABRICA_PAYLOAD_TOO_LARGE"
    );

    let bruto = r#"{"status":"ok","code":200,"messages":[],"result":{"ok":true}}"#;
    let env_bruto = read_fabrica_envelope_bruto(bruto);
    assert!(env_bruto.envelope.ok);
    assert_eq!(env_bruto.raw, bruto);

    let ok_resp = || RespostaFabrica {
        status: 200,
        headers: Vec::new(),
        corpo: json!({"status": "ok", "messages": [], "result": {"valor": 1}}),
    };
    let in_prog = RespostaFabrica {
        status: 200,
        headers: Vec::new(),
        corpo: json!({"status": "in-progress", "messages": ["em andamento"]}),
    };
    let reqs = Rc::new(RefCell::new(Vec::new()));
    let mut client = FabricaClient::create(
        Box::new(FakeFabricaTransport {
            respostas: vec![
                ok_resp(),
                ok_resp(),
                ok_resp(),
                ok_resp(),
                ok_resp(),
                ok_resp(),
                ok_resp(),
                in_prog,
                ok_resp(),
            ],
            requisicoes: reqs.clone(),
        }),
        FabricaClienteOptions {
            api_key: "chave-sintetica".to_string(),
            base_url: FABRICA_BASE_URL.to_string(),
            max_retries: 0,
            sleep: Box::new(|_| {}),
        },
    );
    assert_eq!(client.base_url(), FABRICA_BASE_URL);
    assert!(client.tabela_competencia("2024-01").unwrap().ok);
    assert!(client.calcular_tempo(json!({"a": 1}), None).unwrap().ok);
    assert!(
        client
            .calcular_tempo_por_grupos(json!({"a": 2}), None)
            .unwrap()
            .ok
    );
    assert!(
        client
            .calcular_tempo_prevjud(json!({"a": 3}), None)
            .unwrap()
            .ok
    );
    assert!(
        client
            .calcular_atrasados(
                json!({"a": 4}),
                Some(&[("modo".to_string(), "v1".to_string())])
            )
            .unwrap()
            .ok
    );
    assert!(
        client
            .calcular_rmi_por_fundamento(json!({"a": 5}), None)
            .unwrap()
            .ok
    );
    assert!(
        client
            .calcular_rmi_desvinculada(json!({"a": 6}), None)
            .unwrap()
            .ok
    );
    assert!(client.job_rmi("job/123").unwrap().in_progress);
    assert!(client.resultado_job_rmi("job/123").unwrap().ok);

    let captured = reqs.borrow();
    assert_eq!(captured.len(), 9);
    assert!(captured[0].url.ends_with("/indices/api/v1/tabela/2024-01"));
    assert!(captured[1].url.ends_with("/rgps/api/v1/calculos-tempo"));
    assert!(captured[2]
        .url
        .ends_with("/rgps/api/v1/calculos-tempo/por-grupos"));
    assert!(captured[3]
        .url
        .ends_with("/rgps/api/v1/calculos-tempo/prevjud/calcular"));
    assert!(captured[4]
        .url
        .ends_with("/rgps/api/v1/calculos-atrasados?modo=v1"));
    assert!(captured[5]
        .url
        .ends_with("/rgps/api/v1/calculos-rmi/por-fundamento"));
    assert!(captured[6]
        .url
        .ends_with("/rgps/api/v1/calculos-rmi/desvinculada"));
    assert!(captured[7]
        .url
        .ends_with("/rgps/api/v1/calculos-rmi/jobs/job%2F123"));
    assert!(captured[8]
        .url
        .ends_with("/rgps/api/v1/calculos-rmi/jobs/job%2F123/resultado"));
}

/* --------------------- 4. lc142 profile / persistence / snapshot_source --------------------- */

#[test]
fn lc142_profile_constantes_e_matriz() {
    assert_eq!(LC142_ENGINE_ID, "lc142-constant-grade-v1");
    assert_eq!(LC142_CARENCIA_MESES, 180);
    assert_eq!(LC142_COEFICIENTE, "100.00");
    assert_eq!(LC142_LIMITS.max_vinculos, 2_000);
    assert_eq!(LC142_BLOCKER_CODES.len(), 25);
    assert_eq!(LC142_BLOCKERS.kind, "lc142_kind");

    assert_eq!(tempo_exigido_anos("grave", "masculino"), Some(25));
    assert_eq!(tempo_exigido_anos("grave", "feminino"), Some(20));
    assert_eq!(tempo_exigido_anos("moderada", "masculino"), Some(29));
    assert_eq!(tempo_exigido_anos("moderada", "feminino"), Some(24));
    assert_eq!(tempo_exigido_anos("leve", "masculino"), Some(33));
    assert_eq!(tempo_exigido_anos("leve", "feminino"), Some(28));
    assert_eq!(tempo_exigido_anos("desconhecido", "masculino"), None);
    assert_eq!(normalizar_texto("  GRAVE "), "grave");

    let avisos = avisos_do_perfil(2, 3);
    assert_eq!(avisos.len(), 5);
    assert!(avisos[2].contains("2 competências"));
    assert!(avisos[2].contains("3 projetadas"));
}

#[test]
fn sha256_json_ordenado_e_persistencia_lc142() {
    // Vetor NIST FIPS 180-4 para SHA-256("abc") via montar_snapshot_lc142
    // (response_sha256 é calculado diretamente sobre corpo_bruto sem reserializar).
    let nist_payload = json!([{"competencia": "2024-01", "inpc": "0.50"}]);
    let nist_limites = vec![json!({
        "month": "2024-01",
        "minimum": "1412.00",
        "ceiling": "7786.02",
        "minimum_source": "Portaria sintética",
        "ceiling_source": "Portaria sintética"
    })];
    let nist_snap = montar_snapshot_lc142(&MontarSnapshotInput {
        corpo_bruto: "abc",
        payload: &nist_payload,
        through: "2024-01",
        limites: &nist_limites,
        source_url: &format!("{LC142_SNAPSHOT_URL_PREFIX}tabela"),
        retrieved_at: "2026-12-19T05:00:00Z",
    })
    .unwrap();
    assert_eq!(
        nist_snap["response_sha256"],
        json!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );

    // Vetor NIST para JSON ordenado: hash_ordenado({}) = SHA-256("{}")
    assert_eq!(
        hash_ordenado(&json!({})),
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );

    let a = json!({"b": 2, "a": 1});
    let b = json!({"a": 1, "b": 2});
    assert_eq!(json_ordenado(&a), r#"{"a":1,"b":2}"#);
    assert_eq!(hash_ordenado(&a), hash_ordenado(&b));

    let dedup_novo = deduplicar_snapshot(None, Some(&a));
    assert_eq!(dedup_novo.acao, "criar");
    let dedup_igual = deduplicar_snapshot(Some(&a), Some(&b));
    assert_eq!(dedup_igual.acao, "reutilizar");
    assert_eq!(dedup_igual.hash, dedup_novo.hash);

    assert!(verificar_revisao(Some(3), Some(3)).unwrap());
    assert!(verificar_revisao(None, Some(3)).is_err());
    let conflict = verificar_revisao(Some(2), Some(3)).unwrap_err();
    assert_eq!(conflict.status_code, Some(409));
    assert_eq!(conflict.code.as_deref(), Some("REVISION_CONFLICT"));

    let (calc, res) = find_lc142_case_experimental(Some(true));
    assert!(politica_do_cenario(&calc).is_some());

    let registro = preparar_registro_lc142(&PrepararRegistroLc142Input {
        id: None,
        titulo: None,
        calculation: &calc,
        resultado: &res,
        ator: Some("tester-sintetico"),
        criado_em: Some("2026-12-19T05:00:00.000Z"),
        snapshot_referencia: None,
    })
    .unwrap();
    assert_eq!(registro["schemaVersion"], json!(LC142_SCHEMA_VERSION));
    assert_eq!(
        registro["entrada"]["proveniencia"]["versao_registro"],
        json!(LC142_RECORD_VERSION)
    );
    assert!(registro["id"].as_str().unwrap().starts_with("lc142-"));

    // Snapshot não é duplicado dentro de entrada.cenario.options.rule_policy
    let rule_policy_sem_snap: Value = serde_json::from_str(
        registro["entrada"]["cenario"]["options"]["rule_policy"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(rule_policy_sem_snap["lc142"].get("snapshot").is_none());

    let resumo = resumir_registro_lc142(&registro);
    assert_eq!(resumo["status"], json!("experimental"));
    assert_eq!(resumo["actualEntitlementVerified"], json!(false));

    // Reconstrução restaura snapshot e confere recálculo exatamente
    let rec = reconstruir_cenario(&registro).unwrap();
    let res2 = calculate_case(&rec.calculation).unwrap();
    assert!(conferir_recalculo(&registro, &rec.calculation, &rec.politica, &res2).unwrap());

    // Divergência é rejeitada
    let mut alterado = rec.calculation.clone();
    alterado["sex"] = json!("outro");
    assert!(conferir_recalculo(&registro, &alterado, &rec.politica, &res2).is_err());

    // Bloqueado não pode ser salvo
    let blocked = json!({"status": "blocked", "data": null});
    assert!(preparar_registro_lc142(&PrepararRegistroLc142Input {
        id: Some("x"),
        titulo: None,
        calculation: &calc,
        resultado: &blocked,
        ator: None,
        criado_em: Some("2026-12-19T05:00:00.000Z"),
        snapshot_referencia: None,
    })
    .is_err());

    // RMI null permanece null no resumo (nunca R$ 0,00)
    let (calc_inel, res_inel) = find_lc142_case_experimental(Some(false));
    let reg_inel = preparar_registro_lc142(&PrepararRegistroLc142Input {
        id: Some("inel-1"),
        titulo: Some("Inelegível sintético"),
        calculation: &calc_inel,
        resultado: &res_inel,
        ator: None,
        criado_em: Some("2026-12-19T05:00:00.000Z"),
        snapshot_referencia: None,
    })
    .unwrap();
    let resumo_inel = resumir_registro_lc142(&reg_inel);
    assert!(resumo_inel["rmi"].is_null());
}

#[test]
fn lc142_snapshot_source_normaliza_e_valida() {
    assert_eq!(
        percentual_para_taxa(Some(&json!("1"))).unwrap().as_deref(),
        Some("0.01")
    );
    assert_eq!(
        percentual_para_taxa(Some(&json!("0,5")))
            .unwrap()
            .as_deref(),
        Some("0.005")
    );
    assert_eq!(
        percentual_para_taxa(Some(&json!("-1,25")))
            .unwrap()
            .as_deref(),
        Some("-0.0125")
    );
    assert_eq!(
        percentual_para_taxa(Some(&json!("-0.00")))
            .unwrap()
            .as_deref(),
        Some("0")
    );
    assert_eq!(
        percentual_para_taxa(Some(&json!("+2.50")))
            .unwrap()
            .as_deref(),
        Some("0.025")
    );
    assert!(percentual_para_taxa(Some(&json!("abc"))).is_err());

    assert_eq!(
        fracao_para_taxa(Some(&json!("1.5e-3"))).unwrap().as_deref(),
        Some("0.0015")
    );
    assert_eq!(
        fracao_para_taxa(Some(&json!("0,0042"))).unwrap().as_deref(),
        Some("0.0042")
    );
    assert!(fracao_para_taxa(Some(&json!("invalido"))).is_err());

    let corpo_array = r#"{"dados":[{"competencia":"2024-02","INPC":"0,81","IGP-DI":"-0,52"},{"mes":"01/2024","inpc":"0.57","IPC-R":"0.10"},{"data":"2024-05-01","inpc":"1.00"}]}"#;
    let payload: Value = serde_json::from_str(corpo_array).unwrap();
    let limites = vec![json!({
        "month": "2024-02",
        "minimum": "1412.00",
        "ceiling": "7786.02",
        "minimum_source": "Portaria sintética",
        "ceiling_source": "Portaria sintética"
    })];
    let url = format!("{LC142_SNAPSHOT_URL_PREFIX}tabela");
    let snap = montar_snapshot_lc142(&MontarSnapshotInput {
        corpo_bruto: corpo_array,
        payload: &payload,
        through: "2024-02",
        limites: &limites,
        source_url: &url,
        retrieved_at: "2026-12-19T05:00:00Z",
    })
    .unwrap();
    assert_eq!(snap["rates"].as_array().unwrap().len(), 2);
    assert_eq!(snap["rates"][0]["month"], json!("2024-01"));
    assert_eq!(snap["rates"][0]["inpc"], json!("0.0057"));
    assert_eq!(snap["rates"][1]["month"], json!("2024-02"));
    assert_eq!(snap["rates"][1]["inpc"], json!("0.0081"));
    assert_eq!(snap["rates"][1]["igpdi"], json!("-0.0052"));
    validate_snapshot(&snap).unwrap();

    // Formato dicionário por competência (taxas já fracionárias)
    let corpo_map = r#"{"tabela":{"2024-01":{"inpc":0.0057}}}"#;
    let payload_map: Value = serde_json::from_str(corpo_map).unwrap();
    let snap_map = montar_snapshot_lc142(&MontarSnapshotInput {
        corpo_bruto: corpo_map,
        payload: &payload_map,
        through: "2024-02",
        limites: &limites,
        source_url: &url,
        retrieved_at: "2026-12-19T05:00:00.123Z",
    })
    .unwrap();
    assert_eq!(snap_map["rates"][0]["inpc"], json!("0.0057"));
    // SHA-256 corresponde ao corpo bruto exato (64 hex chars).
    assert_eq!(snap_map["response_sha256"].as_str().unwrap().len(), 64);

    // Falha fechada em pré-condições inválidas
    assert!(montar_snapshot_lc142(&MontarSnapshotInput {
        corpo_bruto: "",
        payload: &payload,
        through: "2024-02",
        limites: &limites,
        source_url: &url,
        retrieved_at: "2026-12-19T05:00:00Z",
    })
    .is_err());
    assert!(montar_snapshot_lc142(&MontarSnapshotInput {
        corpo_bruto: corpo_array,
        payload: &payload,
        through: "2024-02",
        limites: &limites,
        source_url: "https://evil.example/tabela",
        retrieved_at: "2026-12-19T05:00:00Z",
    })
    .is_err());
    assert!(montar_snapshot_lc142(&MontarSnapshotInput {
        corpo_bruto: corpo_array,
        payload: &payload,
        through: "2024-02",
        limites: &[],
        source_url: &url,
        retrieved_at: "2026-12-19T05:00:00Z",
    })
    .is_err());
}

/* --------------------- 5. memorial estruturado + HTML seguro --------------------- */

fn assert_html_seguro(html: &str) {
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("script-src 'none'"));
    let lower = html.to_lowercase();
    for forbidden in [
        "<script",
        "<img",
        "<iframe",
        "<object",
        "<embed",
        "<svg",
        "<link",
        "javascript:",
    ] {
        assert!(
            !lower.contains(forbidden),
            "tag/esquema proibido: {forbidden}"
        );
    }
    // Verifica todas as tags HTML reais: nenhum handler inline (on*=) permitido.
    let mut rest = lower.as_str();
    while let Some(start) = rest.find('<') {
        let after_lt = &rest[start + 1..];
        let Some(end) = after_lt.find('>') else {
            panic!("tag HTML não fechada");
        };
        let tag = &after_lt[..end];
        for handler in [
            "onerror=",
            "onclick=",
            "onload=",
            "onfocus=",
            "onmouseover=",
        ] {
            assert!(!tag.contains(handler), "handler inline em tag <{tag}>");
        }
        rest = &after_lt[end + 1..];
    }
}

#[test]
fn memorial_formatacao_brl_exata_e_escape_html() {
    assert_eq!(format_brl_from_str("1234567.89"), "R$ 1.234.567,89");
    assert_eq!(format_brl_from_str("-1234.5"), "R$ -1.234,50");
    assert_eq!(format_brl_from_str("0.005"), "R$ 0,01"); // half-up
    assert_eq!(format_br_decimal_str("0.31", Some(2)), "0,31");
    assert_eq!(format_br_pct_str("12.3456", 2), "12,35%");
    assert_eq!(format_iso_date_br("2026-12-19"), "19/12/2026");
    assert_eq!(format_competence_br("2026-12"), "12/2026");
    assert_eq!(
        escape_html(r#"<script>alert("x" & 'y')</script>"#),
        "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;"
    );
}

#[test]
fn memorial_previdenciario_exibe_fator_031_026_sem_mais_5_anos() {
    let prev = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".to_string()),
        competencias: vec![
            CompetenciaInput {
                competencia: "2020-01".to_string(),
                salario: "3000.00".to_string(),
            },
            CompetenciaInput {
                competencia: "2020-02".to_string(),
                salario: "3500.00".to_string(),
            },
            CompetenciaInput {
                competencia: "2020-03".to_string(),
                salario: "4000.00".to_string(),
            },
        ],
        corrigir_salarios: Some(false),
        ..PrevidenciarioInput::default()
    })
    .unwrap();

    let fator_h = fator_previdenciario("masculino", 55.0, 420, Some("25")).unwrap();
    assert_eq!(fator_h.alfa, "0.31");
    assert_eq!(fator_h.fator, "0.7198");
    assert_eq!(fator_h.acrescimo_mulher_anos, 0.0);

    let fator_m = fator_previdenciario("feminino", 60.0, 360, Some("24")).unwrap();
    assert_eq!(fator_m.alfa, "0.26");
    assert_eq!(fator_m.fator, "0.5454");
    assert_eq!(fator_m.acrescimo_mulher_anos, 0.0);
    assert_eq!(
        fator_m.tempo_contribuicao_efetivo_anos,
        fator_m.tempo_contribuicao_anos
    );

    let opcoes = MemorialOpcoes {
        gerado_em: Some("2026-12-19T05:00:00Z".to_string()),
        ..MemorialOpcoes::default()
    };

    let mem_h = gerar_memorial_previdenciario(&prev, Some(&fator_h), &opcoes).unwrap();
    let json_h: Value = serde_json::from_str(&memorial_para_json(&mem_h).unwrap()).unwrap();
    assert_eq!(json_h["fatorPrevidenciario"]["alfa"], json!("0,31"));
    assert_eq!(
        json_h["fatorPrevidenciario"]["acrescimoMulherAnos"],
        json!("0,00")
    );
    assert_eq!(json_h["fatorPrevidenciario"]["fator"], json!("0,7198"));

    let mem_m = gerar_memorial_previdenciario(&prev, Some(&fator_m), &opcoes).unwrap();
    assert_eq!(mem_m.motor, MotorMemorial::Previdenciario);
    let fm = mem_m.fator_previdenciario.as_ref().unwrap();
    assert_eq!(fm.alfa, "0,26");
    assert_eq!(fm.fator, "0,5454");
    assert_eq!(fm.acrescimo_mulher_anos, "0,00");
    assert_eq!(
        fm.tempo_contribuicao_efetivo_anos,
        fm.tempo_contribuicao_anos
    );
    let html_m = renderizar_memorial_html(&mem_m, &opcoes).unwrap();
    assert_html_seguro(&html_m);
    assert!(html_m.contains("0,26"));
    assert!(html_m.contains("0,5454"));

    // Determinismo byte-a-byte
    let mem_m2 = gerar_memorial_previdenciario(&prev, Some(&fator_m), &opcoes).unwrap();
    assert_eq!(mem_m.sha256, mem_m2.sha256);
    assert_eq!(mem_m.codigo_verificacao, mem_m2.codigo_verificacao);
    assert_eq!(html_m, renderizar_memorial_html(&mem_m2, &opcoes).unwrap());
}

#[test]
fn memorial_lc142_elegivel_inelegivel_e_bloqueio() {
    let opcoes = MemorialOpcoes {
        gerado_em: Some("2026-12-19T05:00:00Z".to_string()),
        ..MemorialOpcoes::default()
    };
    let (_, res_ok) = find_lc142_case_experimental(Some(true));
    let mem_ok = gerar_memorial_lc142(&res_ok, &opcoes).unwrap();
    assert_eq!(mem_ok.motor, MotorMemorial::Lc142);
    assert!(mem_ok.avisos.iter().any(|a| a == LC142_MANDATORY_WARNING));
    let html_ok = renderizar_memorial_html(&mem_ok, &opcoes).unwrap();
    assert_html_seguro(&html_ok);
    assert!(html_ok.contains("declared_30_360_inclusive_union"));
    assert!(html_ok.contains("actual_entitlement_verified"));

    let (_, res_inel) = find_lc142_case_experimental(Some(false));
    let mem_inel = gerar_memorial_lc142(&res_inel, &opcoes).unwrap();
    assert_eq!(mem_inel.destaque.valor_principal, "Não apurada");
    assert_ne!(mem_inel.destaque.valor_principal, "R$ 0,00");

    assert!(gerar_memorial_lc142(&json!({"status": "blocked", "data": null}), &opcoes).is_err());
}

#[test]
fn memorial_civel_trabalhista_xss_e_limites() {
    let xss = r#"<script>alert(1)</script><img src=x onerror=alert(2)> "quoted" 'single' & Co."#;
    let opcoes_xss = MemorialOpcoes {
        escritorio: ContextoEscritorio {
            nome_escritorio: format!("Escritório {xss}"),
            advogado: format!("Adv. {xss}"),
            oab: "SP 000000".to_string(),
            slogan: xss.to_string(),
            endereco: "Rua Sintética, 1".to_string(),
            cidade: "São Paulo".to_string(),
        },
        processo: ContextoProcesso {
            numero: "0000001-00.2026.8.26.0000".to_string(),
            vara: format!("1ª Vara {xss}"),
            autor: xss.to_string(),
            reu: "Réu Sintético".to_string(),
            observacoes: xss.to_string(),
        },
        gerado_em: Some("2026-12-19T05:00:00Z".to_string()),
        limites: MemorialLimites::default(),
    };

    // Cível + Conferência
    let mut civel = civel_result_sintetico();
    civel.itens[0].descricao = Some(format!("Parcela {xss}"));
    let conf = conferir_indices_civel(
        &civel,
        &tabela_oficial_sintetica(),
        &ConferenciaOpcoes {
            tolerancia: None,
            agora: Some("2026-12-19T05:00:00Z".to_string()),
        },
    )
    .unwrap();
    let mem_civel = gerar_memorial_civel(&civel, Some(&conf), &opcoes_xss).unwrap();
    assert_eq!(mem_civel.motor, MotorMemorial::Civel);
    let html_civel = renderizar_memorial_html(&mem_civel, &opcoes_xss).unwrap();
    assert_html_seguro(&html_civel);
    assert!(html_civel.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html_civel.contains("&lt;img src=x onerror=alert(2)&gt;"));
    assert!(html_civel.contains("&quot;quoted&quot;"));
    assert!(html_civel.contains("&#39;single&#39;"));
    assert!(html_civel.contains("&amp; Co."));
    assert!(html_civel.contains("Conferência Oficial de Índices"));

    // Trabalhista
    let trab = build_trabalhista_calculation(&TrabalhistaInput {
        salario: "4500.00".to_string(),
        admissao: "2022-01-10".to_string(),
        desligamento: "2026-06-15".to_string(),
        tipo_desligamento: "sem_justa_causa".to_string(),
        dias_trabalhados: Some(15),
        aviso: Some("indenizado".to_string()),
        ferias_vencidas: Some(1),
        saldo_fgts: Some("18000.00".to_string()),
        descontos: Some(vec![DescontoInput {
            descricao: format!("Vale {xss}"),
            valor: "150.00".to_string(),
        }]),
        tributacao: Some(TributacaoInput {
            ano: Some(2026),
            dependentes: Some(1),
            pensao: None,
            outras_deducoes: None,
        }),
    })
    .unwrap();
    let mem_trab = gerar_memorial_trabalhista(&trab, &opcoes_xss).unwrap();
    assert_eq!(mem_trab.motor, MotorMemorial::Trabalhista);
    let html_trab = renderizar_memorial_html(&mem_trab, &opcoes_xss).unwrap();
    assert_html_seguro(&html_trab);
    assert!(html_trab.contains("Discriminação de Verbas Rescisórias"));
    assert!(html_trab.contains("Tributação (2026"));

    // Limites de truncamento de linhas e texto
    let opcoes_limit = MemorialOpcoes {
        gerado_em: Some("2026-12-19T05:00:00Z".to_string()),
        limites: MemorialLimites {
            max_linhas_tabela: 1,
            max_caracteres_texto: 24,
            max_bytes_html: 64 * 1024,
        },
        ..MemorialOpcoes::default()
    };
    let mem_trunc = gerar_memorial_trabalhista(&trab, &opcoes_limit).unwrap();
    assert!(mem_trunc.truncado);
    assert!(mem_trunc.total_linhas_originais > mem_trunc.linhas_exibidas);

    // Limite de tamanho do HTML falha fechada (nunca corta tag HTML ao meio)
    let opcoes_tiny_html = MemorialOpcoes {
        gerado_em: Some("2026-12-19T05:00:00Z".to_string()),
        limites: MemorialLimites {
            max_linhas_tabela: 480,
            max_caracteres_texto: 4000,
            max_bytes_html: 4_096,
        },
        ..MemorialOpcoes::default()
    };
    assert!(renderizar_memorial_html(&mem_trab, &opcoes_tiny_html).is_err());

    // Mantém tipo Decimal importado usado em assertiva explícita de zero float
    let soma = Decimal::from_i64(0);
    assert!(soma.is_zero());
}
