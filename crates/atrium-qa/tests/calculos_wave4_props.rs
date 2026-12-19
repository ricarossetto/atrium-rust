//! Testes de propriedades e invariantes de `atrium-calculos` Wave 4 + Polish:
//! - `memorial.rs` (escape XSS, CSP `script-src 'none'`, determinismo, `max_bytes_html`
//!   incluindo aborto dentro de loops `I-2`, e bloco `fator_previdenciario`);
//! - `format_br_decimal_str` (nunca emite `+.` nem `-0` espúrio e preserva dígitos/escala);
//! - `conferencia_indices.rs` (fronteira `9999-12..=9999-12`, lacunas determinísticas e
//!   ausência de divisão por zero quando fator ATRIUM é zero);
//! - `lc142_persistence.rs` (`preparar_registro_lc142` aceito por `validate_calculation_record`
//!   (`I-1`), `reconstruir_cenario` restaurando snapshot quando `lc142.snapshot == null` (`I-5`)
//!   e invariância de `hash_ordenado` à permutação de chaves JSON).
//!
//! Somente APIs públicas e dados 100% sintéticos.

use atrium_calculos::conferencia_indices::{
    conferir_indices_oficiais, detectar_lacunas_competencia, ConferenciaOpcoes,
};
use atrium_calculos::lc142::calculate_case;
use atrium_calculos::lc142_persistence::{
    conferir_recalculo, hash_ordenado, json_ordenado, preparar_registro_lc142, reconstruir_cenario,
    PrepararRegistroLc142Input,
};
use atrium_calculos::memorial::{
    format_br_decimal_str, gerar_memorial_previdenciario, renderizar_memorial_html, KpiMemorial,
    TomKpi, HARD_MAX_BYTES_HTML,
};
use atrium_calculos::retorno::fator_previdenciario;
use atrium_core::calculations::validate_calculation_record;
use atrium_qa::wave2_fixtures::SYNTHETIC_NOW_ISO;
use atrium_qa::wave4_fixtures::{
    synthetic_lc142_calc_and_result, synthetic_memorial_opcoes, synthetic_prev_and_fator,
    synthetic_prev_and_fator_corrigido, XSS_PAYLOADS,
};
use proptest::prelude::*;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

fn assert_html_tags_safe(html: &str) -> Result<(), TestCaseError> {
    let lower = html.to_ascii_lowercase();
    prop_assert!(
        lower.contains("script-src 'none'"),
        "CSP script-src 'none' ausente no HTML"
    );
    // Nenhuma tag perigosa escapada incorretamente.
    for forbidden_tag in ["<script", "<img", "<svg", "<iframe", "<object", "<embed"] {
        prop_assert!(
            !lower.contains(forbidden_tag),
            "tag proibida {forbidden_tag} encontrada no HTML"
        );
    }
    // Zero caracteres de controle crus (exceto \n e \t, permitidos por escape_html).
    for ch in html.chars() {
        prop_assert!(
            !(ch.is_control() && ch != '\n' && ch != '\t'),
            "caractere de controle cru encontrado no HTML: {ch:?}"
        );
    }
    // Percorre todas as tags HTML reais `<...>` garantindo zero handlers ou URI javascript:.
    let mut cursor = html;
    while let Some(start) = cursor.find('<') {
        let rest = &cursor[start + 1..];
        let Some(end) = rest.find('>') else {
            return Err(TestCaseError::fail("tag HTML não fechada no memorial"));
        };
        let tag = rest[..end].to_ascii_lowercase();
        for bad_attr in [
            "onerror=",
            "onload=",
            "onclick=",
            "onmouseover=",
            "javascript:",
        ] {
            prop_assert!(
                !tag.contains(bad_attr),
                "atributo/URI perigoso {bad_attr} dentro de tag HTML real: <{tag}>"
            );
        }
        cursor = &rest[end + 1..];
    }
    Ok(())
}

fn arb_decimal_parts() -> impl Strategy<Value = (i8, u64, String)> {
    (
        prop_oneof![Just(-1i8), Just(0i8), Just(1i8)],
        0u64..=999_999_999u64,
        prop_oneof![
            Just(String::new()),
            Just("0".to_string()),
            Just("00".to_string()),
            Just("05".to_string()),
            Just("1234".to_string()),
            Just("0000".to_string()),
        ],
    )
}

fn arb_nested_json_map() -> impl Strategy<Value = BTreeMap<String, Value>> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (-10_000i64..=10_000i64).prop_map(|n| json!(n)),
        "[a-zA-Z0-9_.-]{0,12}".prop_map(Value::String),
    ];
    proptest::collection::btree_map("[a-z]{1,8}", leaf, 1..=8)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]

    #[test]
    fn memorial_html_xss_escape_csp_determinismo_e_limite_bytes(
        xss_idx in 0usize..XSS_PAYLOADS.len(),
        extra_chars in proptest::collection::vec(any::<char>(), 0..=48),
        max_bytes in 4_096usize..=512_000usize,
    ) {
        let extra: String = extra_chars.into_iter().collect();
        let marker = format!("{} {extra}", XSS_PAYLOADS[xss_idx]);
        let (prev, fator) = synthetic_prev_and_fator(12, "feminino")
            .map_err(TestCaseError::fail)?;
        let opcoes = synthetic_memorial_opcoes(&marker, max_bytes);

        let m1 = gerar_memorial_previdenciario(&prev, Some(&fator), &opcoes)
            .map_err(|e| TestCaseError::fail(format!("memorial 1: {e}")))?;
        let m2 = gerar_memorial_previdenciario(&prev, Some(&fator), &opcoes)
            .map_err(|e| TestCaseError::fail(format!("memorial 2: {e}")))?;
        prop_assert_eq!(&m1, &m2);

        let h1 = renderizar_memorial_html(&m1, &opcoes);
        let h2 = renderizar_memorial_html(&m2, &opcoes);
        prop_assert_eq!(&h1, &h2);

        let clamped_max = max_bytes.clamp(4_096, HARD_MAX_BYTES_HTML);
        match h1 {
            Ok(html) => {
                prop_assert!(
                    html.len() <= clamped_max,
                    "HTML {} > max {}",
                    html.len(),
                    clamped_max
                );
                // Nota de contrato: `escape_html` neutraliza `<`, `>`, `"`, `'` e controles;
                // verificamos todas as tags HTML reais `<...>` + ausência de `<script`/`<img`/etc.
                // e ausência de caracteres de controle crus.
                assert_html_tags_safe(&html)?;
            }
            Err(_) => {
                // Aborto esperado quando o HTML ultrapassa `max_bytes_html`.
                prop_assert!(clamped_max < 64_000);
            }
        }
    }

    #[test]
    fn format_br_decimal_str_sem_mais_ponto_ou_menos_zero(
        (sign, int_val, frac) in arb_decimal_parts(),
        fixed_opt in prop_oneof![Just(None), Just(Some(0u32)), Just(Some(2u32)), Just(Some(4u32))],
    ) {
        let prefix = match sign {
            -1 => "-",
            1 => "+",
            _ => "",
        };
        let raw = if frac.is_empty() {
            format!("{prefix}{int_val}")
        } else {
            format!("{prefix}{int_val}.{frac}")
        };
        let formatted = format_br_decimal_str(&raw, fixed_opt);
        prop_assert!(!formatted.contains("+."), "emitiu +. para {raw:?}: {formatted:?}");
        prop_assert!(!formatted.starts_with('+'), "preservou '+' espúrio para {raw:?}: {formatted:?}");

        let is_zero = int_val == 0 && frac.chars().all(|c| c == '0');
        if is_zero {
            prop_assert!(
                !formatted.starts_with('-'),
                "emitiu -0 espúrio para {raw:?}: {formatted:?}"
            );
        }
        // Dígitos brutos (exceto separadores `.` e `,` e zeros de escala fixa) permanecem preservados.
        if fixed_opt.is_none() {
            let expected_digits = if frac.is_empty() {
                format!("{int_val}")
            } else {
                format!("{int_val}{frac}")
            };
            let got_digits: String = formatted.chars().filter(char::is_ascii_digit).collect();
            prop_assert_eq!(got_digits, expected_digits);
        }
    }

    #[test]
    fn memorial_previdenciario_fator_alfa_e_sem_acrescimo_mulher(
        feminino in any::<bool>(),
        idade_tenths in 200u32..=900u32,
        meses in 12i64..=600i64,
        es_tenths in 50u32..=600u32,
    ) {
        let sexo = if feminino { "feminino" } else { "masculino" };
        let idade = f64::from(idade_tenths) / 10.0;
        let es = format!("{}.{}", es_tenths / 10, es_tenths % 10);
        let fator = fator_previdenciario(sexo, idade, meses, Some(&es))
            .map_err(|e| TestCaseError::fail(format!("fator_previdenciario: {e}")))?;
        prop_assert_eq!(fator.acrescimo_mulher_anos, 0.0);
        prop_assert_eq!(&fator.tempo_contribuicao_efetivo_anos, &fator.tempo_contribuicao_anos);

        let (prev, _) = synthetic_prev_and_fator(12, sexo).map_err(TestCaseError::fail)?;
        let opcoes = synthetic_memorial_opcoes("QA", 512_000);
        let mem = gerar_memorial_previdenciario(&prev, Some(&fator), &opcoes)
            .map_err(|e| TestCaseError::fail(format!("gerar_memorial_previdenciario: {e}")))?;
        let fm = mem
            .fator_previdenciario
            .as_ref()
            .ok_or_else(|| TestCaseError::fail("fator_previdenciario ausente no memorial"))?;
        let expected_alfa = if feminino { "0,26" } else { "0,31" };
        prop_assert_eq!(fm.alfa.as_str(), expected_alfa);
        prop_assert_eq!(fm.acrescimo_mulher_anos.as_str(), "0,00");
        prop_assert_eq!(
            fm.tempo_contribuicao_efetivo_anos.as_str(),
            fm.tempo_contribuicao_anos.as_str()
        );
    }

    #[test]
    fn conferencia_indices_lacunas_deterministicas_e_fator_zero(
        start_month in 1u32..=12u32,
        len in 1usize..=18usize,
        gap_mask in any::<u32>(),
        zero_factor in any::<bool>(),
    ) {
        let mut tabela = Map::new();
        let mut expected_lacunas = Vec::new();
        let mut comps = Vec::with_capacity(len);
        for offset in 0..len {
            let total = (start_month as usize - 1) + offset;
            let year = 2023 + (total / 12);
            let month = (total % 12) + 1;
            let comp = format!("{year:04}-{month:02}");
            let is_missing = !zero_factor && offset < 32 && ((gap_mask >> offset) & 1) == 1;
            if is_missing {
                expected_lacunas.push(comp.clone());
            } else {
                tabela.insert(comp.clone(), json!({ "ipca": "0.0050" }));
            }
            comps.push(comp);
        }
        let de = comps[0].clone();
        let ate = comps[comps.len() - 1].clone();
        let table_val = Value::Object(tabela);

        let lacunas_1 = detectar_lacunas_competencia(&table_val, &de, &ate, "ipca")
            .map_err(|e| TestCaseError::fail(format!("detectar_lacunas 1: {e}")))?;
        let lacunas_2 = detectar_lacunas_competencia(&table_val, &de, &ate, "ipca")
            .map_err(|e| TestCaseError::fail(format!("detectar_lacunas 2: {e}")))?;
        prop_assert_eq!(&lacunas_1, &lacunas_2);
        prop_assert_eq!(&lacunas_1, &expected_lacunas);

        let fator_atrium = if zero_factor { "0" } else { "1.050000000000" };
        let calculo = json!({
            "fontes": [{ "serie": "IPCA", "de": de, "ate": ate }],
            "memoria": [{
                "tipo": "correcao",
                "segmentos": [{
                    "serie": "IPCA",
                    "de": de,
                    "ate": ate,
                    "fator": fator_atrium
                }]
            }]
        });
        let opcoes = ConferenciaOpcoes {
            tolerancia: Some("0.001".to_string()),
            agora: Some(SYNTHETIC_NOW_ISO.to_string()),
        };
        let conf = conferir_indices_oficiais(&calculo, &table_val, &opcoes)
            .map_err(|e| TestCaseError::fail(format!("conferir_indices_oficiais: {e}")))?;
        prop_assert_eq!(conf.fontes.len(), 1);
        let fonte = &conf.fontes[0];
        if zero_factor {
            prop_assert_eq!(fonte.status.as_str(), "divergente");
            prop_assert!(fonte.diferenca_percentual.is_none());
        } else if !expected_lacunas.is_empty() {
            prop_assert_eq!(fonte.status.as_str(), "sem-dado");
            prop_assert_eq!(&fonte.lacunas, &expected_lacunas);
            prop_assert_eq!(fonte.faltante.as_deref(), expected_lacunas.first().map(String::as_str));
        }
    }

    #[test]
    fn lc142_persistence_ator_validate_record_e_hash_ordenado(
        ator_opt in prop_oneof![
            Just(None),
            Just(Some(String::new())),
            Just(Some("   \t ".to_string())),
            proptest::collection::vec(any::<char>(), 1..=180)
                .prop_map(|chars| Some(chars.into_iter().collect::<String>())),
        ],
        pairs in arb_nested_json_map(),
    ) {
        let (calc, res) = synthetic_lc142_calc_and_result().map_err(TestCaseError::fail)?;
        let registro = preparar_registro_lc142(&PrepararRegistroLc142Input {
            id: None,
            titulo: Some("Cenário Sintético QA"),
            calculation: &calc,
            resultado: &res,
            ator: ator_opt.as_deref(),
            criado_em: Some(SYNTHETIC_NOW_ISO),
            snapshot_referencia: None,
        })
        .map_err(|e| TestCaseError::fail(format!("preparar_registro_lc142: {e}")))?;

        // I-1: registro preparado com ator None | Some(qualquer string) sempre valida em atrium-core.
        validate_calculation_record(&registro)
            .map_err(|e| TestCaseError::fail(format!("validate_calculation_record falhou: {e}")))?;

        // Se ator for None ou vazio após trim, createdBy é omitido (não vira null).
        let expect_actor = ator_opt
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        prop_assert_eq!(registro.get("createdBy").is_some(), expect_actor);

        // I-1 (REV-QA-WAVE4): chaves garantidamente distintas serializadas em ordem direta
        // e reversa; `json_ordenado` precisa ordenar lexicograficamente em saída compacta,
        // `hash_ordenado` coincide entre ambas e diverge ao alterar um valor folha.
        let ordered_keys: Vec<String> = pairs.keys().cloned().collect();
        let fwd_entries: Vec<String> = pairs
            .iter()
            .map(|(k, v)| {
                let ek = serde_json::to_string(k).expect("key json");
                let ev = serde_json::to_string(v).expect("val json");
                format!("{ek}:{ev}")
            })
            .collect();
        let rev_entries: Vec<String> = pairs
            .iter()
            .rev()
            .map(|(k, v)| {
                let ek = serde_json::to_string(k).expect("key json");
                let ev = serde_json::to_string(v).expect("val json");
                format!("{ek}:{ev}")
            })
            .collect();
        let expected_compact = format!("{{{}}}", fwd_entries.join(","));
        let json_fwd: Value = serde_json::from_str(&expected_compact)
            .map_err(|e| TestCaseError::fail(format!("parse fwd: {e}")))?;
        let json_rev: Value = serde_json::from_str(&format!("{{{}}}", rev_entries.join(",")))
            .map_err(|e| TestCaseError::fail(format!("parse rev: {e}")))?;
        prop_assert_eq!(json_ordenado(&json_fwd), expected_compact.clone());
        prop_assert_eq!(json_ordenado(&json_rev), expected_compact);
        let hash_fwd = hash_ordenado(&json_fwd);
        let hash_rev = hash_ordenado(&json_rev);
        prop_assert_eq!(&hash_fwd, &hash_rev);

        // Mutar um valor folha precisa mudar o hash ordenado.
        let first_key = &ordered_keys[0];
        let mut mutated = json_fwd.clone();
        mutated[first_key] = if mutated[first_key] == json!("__alt__") {
            json!("__alt2__")
        } else {
            json!("__alt__")
        };
        prop_assert_ne!(hash_ordenado(&mutated), hash_fwd);
    }
}

#[test]
fn memorial_aborta_dentro_de_loops_acima_de_max_bytes_html() {
    // B-2 / I-2: gera memorial previdenciário com correção INPC ativa (tabela real
    // de 120 competências) e limite 8.192 B (acima do prefixo fixo de ~4.861 B).
    let (prev, fator) =
        synthetic_prev_and_fator_corrigido(120, "masculino").expect("prev/fator corrigido 120m");
    let opcoes = synthetic_memorial_opcoes("LIMITE", 8_192);
    let memorial = gerar_memorial_previdenciario(&prev, Some(&fator), &opcoes)
        .expect("memorial estruturado 120m");
    assert!(
        memorial.total_linhas_originais >= 120,
        "esperava tabela com >= 120 linhas reais, obteve {}",
        memorial.total_linhas_originais
    );

    // Controle positivo: prefixo + cabeçalho + hero + KPIs + 1ª seção cabem em 8.192 B,
    // provando que os erros abaixo ocorrem DENTRO dos loops de tabela/KPIs e não na linha 2129.
    let mut compacto = memorial.clone();
    compacto.secoes.truncate(1);
    assert!(
        renderizar_memorial_html(&compacto, &opcoes).is_ok(),
        "memorial compacto deve caber em 8192 bytes"
    );

    let err_tabela = renderizar_memorial_html(&memorial, &opcoes)
        .expect_err("render HTML deve abortar dentro do loop da tabela de 120 competências");
    assert!(
        err_tabela.to_string().contains("8192 bytes"),
        "mensagem inesperada (tabela): {err_tabela}"
    );

    // Também cobre aborto dentro do loop de KPIs.
    let mut com_kpis = compacto;
    com_kpis.kpis = vec![
        KpiMemorial {
            rotulo: "KPI".to_string(),
            valor: "\"".repeat(400),
            tom: TomKpi::Neutro,
        };
        20
    ];
    let err_kpi = renderizar_memorial_html(&com_kpis, &opcoes)
        .expect_err("render HTML deve abortar dentro do loop de KPIs");
    assert!(
        err_kpi.to_string().contains("8192 bytes"),
        "mensagem inesperada (KPIs): {err_kpi}"
    );
}

#[test]
fn format_br_decimal_str_casos_criticos_documentados() {
    assert_eq!(format_br_decimal_str("-0.00", None), "0,00");
    assert_eq!(format_br_decimal_str("-0", None), "0");
    assert_eq!(format_br_decimal_str("+0", None), "0");
    assert_eq!(format_br_decimal_str("+100", None), "100");
    assert_eq!(format_br_decimal_str("+100000", None), "100.000");
    assert_eq!(format_br_decimal_str("+1234.56", Some(2)), "1.234,56");
    assert_eq!(format_br_decimal_str("-0.00", Some(2)), "0,00");
}

#[test]
fn conferencia_indices_fronteira_9999_12_e_fator_zero_explicito() {
    let tabela = json!({ "9999-12": { "ipca": "0.0000" } });
    let lacunas = detectar_lacunas_competencia(&tabela, "9999-12", "9999-12", "ipca")
        .expect("fronteira 9999-12 sem lacunas");
    assert!(lacunas.is_empty());

    let calculo = json!({
        "fontes": [{ "serie": "IPCA", "de": "9999-12", "ate": "9999-12" }],
        "memoria": [{
            "tipo": "correcao",
            "segmentos": [{
                "serie": "IPCA",
                "de": "9999-12",
                "ate": "9999-12",
                "fator": "1.000000000000"
            }]
        }]
    });
    let opcoes = ConferenciaOpcoes {
        tolerancia: Some("0.001".to_string()),
        agora: Some(SYNTHETIC_NOW_ISO.to_string()),
    };
    let ok =
        conferir_indices_oficiais(&calculo, &tabela, &opcoes).expect("conferência 9999-12 válida");
    assert_eq!(ok.fontes[0].status, "confere");

    let calculo_zero = json!({
        "fontes": [{ "serie": "IPCA", "de": "9999-12", "ate": "9999-12" }],
        "memoria": [{
            "tipo": "correcao",
            "segmentos": [{
                "serie": "IPCA",
                "de": "9999-12",
                "ate": "9999-12",
                "fator": "0.000000000000"
            }]
        }]
    });
    let zero_res = conferir_indices_oficiais(&calculo_zero, &tabela, &opcoes)
        .expect("fator zero não pode dividir por zero");
    assert_eq!(zero_res.fontes[0].status, "divergente");
    assert_eq!(zero_res.fontes[0].diferenca_percentual, None);

    // S-1: tabela vazia na fronteira 9999-12..=9999-12 (exercita saída do loop no ramo de lacuna).
    let vazia = json!({});
    let lacunas_vazia = detectar_lacunas_competencia(&vazia, "9999-12", "9999-12", "ipca")
        .expect("fronteira 9999-12 com tabela vazia");
    assert_eq!(lacunas_vazia, vec!["9999-12".to_string()]);
    let conf_vazia = conferir_indices_oficiais(&calculo, &vazia, &opcoes)
        .expect("conferência 9999-12 com tabela vazia");
    assert_eq!(conf_vazia.fontes[0].status, "sem-dado");
    assert_eq!(conf_vazia.fontes[0].lacunas, vec!["9999-12".to_string()]);
}

#[test]
fn lc142_reconstruir_cenario_restaura_snapshot_quando_null() {
    // I-5: mesmo quando `entrada.cenario.options.rule_policy.lc142.snapshot == null`,
    // `reconstruir_cenario` restaura o snapshot salvo em `entrada.politica.snapshot`.
    let (calc, res) = synthetic_lc142_calc_and_result().expect("lc142 sintético");
    let mut registro = preparar_registro_lc142(&PrepararRegistroLc142Input {
        id: Some("lc142-i5-qa"),
        titulo: Some("Regressão I-5"),
        calculation: &calc,
        resultado: &res,
        ator: None,
        criado_em: Some(SYNTHETIC_NOW_ISO),
        snapshot_referencia: None,
    })
    .expect("preparar registro");
    validate_calculation_record(&registro).expect("registro deve validar");

    let raw_policy = registro["entrada"]["cenario"]["options"]["rule_policy"]
        .as_str()
        .expect("rule_policy string")
        .to_string();
    let mut parsed_policy: Value = serde_json::from_str(&raw_policy).expect("json rule_policy");
    parsed_policy["lc142"]["snapshot"] = Value::Null;
    registro["entrada"]["cenario"]["options"]["rule_policy"] =
        Value::String(parsed_policy.to_string());

    let reconstruido = reconstruir_cenario(&registro).expect("reconstruir cenário");
    let restored_raw = reconstruido.calculation["options"]["rule_policy"]
        .as_str()
        .expect("rule_policy restaurado");
    let restored_policy: Value = serde_json::from_str(restored_raw).expect("json restaurado");
    assert!(
        !restored_policy["lc142"]["snapshot"].is_null(),
        "snapshot deve ser restaurado mesmo quando estava null"
    );

    let recalc = calculate_case(&reconstruido.calculation).expect("recalcular após reconstrução");
    assert!(conferir_recalculo(
        &registro,
        &reconstruido.calculation,
        &reconstruido.politica,
        &recalc
    )
    .expect("conferir recálculo"));
}
