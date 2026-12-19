//! Fixtures e geradores sintéticos para a cobertura QA Wave 4 (Ondas 3B–5).
//!
//! Todos os dados são 100% sintéticos, determinísticos e livres de rede ou
//! dependências externas. Zero `unwrap`/`expect`/`panic!` e zero `unsafe`.

use atrium_calculos::conferencia_indices::{conferir_indices_oficiais, ConferenciaOpcoes};
use atrium_calculos::lc142::calculate_case;
use atrium_calculos::memorial::{
    ContextoEscritorio, ContextoProcesso, MemorialLimites, MemorialOpcoes,
};
use atrium_calculos::previdenciario::{
    build_previdenciario_calculation, CompetenciaInput, PrevidenciarioResult,
};
use atrium_calculos::retorno::{fator_previdenciario, FatorPrevidenciarioResult};
use atrium_core::entities::{Publicacao, Tarefa};
use atrium_core::state::AppState;
use atrium_security::otpauth_migration::{
    MAX_MIGRATION_ENTRIES, MAX_MIGRATION_PAYLOAD_BYTES, MAX_MIGRATION_SECRET_BYTES,
};
use atrium_security::{base64_encode, base64url_encode};
use serde_json::{json, Map, Value};

use crate::corpus;
use crate::rng::DeterministicRng;
use crate::wave2_fixtures::{
    synthetic_cnj, synthetic_lc142_case, synthetic_previdenciario_input, SYNTHETIC_NOW_ISO,
};

// ----- Protobuf sintético para `otpauth-migration://offline?data=...` -----

/// Especificação sintética de uma entrada `OtpParameters` (protobuf).
#[derive(Debug, Clone)]
pub struct MigrationEntrySpec {
    pub secret: Vec<u8>,
    pub name: String,
    pub issuer: Option<String>,
    /// 0=UNSPEC, 1=SHA1, 2=SHA256, 3=SHA512, 4=MD5
    pub algorithm: u64,
    /// 0=UNSPEC, 1=SIX, 2=EIGHT
    pub digits: u64,
    /// 0=UNSPEC, 1=HOTP, 2=TOTP
    pub otp_type: u64,
    pub counter: Option<u64>,
}

/// Codifica um inteiro sem sinal como varint protobuf base-128.
pub fn pb_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Codifica uma tag protobuf `(field_number << 3) | wire_type`.
pub fn pb_tag(out: &mut Vec<u8>, field_number: u64, wire_type: u8) {
    pb_varint(out, (field_number << 3) | u64::from(wire_type & 0x07));
}

/// Codifica um campo length-delimited (`wire_type = 2`).
pub fn pb_len_delim(out: &mut Vec<u8>, field_number: u64, data: &[u8]) {
    pb_tag(out, field_number, 2);
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// Codifica uma string UTF-8 como campo length-delimited.
pub fn pb_string(out: &mut Vec<u8>, field_number: u64, value: &str) {
    pb_len_delim(out, field_number, value.as_bytes());
}

/// Codifica um campo varint (`wire_type = 0`).
pub fn pb_varint_field(out: &mut Vec<u8>, field_number: u64, value: u64) {
    pb_tag(out, field_number, 0);
    pb_varint(out, value);
}

/// Serializa uma entrada `OtpParameters` em bytes protobuf.
pub fn encode_otp_parameters(entry: &MigrationEntrySpec) -> Vec<u8> {
    let mut out = Vec::new();
    pb_len_delim(&mut out, 1, &entry.secret);
    if !entry.name.is_empty() {
        pb_string(&mut out, 2, &entry.name);
    }
    if let Some(issuer) = &entry.issuer {
        pb_string(&mut out, 3, issuer);
    }
    if entry.algorithm != 0 {
        pb_varint_field(&mut out, 4, entry.algorithm);
    }
    if entry.digits != 0 {
        pb_varint_field(&mut out, 5, entry.digits);
    }
    pb_varint_field(&mut out, 6, entry.otp_type);
    if let Some(counter) = entry.counter {
        pb_varint_field(&mut out, 7, counter);
    }
    out
}

/// Serializa um `MigrationPayload` completo em bytes protobuf.
pub fn encode_migration_payload(
    entries: &[MigrationEntrySpec],
    version: u64,
    batch_size: u64,
    batch_index: u64,
    batch_id: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let encoded = encode_otp_parameters(entry);
        pb_len_delim(&mut out, 1, &encoded);
    }
    if version != 0 {
        pb_varint_field(&mut out, 2, version);
    }
    if batch_size != 0 {
        pb_varint_field(&mut out, 3, batch_size);
    }
    if batch_index != 0 {
        pb_varint_field(&mut out, 4, batch_index);
    }
    if batch_id != 0 {
        pb_varint_field(&mut out, 5, batch_id);
    }
    out
}

/// Empacota bytes protobuf em uma URI `otpauth-migration://offline?data=...`.
pub fn encode_migration_uri(payload: &[u8], url_safe: bool, percent_encode: bool) -> String {
    let b64 = if url_safe {
        base64url_encode(payload)
    } else {
        base64_encode(payload)
    };
    let data = if percent_encode {
        percent_encode_b64(&b64)
    } else {
        b64
    };
    format!("otpauth-migration://offline?data={data}")
}

fn percent_encode_b64(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for byte in input.bytes() {
        match byte {
            b'+' => out.push_str("%2B"),
            b'/' => out.push_str("%2F"),
            b'=' => out.push_str("%3D"),
            other => out.push(char::from(other)),
        }
    }
    out
}

/// Constrói lote sintético válido de `count` contas TOTP compatíveis (SHA1, 6 dígitos).
pub fn synthetic_migration_entries(
    rng: &mut DeterministicRng,
    count: usize,
) -> Vec<MigrationEntrySpec> {
    let portals = ["TJRS", "TRF4", "PJe", "Eproc", "Domicilio", "DJEN"];
    (0..count)
        .map(|idx| {
            let secret_len = 10 + rng.index(22);
            let secret = rng.bytes(secret_len);
            let issuer = portals[idx % portals.len()].to_string();
            let account = format!("advogado.sintetico.{idx}@exemplo.invalid");
            MigrationEntrySpec {
                secret,
                name: account,
                issuer: Some(issuer),
                algorithm: if rng.coin() { 1 } else { 0 },
                digits: if rng.coin() { 1 } else { 0 },
                otp_type: 2,
                counter: None,
            }
        })
        .collect()
}

/// Gera payload protobuf adversarial contendo varints longos, wire types inválidos,
/// campo 0, limites estourados, HOTP/MD5/SHA256/8 dígitos e controles em `data=`.
///
/// O booleano retornado indica `expect_rejection`: `true` para os ramos `0..=10`
/// (que têm de falhar no parse ou em `to_totp_credential`) e `false` apenas para
/// o ramo `11` de bytes aleatórios.
pub fn adversarial_otpauth_migration_uri(rng: &mut DeterministicRng) -> (String, bool) {
    match rng.index(12) {
        0 => {
            // Varint com 11 bytes (continuação ligada em todos os 10 primeiros bytes).
            let mut raw = vec![0x10];
            raw.extend(std::iter::repeat_n(0x81u8, 10));
            raw.push(0x01);
            (encode_migration_uri(&raw, false, true), true)
        }
        1 => {
            // Wire type inválido/deprecated (3, 4, 6 ou 7).
            let wire = [3u8, 4, 6, 7][rng.index(4)];
            let mut raw = Vec::new();
            pb_tag(&mut raw, 1, wire);
            (encode_migration_uri(&raw, false, true), true)
        }
        2 => {
            // Campo 0 (proibido no protobuf).
            let mut raw = Vec::new();
            pb_tag(&mut raw, 0, 0);
            pb_varint(&mut raw, 1);
            (encode_migration_uri(&raw, false, true), true)
        }
        3 => {
            // Payload acima de MAX_MIGRATION_PAYLOAD_BYTES.
            let raw = vec![0x10u8; MAX_MIGRATION_PAYLOAD_BYTES + 16];
            (encode_migration_uri(&raw, false, false), true)
        }
        4 => {
            // Mais entradas que MAX_MIGRATION_ENTRIES.
            let entries: Vec<MigrationEntrySpec> = (0..=MAX_MIGRATION_ENTRIES)
                .map(|idx| MigrationEntrySpec {
                    secret: vec![0x11 + (idx as u8); 10],
                    name: format!("conta.{idx}@exemplo.invalid"),
                    issuer: Some("QA".to_string()),
                    algorithm: 1,
                    digits: 1,
                    otp_type: 2,
                    counter: None,
                })
                .collect();
            let raw = encode_migration_payload(&entries, 1, 1, 0, 1);
            (encode_migration_uri(&raw, true, false), true)
        }
        5 => {
            // HOTP proibido.
            let entry = MigrationEntrySpec {
                secret: rng.bytes(16),
                name: "usuario.hotp@exemplo.invalid".to_string(),
                issuer: Some("PortalHotp".to_string()),
                algorithm: 1,
                digits: 1,
                otp_type: 1,
                counter: Some(42),
            };
            let raw = encode_migration_payload(&[entry], 1, 1, 0, 7);
            (encode_migration_uri(&raw, false, true), true)
        }
        6 => {
            // MD5 proibido.
            let entry = MigrationEntrySpec {
                secret: rng.bytes(16),
                name: "usuario.md5@exemplo.invalid".to_string(),
                issuer: Some("PortalMd5".to_string()),
                algorithm: 4,
                digits: 1,
                otp_type: 2,
                counter: None,
            };
            let raw = encode_migration_payload(&[entry], 1, 1, 0, 8);
            (encode_migration_uri(&raw, false, true), true)
        }
        7 => {
            // SHA256, 8 dígitos ou SHA512+8 dígitos (aceito no parse, recusado em to_totp_credential).
            let (algorithm, digits) = match rng.index(3) {
                0 => (2, 1),
                1 => (1, 2),
                _ => (3, 2),
            };
            let entry = MigrationEntrySpec {
                secret: rng.bytes(16),
                name: "usuario.incompativel@exemplo.invalid".to_string(),
                issuer: Some("PortalIncomp".to_string()),
                algorithm,
                digits,
                otp_type: 2,
                counter: None,
            };
            let raw = encode_migration_payload(&[entry], 1, 1, 0, 9);
            (encode_migration_uri(&raw, true, false), true)
        }
        8 => {
            // Whitespace / controle em `data=`.
            let ws = ["%20", "%0A", "%09", "%00", " "][rng.index(5)];
            (
                format!("otpauth-migration://offline?data=AAAA{ws}BBBB"),
                true,
            )
        }
        9 => {
            // Segredo acima de MAX_MIGRATION_SECRET_BYTES.
            let entry = MigrationEntrySpec {
                secret: rng.bytes(MAX_MIGRATION_SECRET_BYTES + 4),
                name: "usuario.longo@exemplo.invalid".to_string(),
                issuer: Some("Portal".to_string()),
                algorithm: 1,
                digits: 1,
                otp_type: 2,
                counter: None,
            };
            let raw = encode_migration_payload(&[entry], 1, 1, 0, 10);
            (encode_migration_uri(&raw, false, true), true)
        }
        10 => {
            // Length-delimited truncado.
            let raw = vec![0x0a, 0x40, 0x0a, 0x10, 0x01, 0x02];
            (encode_migration_uri(&raw, false, true), true)
        }
        _ => {
            // Bytes aleatórios empacotados como migration URI.
            let len = rng.index(96);
            let raw = rng.bytes(len);
            (encode_migration_uri(&raw, rng.coin(), rng.coin()), false)
        }
    }
}

// ----- `atrium-calculos` Wave 4 + Polish -----

/// Payloads XSS sintéticos para teste de escaping em memoriais HTML.
pub const XSS_PAYLOADS: [&str; 6] = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(2)>",
    "<a href=\"javascript:alert(3)\">clique</a>",
    "\"><svg onload=alert(4)>",
    "a'b\"c&d<e>f\0g\x07h\x1bi",
    "<iframe src=\"javascript:void(0)\"></iframe>",
];

/// Gera texto adversarial misturando XSS e caracteres de controle.
pub fn adversarial_memorial_xss(rng: &mut DeterministicRng) -> String {
    let base = XSS_PAYLOADS[rng.index(XSS_PAYLOADS.len())];
    let tail = corpus::random_text(rng, 24);
    format!("{base} {tail}")
}

/// Gera strings decimais sintéticas com/sem sinal `+`/`-` e zeros.
pub fn adversarial_decimal_str(rng: &mut DeterministicRng) -> String {
    match rng.index(10) {
        0 => "-0.00".to_string(),
        1 => "-0".to_string(),
        2 => "+0".to_string(),
        3 => "+100".to_string(),
        4 => "+100000".to_string(),
        5 => format!("+{}.{:02}", rng.below(1_000_000), rng.below(100)),
        6 => format!("-{}.{:04}", rng.below(1_000_000), rng.below(10_000)),
        7 => format!("{},{:02}", rng.below(50_000), rng.below(100)),
        8 => "0.000000".to_string(),
        _ => corpus::random_text(rng, 16),
    }
}

/// Monta par `(PrevidenciarioResult, FatorPrevidenciarioResult)` sintético.
pub fn synthetic_prev_and_fator(
    months: usize,
    sexo: &str,
) -> Result<(PrevidenciarioResult, FatorPrevidenciarioResult), String> {
    let mut input = synthetic_previdenciario_input(months);
    input.sexo = Some(sexo.to_string());
    let prev = build_previdenciario_calculation(&input)
        .map_err(|e| format!("previdenciário sintético falhou: {e}"))?;
    let fator = fator_previdenciario(sexo, 60.0, 360, Some("24.0"))
        .map_err(|e| format!("fator previdenciário sintético falhou: {e}"))?;
    Ok((prev, fator))
}

/// Monta par `(PrevidenciarioResult, FatorPrevidenciarioResult)` com correção
/// monetária INPC ativa (`corrigir_salarios: Some(true)`), encerrando em
/// `2024-12` (dentro da tabela embutida `INPC_MENSAL` para `months <= 132`),
/// garantindo que `gerar_memorial_previdenciario` construa a tabela de salários
/// corrigidos com exatamente `months` linhas.
pub fn synthetic_prev_and_fator_corrigido(
    months: usize,
    sexo: &str,
) -> Result<(PrevidenciarioResult, FatorPrevidenciarioResult), String> {
    if months == 0 || months > 132 {
        return Err("months para correção INPC deve estar em 1..=132".to_string());
    }
    let end_index = 2024 * 12 + 11; // 2024-12
    let start_index = end_index + 1 - months;
    let mut competencias = Vec::with_capacity(months);
    for idx in 0..months {
        let ym = start_index + idx;
        let year = ym / 12;
        let month = (ym % 12) + 1;
        competencias.push(CompetenciaInput {
            competencia: format!("{year:04}-{month:02}"),
            salario: format!("{:.2}", 2500.0 + (idx as f64) * 25.0),
        });
    }
    let mut input = synthetic_previdenciario_input(1);
    input.sexo = Some(sexo.to_string());
    input.competencias = competencias;
    input.referencia_correcao = Some("2025-01".to_string());
    input.corrigir_salarios = Some(true);
    let prev = build_previdenciario_calculation(&input)
        .map_err(|e| format!("previdenciário corrigido sintético falhou: {e}"))?;
    let fator = fator_previdenciario(sexo, 60.0, 360, Some("24.0"))
        .map_err(|e| format!("fator previdenciário sintético falhou: {e}"))?;
    Ok((prev, fator))
}

/// Opções sintéticas de memorial carregando texto arbitrário nos campos de cabeçalho/processo.
pub fn synthetic_memorial_opcoes(marker: &str, max_bytes_html: usize) -> MemorialOpcoes {
    MemorialOpcoes {
        escritorio: ContextoEscritorio {
            nome_escritorio: format!("Escritório {marker}"),
            advogado: format!("Adv. {marker}"),
            oab: format!("OAB/RS {marker}"),
            slogan: format!("Slogan {marker}"),
            endereco: format!("Rua {marker}"),
            cidade: format!("Cidade {marker}"),
        },
        processo: ContextoProcesso {
            numero: format!("0001234-18.2024.8.21.0001 {marker}"),
            vara: format!("1ª Vara {marker}"),
            autor: format!("Autor {marker}"),
            reu: format!("Réu {marker}"),
            observacoes: format!("Obs {marker}"),
        },
        gerado_em: Some(format!("{SYNTHETIC_NOW_ISO} {marker}")),
        limites: MemorialLimites {
            max_linhas_tabela: 480,
            max_caracteres_texto: 4_000,
            max_bytes_html,
        },
    }
}

/// Monta `(calculo_json, tabela_json, opcoes)` para janela de `months` competências a partir de 2020-01.
pub fn synthetic_conferencia_series(
    months: usize,
) -> Result<(Value, Value, ConferenciaOpcoes), String> {
    if months == 0 || months > 600 {
        return Err("months deve estar em 1..=600".to_string());
    }
    let mut tabela = Map::new();
    let mut fator_total = 1.0_f64;
    let mut last_comp = String::new();
    for idx in 0..months {
        let year = 2020 + (idx / 12);
        let month = (idx % 12) + 1;
        let comp = format!("{year:04}-{month:02}");
        tabela.insert(comp.clone(), json!({ "ipca": "0.0040" }));
        fator_total *= 1.0040_f64;
        last_comp = comp;
    }
    let fator_str = format!("{fator_total:.12}");
    let calculo = json!({
        "fontes": [{ "serie": "IPCA", "de": "2020-01", "ate": last_comp }],
        "memoria": [{
            "tipo": "correcao",
            "segmentos": [{
                "serie": "IPCA",
                "de": "2020-01",
                "ate": last_comp,
                "fator": fator_str
            }]
        }]
    });
    let opcoes = ConferenciaOpcoes {
        tolerancia: Some("0.001".to_string()),
        agora: Some(SYNTHETIC_NOW_ISO.to_string()),
    };
    let table_val = Value::Object(tabela);
    // Pré-validação rápida.
    let _ = conferir_indices_oficiais(&calculo, &table_val, &opcoes)
        .map_err(|e| format!("conferência sintética falhou: {e}"))?;
    Ok((calculo, table_val, opcoes))
}

/// Calcula `(calculation, resultado)` LC 142 prontos para `preparar_registro_lc142`.
pub fn synthetic_lc142_calc_and_result() -> Result<(Value, Value), String> {
    let calc = synthetic_lc142_case();
    let res = calculate_case(&calc).map_err(|e| format!("calculate_case sintético falhou: {e}"))?;
    Ok((calc, res))
}

// ----- `atrium-core` Wave 4 -----

/// Membros sintéticos (ativos, inativo e homônimo ambíguo) para `task_assignees`.
pub fn synthetic_members() -> Vec<Value> {
    vec![
        json!({
            "id": "u-alice",
            "username": "alice",
            "displayName": "Alice Martins",
            "email": "alice@exemplo.invalid",
            "status": "active"
        }),
        json!({
            "id": "u-bob",
            "username": "bob",
            "displayName": "João Silva",
            "email": "bob@exemplo.invalid",
            "status": "active"
        }),
        json!({
            "id": "u-carol",
            "username": "carol",
            "displayName": "João Silva",
            "email": "carol@exemplo.invalid",
            "status": "active"
        }),
        json!({
            "id": "u-inactive",
            "username": "ex",
            "displayName": "Ex Colaborador",
            "email": "ex@exemplo.invalid",
            "status": "inactive"
        }),
    ]
}

/// Constrói tarefa sintética pronta para testes/fuzz/bench de `task_duplicate_review`.
#[allow(clippy::too_many_arguments)]
pub fn make_synthetic_task(
    id: &str,
    process_cnj: &str,
    pub_id: &str,
    deadline: &str,
    scope: &str,
    private_owner: Option<&str>,
    workspace_id: &str,
    updated_at: &str,
) -> Tarefa {
    let mut extra = Map::new();
    extra.insert("source".to_string(), json!("eproc"));
    extra.insert("createdAt".to_string(), json!(updated_at));
    extra.insert("updatedAt".to_string(), json!(updated_at));
    extra.insert("workspaceId".to_string(), json!(workspace_id));
    Tarefa {
        id: id.to_string(),
        title: "Intimação eletrônica".to_string(),
        description: "Descrição sintética de tarefa".to_string(),
        status: "triagem".to_string(),
        deadline: Some(deadline.to_string()),
        deadline_source: Some("eproc".to_string()),
        source_reported_deadline_at: Some(deadline.to_string()),
        process: process_cnj.to_string(),
        intimation_id: Some(pub_id.to_string()),
        source_intimation_id: Some(pub_id.to_string()),
        active: true,
        scope: Some(scope.to_string()),
        private_owner_user_id: private_owner.map(str::to_string),
        owner_user_id: private_owner.map(str::to_string),
        ..Tarefa::default()
    }
    .with_extra(extra)
}

trait TaskWithExtra {
    fn with_extra(self, extra: Map<String, Value>) -> Self;
}

impl TaskWithExtra for Tarefa {
    fn with_extra(mut self, extra: Map<String, Value>) -> Self {
        self.extra = extra;
        self
    }
}

/// Constrói publicação sintética vinculada a uma tarefa.
pub fn make_synthetic_publication(
    id: &str,
    process_cnj: &str,
    deadline: &str,
    scope: &str,
    private_owner: Option<&str>,
    workspace_id: &str,
    linked_task_id: &str,
) -> Publicacao {
    let mut extra = Map::new();
    extra.insert("workspaceId".to_string(), json!(workspace_id));
    extra.insert(
        "fullText".to_string(),
        json!("Inteiro teor sintético de publicação oficial contendo mais de oitenta caracteres para validação de impressão digital determinística."),
    );
    Publicacao {
        id: id.to_string(),
        external_id: id.to_string(),
        source: "eproc".to_string(),
        title: "Ato ordinatório sintético".to_string(),
        process: process_cnj.to_string(),
        published_at: "2026-01-10".to_string(),
        source_reported_deadline_at: Some(deadline.to_string()),
        linked_task_ids: vec![linked_task_id.to_string()],
        scope: Some(scope.to_string()),
        private_owner_user_id: private_owner.map(str::to_string),
        owner_user_id: private_owner.map(str::to_string),
        extra,
        ..Publicacao::default()
    }
}

/// Lote sintético de tarefas e publicações com múltiplos donos e workspaces no mesmo CNJ.
pub fn synthetic_duplicate_review_batch(pairs_per_bucket: usize) -> (AppState, Vec<Publicacao>) {
    let mut state = AppState {
        schema_version: 12,
        data_version: Some(12),
        app_version: Some("3.5.1".to_string()),
        ..AppState::default()
    };
    let mut pubs = Vec::new();
    let cnj = synthetic_cnj(700);
    let scopes: [(&str, Option<&str>, &str); 5] = [
        ("office", None, "ws-alpha"),
        ("private", Some("u-alice"), "ws-alpha"),
        ("private", Some("u-bob"), "ws-alpha"),
        ("office", None, "ws-beta"),
        ("private", Some("u-alice"), "ws-beta"),
    ];
    for (bucket_idx, (scope, owner, ws)) in scopes.iter().enumerate() {
        for item in 0..pairs_per_bucket {
            let id_a = format!("t-b{bucket_idx}-i{item}-a");
            let id_b = format!("t-b{bucket_idx}-i{item}-b");
            let pub_a = format!("p-b{bucket_idx}-i{item}-a");
            let pub_b = format!("p-b{bucket_idx}-i{item}-b");
            state.tasks.push(make_synthetic_task(
                &id_a,
                &cnj,
                &pub_a,
                "2026-02-20",
                scope,
                *owner,
                ws,
                "2026-01-12T10:00:00.000Z",
            ));
            state.tasks.push(make_synthetic_task(
                &id_b,
                &cnj,
                &pub_b,
                "2026-02-20",
                scope,
                *owner,
                ws,
                "2026-01-14T10:00:00.000Z",
            ));
            let pa =
                make_synthetic_publication(&pub_a, &cnj, "2026-02-20", scope, *owner, ws, &id_a);
            let pb =
                make_synthetic_publication(&pub_b, &cnj, "2026-02-20", scope, *owner, ws, &id_b);
            pubs.push(pa.clone());
            pubs.push(pb.clone());
            state.intimations.push(pa);
            state.intimations.push(pb);
        }
    }
    (state, pubs)
}

/// Estado schema 12 válido contendo a chave legada `"publications"` com cenários de cascata.
pub fn synthetic_legacy_publications_state(malformed_publications: bool) -> Value {
    let cnj_off = synthetic_cnj(801);
    let cnj_priv_alice = synthetic_cnj(802);
    let cnj_team_civel = synthetic_cnj(803);
    let legacy_pubs = if malformed_publications {
        json!({ "not": "an-array", "client": "SEGREDO-MALFORMED-PUB" })
    } else {
        json!([
            {
                "id": "leg-pub-off",
                "processId": "proc-off-1",
                "process": cnj_off,
                "client": "Cliente Escritório Legado",
                "summary": "Publicação escritório visível",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "assignedTeamIds": ["team-civel"]
            },
            {
                "id": "leg-pub-priv-alice",
                "processId": "proc-off-1",
                "process": cnj_off,
                "client": "SEGREDO-LEG-PRIV-ALICE",
                "summary": "SEGREDO-LEG-PRIV-ALICE",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "leg-pub-priv-bob",
                "processId": "proc-off-1",
                "process": cnj_off,
                "client": "Publicação Bob Privada",
                "summary": "Publicação Bob Privada",
                "scope": "private",
                "privateOwnerUserId": "u-bob",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "leg-pub-cascade-proc",
                "processId": "proc-priv-alice",
                "process": cnj_priv_alice,
                "client": "SEGREDO-LEG-CASCADE-PROC",
                "summary": "SEGREDO-LEG-CASCADE-PROC",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "leg-pub-cascade-term",
                "processId": "proc-off-1",
                "process": cnj_off,
                "client": "SEGREDO-LEG-CASCADE-TERM",
                "summary": "SEGREDO-LEG-CASCADE-TERM",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "monitoredTermIds": ["term-priv-alice"]
            },
            {
                "id": "leg-pub-team-civel",
                "processId": "proc-team-civel",
                "process": cnj_team_civel,
                "client": "SEGREDO-LEG-TEAM-CIVEL",
                "summary": "SEGREDO-LEG-TEAM-CIVEL",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "assignedTeamIds": ["team-civel"]
            },
            {
                "id": "leg-pub-other-ws",
                "processId": "proc-off-1",
                "process": cnj_off,
                "client": "SEGREDO-LEG-OTHER-WS",
                "summary": "SEGREDO-LEG-OTHER-WS",
                "scope": "office",
                "workspaceId": "ws-beta"
            }
        ])
    };
    json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "appVersion": "3.5.1",
        "settings": { "officeName": "Escritório Sintético QA" },
        "sources": [],
        "terms": [
            {
                "id": "term-priv-alice",
                "name": "SEGREDO-TERMO-ALICE",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha",
                "active": true
            }
        ],
        "processes": [
            {
                "id": "proc-off-1",
                "number": cnj_off,
                "client": "Cliente Escritório",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "assignedTeamIds": ["team-civel"]
            },
            {
                "id": "proc-priv-alice",
                "number": cnj_priv_alice,
                "client": "SEGREDO-PROC-ALICE",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "proc-team-civel",
                "number": cnj_team_civel,
                "client": "Cliente Equipe Cível",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "assignedTeamIds": ["team-civel"]
            }
        ],
        "intimations": [],
        "publications": legacy_pubs,
        "tasks": [],
        "agenda": [],
        "contacts": [],
        "documents": [],
        "calculations": [],
        "officeExpenses": [],
        "officeRecurringExpenses": [],
        "officeImportRules": [],
        "audit": [],
        "customPrompts": [],
        "customLinks": [],
        "communications": [],
        "configuration": {},
        "migrationHistory": []
    })
}

// ----- `atrium-ui` Wave 5 -----

/// Gera query strings válidas e adversariais para `parse_deep_link`.
pub fn adversarial_deep_link(rng: &mut DeterministicRng) -> String {
    let valid = [
        "?screen=dashboard",
        "?screen=processos",
        "?screen=publicacoes",
        "?screen=tarefas",
        "?screen=agenda",
        "?screen=contatos",
        "?screen=calculos",
        "?screen=integracoes",
        "?screen=acesso&tab=account",
        "?screen=acesso&tab=admin",
        "?screen=acesso&tab=backups",
        "?screen=credenciais",
    ];
    match rng.index(10) {
        0..=2 => valid[rng.index(valid.len())].to_string(),
        3 => "?screen=dashboard&tab=admin".to_string(),
        4 => "?screen=acesso&tab=admin&extra=1".to_string(),
        5 => "?screen=acesso&screen=dashboard".to_string(),
        6 => "?screen=<script>alert(1)</script>".to_string(),
        7 => "?screen=acesso&tab=conta\0".to_string(),
        8 => format!("?screen={}", "a".repeat(600)),
        _ => corpus::random_text(rng, 48),
    }
}

/// Gera nomes de arquivo adversariais para `sanitize_memorial_filename`.
pub fn adversarial_memorial_filename(rng: &mut DeterministicRng) -> String {
    match rng.index(10) {
        0 => "../../etc/passwd".to_string(),
        1 => "C:\\Windows\\System32\\evil..memorial.htm".to_string(),
        2 => "memorial cálculo <script>.html".to_string(),
        3 => "...---...".to_string(),
        4 => "".to_string(),
        5 => format!("{}.html", "a".repeat(200)),
        6 => "relatorio\0\r\n.html".to_string(),
        7 => "dir/sub/../ok_file-1.HTML".to_string(),
        8 => "%2e%2e%2fsecret.txt".to_string(),
        _ => corpus::random_text(rng, 48),
    }
}

/// Gera JSON adversarial para parsers Wave 5 (`memorial`, `inspect-qr`, `audit`).
pub fn adversarial_ui_wave5_json(rng: &mut DeterministicRng) -> String {
    match rng.index(8) {
        0 => json!({
            "ok": true,
            "kind": "previdenciario",
            "filename": "../../memorial <x>.html",
            "contentType": "text/html; charset=utf-8",
            "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "memorial": { "avisos": ["Aviso sintético"] },
            "html": "<!DOCTYPE html><html><body>OK</body></html>"
        })
        .to_string(),
        1 => json!({
            "ok": false,
            "kind": "previdenciario",
            "filename": "m.html",
            "html": "<p>nao aceitar</p>"
        })
        .to_string(),
        2 => json!({
            "ok": true,
            "format": "otpauth-migration",
            "count": 1,
            "version": 1,
            "batchSize": 1,
            "batchIndex": 0,
            "accounts": [{
                "index": 0,
                "issuer": "TJRS",
                "accountMasked": "al***@exemplo.invalid",
                "labelMasked": "TJRS:al***@exemplo.invalid",
                "algorithm": "SHA1",
                "digits": 6,
                "otpType": "TOTP",
                "totpCompatible": true
            }]
        })
        .to_string(),
        3 => json!({
            "ok": false,
            "format": "otpauth-migration",
            "count": 1,
            "accounts": []
        })
        .to_string(),
        4 => json!({
            "ok": true,
            "workspaceId": "ws-alpha",
            "total": 1,
            "truncated": false,
            "entries": [{
                "timestamp": SYNTHETIC_NOW_ISO,
                "action": "totp.verify",
                "credentialId": "cred-secret-id",
                "portal": "djen",
                "actor": "alice-secret",
                "outcome": "ok",
                "detail": "detalhe-sensivel"
            }]
        })
        .to_string(),
        5 => json!({
            "ok": false,
            "workspaceId": "ws-alpha",
            "entries": []
        })
        .to_string(),
        6 => "<html><body>502 Bad Gateway</body></html>".to_string(),
        _ => corpus::random_json_value(rng, 2).to_string(),
    }
}
