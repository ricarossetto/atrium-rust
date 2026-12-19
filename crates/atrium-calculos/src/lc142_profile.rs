//! Constantes, códigos de bloqueio e contratos do perfil versionado
//! `lc142-constant-grade-v1`.
//!
//! Espelha `lib/calc/lc142-profile.mjs` do ATRIUM Senda. Este perfil é uma
//! convenção comparativa versionada e não certifica concessão, deficiência,
//! carência jurídica nem direito adquirido.

/// Identificador versionado do motor LC 142 de grau constante.
pub const LC142_ENGINE_ID: &str = "lc142-constant-grade-v1";
/// Versão da política observacional do perfil.
pub const LC142_POLICY_VERSION: &str = "rgps-core-observational-v1";
/// Carência mínima em meses.
pub const LC142_CARENCIA_MESES: i64 = 180;
/// Graus aceitos.
pub const LC142_GRAUS: [&str; 3] = ["leve", "moderada", "grave"];
/// Sexos aceitos.
pub const LC142_SEXOS: [&str; 2] = ["masculino", "feminino"];
/// Início do PBC suportado.
pub const LC142_PBC_INICIO: &str = "1994-07";
/// Percentual considerado na média (parte inteira truncada).
pub const LC142_PERCENTUAL_CONSIDERADO: i64 = 80;
/// Cortes históricos da série composta.
pub const LC142_CORTE_IPC_R: &str = "1995-06";
pub const LC142_CORTE_IGPDI: &str = "2004-01";
pub const LC142_INICIO_INPC_INSS: &str = "1996-04";
pub const LC142_CORTE_NEGATIVA_HISTORICA: &str = "1999-12";
/// Políticas aceitas para variações negativas históricas.
pub const LC142_POLITICAS_NEGATIVAS: [&str; 2] = ["preserve", "floor_before_1999_12"];
/// Prefixo HTTPS obrigatório da proveniência do snapshot público.
pub const LC142_SNAPSHOT_URL_PREFIX: &str =
    "https://fabrica-de-calculos.app.trf3.jus.br/indices/api/v1/";
/// Faixa operacional de datas do perfil.
pub const LC142_ANO_MIN: i32 = 1900;
pub const LC142_ANO_MAX: i32 = 2100;
/// Estado de revisão das regras do cenário.
pub const LC142_RULE_REVIEW_STATUS: &str = "declared_scenario_assumptions";
/// Coeficiente fixo declarado pelo perfil.
pub const LC142_COEFICIENTE: &str = "100.00";

/// Limites declarados do cenário LC 142.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lc142Limits {
    pub max_vinculos: usize,
    pub max_salarios: usize,
    pub max_competencias_pbc: usize,
    pub max_snapshot_competencias: usize,
    pub max_url_snapshot: usize,
    pub max_fundamento: usize,
    pub max_decimal_publico: usize,
    pub max_decimal_hipotese: usize,
}

/// Valores oficiais de `LC142_LIMITS`.
pub const LC142_LIMITS: Lc142Limits = Lc142Limits {
    max_vinculos: 2_000,
    max_salarios: 2_400,
    max_competencias_pbc: 1_200,
    max_snapshot_competencias: 3_000,
    max_url_snapshot: 500,
    max_fundamento: 2_000,
    max_decimal_publico: 80,
    max_decimal_hipotese: 40,
};

/// Catálogo dos 25 códigos de bloqueio do perfil LC 142.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lc142Blockers {
    pub kind: &'static str,
    pub review: &'static str,
    pub disability_periods: &'static str,
    pub regime: &'static str,
    pub parameters: &'static str,
    pub birth: &'static str,
    pub reference: &'static str,
    pub method: &'static str,
    pub workspace_options: &'static str,
    pub snapshot: &'static str,
    pub snapshot_date: &'static str,
    pub source: &'static str,
    pub ctc: &'static str,
    pub salary_column: &'static str,
    pub link_start: &'static str,
    pub open_end: &'static str,
    pub link_dates: &'static str,
    pub manual_link_review: &'static str,
    pub period_before_birth: &'static str,
    pub no_periods: &'static str,
    pub limits: &'static str,
    pub unreviewed_salaries: &'static str,
    pub missing_salary: &'static str,
    pub projection: &'static str,
    pub contribution_review_unapplied: &'static str,
}

/// Códigos de bloqueio na grafia exata do motor de origem.
pub const LC142_BLOCKERS: Lc142Blockers = Lc142Blockers {
    kind: "lc142_kind",
    review: "lc142_review",
    disability_periods: "lc142_disability_periods",
    regime: "lc142_regime",
    parameters: "lc142_parameters",
    birth: "lc142_birth",
    reference: "lc142_reference",
    method: "lc142_method",
    workspace_options: "workspace_options_unsupported",
    snapshot: "lc142_snapshot",
    snapshot_date: "lc142_snapshot_date",
    source: "lc142_source",
    ctc: "lc142_ctc",
    salary_column: "lc142_salary_column",
    link_start: "lc142_link_start",
    open_end: "lc142_open_end",
    link_dates: "lc142_link_dates",
    manual_link_review: "lc142_manual_link_review",
    period_before_birth: "lc142_period_before_birth",
    no_periods: "lc142_no_periods",
    limits: "lc142_limits",
    unreviewed_salaries: "lc142_unreviewed_salaries",
    missing_salary: "lc142_missing_salary",
    projection: "lc142_projection",
    contribution_review_unapplied: "contribution_review_unapplied",
};

/// Lista iterável com todos os códigos de bloqueio do perfil.
pub const LC142_BLOCKER_CODES: [&str; 25] = [
    LC142_BLOCKERS.kind,
    LC142_BLOCKERS.review,
    LC142_BLOCKERS.disability_periods,
    LC142_BLOCKERS.regime,
    LC142_BLOCKERS.parameters,
    LC142_BLOCKERS.birth,
    LC142_BLOCKERS.reference,
    LC142_BLOCKERS.method,
    LC142_BLOCKERS.workspace_options,
    LC142_BLOCKERS.snapshot,
    LC142_BLOCKERS.snapshot_date,
    LC142_BLOCKERS.source,
    LC142_BLOCKERS.ctc,
    LC142_BLOCKERS.salary_column,
    LC142_BLOCKERS.link_start,
    LC142_BLOCKERS.open_end,
    LC142_BLOCKERS.link_dates,
    LC142_BLOCKERS.manual_link_review,
    LC142_BLOCKERS.period_before_birth,
    LC142_BLOCKERS.no_periods,
    LC142_BLOCKERS.limits,
    LC142_BLOCKERS.unreviewed_salaries,
    LC142_BLOCKERS.missing_salary,
    LC142_BLOCKERS.projection,
    LC142_BLOCKERS.contribution_review_unapplied,
];

/// Origem declarada de cada parcela do PBC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lc142Origem {
    pub importado: &'static str,
    pub minimo_declarado: &'static str,
    pub projecao_declarada: &'static str,
    pub livro_revisado: &'static str,
}

/// Rótulos oficiais de origem das parcelas do PBC.
pub const LC142_ORIGEM: Lc142Origem = Lc142Origem {
    importado: "imported",
    minimo_declarado: "declared_missing_minimum",
    projecao_declarada: "declared_projection",
    livro_revisado: "reviewed_overlay",
};

/// Resolve o tempo mínimo de contribuição (em anos completos) para grau e sexo.
/// Devolve `None` quando a combinação não é suportada.
pub fn tempo_exigido_anos(grau: &str, sexo: &str) -> Option<i64> {
    let (masculino, feminino) = match grau {
        "grave" => (25, 20),
        "moderada" => (29, 24),
        "leve" => (33, 28),
        _ => return None,
    };
    match sexo {
        "masculino" => Some(masculino),
        "feminino" => Some(feminino),
        _ => None,
    }
}

/// Normaliza texto de sexo ou grau (remove espaços laterais e converte para minúsculas).
pub fn normalizar_texto(value: &str) -> String {
    value.trim().to_lowercase()
}

/// Avisos fixos do perfil, na ordem do motor de origem.
pub fn avisos_do_perfil(filled_minimum_count: i64, projection_count: i64) -> Vec<String> {
    vec![
        "SIMULAÇÃO com premissas declaradas, não concessão ou validação jurídica.".to_string(),
        "LC 142: apenas grau constante em todos os períodos; não suporta conversões por graus mistos, atividade especial, CTC automática ou fator previdenciário.".to_string(),
        format!(
            "{filled_minimum_count} competências preenchidas por hipótese de mínimo; {projection_count} projetadas pelo teto conhecido. Não são salários extraídos."
        ),
        "Períodos abertos são continuados somente por hipótese explícita. Limites futuros são congelados no snapshot conhecido, não valores oficiais futuros.".to_string(),
        "Contagem de tempo adota convenção declarada 30/360 inclusiva, com união das sobreposições; revisar a aplicação profissional.".to_string(),
    ]
}
