//! Gerador de Memoriais de Cálculo estruturados (JSON) e HTML imprimível/PDF-ready
//! em pure Rust, sem dependências externas de PDF e sem ponto flutuante monetário.
//!
//! Inspirado na estrutura editorial de `lib/calc/pdf/calc-report.mjs`,
//! `lib/calc/pdf/lc142-report.mjs` e `lib/calc/pdf/pdf-theme.mjs` do ATRIUM Senda.
//! Segurança: todo texto dinâmico passa por escape HTML estrito (`&`, `<`, `>`,
//! `"`, `'`), sem `<script>`, sem handlers inline, sem URLs externas e com meta
//! tag CSP restritiva (`script-src 'none'`).

use crate::civel::CivelResult;
use crate::conferencia_indices::ConferenciaResultado;
use crate::decimal::{add, parse_dec, Decimal, RoundingMode};
use crate::lc142_persistence::json_ordenado;
use crate::plural::plural;
use crate::previdenciario::PrevidenciarioResult;
use crate::retorno::FatorPrevidenciarioResult;
use crate::sha256::sha256_hex;
use crate::trabalhista::TrabalhistaResult;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Versão do contrato estruturado do memorial.
pub const MEMORIAL_VERSAO: &str = "1.0";
/// Aviso padrão obrigatório dos memoriais.
pub const MEMORIAL_DISCLAIMER: &str = "Memorial técnico de apoio à conferência humana (ATRIUM). Não substitui revisão jurídica nem produz ciência ou prazo processual.";
/// Aviso obrigatório do perfil LC 142.
pub const LC142_MANDATORY_WARNING: &str =
    "SIMULAÇÃO com premissas declaradas, não concessão ou validação jurídica.";

/// Limite padrão de linhas exibidas por tabela detalhada.
pub const DEFAULT_MAX_LINHAS_TABELA: usize = 480;
/// Teto absoluto de linhas permitidas por tabela.
pub const HARD_MAX_LINHAS_TABELA: usize = 2_000;
/// Limite padrão de caracteres por célula/campo textual.
pub const DEFAULT_MAX_CARACTERES_TEXTO: usize = 4_000;
/// Teto absoluto de caracteres por célula/campo textual.
pub const HARD_MAX_CARACTERES_TEXTO: usize = 16_000;
/// Limite padrão de tamanho do HTML gerado (2 MiB).
pub const DEFAULT_MAX_BYTES_HTML: usize = 2 * 1024 * 1024;
/// Teto absoluto de tamanho do HTML gerado (4 MiB).
pub const HARD_MAX_BYTES_HTML: usize = 4 * 1024 * 1024;

/// Erro determinístico do gerador de memoriais.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct MemorialError(pub String);

impl MemorialError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Motor de origem do memorial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotorMemorial {
    Previdenciario,
    Lc142,
    Civel,
    Trabalhista,
}

/// Alinhamento de coluna tabular.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlinhamentoColuna {
    Esquerda,
    Direita,
}

/// Tom visual de KPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TomKpi {
    Neutro,
    Destaque,
    Alerta,
}

/// Limites de segurança para geração do memorial e renderização HTML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemorialLimites {
    pub max_linhas_tabela: usize,
    pub max_caracteres_texto: usize,
    pub max_bytes_html: usize,
}

impl Default for MemorialLimites {
    fn default() -> Self {
        Self {
            max_linhas_tabela: DEFAULT_MAX_LINHAS_TABELA,
            max_caracteres_texto: DEFAULT_MAX_CARACTERES_TEXTO,
            max_bytes_html: DEFAULT_MAX_BYTES_HTML,
        }
    }
}

impl MemorialLimites {
    fn normalizados(&self) -> Self {
        Self {
            max_linhas_tabela: self.max_linhas_tabela.clamp(1, HARD_MAX_LINHAS_TABELA),
            max_caracteres_texto: self
                .max_caracteres_texto
                .clamp(16, HARD_MAX_CARACTERES_TEXTO),
            max_bytes_html: self.max_bytes_html.clamp(4_096, HARD_MAX_BYTES_HTML),
        }
    }
}

/// Dados opcionais do escritório para cabeçalho e assinatura.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextoEscritorio {
    #[serde(default)]
    pub nome_escritorio: String,
    #[serde(default)]
    pub advogado: String,
    #[serde(default)]
    pub oab: String,
    #[serde(default)]
    pub slogan: String,
    #[serde(default)]
    pub endereco: String,
    #[serde(default)]
    pub cidade: String,
}

/// Dados opcionais do processo judicial para identificação.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextoProcesso {
    #[serde(default)]
    pub numero: String,
    #[serde(default)]
    pub vara: String,
    #[serde(default)]
    pub autor: String,
    #[serde(default)]
    pub reu: String,
    #[serde(default)]
    pub observacoes: String,
}

/// Opções de geração do memorial (determinísticas quando `gerado_em` é informado).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemorialOpcoes {
    #[serde(default)]
    pub escritorio: ContextoEscritorio,
    #[serde(default)]
    pub processo: ContextoProcesso,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gerado_em: Option<String>,
    #[serde(default)]
    pub limites: MemorialLimites,
}

/// Faixa principal de destaque do memorial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DestaqueMemorial {
    pub eyebrow: String,
    pub valor_principal: String,
    pub subtitulo: String,
    pub secundario_rotulo: String,
    pub secundario_valor: String,
    pub terciario: String,
}

/// Indicador numérico resumido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KpiMemorial {
    pub rotulo: String,
    pub valor: String,
    pub tom: TomKpi,
}

/// Coluna de uma tabela do memorial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColunaTabela {
    pub rotulo: String,
    pub alinhamento: AlinhamentoColuna,
}

/// Tabela estruturada com rodapé opcional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabelaMemorial {
    pub colunas: Vec<ColunaTabela>,
    pub linhas: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rodape: Option<Vec<String>>,
    #[serde(default)]
    pub truncada: bool,
    #[serde(default)]
    pub total_linhas_originais: usize,
}

/// Seção editorial do memorial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecaoMemorial {
    pub numero: usize,
    pub titulo: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pares: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tabela: Option<TabelaMemorial>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notas: Vec<String>,
}

/// Bloco estruturado explícito do Fator Previdenciário (preserva alfa 0,31/0,26 sem +5 anos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FatorPrevidenciarioMemorial {
    pub sexo: String,
    pub alfa: String,
    pub idade_anos: String,
    pub tempo_contribuicao_anos: String,
    pub acrescimo_mulher_anos: String,
    pub tempo_contribuicao_efetivo_anos: String,
    pub expectativa_sobrevida_anos: String,
    pub fator: String,
    pub formula: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub avisos: Vec<String>,
}

/// Memorial de cálculo estruturado, serializável em JSON e renderizável em HTML seguro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemorialCalculo {
    pub versao: String,
    pub motor: MotorMemorial,
    pub badge: String,
    pub titulo: String,
    pub subtitulo: String,
    pub codigo_verificacao: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gerado_em: Option<String>,
    pub escritorio: ContextoEscritorio,
    pub processo: ContextoProcesso,
    pub destaque: DestaqueMemorial,
    pub kpis: Vec<KpiMemorial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fator_previdenciario: Option<FatorPrevidenciarioMemorial>,
    pub secoes: Vec<SecaoMemorial>,
    pub avisos: Vec<String>,
    pub disclaimer: String,
    pub truncado: bool,
    pub total_linhas_originais: usize,
    pub linhas_exibidas: usize,
}

/// Escapa estritamente caracteres especiais HTML para evitar XSS em textos e atributos.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

fn limpar_texto(input: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(input.len().min(max_chars.saturating_mul(4)));
    let mut count = 0usize;
    let mut truncated = false;
    for ch in input.chars() {
        if ch.is_control() && ch != '\n' && ch != '\t' {
            continue;
        }
        if count >= max_chars {
            truncated = true;
            break;
        }
        cleaned.push(ch);
        count += 1;
    }
    if truncated {
        cleaned.push('…');
    }
    cleaned
}

fn limpar_escritorio(esc: &ContextoEscritorio, max_chars: usize) -> ContextoEscritorio {
    ContextoEscritorio {
        nome_escritorio: if esc.nome_escritorio.trim().is_empty() {
            "ATRIUM · Memorial de Cálculo".to_string()
        } else {
            limpar_texto(esc.nome_escritorio.trim(), max_chars.min(200))
        },
        advogado: limpar_texto(esc.advogado.trim(), max_chars.min(200)),
        oab: limpar_texto(esc.oab.trim(), max_chars.min(80)),
        slogan: limpar_texto(esc.slogan.trim(), max_chars.min(240)),
        endereco: limpar_texto(esc.endereco.trim(), max_chars.min(300)),
        cidade: limpar_texto(esc.cidade.trim(), max_chars.min(120)),
    }
}

fn limpar_processo(proc_ctx: &ContextoProcesso, max_chars: usize) -> ContextoProcesso {
    ContextoProcesso {
        numero: limpar_texto(proc_ctx.numero.trim(), max_chars.min(120)),
        vara: limpar_texto(proc_ctx.vara.trim(), max_chars.min(200)),
        autor: limpar_texto(proc_ctx.autor.trim(), max_chars.min(240)),
        reu: limpar_texto(proc_ctx.reu.trim(), max_chars.min(240)),
        observacoes: limpar_texto(proc_ctx.observacoes.trim(), max_chars),
    }
}

/// Formata um número decimal textual no padrão brasileiro usando `Decimal` (zero float).
pub fn format_br_decimal_str(raw: &str, fixed_decimals: Option<u32>) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "—".to_string();
    }
    let normalizado = if trimmed.contains(',') && !trimmed.contains('.') {
        trimmed.replace(',', ".")
    } else {
        trimmed.to_string()
    };
    let Ok(parsed) = parse_dec(&normalizado) else {
        return trimmed.to_string();
    };
    match fixed_decimals {
        Some(casas) => parsed
            .format_br(casas, RoundingMode::HalfUp)
            .unwrap_or_else(|_| trimmed.to_string()),
        None => {
            let neg = normalizado.starts_with('-') && !parsed.is_zero();
            let unsigned = normalizado
                .strip_prefix('-')
                .or_else(|| normalizado.strip_prefix('+'))
                .unwrap_or(&normalizado);
            let (int_part, frac_part) = unsigned.split_once('.').unwrap_or((unsigned, ""));
            let mut grouped = String::with_capacity(int_part.len() + int_part.len() / 3);
            let len = int_part.len();
            for (i, ch) in int_part.chars().enumerate() {
                if i > 0 && (len - i) % 3 == 0 {
                    grouped.push('.');
                }
                grouped.push(ch);
            }
            let sinal = if neg { "-" } else { "" };
            if frac_part.is_empty() {
                format!("{sinal}{grouped}")
            } else {
                format!("{sinal}{grouped},{frac_part}")
            }
        }
    }
}

/// Formata um valor monetário textual como BRL exato (`R$ 1.234,56`) via `Decimal`.
pub fn format_brl_from_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "—".to_string();
    }
    let Ok(parsed) = parse_dec(trimmed) else {
        return trimmed.to_string();
    };
    match parsed.format_br(2, RoundingMode::HalfUp) {
        Ok(formatted) => format!("R$ {formatted}"),
        Err(_) => trimmed.to_string(),
    }
}

/// Formata percentual no padrão brasileiro (`12,3400%`) via `Decimal`.
pub fn format_br_pct_str(raw: &str, decimals: u32) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "—".to_string();
    }
    format!("{}%", format_br_decimal_str(trimmed, Some(decimals)))
}

/// Formata data ISO `AAAA-MM-DD` para `DD/MM/AAAA`.
pub fn format_iso_date_br(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() == 10
        && trimmed.as_bytes()[4] == b'-'
        && trimmed.as_bytes()[7] == b'-'
        && trimmed[0..4].bytes().all(|b| b.is_ascii_digit())
        && trimmed[5..7].bytes().all(|b| b.is_ascii_digit())
        && trimmed[8..10].bytes().all(|b| b.is_ascii_digit())
    {
        return format!("{}/{}/{}", &trimmed[8..10], &trimmed[5..7], &trimmed[0..4]);
    }
    if trimmed.is_empty() {
        "—".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Formata competência `AAAA-MM` para `MM/AAAA`.
pub fn format_competence_br(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() == 7
        && trimmed.as_bytes()[4] == b'-'
        && trimmed[0..4].bytes().all(|b| b.is_ascii_digit())
        && trimmed[5..7].bytes().all(|b| b.is_ascii_digit())
    {
        return format!("{}/{}", &trimmed[5..7], &trimmed[0..4]);
    }
    if trimmed.is_empty() {
        "—".to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_f64_clean(value: f64, decimals: u32) -> String {
    if !value.is_finite() {
        return "—".to_string();
    }
    let formatted = format!("{value:.6}");
    let trimmed = formatted.trim_end_matches('0');
    let sem_ponto = trimmed.strip_suffix('.').unwrap_or(trimmed);
    format_br_decimal_str(sem_ponto, Some(decimals))
}

fn especie_label(especie: &str) -> &'static str {
    match especie {
        "debito" => "Débito",
        "amortizacao" => "Amort.",
        "custas" => "Custas",
        "despesa" => "Despesa",
        "desconto" => "Desconto",
        _ => "Outro",
    }
}

fn desligamento_label(tipo: &str) -> &str {
    match tipo {
        "sem_justa_causa" => "Dispensa sem justa causa",
        "pedido_demissao" => "Pedido de demissão",
        "acordo_484a" => "Acordo (art. 484-A CLT)",
        "justa_causa" => "Justa causa",
        "termino_contrato" => "Término de contrato",
        other => other,
    }
}

fn origem_lc142_label(origem: &str) -> &str {
    match origem {
        "imported" => "Extraído",
        "declared_missing_minimum" => "Hipótese (piso)",
        "declared_projection" => "Projeção (teto)",
        "reviewed_overlay" => "Revisado",
        "" => "—",
        other => other,
    }
}

fn status_conferencia_label(status: &str) -> &str {
    match status {
        "confere" => "Confere",
        "divergente" => "Divergente",
        "sem-dado" => "Sem dado",
        "sem-fonte" => "Sem fonte",
        "ignorado" => "Ignorado",
        other => other,
    }
}

fn pares_processo(proc_ctx: &ContextoProcesso) -> Vec<(String, String)> {
    let mut pares = Vec::new();
    if !proc_ctx.numero.is_empty() {
        pares.push(("Processo / Autos".to_string(), proc_ctx.numero.clone()));
    }
    if !proc_ctx.vara.is_empty() {
        pares.push(("Juízo / Vara".to_string(), proc_ctx.vara.clone()));
    }
    if !proc_ctx.autor.is_empty() {
        pares.push(("Exequente / Autor".to_string(), proc_ctx.autor.clone()));
    }
    if !proc_ctx.reu.is_empty() {
        pares.push(("Executado / Réu".to_string(), proc_ctx.reu.clone()));
    }
    pares
}

fn col_esq(rotulo: &str) -> ColunaTabela {
    ColunaTabela {
        rotulo: rotulo.to_string(),
        alinhamento: AlinhamentoColuna::Esquerda,
    }
}

fn col_dir(rotulo: &str) -> ColunaTabela {
    ColunaTabela {
        rotulo: rotulo.to_string(),
        alinhamento: AlinhamentoColuna::Direita,
    }
}

struct ConstrutorTabela {
    limites: MemorialLimites,
    truncado_global: bool,
    total_linhas: usize,
    linhas_exibidas: usize,
}

impl ConstrutorTabela {
    fn new(limites: MemorialLimites) -> Self {
        Self {
            limites,
            truncado_global: false,
            total_linhas: 0,
            linhas_exibidas: 0,
        }
    }

    fn montar(
        &mut self,
        colunas: Vec<ColunaTabela>,
        linhas_raw: Vec<Vec<String>>,
        rodape: Option<Vec<String>>,
    ) -> (TabelaMemorial, Option<String>) {
        let orig_len = linhas_raw.len();
        let max_rows = self.limites.max_linhas_tabela;
        let max_chars = self.limites.max_caracteres_texto;
        let truncada = orig_len > max_rows;
        if truncada {
            self.truncado_global = true;
        }
        let exibidas: Vec<Vec<String>> = linhas_raw
            .into_iter()
            .take(max_rows)
            .map(|row| {
                row.into_iter()
                    .map(|cell| limpar_texto(&cell, max_chars))
                    .collect()
            })
            .collect();
        self.total_linhas += orig_len;
        self.linhas_exibidas += exibidas.len();
        let nota = if truncada {
            Some(format!(
                "Exibidas as primeiras {} de {} linhas; os totais refletem o cálculo completo.",
                exibidas.len(),
                orig_len
            ))
        } else {
            None
        };
        let rodape_limpo = rodape.map(|row| {
            row.into_iter()
                .map(|cell| limpar_texto(&cell, max_chars))
                .collect()
        });
        (
            TabelaMemorial {
                colunas,
                linhas: exibidas,
                rodape: rodape_limpo,
                truncada,
                total_linhas_originais: orig_len,
            },
            nota,
        )
    }
}

fn finalizar_memorial(mut memorial: MemorialCalculo) -> Result<MemorialCalculo, MemorialError> {
    memorial.sha256.clear();
    memorial.codigo_verificacao.clear();
    let payload = serde_json::to_value(&memorial).map_err(|e| MemorialError::new(e.to_string()))?;
    let hash = sha256_hex(json_ordenado(&payload).as_bytes());
    let short_id = hash.chars().take(12).collect::<String>().to_uppercase();
    memorial.codigo_verificacao = format!("ATR-{short_id}");
    memorial.sha256 = hash;
    Ok(memorial)
}

fn secao_identificacao(
    numero: usize,
    proc_ctx: &ContextoProcesso,
    extras: Vec<(String, String)>,
    limites: MemorialLimites,
) -> Option<SecaoMemorial> {
    let mut pares = pares_processo(proc_ctx);
    for (k, v) in extras {
        pares.push((
            limpar_texto(&k, limites.max_caracteres_texto.min(120)),
            limpar_texto(&v, limites.max_caracteres_texto),
        ));
    }
    let mut notas = Vec::new();
    if !proc_ctx.observacoes.is_empty() {
        notas.push(format!("Observações: {}", proc_ctx.observacoes));
    }
    if pares.is_empty() && notas.is_empty() {
        return None;
    }
    Some(SecaoMemorial {
        numero,
        titulo: "Identificação e Critérios do Cálculo".to_string(),
        pares,
        tabela: None,
        notas,
    })
}

fn juros_label_civel(juros: &Value) -> String {
    let tipo = juros.get("tipo").and_then(Value::as_str).unwrap_or("sem");
    let base = match tipo {
        "sem" => "Sem juros".to_string(),
        "taxa-legal" => "Taxa Legal (Res. CMN 5.171/2024)".to_string(),
        "transicao-lei-14905" => {
            "Transição Lei 14.905/2024 (CC/1916 · CC/2002 · Taxa Legal)".to_string()
        }
        "percentual-fixo" => {
            let pct = juros
                .get("percentual")
                .and_then(Value::as_str)
                .unwrap_or("0");
            format!(
                "Percentual fixo ({}% a.m.)",
                format_br_decimal_str(pct, None)
            )
        }
        "serie-mensal" => {
            let serie = juros
                .get("serie")
                .and_then(Value::as_str)
                .unwrap_or("SELIC");
            format!("Série mensal ({serie})")
        }
        other => other.to_string(),
    };
    if juros.get("capitalizacao").and_then(Value::as_str) == Some("composto") {
        format!("{base} · Capitalização composta")
    } else {
        base
    }
}

fn correcao_label_civel(correcao: &Value) -> String {
    if correcao.get("tipo").and_then(Value::as_str) == Some("sem") {
        return "Sem correção monetária".to_string();
    }
    if let Some(timeline) = correcao.get("timeline").and_then(Value::as_array) {
        if !timeline.is_empty() {
            return format!(
                "Linha do tempo ({} {})",
                timeline.len(),
                plural(timeline.len() as i64, "faixa", "faixas")
            );
        }
    }
    correcao
        .get("serie")
        .and_then(Value::as_str)
        .unwrap_or("IPCA")
        .to_string()
}

/// Gera memorial estruturado para o motor **Previdenciário (RGPS)**, expondo
/// explicitamente `fatorPrevidenciario` quando informado (alfa `0,31`/`0,26`,
/// sem acréscimo de +5 anos para mulher).
pub fn gerar_memorial_previdenciario(
    resultado: &PrevidenciarioResult,
    fator: Option<&FatorPrevidenciarioResult>,
    opcoes: &MemorialOpcoes,
) -> Result<MemorialCalculo, MemorialError> {
    let limites = opcoes.limites.normalizados();
    let max_c = limites.max_caracteres_texto;
    let esc = limpar_escritorio(&opcoes.escritorio, max_c);
    let proc_ctx = limpar_processo(&opcoes.processo, max_c);
    let mut tb = ConstrutorTabela::new(limites);

    let r = &resultado.resumo;
    let p = &resultado.parametros;
    let sexo_rotulo = if resultado.sexo == "feminino" {
        "Segurada feminina"
    } else {
        "Segurado masculino"
    };

    let destaque = DestaqueMemorial {
        eyebrow: "RENDA MENSAL INICIAL (RMI) ESTIMADA".to_string(),
        valor_principal: limpar_texto(&format_brl_from_str(&r.rmi), max_c),
        subtitulo: limpar_texto(
            &format!(
                "{sexo_rotulo} · {} competências ({} a {})",
                r.competencias,
                format_competence_br(&resultado.primeira_competencia),
                format_competence_br(&resultado.ultima_competencia)
            ),
            max_c,
        ),
        secundario_rotulo: "SALÁRIO DE BENEFÍCIO".to_string(),
        secundario_valor: limpar_texto(&format_brl_from_str(&r.salario_beneficio), max_c),
        terciario: limpar_texto(
            &format!("Coeficiente {}", format_br_pct_str(&r.coeficiente, 2)),
            max_c,
        ),
    };

    let mut kpis = vec![
        KpiMemorial {
            rotulo: "Competências / Carência".to_string(),
            valor: r.competencias.to_string(),
            tom: TomKpi::Neutro,
        },
        KpiMemorial {
            rotulo: "Divisor Apurado".to_string(),
            valor: p.divisor.to_string(),
            tom: TomKpi::Neutro,
        },
        KpiMemorial {
            rotulo: "RMI Bruta".to_string(),
            valor: format_brl_from_str(&r.rmi_bruta),
            tom: TomKpi::Neutro,
        },
        KpiMemorial {
            rotulo: "Limite Aplicado".to_string(),
            valor: r
                .limite_aplicado
                .clone()
                .unwrap_or_else(|| "Nenhum".to_string()),
            tom: TomKpi::Destaque,
        },
    ];

    let fator_mem = fator.map(|f| FatorPrevidenciarioMemorial {
        sexo: limpar_texto(&f.sexo, max_c.min(32)),
        alfa: format_br_decimal_str(&f.alfa, Some(2)),
        idade_anos: format_f64_clean(f.idade_anos, 2),
        tempo_contribuicao_anos: format_br_decimal_str(&f.tempo_contribuicao_anos, Some(4)),
        acrescimo_mulher_anos: format_f64_clean(f.acrescimo_mulher_anos, 2),
        tempo_contribuicao_efetivo_anos: format_br_decimal_str(
            &f.tempo_contribuicao_efetivo_anos,
            Some(4),
        ),
        expectativa_sobrevida_anos: format_f64_clean(f.expectativa_sobrevida_anos, 2),
        fator: format_br_decimal_str(&f.fator, Some(4)),
        formula: limpar_texto(&f.formula, max_c.min(200)),
        avisos: f.avisos.iter().map(|a| limpar_texto(a, max_c)).collect(),
    });
    if let Some(fm) = &fator_mem {
        kpis.push(KpiMemorial {
            rotulo: format!("Fator Previdenciário (alfa {})", fm.alfa),
            valor: fm.fator.clone(),
            tom: TomKpi::Destaque,
        });
    }

    let mut secoes = Vec::new();
    let mut sec_num = 1usize;

    let extras = vec![
        (
            "Corrigir pelo INPC".to_string(),
            if p.correcao_ativa {
                format!(
                    "Sim (ref. {})",
                    p.referencia_correcao
                        .as_deref()
                        .map(format_competence_br)
                        .unwrap_or_else(|| "—".to_string())
                )
            } else {
                "Não".to_string()
            },
        ),
        (
            "Descarte dos 20% menores".to_string(),
            if p.descarte_aplicado == Some(true) {
                "Aplicado".to_string()
            } else {
                "Não aplicado".to_string()
            },
        ),
        (
            "Soma considerada".to_string(),
            format_brl_from_str(&r.soma_salarios),
        ),
    ];
    if let Some(s) = secao_identificacao(sec_num, &proc_ctx, extras, limites) {
        secoes.push(s);
        sec_num += 1;
    }

    if let Some(fm) = &fator_mem {
        secoes.push(SecaoMemorial {
            numero: sec_num,
            titulo: "Fator Previdenciário".to_string(),
            pares: vec![
                ("Sexo".to_string(), fm.sexo.clone()),
                ("Coeficiente alfa".to_string(), fm.alfa.clone()),
                ("Idade (anos)".to_string(), fm.idade_anos.clone()),
                (
                    "Tempo de contribuição (anos)".to_string(),
                    fm.tempo_contribuicao_anos.clone(),
                ),
                (
                    "Acréscimo mulher (anos)".to_string(),
                    fm.acrescimo_mulher_anos.clone(),
                ),
                (
                    "Tempo efetivo (anos)".to_string(),
                    fm.tempo_contribuicao_efetivo_anos.clone(),
                ),
                (
                    "Expectativa de sobrevida (anos)".to_string(),
                    fm.expectativa_sobrevida_anos.clone(),
                ),
                ("Fator apurado".to_string(), fm.fator.clone()),
                ("Fórmula".to_string(), fm.formula.clone()),
            ],
            tabela: None,
            notas: fm.avisos.clone(),
        });
        sec_num += 1;
    }

    if !resultado.memoria.is_empty() {
        let linhas: Vec<Vec<String>> = resultado
            .memoria
            .iter()
            .map(|m| {
                let valor_fmt = if parse_dec(&m.valor).is_ok() {
                    format_brl_from_str(&m.valor)
                } else {
                    m.valor.clone()
                };
                vec![m.tipo.clone(), m.descricao.clone(), valor_fmt]
            })
            .collect();
        let (tabela, nota) = tb.montar(
            vec![col_esq("Etapa"), col_esq("Descrição"), col_dir("Resultado")],
            linhas,
            None,
        );
        secoes.push(SecaoMemorial {
            numero: sec_num,
            titulo: "Memória do Cálculo da RMI".to_string(),
            pares: Vec::new(),
            tabela: Some(tabela),
            notas: nota.into_iter().collect(),
        });
        sec_num += 1;
    }

    if let Some(correcao) = &resultado.correcao {
        if !correcao.parcelas.is_empty() {
            let descartadas: BTreeSet<&str> = correcao
                .parcelas_descartadas
                .iter()
                .map(String::as_str)
                .collect();
            let linhas: Vec<Vec<String>> = correcao
                .parcelas
                .iter()
                .map(|pc| {
                    let situacao = if descartadas.contains(pc.competencia.as_str()) {
                        "Descartada (20%)"
                    } else {
                        "Considerada"
                    };
                    vec![
                        format_competence_br(&pc.competencia),
                        format_br_decimal_str(&pc.salario, Some(2)),
                        format_br_decimal_str(&pc.teto, Some(2)),
                        format_br_decimal_str(&pc.indice, None),
                        format_br_decimal_str(&pc.corrigido, Some(2)),
                        situacao.to_string(),
                    ]
                })
                .collect();
            let (tabela, nota) = tb.montar(
                vec![
                    col_esq("Competência"),
                    col_dir("Nominal (R$)"),
                    col_dir("Teto Época"),
                    col_dir("Fator INPC"),
                    col_dir("Corrigido (R$)"),
                    col_esq("Situação PBC"),
                ],
                linhas,
                Some(vec![
                    "TOTAIS".to_string(),
                    format!("{} comp.", correcao.pbc),
                    String::new(),
                    format!("{} cons.", correcao.consideradas),
                    format_br_decimal_str(&correcao.soma_considerada, Some(2)),
                    format!("{} desc.", correcao.descartadas),
                ]),
            );
            secoes.push(SecaoMemorial {
                numero: sec_num,
                titulo: format!(
                    "Salários de Contribuição Corrigidos ({} competências)",
                    correcao.parcelas.len()
                ),
                pares: Vec::new(),
                tabela: Some(tabela),
                notas: nota.into_iter().collect(),
            });
            sec_num += 1;
        }
    }

    if let Some(transicoes) = &resultado.transicoes {
        if !transicoes.regras.is_empty() {
            let linhas: Vec<Vec<String>> = transicoes
                .regras
                .iter()
                .map(|reg| {
                    vec![
                        format!("{} ({})", reg.nome, reg.fundamento),
                        if reg.elegivel {
                            "Elegível".to_string()
                        } else {
                            "Não elegível".to_string()
                        },
                        if reg.rmi.is_empty() {
                            "—".to_string()
                        } else {
                            format_brl_from_str(&reg.rmi)
                        },
                        reg.observacao.clone().unwrap_or_else(|| "—".to_string()),
                    ]
                })
                .collect();
            let (tabela, nota) = tb.montar(
                vec![
                    col_esq("Regra / Fundamento"),
                    col_esq("Elegibilidade"),
                    col_dir("RMI Estimada"),
                    col_esq("Observação"),
                ],
                linhas,
                None,
            );
            secoes.push(SecaoMemorial {
                numero: sec_num,
                titulo: "Regras de Transição (EC 103/2019)".to_string(),
                pares: Vec::new(),
                tabela: Some(tabela),
                notas: nota.into_iter().collect(),
            });
        }
    }

    let avisos: Vec<String> = resultado
        .avisos
        .iter()
        .map(|a| limpar_texto(a, max_c))
        .collect();

    finalizar_memorial(MemorialCalculo {
        versao: MEMORIAL_VERSAO.to_string(),
        motor: MotorMemorial::Previdenciario,
        badge: "PREVIDENCIÁRIO · RMI".to_string(),
        titulo: "Demonstrativo de Salário de Benefício e RMI".to_string(),
        subtitulo: limpar_texto(&format!("{sexo_rotulo} · {}", esc.nome_escritorio), max_c),
        codigo_verificacao: String::new(),
        sha256: String::new(),
        gerado_em: opcoes
            .gerado_em
            .as_deref()
            .map(|s| limpar_texto(s.trim(), 80)),
        escritorio: esc,
        processo: proc_ctx,
        destaque,
        kpis,
        fator_previdenciario: fator_mem,
        secoes,
        avisos,
        disclaimer: MEMORIAL_DISCLAIMER.to_string(),
        truncado: tb.truncado_global,
        total_linhas_originais: tb.total_linhas,
        linhas_exibidas: tb.linhas_exibidas,
    })
}

/// Gera memorial estruturado para o motor **LC 142/2013** (grau constante).
/// Recusa resultados bloqueados (`status != "experimental"`).
pub fn gerar_memorial_lc142(
    resultado: &Value,
    opcoes: &MemorialOpcoes,
) -> Result<MemorialCalculo, MemorialError> {
    let status = resultado
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("");
    if status == "blocked" {
        return Err(MemorialError::new(
            "Memorial LC 142 indisponível: o cálculo está bloqueado.",
        ));
    }
    if status != "experimental" {
        return Err(MemorialError::new(format!(
            "Memorial LC 142 exige resultado experimental (recebido: {status})."
        )));
    }
    let Some(native) = resultado
        .get("data")
        .and_then(|d| d.get("native_result"))
        .filter(|v| v.is_object())
    else {
        return Err(MemorialError::new(
            "Memorial LC 142 indisponível: data.native_result ausente.",
        ));
    };
    let Some(resumo) = native.get("resumo").filter(|v| v.is_object()) else {
        return Err(MemorialError::new(
            "Memorial LC 142 indisponível: resumo ausente.",
        ));
    };
    let Some(correcao) = native.get("correcao").filter(|v| v.is_object()) else {
        return Err(MemorialError::new(
            "Memorial LC 142 indisponível: correcao ausente.",
        ));
    };
    let Some(tempo) = native.get("tempo").filter(|v| v.is_object()) else {
        return Err(MemorialError::new(
            "Memorial LC 142 indisponível: tempo ausente.",
        ));
    };

    let limites = opcoes.limites.normalizados();
    let max_c = limites.max_caracteres_texto;
    let esc = limpar_escritorio(&opcoes.escritorio, max_c);
    let proc_ctx = limpar_processo(&opcoes.processo, max_c);
    let mut tb = ConstrutorTabela::new(limites);

    let pcd = native.get("pcd").unwrap_or(&Value::Null);
    let params = native.get("parametros").unwrap_or(&Value::Null);
    let grau = pcd.get("grau").and_then(Value::as_str).unwrap_or("—");
    let anos_exigidos = pcd
        .get("anos_exigidos")
        .and_then(Value::as_i64)
        .map(|v| v.to_string())
        .unwrap_or_else(|| "—".to_string());
    let elegivel = pcd
        .get("tempo_atingido_no_cenario")
        .and_then(Value::as_bool)
        == Some(true);
    let rmi_raw = resumo.get("rmi").and_then(Value::as_str);
    let rmi_texto = match rmi_raw {
        Some(v) if !v.is_empty() => format_brl_from_str(v),
        _ => "Não apurada".to_string(),
    };
    let sb_raw = resumo
        .get("salario_beneficio")
        .or_else(|| correcao.get("media"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let coef_raw = resumo
        .get("coeficiente")
        .and_then(Value::as_str)
        .unwrap_or("100.00");
    let carencia = resumo
        .get("carencia_meses")
        .or_else(|| tempo.get("carencia_meses"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let total_tempo = tempo.get("total").unwrap_or(&Value::Null);
    let sem_proj = tempo.get("sem_projecao").unwrap_or(&Value::Null);
    let tempo_fmt = |node: &Value| -> String {
        let a = node.get("years").and_then(Value::as_i64).unwrap_or(0);
        let m = node.get("months").and_then(Value::as_i64).unwrap_or(0);
        let d = node.get("days").and_then(Value::as_i64).unwrap_or(0);
        let total_d = node.get("days_30_360").and_then(Value::as_i64).unwrap_or(0);
        format!("{a}a {m}m {d}d ({total_d} dias 30/360)")
    };

    let destaque = DestaqueMemorial {
        eyebrow: if elegivel {
            "RMI DECLARADA (LC 142 · GRAU CONSTANTE)".to_string()
        } else {
            "RMI NÃO APURADA NO CENÁRIO (LC 142)".to_string()
        },
        valor_principal: limpar_texto(&rmi_texto, max_c),
        subtitulo: limpar_texto(
            &format!("Grau {grau} · {anos_exigidos} anos exigidos · Carência {carencia} meses"),
            max_c,
        ),
        secundario_rotulo: "MÉDIA / SALÁRIO DE BENEFÍCIO".to_string(),
        secundario_valor: limpar_texto(&format_brl_from_str(sb_raw), max_c),
        terciario: limpar_texto(
            &format!("Coeficiente {}", format_br_pct_str(coef_raw, 2)),
            max_c,
        ),
    };

    let kpis = vec![
        KpiMemorial {
            rotulo: "Grau de Deficiência".to_string(),
            valor: limpar_texto(grau, 40),
            tom: TomKpi::Destaque,
        },
        KpiMemorial {
            rotulo: "Tempo Total (30/360)".to_string(),
            valor: tempo_fmt(total_tempo),
            tom: TomKpi::Neutro,
        },
        KpiMemorial {
            rotulo: "Carência Declarada".to_string(),
            valor: format!("{carencia} meses"),
            tom: if carencia >= 180 {
                TomKpi::Neutro
            } else {
                TomKpi::Alerta
            },
        },
        KpiMemorial {
            rotulo: "Tempo Exigido Atingido".to_string(),
            valor: if elegivel {
                "Sim (no cenário)".to_string()
            } else {
                "Não".to_string()
            },
            tom: if elegivel {
                TomKpi::Destaque
            } else {
                TomKpi::Alerta
            },
        },
    ];

    let mut secoes = Vec::new();
    let mut sec_num = 1usize;

    let engine_id = native
        .get("engine_id")
        .and_then(Value::as_str)
        .unwrap_or("lc142-constant-grade-v1");
    let convention = tempo
        .get("convention")
        .and_then(Value::as_str)
        .unwrap_or("declared_30_360_inclusive_union");
    let ref_correcao = params
        .get("referencia_correcao")
        .and_then(Value::as_str)
        .unwrap_or("");
    let extras = vec![
        ("Motor / Perfil".to_string(), engine_id.to_string()),
        ("Convenção de tempo".to_string(), convention.to_string()),
        (
            "Referência da correção".to_string(),
            format_competence_br(ref_correcao),
        ),
        ("Tempo sem projeção".to_string(), tempo_fmt(sem_proj)),
        (
            "Divisor (80% maiores)".to_string(),
            params
                .get("divisor")
                .and_then(Value::as_i64)
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".to_string()),
        ),
        (
            "actual_entitlement_verified".to_string(),
            "false (direito não certificado)".to_string(),
        ),
        (
            "Snapshot SHA-256".to_string(),
            pcd.get("snapshot_sha256")
                .and_then(Value::as_str)
                .unwrap_or("—")
                .to_string(),
        ),
        (
            "Origem CNIS SHA-256".to_string(),
            pcd.get("source_sha256")
                .and_then(Value::as_str)
                .unwrap_or("—")
                .to_string(),
        ),
    ];
    if let Some(s) = secao_identificacao(sec_num, &proc_ctx, extras, limites) {
        secoes.push(s);
        sec_num += 1;
    }

    if let Some(vinculos) = tempo.get("vinculos").and_then(Value::as_array) {
        if !vinculos.is_empty() {
            let linhas: Vec<Vec<String>> = vinculos
                .iter()
                .map(|v| {
                    vec![
                        format_iso_date_br(v.get("inicio").and_then(Value::as_str).unwrap_or("")),
                        format_iso_date_br(v.get("fim").and_then(Value::as_str).unwrap_or("")),
                        v.get("dias_30_360")
                            .and_then(Value::as_i64)
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| "0".to_string()),
                    ]
                })
                .collect();
            let (tabela, nota) = tb.montar(
                vec![col_esq("Início"), col_esq("Fim"), col_dir("Dias 30/360")],
                linhas,
                None,
            );
            secoes.push(SecaoMemorial {
                numero: sec_num,
                titulo: "Vínculos e Períodos Unidos (30/360 Inclusivo)".to_string(),
                pares: Vec::new(),
                tabela: Some(tabela),
                notas: nota.into_iter().collect(),
            });
            sec_num += 1;
        }
    }

    if let Some(memoria) = native.get("memoria").and_then(Value::as_array) {
        if !memoria.is_empty() {
            let linhas: Vec<Vec<String>> = memoria
                .iter()
                .map(|m| {
                    let val = m.get("valor").and_then(Value::as_str).unwrap_or("");
                    vec![
                        m.get("tipo")
                            .and_then(Value::as_str)
                            .unwrap_or("regra")
                            .to_string(),
                        m.get("descricao")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        if parse_dec(val).is_ok() {
                            format_brl_from_str(val)
                        } else {
                            val.to_string()
                        },
                    ]
                })
                .collect();
            let (tabela, nota) = tb.montar(
                vec![
                    col_esq("Etapa"),
                    col_esq("Regra Aplicada"),
                    col_dir("Valor"),
                ],
                linhas,
                None,
            );
            secoes.push(SecaoMemorial {
                numero: sec_num,
                titulo: "Regras Aplicadas e Memória".to_string(),
                pares: Vec::new(),
                tabela: Some(tabela),
                notas: nota.into_iter().collect(),
            });
            sec_num += 1;
        }
    }

    if let Some(parcelas) = correcao.get("parcelas").and_then(Value::as_array) {
        if !parcelas.is_empty() {
            let linhas: Vec<Vec<String>> = parcelas
                .iter()
                .map(|pc| {
                    let descartada = pc.get("descartada").and_then(Value::as_bool) == Some(true);
                    vec![
                        format_competence_br(
                            pc.get("competencia").and_then(Value::as_str).unwrap_or(""),
                        ),
                        format_br_decimal_str(
                            pc.get("salario").and_then(Value::as_str).unwrap_or(""),
                            Some(2),
                        ),
                        format_br_decimal_str(
                            pc.get("considerado").and_then(Value::as_str).unwrap_or(""),
                            Some(2),
                        ),
                        format_br_decimal_str(
                            pc.get("indice").and_then(Value::as_str).unwrap_or(""),
                            None,
                        ),
                        format_br_decimal_str(
                            pc.get("corrigido").and_then(Value::as_str).unwrap_or(""),
                            Some(2),
                        ),
                        origem_lc142_label(pc.get("origem").and_then(Value::as_str).unwrap_or(""))
                            .to_string(),
                        if descartada {
                            "Descartada".to_string()
                        } else {
                            "Considerada".to_string()
                        },
                    ]
                })
                .collect();
            let soma_cons = correcao
                .get("soma_considerada")
                .and_then(Value::as_str)
                .unwrap_or("");
            let pbc_total = correcao.get("pbc").and_then(Value::as_i64).unwrap_or(0);
            let consideradas = correcao
                .get("consideradas")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let descartadas = correcao
                .get("descartadas")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let (tabela, nota) = tb.montar(
                vec![
                    col_esq("Competência"),
                    col_dir("Salário (R$)"),
                    col_dir("Considerado"),
                    col_dir("Índice"),
                    col_dir("Corrigido (R$)"),
                    col_esq("Origem"),
                    col_esq("PBC"),
                ],
                linhas,
                Some(vec![
                    "TOTAIS".to_string(),
                    format!("{pbc_total} comp."),
                    String::new(),
                    format!("{consideradas} cons."),
                    format_br_decimal_str(soma_cons, Some(2)),
                    String::new(),
                    format!("{descartadas} desc."),
                ]),
            );
            secoes.push(SecaoMemorial {
                numero: sec_num,
                titulo: format!("Parcelas do PBC ({} competências)", parcelas.len()),
                pares: Vec::new(),
                tabela: Some(tabela),
                notas: nota.into_iter().collect(),
            });
        }
    }

    let mut avisos = vec![LC142_MANDATORY_WARNING.to_string()];
    if let Some(arr) = resultado.get("warnings").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if s != LC142_MANDATORY_WARNING {
                    avisos.push(limpar_texto(s, max_c));
                }
            }
        }
    }

    finalizar_memorial(MemorialCalculo {
        versao: MEMORIAL_VERSAO.to_string(),
        motor: MotorMemorial::Lc142,
        badge: "LC 142 · GRAU CONSTANTE".to_string(),
        titulo: "Memorial de Cenário Previdenciário LC 142/2013".to_string(),
        subtitulo: limpar_texto(
            &format!(
                "Grau {grau} · {anos_exigidos} anos exigidos · {}",
                esc.nome_escritorio
            ),
            max_c,
        ),
        codigo_verificacao: String::new(),
        sha256: String::new(),
        gerado_em: opcoes
            .gerado_em
            .as_deref()
            .map(|s| limpar_texto(s.trim(), 80)),
        escritorio: esc,
        processo: proc_ctx,
        destaque,
        kpis,
        fator_previdenciario: None,
        secoes,
        avisos,
        disclaimer: format!("{LC142_MANDATORY_WARNING} {MEMORIAL_DISCLAIMER}"),
        truncado: tb.truncado_global,
        total_linhas_originais: tb.total_linhas,
        linhas_exibidas: tb.linhas_exibidas,
    })
}

/// Gera memorial estruturado para o motor **Cível/Financeiro**.
pub fn gerar_memorial_civel(
    resultado: &CivelResult,
    conferencia: Option<&ConferenciaResultado>,
    opcoes: &MemorialOpcoes,
) -> Result<MemorialCalculo, MemorialError> {
    let limites = opcoes.limites.normalizados();
    let max_c = limites.max_caracteres_texto;
    let esc = limpar_escritorio(&opcoes.escritorio, max_c);
    let proc_ctx = limpar_processo(&opcoes.processo, max_c);
    let mut tb = ConstrutorTabela::new(limites);

    let r = &resultado.resumo;
    let mut principal_original = Decimal::zero();
    for item in &resultado.itens {
        if item.especie == "debito" {
            if let Ok(v) = parse_dec(&item.valor_original) {
                principal_original = add(&principal_original, &v);
            }
        }
    }
    let principal_original_str = principal_original
        .to_fixed_string(2, RoundingMode::HalfUp)
        .unwrap_or_else(|_| "0.00".to_string());
    let corr_label = correcao_label_civel(&resultado.parametros.correcao);

    let destaque = DestaqueMemorial {
        eyebrow: "TOTAL GERAL APURADO".to_string(),
        valor_principal: limpar_texto(&format_brl_from_str(&r.total), max_c),
        subtitulo: limpar_texto(
            &format!(
                "Atualização até {} · {} {}",
                format_iso_date_br(&resultado.atualizacao_ate),
                resultado.itens.len(),
                plural(resultado.itens.len() as i64, "lançamento", "lançamentos")
            ),
            max_c,
        ),
        secundario_rotulo: "PRINCIPAL ORIGINAL".to_string(),
        secundario_valor: limpar_texto(&format_brl_from_str(&principal_original_str), max_c),
        terciario: limpar_texto(&corr_label, max_c),
    };

    let mut kpis = vec![
        KpiMemorial {
            rotulo: "Débitos atualizados".to_string(),
            valor: format_brl_from_str(&r.debitos_atualizados),
            tom: TomKpi::Destaque,
        },
        KpiMemorial {
            rotulo: "Juros moratórios".to_string(),
            valor: format_brl_from_str(&r.juros),
            tom: TomKpi::Neutro,
        },
    ];
    if let Some(jc) = &r.juros_compensatorios {
        kpis.push(KpiMemorial {
            rotulo: "Juros compensatórios".to_string(),
            valor: format_brl_from_str(jc),
            tom: TomKpi::Destaque,
        });
    }
    kpis.push(KpiMemorial {
        rotulo: "Multa".to_string(),
        valor: format_brl_from_str(&r.multa),
        tom: TomKpi::Neutro,
    });
    if let Some(mc) = &r.multa_contratual {
        kpis.push(KpiMemorial {
            rotulo: "Multa contratual".to_string(),
            valor: format_brl_from_str(mc),
            tom: TomKpi::Destaque,
        });
    }
    if let Some(m523) = &r.multa_art523 {
        kpis.push(KpiMemorial {
            rotulo: "Multa art. 523 §1º".to_string(),
            valor: format_brl_from_str(m523),
            tom: TomKpi::Destaque,
        });
    }
    kpis.push(KpiMemorial {
        rotulo: "Honorários".to_string(),
        valor: format_brl_from_str(&r.honorarios),
        tom: TomKpi::Neutro,
    });
    if let Some(h523) = &r.honorarios_art523 {
        kpis.push(KpiMemorial {
            rotulo: "Honorários art. 523 §1º".to_string(),
            valor: format_brl_from_str(h523),
            tom: TomKpi::Destaque,
        });
    }
    if let Some(cf) = &r.custas_finais {
        kpis.push(KpiMemorial {
            rotulo: "Custas finais".to_string(),
            valor: format_brl_from_str(cf),
            tom: TomKpi::Neutro,
        });
    }
    kpis.push(KpiMemorial {
        rotulo: "Abatimentos".to_string(),
        valor: format_brl_from_str(&r.abatimentos),
        tom: TomKpi::Alerta,
    });

    let mut secoes = Vec::new();
    let mut sec_num = 1usize;

    let mut extras = vec![
        (
            "Atualizar até".to_string(),
            format_iso_date_br(&resultado.atualizacao_ate),
        ),
        ("Correção monetária".to_string(), corr_label),
        (
            "Regime de juros".to_string(),
            juros_label_civel(&resultado.parametros.juros),
        ),
    ];
    if let Some(multa) = &resultado.parametros.multa {
        extras.push((
            "Multa aplicada".to_string(),
            format!(
                "{} ({})",
                format_br_pct_str(&multa.percentual, 2),
                multa.base
            ),
        ));
    }
    if let Some(hon) = &resultado.parametros.honorarios {
        extras.push((
            "Honorários aplicados".to_string(),
            format!("{} ({})", format_br_pct_str(&hon.percentual, 2), hon.base),
        ));
    }
    if let Some(s) = secao_identificacao(sec_num, &proc_ctx, extras, limites) {
        secoes.push(s);
        sec_num += 1;
    }

    let item_rows: Vec<Vec<String>> = resultado
        .itens
        .iter()
        .map(|it| {
            let desc = it
                .descricao
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&it.id);
            vec![
                especie_label(&it.especie).to_string(),
                desc.to_string(),
                format_iso_date_br(&it.data),
                format_br_decimal_str(&it.valor_original, Some(2)),
                format_br_decimal_str(&it.fator_correcao, None),
                format_br_decimal_str(&it.valor_corrigido, Some(2)),
                format_br_decimal_str(&it.juros, Some(2)),
                format_br_decimal_str(&it.total, Some(2)),
            ]
        })
        .collect();
    let (tabela_itens, nota_itens) = tb.montar(
        vec![
            col_esq("Espécie"),
            col_esq("Descrição"),
            col_esq("Data-base"),
            col_dir("Orig. (R$)"),
            col_dir("Fator"),
            col_dir("Corrig. (R$)"),
            col_dir("Juros (R$)"),
            col_dir("Total (R$)"),
        ],
        item_rows,
        Some(vec![
            "TOTAIS".to_string(),
            format!(
                "{} {}",
                resultado.itens.len(),
                plural(resultado.itens.len() as i64, "item", "itens")
            ),
            String::new(),
            format_br_decimal_str(&principal_original_str, Some(2)),
            String::new(),
            format_br_decimal_str(&r.debitos_atualizados, Some(2)),
            format_br_decimal_str(&r.juros, Some(2)),
            format_br_decimal_str(&r.total, Some(2)),
        ]),
    );
    secoes.push(SecaoMemorial {
        numero: sec_num,
        titulo: "Quadro Consolidado de Lançamentos".to_string(),
        pares: Vec::new(),
        tabela: Some(tabela_itens),
        notas: nota_itens.into_iter().collect(),
    });
    sec_num += 1;

    if !resultado.memoria.is_empty() {
        let mut linhas_mem = Vec::new();
        for entry in &resultado.memoria {
            let item = entry.item_id.as_deref().unwrap_or("—");
            let detalhe = match entry.tipo.as_str() {
                "correcao" => format!(
                    "Fator {} ({} -> {})",
                    format_br_decimal_str(entry.fator.as_deref().unwrap_or("1"), None),
                    format_brl_from_str(entry.valor_antes.as_deref().unwrap_or("0.00")),
                    format_brl_from_str(entry.valor_depois.as_deref().unwrap_or("0.00"))
                ),
                "juros" | "juros-compensatorios" => format!(
                    "{} · {} s/ {} = {}",
                    entry.criterio.as_deref().unwrap_or("—"),
                    format_br_pct_str(entry.taxa_total.as_deref().unwrap_or("0"), 4),
                    format_brl_from_str(entry.base.as_deref().unwrap_or("0.00")),
                    format_brl_from_str(entry.valor.as_deref().unwrap_or("0.00"))
                ),
                "multa" | "honorarios" | "multa-contratual" | "multa-art523"
                | "honorarios-art523" => format!(
                    "{} sobre {} = {}",
                    format_br_pct_str(entry.percentual.as_deref().unwrap_or("0"), 2),
                    entry.base.as_deref().unwrap_or("—"),
                    format_brl_from_str(entry.valor.as_deref().unwrap_or("0.00"))
                ),
                "abatimento" => format!(
                    "Itens ({}) = -{}",
                    entry.itens.as_deref().unwrap_or(&[]).join(", "),
                    format_brl_from_str(entry.valor.as_deref().unwrap_or("0.00"))
                ),
                _ => format_brl_from_str(entry.valor.as_deref().unwrap_or("")),
            };
            linhas_mem.push(vec![entry.tipo.clone(), item.to_string(), detalhe]);
        }
        let (tabela_mem, nota_mem) = tb.montar(
            vec![col_esq("Tipo"), col_esq("Item"), col_esq("Detalhe")],
            linhas_mem,
            None,
        );
        secoes.push(SecaoMemorial {
            numero: sec_num,
            titulo: "Memória Analítica de Cálculo".to_string(),
            pares: Vec::new(),
            tabela: Some(tabela_mem),
            notas: nota_mem.into_iter().collect(),
        });
        sec_num += 1;
    }

    if let Some(conf) = conferencia {
        if !conf.fontes.is_empty() {
            let linhas_conf: Vec<Vec<String>> = conf
                .fontes
                .iter()
                .map(|f| {
                    let sit = match &f.diferenca_percentual {
                        Some(dp) => {
                            format!("{} ({}%)", status_conferencia_label(&f.status), dp)
                        }
                        None => status_conferencia_label(&f.status).to_string(),
                    };
                    vec![
                        f.serie.clone().unwrap_or_else(|| "—".to_string()),
                        format!(
                            "{} a {}",
                            f.de.as_deref().unwrap_or("—"),
                            f.ate.as_deref().unwrap_or("—")
                        ),
                        f.fator_atrium.clone().unwrap_or_else(|| "—".to_string()),
                        f.fator_oficial.clone().unwrap_or_else(|| "—".to_string()),
                        sit,
                    ]
                })
                .collect();
            let (tabela_conf, nota_conf) = tb.montar(
                vec![
                    col_esq("Série"),
                    col_esq("Janela"),
                    col_dir("Fator ATRIUM"),
                    col_dir("Fator Oficial"),
                    col_esq("Situação / Dif."),
                ],
                linhas_conf,
                None,
            );
            let mut notas = nota_conf.into_iter().collect::<Vec<_>>();
            for alerta in &conf.alertas {
                notas.push(limpar_texto(alerta, max_c));
            }
            secoes.push(SecaoMemorial {
                numero: sec_num,
                titulo: "Conferência Oficial de Índices (Fábrica de Cálculos · TRF3)".to_string(),
                pares: Vec::new(),
                tabela: Some(tabela_conf),
                notas,
            });
            sec_num += 1;
        }
    }

    if !resultado.fontes.is_empty() {
        let linhas_fontes: Vec<Vec<String>> = resultado
            .fontes
            .iter()
            .map(|f| {
                vec![
                    f.serie.clone(),
                    format_competence_br(&f.de),
                    format_competence_br(&f.ate),
                ]
            })
            .collect();
        let (tabela_fontes, nota_fontes) = tb.montar(
            vec![
                col_esq("Série Oficial / Origem"),
                col_esq("Competência Inicial"),
                col_esq("Competência Final"),
            ],
            linhas_fontes,
            None,
        );
        secoes.push(SecaoMemorial {
            numero: sec_num,
            titulo: "Fontes Oficiais dos Índices".to_string(),
            pares: Vec::new(),
            tabela: Some(tabela_fontes),
            notas: nota_fontes.into_iter().collect(),
        });
    }

    finalizar_memorial(MemorialCalculo {
        versao: MEMORIAL_VERSAO.to_string(),
        motor: MotorMemorial::Civel,
        badge: "PLANILHA JUDICIAL CÍVEL".to_string(),
        titulo: "Memorial de Atualização Judicial".to_string(),
        subtitulo: limpar_texto(
            &format!(
                "Atualização até {} · {}",
                format_iso_date_br(&resultado.atualizacao_ate),
                esc.nome_escritorio
            ),
            max_c,
        ),
        codigo_verificacao: String::new(),
        sha256: String::new(),
        gerado_em: opcoes
            .gerado_em
            .as_deref()
            .map(|s| limpar_texto(s.trim(), 80)),
        escritorio: esc,
        processo: proc_ctx,
        destaque,
        kpis,
        fator_previdenciario: None,
        secoes,
        avisos: Vec::new(),
        disclaimer: MEMORIAL_DISCLAIMER.to_string(),
        truncado: tb.truncado_global,
        total_linhas_originais: tb.total_linhas,
        linhas_exibidas: tb.linhas_exibidas,
    })
}

/// Gera memorial estruturado para o motor **Trabalhista**.
pub fn gerar_memorial_trabalhista(
    resultado: &TrabalhistaResult,
    opcoes: &MemorialOpcoes,
) -> Result<MemorialCalculo, MemorialError> {
    let limites = opcoes.limites.normalizados();
    let max_c = limites.max_caracteres_texto;
    let esc = limpar_escritorio(&opcoes.escritorio, max_c);
    let proc_ctx = limpar_processo(&opcoes.processo, max_c);
    let mut tb = ConstrutorTabela::new(limites);

    let r = &resultado.resumo;
    let p = &resultado.parametros;

    let destaque = DestaqueMemorial {
        eyebrow: "LÍQUIDO RESCISÓRIO A PAGAR".to_string(),
        valor_principal: limpar_texto(&format_brl_from_str(&r.liquido), max_c),
        subtitulo: limpar_texto(
            &format!(
                "{} · {} a {}",
                desligamento_label(&resultado.tipo_desligamento),
                format_iso_date_br(&resultado.admissao),
                format_iso_date_br(&resultado.desligamento)
            ),
            max_c,
        ),
        secundario_rotulo: "TOTAL DE PROVENTOS".to_string(),
        secundario_valor: limpar_texto(&format_brl_from_str(&r.proventos), max_c),
        terciario: limpar_texto(
            &format!("Descontos: {}", format_brl_from_str(&r.descontos)),
            max_c,
        ),
    };

    let kpis = vec![
        KpiMemorial {
            rotulo: "Proventos Brutos".to_string(),
            valor: format_brl_from_str(&r.proventos),
            tom: TomKpi::Destaque,
        },
        KpiMemorial {
            rotulo: "Descontos".to_string(),
            valor: format_brl_from_str(&r.descontos),
            tom: TomKpi::Alerta,
        },
        KpiMemorial {
            rotulo: "Aviso Prévio".to_string(),
            valor: format_brl_from_str(&r.aviso),
            tom: TomKpi::Neutro,
        },
        KpiMemorial {
            rotulo: "Multa FGTS".to_string(),
            valor: format_brl_from_str(&r.multa_fgts),
            tom: TomKpi::Destaque,
        },
        KpiMemorial {
            rotulo: "13º Salário".to_string(),
            valor: format_brl_from_str(&r.decimo),
            tom: TomKpi::Neutro,
        },
        KpiMemorial {
            rotulo: "Férias Proporcionais".to_string(),
            valor: format_brl_from_str(&r.ferias_proporcionais),
            tom: TomKpi::Neutro,
        },
        KpiMemorial {
            rotulo: "Férias Vencidas".to_string(),
            valor: format_brl_from_str(&r.ferias_vencidas),
            tom: TomKpi::Neutro,
        },
        KpiMemorial {
            rotulo: "Saldo de Salário".to_string(),
            valor: format_brl_from_str(&r.saldo),
            tom: TomKpi::Neutro,
        },
    ];

    let mut secoes = Vec::new();
    let mut sec_num = 1usize;

    let extras = vec![
        ("Anos completos".to_string(), p.anos_completos.to_string()),
        (
            "Aviso prévio".to_string(),
            format!("{} ({} dias)", p.aviso, p.aviso_dias),
        ),
        (
            "Projeção do aviso".to_string(),
            p.projecao_ate
                .as_deref()
                .map(format_iso_date_br)
                .unwrap_or_else(|| "Sem projeção".to_string()),
        ),
        (
            "Avos 13º / Férias".to_string(),
            format!("{}/12 e {}/12", p.avos.decimo, p.avos.ferias),
        ),
        (
            "Multa FGTS (%)".to_string(),
            format_br_pct_str(&p.multa_percentual, 2),
        ),
    ];
    if let Some(s) = secao_identificacao(sec_num, &proc_ctx, extras, limites) {
        secoes.push(s);
        sec_num += 1;
    }

    if !resultado.verbas.is_empty() {
        let linhas: Vec<Vec<String>> = resultado
            .verbas
            .iter()
            .map(|v| {
                vec![
                    if v.natureza == "desconto" {
                        "Desconto (-)".to_string()
                    } else {
                        "Provento (+)".to_string()
                    },
                    v.descricao.clone(),
                    if v.fundamento.is_empty() {
                        "—".to_string()
                    } else {
                        v.fundamento.clone()
                    },
                    format_brl_from_str(&v.valor),
                ]
            })
            .collect();
        let (tabela, nota) = tb.montar(
            vec![
                col_esq("Natureza"),
                col_esq("Verba"),
                col_esq("Fundamento Legal"),
                col_dir("Valor"),
            ],
            linhas,
            Some(vec![
                "LÍQUIDO".to_string(),
                format!(
                    "{} {}",
                    resultado.verbas.len(),
                    plural(resultado.verbas.len() as i64, "verba", "verbas")
                ),
                "Proventos menos descontos".to_string(),
                format_brl_from_str(&r.liquido),
            ]),
        );
        secoes.push(SecaoMemorial {
            numero: sec_num,
            titulo: "Discriminação de Verbas Rescisórias".to_string(),
            pares: Vec::new(),
            tabela: Some(tabela),
            notas: nota.into_iter().collect(),
        });
        sec_num += 1;
    }

    if let Some(trib) = &resultado.tributacao {
        let linhas = vec![
            vec![
                "INSS".to_string(),
                format_brl_from_str(&trib.inss.saldo),
                format_brl_from_str(&trib.inss.decimo),
            ],
            vec![
                "IRRF".to_string(),
                format_brl_from_str(&trib.irrf.saldo),
                format_brl_from_str(&trib.irrf.decimo),
            ],
            vec![
                "Redutor".to_string(),
                format_brl_from_str(&trib.redutor.saldo),
                format_brl_from_str(&trib.redutor.decimo),
            ],
        ];
        let (tabela, nota) = tb.montar(
            vec![col_esq("Tributo"), col_dir("Saldo"), col_dir("13º Salário")],
            linhas,
            None,
        );
        let mut notas = nota.into_iter().collect::<Vec<_>>();
        if !trib.fontes.is_empty() {
            notas.push(limpar_texto(
                &format!("Fontes: {}", trib.fontes.join("; ")),
                max_c,
            ));
        }
        secoes.push(SecaoMemorial {
            numero: sec_num,
            titulo: limpar_texto(
                &format!(
                    "Tributação ({} · {} dependentes · {})",
                    trib.ano, trib.dependentes, trib.metodo_saldo
                ),
                max_c,
            ),
            pares: Vec::new(),
            tabela: Some(tabela),
            notas,
        });
    }

    let avisos: Vec<String> = resultado
        .avisos
        .iter()
        .map(|a| limpar_texto(a, max_c))
        .collect();

    finalizar_memorial(MemorialCalculo {
        versao: MEMORIAL_VERSAO.to_string(),
        motor: MotorMemorial::Trabalhista,
        badge: "RESCISÃO TRABALHISTA".to_string(),
        titulo: "Memorial de Verbas Rescisórias".to_string(),
        subtitulo: limpar_texto(
            &format!(
                "{} · {}",
                desligamento_label(&resultado.tipo_desligamento),
                esc.nome_escritorio
            ),
            max_c,
        ),
        codigo_verificacao: String::new(),
        sha256: String::new(),
        gerado_em: opcoes
            .gerado_em
            .as_deref()
            .map(|s| limpar_texto(s.trim(), 80)),
        escritorio: esc,
        processo: proc_ctx,
        destaque,
        kpis,
        fator_previdenciario: None,
        secoes,
        avisos,
        disclaimer: MEMORIAL_DISCLAIMER.to_string(),
        truncado: tb.truncado_global,
        total_linhas_originais: tb.total_linhas,
        linhas_exibidas: tb.linhas_exibidas,
    })
}

/// Serializa o memorial estruturado em JSON formatado e determinístico.
pub fn memorial_para_json(memorial: &MemorialCalculo) -> Result<String, MemorialError> {
    serde_json::to_string_pretty(memorial).map_err(|e| MemorialError::new(e.to_string()))
}

const CSS_IMPRIMIVEL: &str = r#"
@page { size: A4; margin: 14mm; }
* { box-sizing: border-box; }
body { font-family: Georgia, "Times New Roman", serif; color: #1A1A1A; background: #FAF9F5; margin: 0; padding: 20px; line-height: 1.4; }
.doc { max-width: 900px; margin: 0 auto; background: #FFFFFF; border: 1px solid #DEDBD2; padding: 24px 28px; }
.cab { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #806226; padding-bottom: 12px; margin-bottom: 16px; gap: 16px; }
.eyebrow { font-family: Arial, Helvetica, sans-serif; font-size: 10px; letter-spacing: 0.08em; text-transform: uppercase; color: #806226; font-weight: 700; }
.office { font-size: 18px; font-weight: 700; margin: 2px 0; color: #181B1E; }
.sub { font-family: Arial, Helvetica, sans-serif; font-size: 11px; color: #5E5E5E; }
.badge { font-family: Arial, Helvetica, sans-serif; font-size: 10px; font-weight: 700; background: #181B1E; color: #FAF9F5; padding: 4px 8px; border-radius: 3px; white-space: nowrap; }
.hero { background: #181B1E; color: #FAF9F5; padding: 14px 18px; border-radius: 4px; display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 14px; }
.hero-val { font-family: Arial, Helvetica, sans-serif; font-size: 26px; font-weight: 700; font-variant-numeric: tabular-nums; margin: 2px 0; }
.hero-side { text-align: right; font-family: Arial, Helvetica, sans-serif; font-size: 11px; }
.kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; margin-bottom: 16px; }
.kpi { border: 1px solid #DEDBD2; background: #F8F8F8; padding: 8px 10px; border-radius: 3px; break-inside: avoid; }
.kpi.destaque { border-left: 3px solid #806226; background: #F4F1E8; }
.kpi.alerta { border-left: 3px solid #7A1B1B; background: #FAF1F1; }
.kpi-label { font-family: Arial, Helvetica, sans-serif; font-size: 10px; color: #5E5E5E; text-transform: uppercase; }
.kpi-val { font-family: Arial, Helvetica, sans-serif; font-size: 13px; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 2px; }
section { margin-top: 16px; break-inside: auto; }
h2 { font-size: 13px; color: #181B1E; border-bottom: 1px solid #C4C4C4; padding-bottom: 3px; margin: 0 0 8px 0; }
.kv { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 4px 16px; font-size: 12px; margin-bottom: 8px; }
.kv-k { font-family: Arial, Helvetica, sans-serif; font-size: 10px; color: #5E5E5E; font-weight: 700; }
table { width: 100%; border-collapse: collapse; font-size: 11px; margin-bottom: 8px; }
th, td { border-bottom: 1px solid #E2E2E2; padding: 5px 6px; vertical-align: top; }
th { font-family: Arial, Helvetica, sans-serif; font-size: 10px; text-transform: uppercase; background: #F1F1F1; border-bottom: 1px solid #6E6E6E; text-align: left; }
tbody tr:nth-child(even) { background: #F8F8F8; }
tfoot td { font-weight: 700; background: #EEE6D5; border-top: 1px solid #806226; }
.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.nota { background: #F4F1E8; border-left: 3px solid #806226; padding: 7px 10px; font-size: 11px; margin: 6px 0; break-inside: avoid; }
.aviso { background: #FAF1F1; border-left: 3px solid #7A1B1B; padding: 7px 10px; font-size: 11px; margin: 6px 0; break-inside: avoid; }
footer { margin-top: 18px; padding-top: 8px; border-top: 1px solid #C4C4C4; font-family: Arial, Helvetica, sans-serif; font-size: 10px; color: #5E5E5E; display: flex; justify-content: space-between; gap: 12px; }
@media print { body { background: #FFFFFF; padding: 0; } .doc { border: none; padding: 0; } }
"#;

fn check_html_limit(html: &str, max_bytes: usize) -> Result<(), MemorialError> {
    if html.len() > max_bytes {
        return Err(MemorialError::new(format!(
            "HTML do memorial excedeu o limite seguro de {max_bytes} bytes."
        )));
    }
    Ok(())
}

/// Renderiza um `MemorialCalculo` em documento HTML completo, imprimível (PDF via
/// navegador/Tauri), 100% escapado e protegido por CSP (`script-src 'none'`).
pub fn renderizar_memorial_html(
    memorial: &MemorialCalculo,
    opcoes: &MemorialOpcoes,
) -> Result<String, MemorialError> {
    let limites = opcoes.limites.normalizados();
    let max_bytes = limites.max_bytes_html;
    let e = |s: &str| escape_html(s);

    let mut html = String::with_capacity(8_192);
    let _ = write!(
        html,
        "<!DOCTYPE html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\">"
    );
    let _ = write!(
        html,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = write!(
        html,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; script-src 'none';\">"
    );
    let _ = write!(
        html,
        "<title>{} — {}</title>",
        e(&memorial.titulo),
        e(&memorial.escritorio.nome_escritorio)
    );
    let _ = write!(
        html,
        "<style>{CSS_IMPRIMIVEL}</style></head><body><main class=\"doc\">"
    );

    let mut sub_parts = Vec::new();
    if !memorial.escritorio.advogado.is_empty() {
        if !memorial.escritorio.oab.is_empty() {
            sub_parts.push(format!(
                "{} ({})",
                memorial.escritorio.advogado, memorial.escritorio.oab
            ));
        } else {
            sub_parts.push(memorial.escritorio.advogado.clone());
        }
    } else if !memorial.escritorio.oab.is_empty() {
        sub_parts.push(memorial.escritorio.oab.clone());
    }
    if !memorial.escritorio.slogan.is_empty() {
        sub_parts.push(memorial.escritorio.slogan.clone());
    }
    let subline = if sub_parts.is_empty() {
        "Cálculos Judiciais e Financeiros Auditáveis".to_string()
    } else {
        sub_parts.join(" · ")
    };

    let emitido = memorial
        .gerado_em
        .as_deref()
        .map(|g| format!("Emitido em {}", e(g)))
        .unwrap_or_default();

    let _ = write!(
        html,
        "<header class=\"cab\"><div><div class=\"eyebrow\">ATRIUM · MEMORIAL DE CÁLCULO</div><div class=\"office\">{}</div><div class=\"sub\">{}</div><div class=\"sub\">{}</div></div><div style=\"text-align:right\"><span class=\"badge\">{}</span><div class=\"sub\" style=\"margin-top:6px\">{}</div><div class=\"sub\">Cód. {}</div></div></header>",
        e(&memorial.escritorio.nome_escritorio),
        e(&subline),
        e(&memorial.titulo),
        e(&memorial.badge),
        emitido,
        e(&memorial.codigo_verificacao)
    );

    let _ = write!(
        html,
        "<div class=\"hero\"><div><div class=\"eyebrow\">{}</div><div class=\"hero-val\">{}</div><div class=\"sub\" style=\"color:#DEDBD2\">{}</div></div><div class=\"hero-side\"><div>{}</div><div style=\"font-size:15px;font-weight:700\">{}</div><div style=\"color:#DEDBD2\">{}</div></div></div>",
        e(&memorial.destaque.eyebrow),
        e(&memorial.destaque.valor_principal),
        e(&memorial.destaque.subtitulo),
        e(&memorial.destaque.secundario_rotulo),
        e(&memorial.destaque.secundario_valor),
        e(&memorial.destaque.terciario)
    );
    check_html_limit(&html, max_bytes)?;

    if !memorial.kpis.is_empty() {
        html.push_str("<div class=\"kpis\">");
        for kpi in &memorial.kpis {
            let cls = match kpi.tom {
                TomKpi::Neutro => "kpi",
                TomKpi::Destaque => "kpi destaque",
                TomKpi::Alerta => "kpi alerta",
            };
            let _ = write!(
                html,
                "<div class=\"{cls}\"><div class=\"kpi-label\">{}</div><div class=\"kpi-val\">{}</div></div>",
                e(&kpi.rotulo),
                e(&kpi.valor)
            );
            check_html_limit(&html, max_bytes)?;
        }
        html.push_str("</div>");
    }

    for secao in &memorial.secoes {
        let _ = write!(
            html,
            "<section><h2>{}. {}</h2>",
            secao.numero,
            e(&secao.titulo)
        );
        check_html_limit(&html, max_bytes)?;
        if !secao.pares.is_empty() {
            html.push_str("<div class=\"kv\">");
            for (k, v) in &secao.pares {
                let _ = write!(
                    html,
                    "<div><div class=\"kv-k\">{}</div><div>{}</div></div>",
                    e(k),
                    e(v)
                );
                check_html_limit(&html, max_bytes)?;
            }
            html.push_str("</div>");
        }
        if let Some(tabela) = &secao.tabela {
            html.push_str("<table><thead><tr>");
            for col in &tabela.colunas {
                let cls = match col.alinhamento {
                    AlinhamentoColuna::Direita => " class=\"num\"",
                    AlinhamentoColuna::Esquerda => "",
                };
                let _ = write!(html, "<th{cls}>{}</th>", e(&col.rotulo));
                check_html_limit(&html, max_bytes)?;
            }
            html.push_str("</tr></thead><tbody>");
            for linha in &tabela.linhas {
                html.push_str("<tr>");
                for (idx, celula) in linha.iter().enumerate() {
                    let align = tabela
                        .colunas
                        .get(idx)
                        .map(|c| c.alinhamento)
                        .unwrap_or(AlinhamentoColuna::Esquerda);
                    let cls = match align {
                        AlinhamentoColuna::Direita => " class=\"num\"",
                        AlinhamentoColuna::Esquerda => "",
                    };
                    let _ = write!(html, "<td{cls}>{}</td>", e(celula));
                    check_html_limit(&html, max_bytes)?;
                }
                html.push_str("</tr>");
                check_html_limit(&html, max_bytes)?;
            }
            html.push_str("</tbody>");
            if let Some(rodape) = &tabela.rodape {
                html.push_str("<tfoot><tr>");
                for (idx, celula) in rodape.iter().enumerate() {
                    let align = tabela
                        .colunas
                        .get(idx)
                        .map(|c| c.alinhamento)
                        .unwrap_or(AlinhamentoColuna::Esquerda);
                    let cls = match align {
                        AlinhamentoColuna::Direita => " class=\"num\"",
                        AlinhamentoColuna::Esquerda => "",
                    };
                    let _ = write!(html, "<td{cls}>{}</td>", e(celula));
                    check_html_limit(&html, max_bytes)?;
                }
                html.push_str("</tr></tfoot>");
            }
            html.push_str("</table>");
        }
        for nota in &secao.notas {
            let _ = write!(html, "<div class=\"nota\">{}</div>", e(nota));
            check_html_limit(&html, max_bytes)?;
        }
        html.push_str("</section>");
        check_html_limit(&html, max_bytes)?;
    }

    if !memorial.avisos.is_empty() {
        html.push_str("<section><h2>Avisos e Premissas</h2>");
        for aviso in &memorial.avisos {
            let _ = write!(html, "<div class=\"aviso\">{}</div>", e(aviso));
            check_html_limit(&html, max_bytes)?;
        }
        html.push_str("</section>");
    }

    let _ = write!(
        html,
        "<div class=\"nota\">{}</div>",
        e(&memorial.disclaimer)
    );

    let mut sig_parts: Vec<String> = Vec::new();
    if !memorial.escritorio.advogado.is_empty() {
        sig_parts.push(format!(
            "<strong>{}</strong>",
            e(&memorial.escritorio.advogado)
        ));
    }
    if !memorial.escritorio.oab.is_empty() {
        sig_parts.push(e(&memorial.escritorio.oab));
    }
    if !memorial.escritorio.cidade.is_empty() {
        sig_parts.push(e(&memorial.escritorio.cidade));
    }
    if !memorial.escritorio.endereco.is_empty() {
        sig_parts.push(e(&memorial.escritorio.endereco));
    }
    if !sig_parts.is_empty() {
        let _ = write!(
            html,
            "<div style=\"margin-top:16px;font-size:11px\">{}</div>",
            sig_parts.join(" · ")
        );
        check_html_limit(&html, max_bytes)?;
    }

    let _ = write!(
        html,
        "<footer><span>ATRIUM Gestão Jurídica · Documento sujeito à conferência humana.</span><span>Verificação: {} · SHA-256: {}</span></footer>",
        e(&memorial.codigo_verificacao),
        e(&memorial.sha256)
    );
    html.push_str("</main></body></html>");

    check_html_limit(&html, max_bytes)?;
    Ok(html)
}
