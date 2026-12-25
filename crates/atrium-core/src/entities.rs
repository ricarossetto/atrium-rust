//! Entidades de domínio do ATRIUM (schema 12).
//!
//! Cada entidade guarda os campos principais tipados com os nomes JSON do
//! Senda (`camelCase`) e um mapa de extensões (`extra`, achatado na
//! serialização) para preservar campos compatíveis não modelados — o estado
//! do Senda carrega muitos campos opcionais por coleção, e nenhum deles pode
//! ser perdido ao round-trip.
//!
//! Convenções de escopo/privacidade (ver `privacy`):
//! - `scope == "private"` com `privateOwnerUserId` (ou `ownerUserId`) é
//!   visível somente ao dono;
//! - `captureSuppressed == true` oculta o registro de qualquer leitura;
//! - segredo de justiça é sinalizado por `secrecy`/`restricted` (e chaves
//!   equivalentes em `extra`) e mascara nomes/partes na exibição.

use crate::error::{CoreError, Result};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

/// Extensões JSON preservadas de cada registro.
pub type ExtraFields = Map<String, Value>;

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_empty_str(s: &str) -> bool {
    s.is_empty()
}

/// Verdadeiro quando o campo opcional está presente e não vazio.
fn present_str(s: &Option<String>) -> bool {
    matches!(s, Some(v) if !v.trim().is_empty())
}

/// Aceita número, o texto decimal gravado pelo cadastro (`"1500.50"`) e valor
/// ausente (`null`), cujo original fica nos campos preservados.
fn deserialize_amount<'de, D>(deserializer: D) -> std::result::Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    match Value::deserialize(deserializer)? {
        Value::Null => Some(0.0),
        Value::Number(number) => number.as_f64(),
        Value::String(text) if text.trim().is_empty() => Some(0.0),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
    .ok_or_else(|| D::Error::custom("valor financeiro inválido"))
}

fn serialize_amount<S>(value: &f64, serializer: S) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if value.is_finite()
        && value.fract() == 0.0
        && *value >= i64::MIN as f64
        && *value <= i64::MAX as f64
    {
        serializer.serialize_i64(*value as i64)
    } else {
        serializer.serialize_f64(*value)
    }
}

fn deserialize_optional_string_or_number<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        Some(other) => Err(D::Error::custom(format!(
            "Valor de expiração inválido: {other}"
        ))),
    }
}

fn deserialize_treatment_status<'de, D>(
    deserializer: D,
) -> std::result::Result<TreatmentStatus, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    match raw {
        None => Ok(TreatmentStatus::Untreated),
        Some(status) => TreatmentStatus::from_senda_str(&status).ok_or_else(|| {
            D::Error::custom(format!(
                "Estado de tratamento de publicação inválido: \"{status}\"."
            ))
        }),
    }
}

/// Concessão de acesso temporário a um processo (`accessGrants` do Senda).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessGrant {
    /// Usuário beneficiado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Expiração em ISO 8601, data `AAAA-MM-DD` ou época Unix em
    /// milissegundos (número ou texto), quando declarada.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_string_or_number"
    )]
    pub expires_at: Option<String>,
    /// Expiração em milissegundos desde a época Unix, quando declarada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    /// Campos adicionais (motivo, quem concedeu, data da concessão etc.).
    #[serde(flatten)]
    pub extra: ExtraFields,
}

/// Processo judicial do acervo.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Processo {
    /// Identificador no acervo.
    #[serde(default)]
    pub id: String,
    /// Número do processo (CNJ formatado ou número legado livre).
    #[serde(default, alias = "processNumber")]
    pub number: String,
    /// Cliente principal (nome textual ou referência de exibição).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub client: String,
    /// Contato-cliente vinculado, quando houver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_id: Option<String>,
    /// Tribunal/órgão de exibição.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub court: String,
    /// Situação cadastral do processo.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub status: String,
    /// Responsável textual histórico.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub responsible: String,
    /// Usuários responsáveis pelo processo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub responsible_user_ids: Vec<String>,
    /// Equipes às quais o processo está atribuído.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assigned_team_ids: Vec<String>,
    /// Concessões temporárias de acesso.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_grants: Vec<AccessGrant>,
    /// Números CNJ originais vinculados (redistribuição/recurso delegado),
    /// normalizados, deduplicados e limitados a 10 pelo cadastro.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origin_numbers: Vec<String>,
    /// Escopo: `"office"` (padrão) ou `"private"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Dono quando o processo é particular.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_owner_user_id: Option<String>,
    /// Dono alternativo (compatibilidade com registros legados).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    /// Espaço de trabalho (multitenancy), quando informado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Suprimido da captura: invisível para todos.
    #[serde(default, skip_serializing_if = "is_false")]
    pub capture_suppressed: bool,
    /// Segredo de justiça (máscara de nomes/partes na exibição).
    #[serde(default, skip_serializing_if = "is_false")]
    pub secrecy: bool,
    /// Acesso restrito sinalizado pela fonte (equivalente a segredo).
    #[serde(default, skip_serializing_if = "is_false")]
    pub restricted: bool,
    /// Campos adicionais preservados do Senda.
    #[serde(flatten)]
    pub extra: ExtraFields,
}

/// Estado de tratamento interno de uma publicação.
///
/// É triagem do escritório e é **separado** de leitura (`unread`) e de
/// ciência judicial: tratar no ATRIUM nunca é ciência no tribunal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreatmentStatus {
    /// Ainda não triada.
    #[serde(rename = "untreated")]
    #[default]
    Untreated,
    /// Em análise.
    #[serde(rename = "in_review")]
    InReview,
    /// Tratada (providência definida internamente).
    #[serde(rename = "treated")]
    Treated,
    /// Descartada internamente.
    #[serde(rename = "discarded")]
    Discarded,
}

impl TreatmentStatus {
    /// Nome JSON do estado no Senda.
    pub fn as_str(&self) -> &'static str {
        match self {
            TreatmentStatus::Untreated => "untreated",
            TreatmentStatus::InReview => "in_review",
            TreatmentStatus::Treated => "treated",
            TreatmentStatus::Discarded => "discarded",
        }
    }

    /// Converte o nome JSON; `None` para valores desconhecidos.
    pub fn from_senda_str(value: &str) -> Option<Self> {
        match value {
            "untreated" => Some(TreatmentStatus::Untreated),
            "in_review" => Some(TreatmentStatus::InReview),
            "treated" => Some(TreatmentStatus::Treated),
            "discarded" => Some(TreatmentStatus::Discarded),
            _ => None,
        }
    }

    /// Conta como pendência de triagem (não tratada nem descartada).
    pub fn is_pending(&self) -> bool {
        matches!(self, TreatmentStatus::Untreated | TreatmentStatus::InReview)
    }
}

impl std::fmt::Display for TreatmentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ação oficial de tratamento de publicação (rotas do Senda).
///
/// A triagem interna é separada de leitura (`unread`) e de ciência judicial:
/// nenhuma ação aqui cria ciência, prazo, tarefa ou compromisso.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreatmentAction {
    /// Inicia a análise (`untreated → in_review`).
    StartReview,
    /// Marca como tratada (`untreated|in_review → treated`).
    MarkTreated,
    /// Descarta (`untreated|in_review → discarded`).
    Discard,
    /// Reabre uma publicação tratada (`treated → in_review`).
    Reopen,
    /// Restaura uma publicação descartada (`discarded → untreated`).
    Restore,
}

impl TreatmentAction {
    /// Nome JSON da ação.
    pub fn as_str(&self) -> &'static str {
        match self {
            TreatmentAction::StartReview => "start_review",
            TreatmentAction::MarkTreated => "mark_treated",
            TreatmentAction::Discard => "discard",
            TreatmentAction::Reopen => "reopen",
            TreatmentAction::Restore => "restore",
        }
    }

    /// Converte o nome JSON; `None` para ação desconhecida.
    pub fn from_senda_str(value: &str) -> Option<Self> {
        match value {
            "start_review" => Some(TreatmentAction::StartReview),
            "mark_treated" => Some(TreatmentAction::MarkTreated),
            "discard" => Some(TreatmentAction::Discard),
            "reopen" => Some(TreatmentAction::Reopen),
            "restore" => Some(TreatmentAction::Restore),
            _ => None,
        }
    }
}

/// Publicação / intimação recebida de uma fonte oficial ou cadastro manual.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Publicacao {
    /// Identificador interno do acervo.
    #[serde(default)]
    pub id: String,
    /// Identificador na fonte (`djen:…`, `eproc:…`, `domicilio:…`, `pje:…`).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub external_id: String,
    /// Tipo/fonte do registro (`djen`, `eproc`, …) quando declarado.
    #[serde(default, skip_serializing_if = "is_empty_str", rename = "type")]
    pub pub_type: String,
    /// Fonte normalizada, quando declarada separadamente de `type`.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub source: String,
    /// Título/ato resumido.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub title: String,
    /// Evento/ato da fonte, usado na identidade de fusão.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub event: String,
    /// Texto oficial resumido da publicação.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub text: String,
    /// Descrição alternativa do conteúdo.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub description: String,
    /// Número do processo vinculado (texto).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub process: String,
    /// Processo vinculado por identificador.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<String>,
    /// Cliente resolvido pela cadeia oficial (sem inferência difusa).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub client: String,
    /// Contato-cliente vinculado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_id: Option<String>,
    /// Data de publicação derivada (DJEN: primeiro dia útil seguinte à
    /// disponibilização) ou data da fonte para as demais origens.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub published_at: String,
    /// Data de disponibilização declarada pela fonte (schema 12, DJEN).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disponibilizado_em: Option<String>,
    /// Data em que a fonte reportou o registro (eproc/PJe/Domicílio).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reported_at: Option<String>,
    /// Data de coleta local.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_collected_at: Option<String>,
    /// Data de criação do registro no acervo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Última alteração do registro.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// Estado de triagem interna (separado de leitura e de ciência).
    /// Ausente ou `null` equivale a `untreated` (comportamento do Senda).
    #[serde(default, deserialize_with = "deserialize_treatment_status")]
    pub treatment_status: TreatmentStatus,
    /// Quando a triagem foi iniciada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treatment_started_at: Option<String>,
    /// Quem iniciou a triagem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treatment_started_by: Option<String>,
    /// Quando marcada como tratada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treated_at: Option<String>,
    /// Quem marcou como tratada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treated_by: Option<String>,
    /// Quando descartada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discarded_at: Option<String>,
    /// Quem descartou.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discarded_by: Option<String>,
    /// Nota interna de triagem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treatment_note: Option<String>,
    /// Origem do tratamento (rota oficial, conclusão de tarefa etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treatment_source: Option<String>,
    /// Tarefa que concluiu a triagem, quando aplicável.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treatment_task_id: Option<String>,
    /// Não lida pelo usuário (leitura é separada do tratamento).
    #[serde(default, skip_serializing_if = "is_false")]
    pub unread: bool,
    /// Tarefas vinculadas à publicação.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_task_ids: Vec<String>,
    /// Providências vinculadas (tarefas, compromissos, notas, vínculos).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_work_actions: Vec<Value>,
    /// Notas de trabalho registradas na publicação.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub work_notes: Vec<Value>,
    /// Escopo: `"office"` (padrão) ou `"private"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Dono quando a publicação é particular.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_owner_user_id: Option<String>,
    /// Dono alternativo (compatibilidade).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    /// Suprimida da captura: invisível para todos.
    #[serde(default, skip_serializing_if = "is_false")]
    pub capture_suppressed: bool,
    /// Segredo de justiça / acesso restrito sinalizado pela fonte.
    #[serde(default, skip_serializing_if = "is_false")]
    pub restricted: bool,
    /// Segredo de justiça declarado explicitamente (sinônimo de `restricted`
    /// para leitura mascarada).
    #[serde(default, skip_serializing_if = "is_false")]
    pub secrecy: bool,
    /// Já absorvida por outra publicação (alias reversível, nunca removida).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
    /// Quando a fusão ocorreu.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_at: Option<String>,
    /// Motivo da fusão (ex.: `duplicate-identity`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_reason: Option<String>,
    /// Identificadores alternativos absorvidos na fusão.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_aliases: Vec<String>,
    /// Prazo vigente **somente** quando declarado pela fonte oficial
    /// (modos auto/manual) ou confirmado por pessoa. Nunca inferido de texto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
    /// Prazo fatal explícito (somente humano). Nunca inferido.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fatal_deadline: Option<String>,
    /// Origem do prazo vigente (`eproc`, `pje`, `conferencia`, manual etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_source: Option<String>,
    /// Data de prazo declarada pela fonte oficial (referência declarada).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reported_deadline_at: Option<String>,
    /// Fonte que declarou a data de prazo acima.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reported_deadline_source: Option<String>,
    /// Referência de ciência declarada pela fonte. **Nunca** é prazo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_final_ciencia: Option<String>,
    /// Referência de ciência unificada na fusão. **Nunca** é prazo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_deadline_at: Option<String>,
    /// Campos adicionais preservados do Senda.
    #[serde(flatten)]
    pub extra: ExtraFields,
}

impl Publicacao {
    /// Chave estável do registro: `id` quando presente, senão `externalId`
    /// (mesma regra de `recordKey` do Senda).
    pub fn record_key(&self) -> String {
        let id = self.id.trim();
        if !id.is_empty() {
            return id.to_string();
        }
        self.external_id.trim().to_string()
    }

    /// Chave da fonte (`externalId`, caindo para `id`), usada em identidade.
    pub fn source_key(&self) -> String {
        let ext = self.external_id.trim();
        if !ext.is_empty() {
            return ext.to_string();
        }
        self.id.trim().to_string()
    }

    /// Verdadeiro quando a publicação está absorvida por outra (alias).
    pub fn is_alias(&self) -> bool {
        self.merged_into
            .as_deref()
            .is_some_and(|target| !target.trim().is_empty())
    }

    /// Aplica uma ação oficial de tratamento com ator, instante e nota
    /// explícitos, espelhando a autoridade do servidor do Senda.
    ///
    /// Regras: `untreated → start_review`, `untreated|in_review →
    /// mark_treated|discard`, `treated → reopen`, `discarded → restore`.
    /// Esta função **não** cria tarefa, prazo, compromisso ou ciência
    /// judicial. `mark_treated` limpa `unread` (leitura é distinta, mas a
    /// rota oficial também marca lida); as demais ações não alteram `unread`.
    pub fn apply_treatment_action(
        &mut self,
        action: TreatmentAction,
        actor: &str,
        at: &str,
        note: Option<&str>,
    ) -> Result<()> {
        let from = self.treatment_status;
        let normalized_note = note.map(str::trim).filter(|s| !s.is_empty());
        // Rota oficial do Senda: `mark_treated` em publicação já tratada, sem
        // nota, é idempotente e apenas garante que ela esteja lida.
        if from == TreatmentStatus::Treated
            && action == TreatmentAction::MarkTreated
            && normalized_note.is_none()
        {
            self.unread = false;
            return Ok(());
        }
        let valid = matches!(
            (from, action),
            (TreatmentStatus::Untreated, TreatmentAction::StartReview)
                | (TreatmentStatus::Untreated, TreatmentAction::MarkTreated)
                | (TreatmentStatus::Untreated, TreatmentAction::Discard)
                | (TreatmentStatus::InReview, TreatmentAction::MarkTreated)
                | (TreatmentStatus::InReview, TreatmentAction::Discard)
                | (TreatmentStatus::Treated, TreatmentAction::Reopen)
                | (TreatmentStatus::Discarded, TreatmentAction::Restore)
        );
        if !valid {
            return Err(CoreError::Treatment(format!(
                "Transição inválida: ação \"{}\" não é permitida para publicação com status \"{}\".",
                action.as_str(),
                from.as_str()
            )));
        }
        match action {
            TreatmentAction::StartReview => {
                self.treatment_status = TreatmentStatus::InReview;
                if self.treatment_started_at.is_none() {
                    self.treatment_started_at = Some(at.to_string());
                    self.treatment_started_by = Some(actor.to_string());
                }
                self.discarded_at = None;
                self.discarded_by = None;
                self.treated_at = None;
                self.treated_by = None;
                self.treatment_source = None;
                self.treatment_task_id = None;
            }
            TreatmentAction::MarkTreated => {
                self.treatment_status = TreatmentStatus::Treated;
                self.unread = false;
                self.treated_at = Some(at.to_string());
                self.treated_by = Some(actor.to_string());
                self.discarded_at = None;
                self.discarded_by = None;
                self.treatment_source = None;
                self.treatment_task_id = None;
                self.treatment_note = normalized_note.map(str::to_string);
            }
            TreatmentAction::Discard => {
                self.treatment_status = TreatmentStatus::Discarded;
                self.discarded_at = Some(at.to_string());
                self.discarded_by = Some(actor.to_string());
                self.treated_at = None;
                self.treated_by = None;
                self.treatment_source = None;
                self.treatment_task_id = None;
                self.treatment_note = normalized_note.map(str::to_string);
            }
            TreatmentAction::Reopen => {
                self.treatment_status = TreatmentStatus::InReview;
                self.treatment_started_at = Some(at.to_string());
                self.treatment_started_by = Some(actor.to_string());
                self.treated_at = None;
                self.treated_by = None;
                self.treatment_note = None;
                self.treatment_source = None;
                self.treatment_task_id = None;
                self.discarded_at = None;
                self.discarded_by = None;
            }
            TreatmentAction::Restore => {
                self.treatment_status = TreatmentStatus::Untreated;
                self.discarded_at = None;
                self.discarded_by = None;
                self.treated_at = None;
                self.treated_by = None;
                self.treatment_note = None;
                self.treatment_source = None;
                self.treatment_task_id = None;
                // O Senda preserva o histórico de quem iniciou a análise ao
                // restaurar uma publicação descartada.
            }
        }
        self.updated_at = Some(at.to_string());
        Ok(())
    }

    /// Aplica uma transição de triagem com ator e instante explícitos.
    ///
    /// Atalho sobre [`Publicacao::apply_treatment_action`] para alvos diretos:
    /// `untreated → in_review|treated|discarded`, `in_review → treated|discarded`,
    /// `treated → in_review` (reabertura) e `discarded → untreated` (restauração).
    /// Esta função **não** cria tarefa, prazo, compromisso ou ciência e **não**
    /// altera o estado de leitura (`unread`): a rota oficial que marca lida usa
    /// [`Publicacao::apply_treatment_action`] diretamente.
    pub fn transition_treatment(
        &mut self,
        to: TreatmentStatus,
        actor: &str,
        at: &str,
    ) -> Result<()> {
        let unread = self.unread;
        let action = match (self.treatment_status, to) {
            (TreatmentStatus::Untreated, TreatmentStatus::InReview) => TreatmentAction::StartReview,
            (TreatmentStatus::Untreated, TreatmentStatus::Treated)
            | (TreatmentStatus::InReview, TreatmentStatus::Treated) => TreatmentAction::MarkTreated,
            (TreatmentStatus::Untreated, TreatmentStatus::Discarded)
            | (TreatmentStatus::InReview, TreatmentStatus::Discarded) => TreatmentAction::Discard,
            (TreatmentStatus::Treated, TreatmentStatus::Treated) => TreatmentAction::MarkTreated,
            (TreatmentStatus::Treated, TreatmentStatus::InReview) => TreatmentAction::Reopen,
            (TreatmentStatus::Discarded, TreatmentStatus::Untreated) => TreatmentAction::Restore,
            (from, target) => {
                return Err(CoreError::Treatment(format!(
                    "Transição de tratamento inválida: \"{}\" → \"{}\".",
                    from.as_str(),
                    target.as_str()
                )));
            }
        };
        self.apply_treatment_action(action, actor, at, None)?;
        self.unread = unread;
        Ok(())
    }
}

/// Tarefa do escritório (inclui prazos cadastrados explicitamente).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tarefa {
    /// Identificador.
    #[serde(default)]
    pub id: String,
    /// Título.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub title: String,
    /// Descrição/orientações.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub description: String,
    /// Etapa no fluxo (ex.: `triagem`, `concluida`).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub status: String,
    /// Prioridade (`normal`, `alta` etc.).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub priority: String,
    /// Prazo vigente: somente fonte oficial aplicada ou confirmação humana.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
    /// Prazo fatal explícito. Nunca inferido.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fatal_deadline: Option<String>,
    /// Origem do prazo vigente.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_source: Option<String>,
    /// Data declarada pela fonte oficial de referência.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reported_deadline_at: Option<String>,
    /// Confirmação humana do prazo/solicitação, quando houver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_confirmed_at: Option<String>,
    /// Quem confirmou humanamente.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_confirmed_by: Option<String>,
    /// Responsável textual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responsible: Option<String>,
    /// Responsáveis textuais.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub responsibles: Vec<String>,
    /// Responsável por identificador de usuário.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee_user_id: Option<String>,
    /// Seguidores por identificador.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub follower_user_ids: Vec<String>,
    /// Número do processo vinculado (texto).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub process: String,
    /// Processo vinculado por identificador.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<String>,
    /// Publicação de origem por identificador interno.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intimation_id: Option<String>,
    /// Publicação de origem (chave da fonte).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_intimation_id: Option<String>,
    /// Publicação de origem (nome legado).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_id: Option<String>,
    /// Cliente textual confirmado.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub client: String,
    /// Ativa no fluxo; `false` quando absorvida por consolidação reversível.
    #[serde(default = "default_true")]
    pub active: bool,
    /// Escopo: `"office"` (padrão) ou `"private"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Dono quando particular.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_owner_user_id: Option<String>,
    /// Dono alternativo (compatibilidade).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    /// Suprimida da captura.
    #[serde(default, skip_serializing_if = "is_false")]
    pub capture_suppressed: bool,
    /// Campos adicionais preservados do Senda.
    #[serde(flatten)]
    pub extra: ExtraFields,
}

fn default_true() -> bool {
    true
}

impl Tarefa {
    /// Verdadeiro quando a tarefa está ativa no fluxo (`active != false` e
    /// sem absorção registrada).
    pub fn is_active_flow(&self) -> bool {
        if !self.active {
            return false;
        }
        !matches!(self.extra.get("absorbedInto"), Some(Value::String(s)) if !s.trim().is_empty())
    }

    /// Tem prazo vigente declarado/confirmado (nunca inferido de texto).
    pub fn has_deadline(&self) -> bool {
        present_str(&self.deadline)
    }

    /// Verdadeiro quando o estado é terminal (concluída/arquivada/cancelada).
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.status.trim().to_ascii_lowercase().as_str(),
            "concluida" | "concluido" | "arquivada" | "arquivado" | "finalizada" | "cancelada"
        )
    }

    /// Verdadeiro quando a tarefa está concluída (`status == "concluida"`).
    pub fn is_done(&self) -> bool {
        self.status.trim() == "concluida"
    }

    /// Publicações referenciadas por vínculo (id interno ou identidade da fonte).
    pub fn linked_publication_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = Vec::new();
        for value in [
            self.intimation_id.as_deref(),
            self.source_intimation_id.as_deref(),
            self.publication_id.as_deref(),
            self.extra.get("intimationKey").and_then(Value::as_str),
        ]
        .into_iter()
        .flatten()
        {
            let trimmed = value.trim();
            if !trimmed.is_empty() && !ids.iter().any(|item| item == trimmed) {
                ids.push(trimmed.to_string());
            }
        }
        ids
    }
}

/// Contato/telefone de relacionamento (CRM).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contato {
    /// Identificador.
    #[serde(default)]
    pub id: String,
    /// Nome.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub name: String,
    /// E-mail.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub email: String,
    /// Telefone.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub phone: String,
    /// Tipo/papel do contato (ex.: `cliente`).
    #[serde(default, skip_serializing_if = "is_empty_str", rename = "type")]
    pub contact_type: String,
    /// Números de processos relacionados.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_process_numbers: Vec<String>,
    /// Escopo: `"office"` (padrão) ou `"private"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Dono quando particular.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_owner_user_id: Option<String>,
    /// Dono alternativo (compatibilidade).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    /// Suprimido da captura.
    #[serde(default, skip_serializing_if = "is_false")]
    pub capture_suppressed: bool,
    /// Campos adicionais preservados do Senda.
    #[serde(flatten)]
    pub extra: ExtraFields,
}

/// Compromisso de agenda.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Compromisso {
    /// Identificador.
    #[serde(default)]
    pub id: String,
    /// Título.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub title: String,
    /// Data (`AAAA-MM-DD` ou ISO).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub date: String,
    /// Horário.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Situação (ex.: `agendado`).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub status: String,
    /// Observações.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub notes: String,
    /// Número do processo vinculado (texto).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub process: String,
    /// Processo vinculado por identificador.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<String>,
    /// Cliente textual confirmado.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub client: String,
    /// Escopo: `"office"` (padrão) ou `"private"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Dono quando particular.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_owner_user_id: Option<String>,
    /// Dono alternativo (compatibilidade).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    /// Suprimido da captura.
    #[serde(default, skip_serializing_if = "is_false")]
    pub capture_suppressed: bool,
    /// Campos adicionais preservados do Senda.
    #[serde(flatten)]
    pub extra: ExtraFields,
}

/// Lançamento financeiro do escritório (`officeExpenses`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LancamentoFinanceiro {
    /// Identificador.
    #[serde(default)]
    pub id: String,
    /// Descrição.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub description: String,
    /// Valor (número JSON; aritmética monetária exata é de `atrium-calculos`).
    /// Sempre serializado, inclusive `0`, para preservar o round-trip válido.
    #[serde(
        default,
        deserialize_with = "deserialize_amount",
        serialize_with = "serialize_amount"
    )]
    pub amount: f64,
    /// Situação: `pendente`, `pago` ou `reembolsado`.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub status: String,
    /// Etiquetas (máx. 8, cada uma com até 32 caracteres).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Observações (máx. 2.000 caracteres).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub notes: String,
    /// Escopo: `"office"` (padrão) ou `"private"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Dono quando particular.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_owner_user_id: Option<String>,
    /// Dono alternativo (compatibilidade com registros legados).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    /// Processo vinculado (identificador), quando declarado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<String>,
    /// Autor do lançamento por identificador.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_user_id: Option<String>,
    /// Suprimido da captura.
    #[serde(default, skip_serializing_if = "is_false")]
    pub capture_suppressed: bool,
    /// Campos adicionais preservados do Senda.
    #[serde(flatten)]
    pub extra: ExtraFields,
}

/// Cálculo salvo (tipos `civel`, `trabalhista`, `previdenciario`).
///
/// `entrada` e `resultado` permanecem JSON genérico: o domínio numérico
/// pertence ao crate `atrium-calculos`. Os limites de armazenamento são
/// aplicados em `state`/`calculations`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CalculoSalvo {
    /// Identificador (máx. 80 caracteres).
    #[serde(default)]
    pub id: String,
    /// Tipo: `civel`, `trabalhista` ou `previdenciario`.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub tipo: String,
    /// Título (máx. 160 caracteres).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub titulo: String,
    /// Situação (ex.: `rascunho`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Entrada do cálculo.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub entrada: Value,
    /// Resultado (pode ser nulo em rascunho).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resultado: Option<Value>,
    /// Criação.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Autor textual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Escopo: `"office"` (padrão) ou `"private"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Dono quando particular.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_owner_user_id: Option<String>,
    /// Dono alternativo (compatibilidade).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    /// Autor por identificador (visibilidade quando particular).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_user_id: Option<String>,
    /// Suprimido da captura.
    #[serde(default, skip_serializing_if = "is_false")]
    pub capture_suppressed: bool,
    /// Campos adicionais preservados do Senda.
    #[serde(flatten)]
    pub extra: ExtraFields,
}

/// Fonte/integração monitorada (DJEN, DataJud, eproc, INPI etc.).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fonte {
    /// Identificador estável.
    #[serde(default)]
    pub id: String,
    /// Nome de exibição.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub name: String,
    /// Sigla curta.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub short: String,
    /// Método de integração.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub method: String,
    /// Situação (`planned`, `ok`, `off` etc.).
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub status: String,
    /// Última verificação.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check: Option<String>,
    /// Detalhe operacional.
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub detail: String,
    /// Campos adicionais preservados do Senda.
    #[serde(flatten)]
    pub extra: ExtraFields,
}
