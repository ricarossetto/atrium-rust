//! Núcleo de domínio e contratos compartilhados do ATRIUM em Rust.
//!
//! Este crate concentra o modelo de estado e as regras de domínio portadas do
//! ATRIUM Senda (v3.5.1, schema de estado 12): processos, publicações,
//! tarefas, contatos, agenda, lançamentos financeiros, cálculos salvos,
//! fontes/integrações, numeração CNJ, papéis/permissões, privacidade e
//! segredo de justiça, fusão/deduplicação de publicações, regras de prazo,
//! calendário de dias úteis/suspensões e busca full-text determinística.
//!
//! Não faz rede, disco, relógio de sistema nem efeitos colaterais.
//!
//! # Contrato de estado (JSON, schema 12)
//!
//! O estado persistido é um objeto JSON com nomes em `camelCase`. Os campos
//! principais estão documentados em [`state::AppState`], e o exemplo mínimo
//! abaixo é válido em [`state::validate_state`]:
//!
//! ```json
//! {
//!   "schemaVersion": 12,
//!   "dataVersion": 12,
//!   "appVersion": "3.5.1",
//!   "terms": [],
//!   "sources": [],
//!   "intimations": [],
//!   "tasks": [],
//!   "processes": [],
//!   "agenda": [],
//!   "contacts": [],
//!   "documents": [],
//!   "calculations": [],
//!   "officeExpenses": [],
//!   "officeRecurringExpenses": [],
//!   "officeImportRules": [],
//!   "audit": [],
//!   "customPrompts": [],
//!   "customLinks": [],
//!   "communications": [],
//!   "settings": {},
//!   "configuration": {},
//!   "migrationHistory": []
//! }
//! ```
//!
//! Regras principais:
//! - `schemaVersion` > 12 é erro [`CoreError::FutureSchema`] (HTTP 422);
//!   ausência de versão equivale ao schema legado 1; `version` é aceito como
//!   alias legado de `schemaVersion`.
//! - Chaves perigosas de poluição de protótipo (`__proto__`, `constructor`,
//!   `prototype`) são rejeitadas em qualquer profundidade e removidas pela
//!   sanitização ([`state::sanitize_value`]/[`state::sanitize_state`]).
//! - Coleções são arrays de até 100.000 itens; `calculations` tem teto de 200
//!   registros de 150.000 caracteres cada, com compactação da memória mensal
//!   acima do limite sinalizando `memoriaCompactada` sem alterar totais.
//! - Campos desconhecidos são preservados nas extensões (`extra`) das
//!   entidades e no mapa [`state::AppState::extra`], garantindo round-trip
//!   compatível com o Senda.
//!
//! # Invariantes de domínio
//!
//! - Tratamento de publicação (`untreated`/`in_review`/`treated`/`discarded`)
//!   é triagem interna e separado de leitura (`unread`) e de ciência judicial.
//! - Registo particular (`scope: "private"` ou dono declarado) é visível
//!   somente ao dono e nunca vira pendência de terceiros.
//! - Segredo de justiça mascara nomes/partes/dados sensíveis na exibição.
//! - Prazo só nasce de data declarada por fonte oficial (eproc/PJe no modo
//!   `auto`; no modo `manual` é referência) ou de confirmação humana;
//!   `dataFinalCiencia` nunca é prazo e nenhum texto é interpretado por
//!   regex/heurística.
//! - Fusão de publicações usa identidades estáveis e aliases reversíveis
//!   (`mergedInto`), sem remoção física e preservando vínculos múltiplos.
//! - A busca full-text é derivada do estado, determinística e filtrada por
//!   tipo, escopo e permissão.

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-core";

pub mod access_policy;
pub mod act_remedies;
pub mod calculations;
pub mod calendar;
pub mod cnj;
pub mod contacts;
pub mod deadline;
pub mod duplicate_review;
pub mod entities;
pub mod error;
pub mod financial_triage_suggestions;
pub mod item_ids;
pub mod links;
pub mod merge;
pub mod monitoring_scope;
pub mod office_insights;
pub mod privacy;
pub mod process_rows;
pub mod projection;
pub mod publication_action_map;
pub mod publication_funnel_weekly;
pub mod record_rules;
pub mod recurrence;
pub mod roles;
pub mod search;
pub mod source_status;
pub mod state;
pub mod task_assignees;
pub mod task_context_brief;
pub mod task_duplicate_review;
pub mod task_insights;
pub mod task_playbook;
pub mod task_risk_suggestions;
pub mod task_triage_suggestions;
pub mod tasks;
pub mod text;

pub use access_policy::{
    AccessDecision, AccessPolicy, AccessPrincipal, AccessReason, RecordAccess,
};
pub use act_remedies::{
    act_kind_label, build_act_remedies, classify_act, detect_branch, find_model,
    related_base_titles, ActClassification, ActRemedies, ActRemedyItem,
};
pub use calculations::{
    compact_resultado, sanitize_calculation_record, sanitize_calculations, summarize_calculation,
    validate_calculation_record, CalculationSummary, CALCULATION_TYPES, MAX_CALCULATIONS,
    MAX_RECORD_CHARS,
};
pub use calendar::{
    derive_publication_date, is_business_day, is_valid_date_only, next_business_day,
    normalize_suspension, normalize_suspensions, suspension_for_date, Suspension,
};
pub use cnj::{
    clean_cnj, compute_check_digits, describe, format_cnj, is_valid_cnj, normalize_cnj,
    normalize_origin_numbers, parse_segments, suggest_correction, CnjDegree, CnjDescription,
    CnjSegments,
};
pub use contacts::{
    apply_contact_auto_links, document_digits, is_client_role, is_generic_client_name,
    normalize_contact_name, plan_contact_auto_links, ContactAmbiguity, ContactAutoLinkOutcome,
    ContactAutoLinkPlan, ContactLink, ContactLinkKind, ContactSkipped,
};
pub use deadline::{
    active_deadline_policy, apply_resolved_deadline_to_publication,
    apply_resolved_deadline_to_task, deadline_from_notice_date, effective_publication_deadline,
    effective_task_deadline, has_source_owned_deadline, infer_deadline_from_text,
    publication_deadline_declaration, resolve_effective_deadline, source_deadline_reference,
    task_deadline_declaration, DeadlineMode, DeadlineOrigin, HumanConfirmation, NoticeDate,
    ResolvedDeadline, SourceDeadlineDeclaration, AUTO_APPLIED_DEADLINE_SOURCES,
    SOURCE_DECLARED_DEADLINE_SOURCES,
};
pub use duplicate_review::{
    duplicate_review_pairs, duplicate_review_pending, normalize_duplicate_review_store, pair_key,
    prune_duplicate_review_store, upsert_duplicate_review_entry, DuplicateReviewPair,
    PendingDuplicateReviewPair, DUPLICATE_REVIEW_BATCH_LIMIT, DUPLICATE_REVIEW_LIMIT,
    DUPLICATE_REVIEW_VERSION,
};
pub use entities::{
    AccessGrant, CalculoSalvo, Compromisso, Contato, Fonte, LancamentoFinanceiro, Processo,
    Publicacao, Tarefa, TreatmentAction, TreatmentStatus,
};
pub use error::{CoreError, Result};
pub use financial_triage_suggestions::{
    collect_financial_records, financial_triage_key, financial_triage_pending,
    financial_triage_targets, financial_triage_text, is_financial_bucket,
    is_financial_triage_eligible, normalize_financial_triage_store, prune_financial_triage_store,
    record_from_office_expense, upsert_financial_triage_entry, FinancialTriageTarget,
    FINANCIAL_BUCKETS, FINANCIAL_TRIAGE_BATCH_LIMIT, FINANCIAL_TRIAGE_LIMIT,
    FINANCIAL_TRIAGE_VERSION,
};
pub use merge::{
    absorbed_intimation_keys, add_days_iso, choose_keeper, compute_identity, dedupe_publications,
    dedupe_state, fallback_candidates, group_auto_merge, keeper_score, merge_pair,
    near_date_candidates, resolve_publication_alias, select_new_publication_events, DuplicateGroup,
    FallbackCandidate, IntimationIdentity, MergeAlias, MergeConflictInfo, MergePlan, MergeRecord,
    MergeReport, NearDateCandidate, TaskLinkRewrite, DATE_TOLERANCE_DAYS, DUPLICATE_REASON,
};
pub use monitoring_scope::{
    apply_monitoring_scopes, format_monitored_process_number, has_office_term_evidence,
    is_process_monitoring_term, matches_term_evidence, monitoring_term_process_digits,
    monitoring_terms_by_id, normalize_monitoring_terms, normalize_term_scope, owner_matches_user,
    private_owner_for_record, process_digits, process_for_monitoring_record,
    process_index_for_state, scope_from_term_ids, term_evidence, TermScope,
};
pub use office_insights::{
    access_audit_page, finance_portfolio, merge_scoped_terms, office_stats,
    orphan_team_assignments, restore_process_finance_fields,
    restore_process_finance_fields_outcome, FinancePortfolio, FinancePortfolioRow,
    FinancePortfolioTotals, OfficeStats, ProcessFinanceRestore, ScopedTermsError,
    PROCESS_FINANCE_FIELDS,
};
pub use privacy::{
    can_access_agenda, can_access_calculation, can_access_contact, can_access_financial_entry,
    can_access_process, can_access_publication, can_access_task, can_manage_finance,
    can_write_financial, extra_is_secret, is_owned_by, is_private_scope, mask_process_secret,
    mask_publication_secret, mask_secret_value, owner_matches, pending_publications_for,
    private_owner_of, process_for_record, process_is_secret, publication_is_secret,
    record_is_private, scope_partition, SECRET_MASK_KEYS, SEGREDO_PLACEHOLDER,
};
pub use process_rows::collapse_duplicate_process_rows;
pub use projection::{
    classify_visibility, merge_projected_write, project_state_for_principal, AccessMode,
    PrincipalContext, PrincipalRole, ProjectionError, ProjectionResult, ProjectionStats,
    VisibilityScope, WriteMergePolicy, WriteMergeResult, FINANCE_COLLECTIONS,
    NON_ADMIN_READABLE_SETTINGS_KEYS, NON_ADMIN_WRITABLE_SETTINGS_KEYS,
    SECRETARY_REDACTED_PROCESS_FIELDS, SECRETARY_RESTRICTED_COLLECTIONS,
};
pub use publication_action_map::{
    build_providencia_task, catalog_definitions, map_publication_action_to_task_definition,
    publication_action_label, CatalogDefinition, MappedTaskDefinition, ProvidenciaTask,
    PUBLICATION_ACTION_IDS, PUBLICATION_ACTION_LABELS,
};
pub use publication_funnel_weekly::{
    compute_publication_funnel_snapshot, iso_week_of, iso_week_range,
    normalize_publication_funnel_history, normalize_publication_funnel_snapshot,
    sao_paulo_date_only, upsert_publication_funnel_snapshot, IsoWeek, IsoWeekRange,
    PublicationFunnelHistory, PublicationFunnelSnapshot, PUBLICATION_FUNNEL_HISTORY_LIMIT,
};
pub use recurrence::{
    add_months, apply_recurrence_edit, describe_recurrence, expand_occurrences,
    is_series_exception, is_series_master, materialize_collection, materialize_series,
    normalize_date_only, normalize_recurrence, occurrence_id, parse_occurrence_id,
    RecurrenceEditRequest, RecurrenceEditResult, RecurrenceRule, RECURRENCE_EDIT_SCOPES,
    RECURRENCE_FREQUENCIES, RECURRENCE_MAX_OCCURRENCES,
};
pub use roles::{
    factory_role, factory_roles, has_office_permission, legacy_role_to_office_role,
    resolve_office_permissions, OfficeRole, TeamRef, UserAccess, OFFICE_PERMISSIONS,
};
pub use search::{
    build_search_entries, contains_secret_material, search_entries, search_state, SearchEntityType,
    SearchEntry, SearchField, SearchOptions, SearchResult, SearchScopeFilter, SEARCH_INDEX_VERSION,
    SEARCH_MAX_LIMIT, SEARCH_RESULT_LIMIT,
};
pub use source_status::{
    keep_newest_source_checks, merge_source_checks, without_retired_sources, SourceChecksMerge,
    RETIRED_SOURCE_IDS,
};
pub use state::{
    find_dangerous_key, is_date_only, sanitize_array, sanitize_state, sanitize_value,
    standard_sources, validate_state, validate_state_current, AppState, ValidatedState,
    CURRENT_DATA_VERSION, CURRENT_RUNTIME_SCHEMA_VERSION, CURRENT_SCHEMA_VERSION,
    CURRENT_UI_SCHEMA_VERSION, DANGEROUS_KEYS, MAX_COLLECTION_ITEMS, MAX_IMPORT_RULES,
    MAX_RECURRING_EXPENSES, MAX_SANITIZE_ARRAY_ITEMS, MAX_SUSPENSIONS,
};
pub use task_assignees::{
    build_member_index, item_visible_to_member, item_visible_to_member_values,
    match_member_by_name, member_id_of, member_keys, normalize_member_key, resolve_member_id_list,
    resolve_task_assignees, resolve_task_assignees_for_task, split_member_names, MemberIndex,
    ResolvedTaskAssignees, DEFAULT_MEMBER_ID_LIST_CAP, MAX_TASK_FOLLOWERS,
};
pub use task_context_brief::{
    build_task_context_block, build_task_context_lines, format_date_br, DEFAULT_TASK_CONTEXT_LIMIT,
    TASK_CONTEXT_HISTORY_LIMIT, TASK_CONTEXT_MOVEMENT_LIMIT, TASK_CONTEXT_TITLE_LIMIT,
};
pub use task_duplicate_review::{
    apply_task_group_consolidation, complete_publication_text_key, plan_task_auto_absorptions,
    plan_task_duplicate_candidate_pairs, task_autonomy_blocker, task_pair_keeper,
    tasks_share_isolated_scope, undo_task_group_consolidation, TaskAutoAbsorption,
    TaskAutoAbsorptionKept, TaskAutoAbsorptionPlan, TaskDuplicateCandidatePair,
    TaskDuplicateCandidatePlan, TaskDuplicateVerdict, TaskGroupConsolidationOutcome,
    TaskGroupUndoOutcome, ABSORB_REASON_AUTONOMOUS, MAX_CANDIDATE_PAIRS, SIDE_TEXT_LIMIT,
    TASKS_PER_PROCESS, TASK_DUPLICATE_AUTO_ABSORB_CONFIDENCE, TASK_DUPLICATE_AUTO_ABSORB_LIMIT,
    TASK_DUPLICATE_CANDIDATE_LIMIT, TASK_DUPLICATE_REVIEW_PAIR_LIMIT,
};
pub use task_insights::{
    build_portfolio_brief, plan_task_consistency, suggest_task_assignments, PortfolioBrief,
    PortfolioCounts, TaskAssignmentSuggestion, TaskAssignmentSuggestions, TaskConsistencyFix,
    TaskConsistencyPlan, TaskConsistencySuggestion,
};
pub use task_playbook::{
    build_publication_playbook, map_act_to_playbook_actions, PlaybookDefinition, PlaybookDraft,
    PublicationPlaybook, PublicationPlaybookItem, PLAYBOOK_MAX_ITEMS,
};
pub use task_risk_suggestions::{
    is_task_risk_eligible, normalize_task_risk_store, prune_task_risk_store, task_risk_pending,
    task_risk_targets, task_risk_text, upsert_task_risk_entry, TaskRiskTarget,
    TASK_RISK_BATCH_LIMIT, TASK_RISK_LIMIT, TASK_RISK_VERSION,
};
pub use task_triage_suggestions::{
    is_task_triage_eligible, normalize_task_triage_store, prune_task_triage_store,
    task_triage_pending, task_triage_targets, task_triage_text, upsert_task_triage_entry,
    TaskTriageTarget, TASK_TRIAGE_BATCH_LIMIT, TASK_TRIAGE_LIMIT, TASK_TRIAGE_VERSION,
};
pub use tasks::{
    apply_source_deadline_task_consolidation, apply_task_completion_treatment,
    find_linked_publication, has_source_owned_deadline as task_has_source_owned_deadline,
    is_source_deadline_task, is_untouched_source_task, linked_publication_ids,
    plan_source_deadline_task_consolidation, plan_task_completion_treatment, source_act_label,
    task_source_freshness_ms, SourceDeadlineAbsorption, SourceDeadlineGroup, SourceDeadlineOutcome,
    SourceDeadlinePlan, TaskTreatment, TaskTreatmentOutcome, SOURCE_DEADLINE_CONSOLIDATION_REASON,
    TASK_COMPLETION_TREATMENT_SOURCE, TASK_DONE_STATUS,
};
pub use text::{
    digits_only, normalize_identity_text, normalize_search_text, strip_accents_lowercase,
    tokenize_search,
};
