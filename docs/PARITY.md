# Matriz de paridade — ATRIUM Senda → atrium-rust

Status: referência viva (atualizar a cada rodada integrada).  
Base Senda: `Atrium-Senda` v3.5.1, schema de estado 12 (`main d1b2aa7` no momento do port).  
Base atrium-rust: `main` 8bf624c (2026-12-18).  
Regra: esta matriz registra apenas o que foi evidenciado por código, testes e revisões independentes; lacunas ficam explícitas. Itens não listados como concluídos não devem ser tratados como disponíveis.

## Resumo executivo

| Área | Estado | Observação honesta |
|---|---|---|
| Core de domínio (schema 12) | Portado e revisado | Modelo/validação/privacidade/merge/prazo/busca no `atrium-core`; falta integração total nas rotas/serviços finais. |
| Segurança | Portado e revisado | AES-GCM, envelopes, tokens/ETag, TOTP, RBAC, throttle, lock e cofre de credenciais judiciais no `atrium-security`; integração real com servidor/storage/CLI pendente. |
| Storage | Portado e revisado | Estado atômico, migrações 1→12, backup `.atrium-backup`, recuperação, lock no `atrium-storage`; servidor ainda usa repositório de referência em arquivo. |
| Cálculos | Portado e revisado | Cível/financeiro, trabalhista, previdenciário/CNIS/tempo, LC 142 (34/34 oráculo) no `atrium-calculos`; sem rede/upload, sem extração binária de PDF/OCR/XLSX e sem geração de PDF/relatórios. |
| Judicial (parsers/transporte) | Portado e revisado (base) | DJEN/DataJud/eproc/PJe/Domicílio/read-only no `atrium-judicial`; clientes reais TLS/A1/coletores pendentes. Cofre de credenciais existe em `atrium-security` (integração pendente). |
| Servidor HTTP | Portado parcialmente e revisado | Rotas de health/version/auth/state e estáticos no `atrium-server`, mas com adaptadores de referência (sem `atrium-storage`/`atrium-security`/`atrium-core` reais). |
| CLI | Portado parcialmente | `atrium version/doctor/serve/state inspect`; comandos de backup/restore/migração/usuários/TOTP pendentes. |
| UI WASM | Portado parcialmente (demo) | 8 telas Basic em Rust/WASM com sonda read-only da API; dados operacionais sintéticos, sem auth real/mutação/CSRF/consumo real de coleções. |
| QA (fuzz/bench/props) | Portado e revisado | `atrium-qa` cobre security + server; core/calculos/judicial/ui ficam para rodada futura. |
| Desktop Tauri | Portado parcialmente (casca) | Casca Tauri 2 fora do workspace; não compilada na VPS (deps de sistema ausentes); contrato com servidor/UI ainda a integrar. |
| CI/Colab/higiene | Implementado e revisado | `scripts/ci.sh`, `check-hygiene.sh`, workflow GitHub Actions, protocolo Colab e orquestrador. |

## Matriz detalhada

| Área Senda | Módulos/specs Senda (referência) | Crate/módulos Rust | Status | Evidências | Lacunas / decisão |
|---|---|---|---|---|---|
| Modelo de estado schema 12 | `specs/store-persistence.md`, `lib/state-migrations.mjs`, `lib/state-sanitize.mjs` | `crates/atrium-core/src/state.rs`, `entities.rs`, `error.rs` | Portado/testado/revisado | `CORE-RELATORIO.md`, `REV-CORE-R2.md`, testes `atrium-core` (state round-trip, validação, sanitização) | Integração com storage/server para todas as rotas de domínio. |
| Privacidade/segredo/escopo privado | `specs/office-teams-access.md`, `specs/security-boundaries.md`, `specs/publication-treatment.md` | `crates/atrium-core/src/privacy.rs`, `roles.rs` | Portado/testado/revisado | `REV-CORE-R2.md` (B1/B2 corrigidos), testes de privacidade/RBAC | Aplicação ponta a ponta no servidor/UI (filtros por ator) ainda depende da integração servidor+auth real. |
| Publicações: tratamento/leitura/merge | `specs/publication-treatment.md`, `lib/publications/*` | `crates/atrium-core/src/merge.rs`, `entities.rs`, `state.rs` | Portado/testado/revisado | `REV-CORE-R2.md`, testes de merge/dedupe/identidade | Servidor não aplica ainda consolidação de publicação/tarefa no fluxo real. |
| Prazos sem inferência | `specs/human-deadline-policy.md`, `specs/deadline-calendar.md` | `crates/atrium-core/src/deadline.rs`, `calendar.rs` | Portado/testado/revisado | testes de deadline/calendar no `atrium-core`; política documentada | Nenhuma inferência por texto; UI/servidor devem manter a mesma regra ao expor fluxos. |
| CNJ/numeração | `specs/cnj-numbering.md`, `js/core/cnj.js` | `crates/atrium-core/src/cnj.rs` | Portado/testado/revisado | testes CNJ no `atrium-core` | — |
| Busca full-text local | `specs/full-text-search.md` | `crates/atrium-core/src/search.rs` | Portado/testado/revisado | testes de busca/escopo/segredo no `atrium-core` | Endpoint `/api/search` do Senda não portado no servidor. |
| Tarefas/contatos/recorrência | `specs/task-management.md`, `specs/recurrence.md`, `specs/relationship-crm.md` | `crates/atrium-core/src/tasks.rs`, `contacts.rs`, `recurrence.rs` | Portado/testado/revisado | testes correspondentes no `atrium-core` | Rotas e UI real de CRUD/automação pendentes. |
| Cálculos (cível/financeiro) | `specs/calculations.md`, `specs/calculations-civel.md` | `crates/atrium-calculos/src/` (módulos `civel*.rs`, `indices.rs`, `regimes.rs`, `tabelas_atualizacao.rs`) | Portado/testado/revisado | `CALCULOS-RELATORIO.md`, `REV-CALCULOS-R3.md`, testes vetoriais/âncoras | Sem UI/rotas de cálculo integradas; sem fetch HTTP de séries no crate. |
| Cálculos (trabalhista) | `specs/calculations-trabalhista.md` | `crates/atrium-calculos/src/trabalhista.rs`, `tabelas.rs` | Portado/testado/revisado | `REV-CALCULOS-R3.md`, testes trabalhistas | — |
| Cálculos (previdenciário/CNIS/tempo) | `specs/calculations-previdenciario.md`, `specs/calculations-tempo.md` | `crates/atrium-calculos/src/previdenciario.rs`, `cnis*.rs`, `tempo_contribuicao.rs`, `transicoes.rs`, `projecao.rs`, `retorno.rs`, `pcd.rs`, `pensao.rs`, `qualidade_segurado.rs` | Portado/testado/revisado | `REV-CALCULOS-R3.md`; decisão item 37 aplicada (fator previdenciário mulher 0,26) | JS do Senda permanece divergente no ponto do fator; sem OCR nem extração binária de PDF/XLSX (só portão de texto de CNIS e parte CSV de planilha); Fábrica de Cálculos não portada. |
| LC 142 | oráculo `tests/fixtures/lc142-rust-oracle.json` do Senda | `crates/atrium-calculos/src/` (módulos `lc142.rs`, `lc142_snapshot.rs`, `lc142_overlays.rs`) | Portado/testado/revisado | 34/34 cenários do oráculo (`lc142_oracle`) | PDF/memorial/rotas persistência LC 142 não portados. |
| Criptografia/envelopes | `lib/security.mjs`, `lib/documents/*`, `lib/email/*`, backup | `crates/atrium-security/src/crypto.rs`, `tokens.rs`, `encoding.rs` | Portado/testado/revisado | `SECURITY-RELATORIO.md`, `REV-SECURITY-R2.md`, vetores de compatibilidade AES/backup/envelope | Wiring no servidor/storage/CLI ainda pendente. |
| Sessão/CSRF/TOTP/senha/RBAC/throttle/lock | `specs/security-boundaries.md`, `server.mjs` | `crates/atrium-security/src/session.rs`, `totp.rs`, `password.rs`, `rbac.rs`, `throttle.rs`, `instance_lock.rs` | Portado/testado/revisado | `REV-SECURITY-R2.md`, testes de auth/RBAC/TOTP/throttle/lock | Servidor usa `ReferenceAuthService` simplificado (sem TOTP/recovery/RBAC fino/throttle persistido/scrypt produção). |
| Cofre de credenciais judiciais | `lib/judicial/credential-manager.mjs` (Senda) | `crates/atrium-security/src/judicial_credentials.rs` | Portado/testado/revisado (primitiva) | testes `judicial_credentials.rs` e `judicial_credentials_property.rs`; `crates/atrium-security/docs/API.md` §14 | Falta integração servidor/CLI/UI/storage, RBAC por usuário, revogação/backup e uso em ambiente controlado com credenciais reais. |
| Persistência atômica + revisão | `specs/store-persistence.md`, `js/core/store.js` | `crates/atrium-storage/src/store.rs`, `atomic.rs`, `workspace.rs` | Portado/testado/revisado | `STORAGE-RELATORIO.md`, `REV-STORAGE-R2.md` | Servidor não usa `StateStore`; integração HTTP/CLI pendente. |
| Migrações 1→12 e backfill | `lib/state-migrations.mjs` | `crates/atrium-storage/src/migrations.rs` | Portado/testado/revisado | `REV-STORAGE-R2.md`, testes por passo + 1→12 + proptest | Divergências documentadas (IDs determinísticos, normalização defensiva, wrapper de merge de tratamento). |
| Backup/restore `.atrium-backup` | `specs/store-persistence.md`, `server.mjs` | `crates/atrium-storage/src/backup.rs` | Portado/testado/revisado | fixture sintética compatível, testes de restore/snapshot/limite | Rotas de backup/restore e CLI ainda não expostas. |
| Recuperação/quarentena/saúde | `js/core/store.js`, `server.mjs` (`/api/health`) | `crates/atrium-storage/src/health.rs`, `store.rs` | Portado/testado/revisado | `REV-STORAGE-R2.md` (B1/B2 corrigidos) | Servidor precisa refletir saúde/recuperação do storage real. |
| HTTP health/version/auth/state | `server.mjs`, `lib/http/*`, `specs/api-evolution.md` | `crates/atrium-server/src/app.rs`, `config.rs`, `ports.rs` | Parcial (referência) | `SERVER-RELATORIO.md`, `REV-SERVER.md`, testes HTTP | Auth sem MFA/recovery/RBAC fino/throttle; state sem cifragem/migração/projeção de domínio; muitas rotas do Senda ausentes. |
| Estáticos/CSP/allowlist | `specs/security-boundaries.md` | `crates/atrium-server/src/static_files.rs`, `app.rs` | Portado para escopo atual | testes de estáticos/path traversal; CSP com `wasm-unsafe-eval` | Allowlist de raiz limitada ao bundle atual; diretórios públicos ainda mais amplos que o Senda. |
| CLI operação local | `server.mjs`/scripts operacionais | `crates/atrium-cli` | Parcial | `SERVER-RELATORIO.md`, testes CLI | Faltam `state migrate`, backup/restore, user/totp e integração com storage/security reais. |
| DJEN/DataJud/eproc/PJe/Domicílio | `specs/judicial-readonly-policy.md`, `specs/pje-readonly-pipeline.md`, `specs/eproc-public-key.md` | `crates/atrium-judicial/src/` (`djen.rs`, `datajud.rs`, `eproc.rs`, `pje.rs`, `domicilio.rs`, etc.) | Portado (parsers/clientes base)/revisado | `JUDICIAL-RELATORIO.md`, `REV-JUDICIAL-R2.md`, testes com fixtures sintéticas | Clientes TLS/A1/fluxos autenticados reais e coletores operacionais pendentes (itens 43/45); cofre existe em security, integração pendente (item 46). |
| UI Basic (8 telas) | `specs/ui-mode.md` e `docs/ui-v2/VISUAL_IMPLEMENTATION_GUIDE.md` (no Senda) | `crates/atrium-ui/src/` (`model.rs`, `state.rs`, `render.rs`, `api.rs`, `wasm.rs`) | Parcial (demo) | `UI-RELATORIO.md`, `REV-UI-R2.md`, testes host/render/API | Sem auth real, sem CRUD real, sem consumo real de coleções `/api/state`, sem rotas profundas; Cálculos no Basic segue ARCHITECTURE/enunciado (divergência registrada). |
| Desktop (casca) | `Atrium-Senda/desktop/*` | `desktop/src-tauri/`, `desktop/scripts/`, `desktop/www/` | Parcial (casca) | `DESKTOP-RELATORIO.md`, `REV-DESKTOP-R2.md` | Não compilado na VPS; sem updater/assinatura próprios; depende de contrato final do `atrium-server` e UI WASM empacotada. |
| QA/fuzz/bench | `scripts/ci.sh`, specs de qualidade | `crates/atrium-qa` | Parcial (security+server) | `QA-RELATORIO.md`, `REV-QA.md` | Expandir para core/calculos/judicial/ui quando estáveis. |
| CI/Colab/higiene | `AGENTS.md` do Senda (disciplina) + necessidade do port | `scripts/` (`ci.sh`, `check-hygiene.sh`, `run-colab-rust-ci.sh`, `colab-rust-ci.py`), `.github/workflows/ci.yml`, `docs/TESTING.md`, `docs/COLAB.md` | Implementado/revisado | `CI-RELATORIO.md`, `REV-CI-R2.md` | Execução Colab real depende de sessão própria do orquestrador; build Tauri no Colab/runner com libs de sistema. |

## Itens deliberadamente fora do escopo atual (não prometer)

- Qualquer escrita/peticionamento/ciência automática em portais judiciais.
- Inferência de prazo por regex/heurística sobre texto de publicação.
- Uso de dados reais, segredos, certificados, tokens ou dumps em testes/fixtures.
- OCR/extração binária de PDF/XLSX e Fábrica de Cálculos com dependências externas dentro dos crates puros (existem apenas o portão de texto de CNIS e a parte CSV de planilha).
- Rotas/fluxos do Senda ainda não portados (importação, sync, e-mail, IA, documentos, integrações Google/INPI, admin completo, etc.) — ver roadmap.
- UI como autoridade de permissão, prazo, persistência ou revisão.
