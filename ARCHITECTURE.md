# Arquitetura — atrium-rust

Este documento descreve as fronteiras entre crates e os invariantes que todo port deve preservar em relação ao ATRIUM Senda (`Atrium-Senda`, main `d1b2aa7`, v3.5.1, schema de estado 12), no estado real da `main` do `atrium-rust` (`a7d0ac1`, 2026-12-19, após Ondas 1–5 e E2E full-stack real em Chromium headless).

## Visão em camadas

```text
                         ┌─────────────────────────┐
                         │  atrium-ui (WASM/DOM)   │
                         └───────────┬─────────────┘
                                     │ HTTP/JSON (mesmos contratos do Senda)
┌───────────────┐       ┌────────────▼────────────┐      ┌──────────────────┐
│  atrium-cli   │──────▶│  atrium-server (axum)   │◀─────│ desktop/ (Tauri) │
└──┬─────────┬──┘       └──┬────┬─────┬────┬───┬──┘      └──────────────────┘
   │         │             │    │     │    │   │
   │         ▼             ▼    │     │    │   ▼
   │  ┌──────────────────────┐  │     │    │ ┌─────────────────┐
   │  │    atrium-storage    │  │     │    │ │ atrium-calculos │
   │  └────┬───────────┬─────┘  │     │    │ └─────────────────┘
   │       │           │        │     │    ▼
   │       │           │        │     │ ┌──────────────────┐
   │       │           │        │     │ │ atrium-judicial  │
   │       │           ▼        ▼     │ └──────────────────┘
   │       │     ┌─────────────────┐  │
   └───────┼────▶│ atrium-security │  │
           │     └─────────────────┘  │
           ▼                          ▼
     ┌───────────────────────────────────┐
     │            atrium-core            │
     └───────────────────────────────────┘
```

- `atrium-core` não depende de rede, disco, relógio de sistema ou crates de segurança. É o contrato de domínio, estado e projeção por principal.
- `atrium-security` expõe primitivas criptográficas, autenticação, cofre judicial, gestão de conta e decodificador `otpauth-migration://` independentes de domínio e HTTP (operam sobre bytes/JSON, `now_ms` explícito e metadados de usuário).
- `atrium-storage` compõe `atrium-core` + `atrium-security` para persistir, migrar, versionar e restaurar `app-state.json`, backups `.atrium-backup`, registro multi-workspace, fila durável de coleta, comunicações e documentos cifrados.
- `atrium-calculos` e `atrium-judicial` são independentes entre si; calculam/interpretam entradas sintéticas sem efeitos colaterais no domínio. O `atrium-judicial` concentra o cliente HTTP(S) de rede concreto (somente leitura, TLS verificado, allowlist fail-closed, mTLS opcional com identidade A1 DER/BER pure-Rust e cliente sidecar loopback estrito).
- `atrium-server` é a única camada de domínio/servidor que abre socket HTTP e orquestra as **43 rotas** (integrando `atrium-storage`, `atrium-security`, `atrium-core::projection`, `atrium-calculos` e `atrium-judicial`); `atrium-cli` reutiliza `atrium-server`, `atrium-security` e `atrium-storage` sem duplicar regra de negócio. O `desktop/` prepara diretório isolado, chaves locais `0600` e `ATRIUM_BOOT_TOKEN`, faz sondagem de porta e valida `/api/health` em tempo constante.

## Mapa de crates

### `atrium-core` — domínio, contratos e projeção

- `AppState`: schema 12 (`schemaVersion`/`dataVersion`), coleções e metadados do Senda; validação de estado e sanitização de chaves perigosas.
- Entidades: processos, publicações, tarefas, contatos, agenda/compromissos, lançamentos financeiros, cálculos salvos, fontes/integrações, configurações.
- Numeração CNJ: normalização/formatação, validação estrutural e máscara de segredo de justiça.
- Publicações: estados de tratamento `untreated`/`in_review`/`treated`/`discarded`; `read`/`unread` distintos de tratamento e de ciência judicial.
- Privacidade e merge: publicação particular visível somente ao dono e nunca vira pendência de outros; segredo de justiça mascara nomes; deduplicação por identidades estáveis preservando associações e campos manuais melhores.
- Busca full-text determinística sobre coleções do estado e regras de prazo sem inferência por texto (modelo `auto`/`manual`).
- **13 módulos puros de paridade de domínio** (`119dac9`): `act_remedies`, `duplicate_review`, `financial_triage_suggestions`, `monitoring_scope`, `office_insights`, `process_rows`, `publication_action_map`, `publication_funnel_weekly`, `source_status`, `task_insights`, `task_playbook`, `task_risk_suggestions` e `task_triage_suggestions`.
- **3 módulos da Onda 4 (`d31ab6f`, `REV-CORE-WAVE4-R2`):**
  - `task_assignees.rs`: índice determinístico de membros ativos, precedência de `assigneeUserId`, recusa de ambiguidade, `followerUserIds` limitado (`MAX_TASK_FOLLOWERS = 20`) e helper `js_truthy_str`.
  - `task_context_brief.rs`: resumo determinístico de 1 a 5 linhas com origem explícita; se qualquer entrada sinalizar segredo (`extra_is_secret` ou `nivelSigilo > 0`), mascara todos os campos sensíveis na própria camada de formatação.
  - `task_duplicate_review.rs`: conferência e consolidação reversível (`apply`/`undo`) com isolamento estrito de escopo privado e de `workspaceId`, propagação de sigilo no balde e carimbo de `workspaceId`/`scope`/`privateOwnerUserId` em `audit_entries`.
- **Motor puro fail-closed de projeção por principal (`src/projection/{mod,principal,access,read,write}.rs`):**
  - `principal.rs`: `AccessMode` (`Enforced`/`Shadow`), `PrincipalRole`, `VisibilityScope`, `PrincipalContext`, `principal_tag()` e `etag_for_revision()`.
  - `access.rs`: fonte única para `js_truthy`/`is_suppressed`/`is_alias`, `record_private_info`, `classify_visibility`, `grant_valid`, `CREDENTIAL_SECRET_KEYS`, `ProcessIndex`, `ContactIndex`, `AccessContext` e avaliação de `monitoredTermIds`.
  - `read.rs` e `write.rs`: `project_state_for_principal`, `merge_projected_write`, guardas de imutabilidade (`workspaceId`), `HiddenRecordCollision`, `MAX_CALCULATIONS = 200`, `CALC_GUARD_KEYS` e **endurecimento da chave raiz legada `"publications"`** em leitura, indexação e escrita (bloqueando `secretary`, privados alheios e vínculos em cascata).

### `atrium-security` — segurança, conta e `otpauth-migration://`

- AES-256-GCM para envelopes de estado, documentos, comunicações, fila e credenciais; derivação de chave (`scrypt`); revisão opaca base64url e comparação em tempo constante.
- Sessões (`step_up_valid_at` fail-closed e `revoke_all_for_user_in_workspace`), CSRF, TOTP RFC 6238 anti-replay, códigos de recuperação, RBAC, throttle persistido em `security.json`, lock de instância única e cofre judicial (`judicial_credentials.rs`).
- **Primitivas de gestão de conta (integradas no `atrium-server` e `atrium-cli`):**
  - `domain_token.rs` (interno): tokens HMAC-SHA256 com separação de domínio e `Zeroizing`.
  - `mfa.rs`: `begin_mfa_enroll`, `confirm_mfa_enroll`, `rotate_mfa_totp`, `regenerate_recovery_codes`, `disable_mfa`, `verify_mfa_second_factor`.
  - `step_up.rs`: `StepUpScope` (`vault:write`, `account:mfa`, `account:password`, `office:ownership`, `backup:restore`), uso único com `StepUpReplayCache`.
  - `account.rs`: `WorkspaceAccounts`, convites (`MAX_TOTAL_INVITES = 512`), aprovação/suspensão/reativação, alteração de papel, troca/redefinição de senha (`PASSWORD_RESET_UNIFORM_MESSAGE`) e transferência de titularidade com step-up.
  - `session_snapshot.rs`: `seal_sessions_snapshot{,_bytes}` / `open_sessions_snapshot{,_bytes}` (`atrium-sessions-snapshot-v1`, teto `MAX_SNAPSHOT_BYTES = 4 MiB`, persistido em `sessions.enc.json`).
- **Decodificador `otpauth-migration://` (`otpauth_migration.rs`, `5acb433`, `REV-SECURITY-OTPAUTH-MIGRATION-R2`):** decodificação protobuf pure-Rust sem dependências externas, limites anti-DoS (`MAX_MIGRATION_URI_BYTES = 8192`, `MAX_MIGRATION_PAYLOAD_BYTES = 6144`, `MAX_MIGRATION_ENTRIES = 32`, `MAX_MIGRATION_UNKNOWN_FIELDS = 64`, `MAX_MIGRATION_SECRET_BYTES = 80`), buffers em `Zeroizing`/`SecretString` e `Debug`/`Display`/`Serialize` redigidos.
- Documentação da API em [`crates/atrium-security/docs/API.md`](crates/atrium-security/docs/API.md).

### `atrium-storage` — persistência multi-workspace

- Escrita atômica (`atomic.rs`): temporário `0600` + `fsync` + `rename`, `O_NOFOLLOW` + `O_NONBLOCK` em Unix, validação `(dev, ino)` e `with_shared_path_lock`; revisão otimista (`409`); backup `.atrium-backup` (`atrium-encrypted-backup-v1`, checksum SHA-256, `workspaceId`); migrações determinísticas 1→12 e quarentena em `recovery/`.
- **Módulos da Onda 3 (`a64bee8`, `REV-STORAGE-JOBS-MULTIWS-R2`):**
  - `workspace_registry.rs`: `workspaces-registry.json` (`MAX_WORKSPACES = 64`, `ws-default` imutável, validação estrita de ID anti-traversal).
  - `collector_queue.rs`: fila durável cifrada `collector-queue.enc.json` (`atrium-collector-queue-v1`, janelas 60/2 dias sem marca d'água global, leases, backoff, `MAX_QUEUE_JOBS = 512`, `MAX_RUN_HISTORY = 512`).
  - `communications_store.rs`: `communications.enc.json` (`atrium-communications-v1`, dedup SHA-256 com prefixo de tamanho, `InformationalDeadlineRef` sem jamais calcular `fatalDeadline`, `MAX_COMMUNICATIONS_ITEMS = 5_000`).
  - `documents_store.rs`: `documents-index.enc.json` + `<id>.doc.enc.json` (`atrium-document-blob-v1`, framing binário autenticado `[len u32 BE][header JSON][bytes]`).
- **Nota:** os arquivos do cofre judicial (`judicial-credentials.json`, `judicial-credentials-totp.json`, `judicial-credentials-audit.jsonl`) seguem persistidos por `crates/atrium-server/src/judicial_vault.rs` sob `<ATRIUM_DATA_DIR>/workspaces/<workspaceId>/` (`0700`/`0600`).

### `atrium-calculos`

- Cível/Financeira, Trabalhista, Previdenciário/CNIS e tempo de contribuição (`specs/calculations-previdenciario.md`, `specs/calculations-tempo.md`), aritmética decimal exata, datas de calendário e índices.
- **Decisão de domínio no Fator Previdenciário (`src/retorno.rs`):** `ALFA_MASCULINO = "0.31"` / `ALFA_FEMININO = "0.26"`, **sem** acréscimo artificial de 5 anos no tempo da mulher (decisão item 37 — divergência deliberada em relação ao Senda legado, que ainda usava `0.31` e +60 meses).
- LC 142 (`lc142*.rs`): perfil `lc142-constant-grade-v1`, **34/34** cenários do oráculo sintético.
- **Ondas 1, 4 e Polish (`cb265b1`, `0f48b3b`, `ed5abf6`):**
  - `cnis_xlsx.rs` / `cnis_planilha.rs`: leitura XLSX/base64 (`calamine`).
  - `cnis_pdf.rs`: extração textual endurecida (`lopdf` sem `rayon`, pré-contagem linear `MAX_TOKENS_CONTEUDO_PDF = 200_000` e `Content::decode` direto).
  - `fabrica.rs` e `cnis_oficial.rs`: contratos tipados com sanitização de `filename` (`preparar_envio_documento`) e transporte injetável.
  - `conferencia_indices.rs`: auditoria de séries contra tabela oficial (`MAX_MESES_CONFERENCIA = 2_400`, fronteira `9999-12` segura e lacunas explícitas).
  - `lc142_profile.rs`, `lc142_persistence.rs` e `lc142_snapshot_source.rs`: constantes/bloqueios, proveniência determinística (JSON de chaves ordenadas + `createdBy` opcional/truncado, filtro de `snapshot: null`) e SHA-256 sobre os bytes brutos.
  - `sha256.rs`: implementação pure-Rust FIPS 180-4 em streaming por blocos de 64 bytes (zero cópia da entrada, zero `unsafe`).
  - `memorial.rs`: gerador estruturado (JSON) e HTML imprimível/PDF-ready com escape estrito, meta CSP `script-src 'none'`, `check_html_limit` em todos os loops e tetos anti-DoS (`DEFAULT_MAX_LINHAS_TABELA = 480`, `HARD_MAX_LINHAS_TABELA = 2_000`, `DEFAULT_MAX_CARACTERES_TEXTO = 4_000`, `HARD_MAX_CARACTERES_TEXTO = 16_000`, `DEFAULT_MAX_BYTES_HTML = 2 MiB`, `HARD_MAX_BYTES_HTML = 4 MiB`).
- **Limitações honestas:** OCR (binários externos), `lerDocumento` multipart, métodos Fábrica não portados, `FabricaEnvelope.raw`, `timeoutMs`, `Image XObject` (`pdf-extract 0.12.1`, `S-R7-2`), `DecodeParms` array/ref, `BitsPerComponent < 8`, `MAX_XREF_ENTRIES = 16 000`.

### `atrium-judicial` — integrações read-only, BER PKCS#12, multi-portal e sidecar

- DJEN, DataJud, eproc, PJe e Domicílio Eletrônico/Central (PDPJ) estritamente somente leitura (`#![forbid(unsafe_code)]`).
- **Decodificador PKCS#12/PFX pure-Rust com hotfix BER RFC 7292 (`src/a1.rs`, `a6ba07f` + `0e3f704`):** `inspect_a1_pfx` e `load_a1_identity` (teto `1 MiB`) sob `PfxBudget`; suporte a comprimento indefinido BER (`0x80` + terminador `EOC` apenas em tags construídas), `OCTET STRING` construída (`0x24`) e `[0] IMPLICIT OCTET STRING` construída (`0xa0`) com `Zeroizing`, `A1_MAX_BER_DEPTH = 16` e `A1_MAX_BER_NODES = 65_536`. Zero dependências ativas de `cc`, `ring`, `openssl-sys`, `aws-lc-sys` ou `rayon` na árvore normal Linux (`p12-keystore` apenas em `[dev-dependencies]`).
- **Transporte (`src/http.rs`):** `ureq 3` + `rustls 0.23` + `rustls-rustcrypto`, allowlist fail-closed, mTLS opcional, validação hop-a-hop de redirects e redação de segredos.
- **Multi-portal, sidecar e orquestrador (`src/eproc.rs`, `src/sidecar.rs`, `src/collector_runner.rs`, `483bc7f`):**
  - `eproc.rs`: **21 portais** registrados em `EPROC_PORTALS`, `diagnose_eproc_portal_read_only` (e wrapper `diagnose_eproc_tjrs_read_only`) e guarda `ReadOnlyViolation`.
  - `sidecar.rs`: cliente loopback estrito (`127.0.0.1` / `[::1]`) com `.proxy(None)`, `max_redirects(0)`, allowlists default-deny anti-encoding/NFD/`%00`, `X-Sidecar-Token` e sessão Domicílio `Bearer`+`tenantId` em `Zeroizing`.
  - `collector_runner.rs`: orquestrador unificado somente leitura sem marca d'água global, com isolamento de falhas por fonte, deduplicação e redação integral.
- **Nota de ambiente:** validação real com certificado A1 ICP-Brasil BER e TOTP concluída em `dryRun: true` local (ver [`docs/TEST_ENV.md`](docs/TEST_ENV.md)); chamadas ao vivo para TJRS (`eproc1g.tjrs.jus.br`) e DJEN (`comunicaapi.pje.jus.br`) de VPS fora do Brasil retornam `403` por GeoIP (Cloudflare/CloudFront).

### `atrium-server` — 43 rotas HTTP reais

- `axum` + `tokio`, CSP `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`, 43 rotas em `src/app.rs`:
  - **Saúde/metadados:** `GET/HEAD /api/health` (`bootToken` somente quando definido), `GET/HEAD /api/version`, `GET /api/system/api-metadata`.
  - **Auth/conta/sessões (`sessions.enc.json` persistido):** `GET /api/auth/status`, `POST /api/auth/setup`, `POST /api/auth/setup/verify`, `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/trusted-device/revoke`, `GET /api/auth/trusted-devices`, `DELETE /api/auth/trusted-devices/{id}`, `POST /api/auth/trusted-devices/revoke-all`, `POST /api/auth/mfa/{enroll,verify,disable,rotate}`, `POST /api/auth/step-up`, `POST /api/auth/password/{change,forgot,reset}` (entrega abstraída em `PasswordResetDelivery`, default `NoopAuditPasswordResetDelivery`), `POST /api/auth/invite/accept`.
  - **Administração:** `GET /api/admin/users`, `GET/POST /api/admin/invites`, `DELETE /api/admin/invites/{id}`, `POST /api/admin/users/{id}/status`, `POST /api/admin/users/{id}/role`, `POST /api/admin/ownership/transfer`.
  - **Estado projetado:** `GET/POST /api/state` (`project_state_for_principal` + `merge_projected_write` + ETag por principal; `server_authoritative_documents` e `server_authoritative_communications` permanecem `false` em `POST /api/state`).
  - **Backups (`ops_http.rs`):** `GET/POST /api/system/backups`, `POST /api/system/backups/restore` (step-up `backup:restore` de uso único).
  - **Cálculos (`calculations_http.rs`):** `POST /api/calculations/cnis/import` (teto 10 MiB decodificados), `POST /api/calculations/run`, `POST /api/calculations/memorial` (JSON + HTML CSP-safe `script-src 'none'`, SHA-256, body `<= 2 MiB`, HTML `<= 1 MiB`, `Cache-Control: no-store`).
  - **Busca/comunicações/documentos/workspaces (`ops_http.rs`):** `GET /api/search` (projetado/mascarado inclusive para `"publications"` legada e `communications`), `GET /api/communications`, `GET/POST /api/documents` (teto 5 MiB), `DELETE /api/documents/{id}`, `GET /api/workspaces`.
  - **Cofre judicial, fila e diagnóstico:** `GET/POST /api/judicial/credentials` (DTO plano sem `#[serde(flatten)]`, suporte a `qrAccountIndex`), `POST /api/judicial/credentials/inspect-qr` (anti-eco de segredo em `issuer`/domínio), `GET /api/judicial/credentials/audit` (anti-symlink com `lexical_absolute_path`, sanitização pré-filtro, `Cache-Control: no-store`), `DELETE /api/judicial/credentials/{id}`, `POST /api/judicial/credentials/{id}/totp/verify`, `POST /api/judicial/collectors/diagnose`, `GET/POST /api/judicial/jobs`, `POST /api/judicial/jobs/{id}/run` (com `dryRun`).
- **Pendências no servidor:** transporte SMTP externo real (`PasswordResetDelivery`), `server_authoritative_documents`/`communications` em `POST /api/state`, seleção multi-workspace em sessões além de `ws-default`, famílias restantes do Senda (IA, e-mail completo, Google/INPI, feedback/reset de fábrica, CORS configurável).

### `atrium-cli`

- Binário `atrium`: `version`, `doctor`, `serve`, `state inspect|migrate`, `backup create|list|restore`, `key rotate` (rotação atômica multi-workspace de `ATRIUM_ENCRYPTION_KEY` com `--dry-run`, anti-symlink, backup de segurança e rollback), `user list|unlock|reset-mfa` (atualiza `security.json` e `sessions.enc.json` sob `WorkspaceLock`), `judicial credentials list|inspect-qr|add|remove|verify-totp` (`--qr-account-index`), `judicial queue list|enqueue` e `judicial diagnose` (zero segredos em `argv`).

### `atrium-ui` (WASM)

- UI em Rust (`wasm-bindgen` + `web-sys` puro, `App -> HTML`) para `wasm32-unknown-unknown`, sem Node/JS no produto. `Screen::all()` (8 telas Basic) + `Screen::extras()` (`Acesso`, `Credenciais`), com `AccountTab::{Account,Admin,Backups}`.
- Recursos completos (Ondas 1–5 + Item 96): setup em duas etapas, trusted device, gestão de conta/MFA/step-up/senhas/convites/admin/backups, mutações reais em `POST /api/state` (`If-Match`/ETag + rollback), importação CNIS/cálculos/memorial HTML seguro (download com `Blob`/`URL.revokeObjectURL` sem injetar HTML bruto no DOM), busca global (7 tipos), fila durável/comunicações/documentos/workspaces, inspeção e seleção QR `otpauth-migration://` (evento `change` + contador monotônico `qr_inspect_seq`), trilha de auditoria, deep-links simétricos `history.pushState`/`replaceState`/`popstate`, `localStorage` restrito a `atrium_theme` (zero segredos) e listeners globais `Closure<dyn Fn(Event)>` (correção do bug de reentrada `FnMut` encontrada no E2E real do Item 96).
- Bundle `crates/atrium-ui/dist/atrium_ui_bg.wasm`: `948.166 bytes` (~926 KiB / ~948 KB segundo `E2E-BROWSER-RELATORIO.md`).

### `desktop/` (Tauri 2)

- Casca Tauri 2 fora do workspace Cargo (`exclude = ["desktop"]`).
- `runtime_env.rs` (puro, sem Tauri, sem `unsafe`): isolamento `atrium-rust`, `fchmod` (`file.set_permissions(0o600)`), `atomic_create_private_file` (`hard_link` exclusivo / `create_new`), 7 entradas em `EXISTING_WORKSPACE_DATA_ENTRIES` (`app-state.json`, `security.json`, `runtime.json`, `sessions.enc.json`, `workspaces`, `backups`, `documents`), `ATRIUM_BOOT_TOKEN` efêmero CSPRNG e `SecretRedactor` com `redact_prefix` / janela de sobreposição.
- `lib.rs` / `startup.rs` / `process_guard.rs`: `open_private_append_log` anti-symlink (`O_NOFOLLOW` + `dev`/`ino` + `fchmod`), validação em tempo constante de `bootToken` em `/api/health`; scripts `build-ui.sh --sync-only` e `validate-config.sh`.
- **Pendências:** build, empacotamento, assinatura e updater Ed25519 nativos dos instaladores desktop (Windows `.msi`/`.exe`, macOS `.dmg`, Linux `.AppImage`/`.deb`) em runners com toolchain nativo de cada OS.

## Estado de integração (realidade atual)

- Todas as camadas (Ondas 1–5) estão integradas na `main` `a7d0ac1` e cobertas por **1.035 testes aprovados, 0 falhas e 2 ignorados** (`CARGO_BUILD_JOBS=1 cargo test --workspace --locked`), `qa-fuzz` (**20 seções / 24 contadores**) e `qa-bench` (**59 benchmarks únicos**).
- A suíte E2E full-stack real (`scripts/run-e2e-browser.sh` + `scripts/e2e-browser.mjs`) valida 7 etapas em Chromium headless contra `atrium serve` + WASM real sob CSP real (`0` mocks, `0` erros/violações/vazamentos).
- O ambiente isolado do Item 43 (`scripts/start-test-env.sh` + [`docs/TEST_ENV.md`](docs/TEST_ENV.md)) foi validado localmente com A1 ICP-Brasil BER e TOTP reais no `dryRun: true`; chamadas ao vivo TJRS/DJEN aguardam execução a partir de IP brasileiro.

## Invariantes globais (não negociáveis)

1. **Sem Node/JS no produto final.** Ferramentas de build/teste podem ser scripts.
2. **Sem dados reais ou segredos.** Fixtures sintéticas; nunca copiar `.env`, certificados, PFX, dumps ou dados de produção. Credenciais reais só em ambiente isolado com cofre cifrado ([`docs/TEST_ENV.md`](docs/TEST_ENV.md)).
3. **Publicação não é ciência.** Tratar uma publicação no ATRIUM não equivale a ciência judicial; nunca automatizar ciência, prazo fatal ou prática de ato.
4. **Sem inferência de prazo** por regex/heurística/texto de publicação; usar data declarada pela fonte oficial ou confirmação humana.
5. **Privacidade**: publicação particular visível só ao dono e nunca vira pendência para terceiros; segredo de justiça mascara nomes; ACL, projeção e escopo privado são autoridade do backend.
6. **Backend como autoridade** para sessão, papel, CSRF, revisão, projeção e conteúdo; nada de confiar em valor do cliente.
7. **Compatibilidade de dados**: `.atrium-backup` schema 12 e migrações testadas contra fixtures sintéticas com o formato do Senda.
8. **Sem `unsafe`** (`unsafe_code = "forbid"` no workspace; única exceção isolada fora do workspace é `desktop/src-tauri/src/process_guard.rs` com `SAFETY:` para APIs Win32/macOS). Sem `unwrap()`/`expect()` em caminho de produção sem justificativa explícita; erros tipados e tratados.
9. **Pure-Rust na árvore normal Linux**: zero `cc`, `ring`, `aws-lc-sys`, `openssl-sys`, `rayon`, `rayon-core`, `crossbeam-deque`, `crossbeam-epoch` ou `either` ativos (ver [`NOTICE.md`](NOTICE.md)).
10. **Sem o termo vetado** derivado de "cânone" em nenhum texto, código, comentário ou documento.
11. **Português do Brasil** em telas, mensagens, docs e relatórios.

## Contratos e fronteiras de integração (pendências remanescentes)

- **Server ↔ Storage:** estado, backups com step-up, fila durável, comunicações, documentos e listagem de workspaces integrados. Restam: seleção multi-workspace em sessões além de `ws-default`, migração opcional dos arquivos do cofre judicial para `atrium-storage` e ativação de `server_authoritative_documents`/`communications` em `POST /api/state`.
- **Server ↔ Security:** auth/setup/MFA/step-up/senhas/convites/admin/ownership e snapshot cifrado `sessions.enc.json` integrados. Resta plugar um adaptador SMTP externo real em `PasswordResetDelivery`.
- **Server ↔ Core:** `projection` (incluindo `"publications"` legada), busca projetada `/api/search` e validações ligados; restam rotas dedicadas para os demais serviços do Senda (IA, e-mail completo, Google/INPI, consolidação HTTP de tarefas/publicações).
- **Server ↔ Judicial:** cofre (`inspect-qr`, `qrAccountIndex`, `audit`), fila (`dryRun`), diagnóstico e BER PKCS#12 integrados; resta validação ao vivo TJRS/DJEN a partir de IP brasileiro.
- **CLI ↔ Server/Storage/Security:** `state`, `backup`, `key rotate`, `user`, `judicial credentials/queue/diagnose` integrados sob `WorkspaceLock`.
- **UI ↔ Server:** auth/conta/admin/backups, estado projetado, busca, operações, cálculos/memorial HTML, QR migration, auditoria e deep-links integrados e validados em E2E real sob CSP.
- **Desktop ↔ Server/UI:** bootstrap `0600`, `bootToken`, logs anti-symlink e `build-ui.sh --sync-only` concluídos; restam runners nativos para instaladores assinados e updater Ed25519 próprio.

## Paridade com o Senda

O Senda é a autoridade executável do comportamento existente:

- `Atrium-Senda/specs/*.md` — contratos de produto (ler a spec do domínio antes de portar).
- `Atrium-Senda/lib/state-migrations.mjs`, `lib/security.mjs`, `server.mjs` — persistência, segurança e rotas.
- `Atrium-Senda/lib/calc/`, `lib/judicial/`, `lib/publications/`, `lib/tasks/`, `lib/contacts/`, `lib/financial/` — módulos de domínio.
- `Atrium-Senda/js/views/ui-v2/`, `js/features/`, `css/views/ui-v2/` — UI e tokens.
- `Atrium-Senda/tests/` — casos e fixtures sintéticas de referência.

O port preserva contratos observáveis (formatos persistidos, envelopes, respostas HTTP, regras de privacidade/prazo e comportamento da UI), com a divergência deliberada documentada no fator previdenciário (`0,31`/`0,26`, sem +5 anos para mulher).

## Fluxo de integração

- Cada área trabalha em branch `feat/<area>`, `fix/<area>` ou `docs/<area>` a partir de `main`, com commits pequenos e descritivos.
- A integração na `main` é feita após revisão independente e checagem (`scripts/ci.sh` / `scripts/run-e2e-browser.sh`), preferencialmente no Colab para builds pesados.
- Relatórios e evidências ficam em `<workspace>/entregas/atrium-rust/` (fora do repositório) e o estado consolidado nos itens do Orca.
