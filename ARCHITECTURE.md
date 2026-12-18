# Arquitetura — atrium-rust

Este documento descreve as fronteiras entre crates e os invariantes que todo port deve preservar em relação ao ATRIUM Senda (`Atrium-Senda`, main `d1b2aa7`, v3.5.1, schema de estado 12), no estado real da `main` do `atrium-rust` (`c1a0285`, 2026-12-19, após Ondas 1 e 2).

## Visão em camadas

```text
                         ┌─────────────────────────┐
                         │  atrium-ui (WASM/DOM)   │
                         └───────────┬─────────────┘
                                     │ HTTP/JSON (mesmos contratos do Senda)
┌───────────────┐       ┌────────────▼────────────┐      ┌──────────────────┐
│ atrium-cli    │──────▶│   atrium-server (axum)  │◀─────│ desktop/ (Tauri) │
└───────┬───────┘       └───────┬─────────┬───────┘      └──────────────────┘
        │                       │         │
        │              ┌────────▼──────┐  │   ┌────────────────────┐
        │              │ atrium-storage│  ├──▶│  atrium-security   │
        │              └────────┬──────┘  │   └─────────┬──────────┘
        │                       │         │             │
        └──────────────────────▶│─────────┼─▶ atrium-core ◀────────┐
                                │         │                        │
                    ┌───────────▼──────┐  └─▶ ┌──────────────▼─────┴───┐
                    │ atrium-calculos  │      │     atrium-judicial    │
                    └──────────────────┘      └────────────────────────┘
```

- `atrium-core` não depende de rede, disco, relógio de sistema ou crates de segurança. É o contrato de domínio, estado e projeção por principal.
- `atrium-security` expõe primitivas criptográficas, autenticação, cofre judicial e gestão de conta independentes de domínio e HTTP (operam sobre bytes/JSON, `now_ms` explícito e metadados de usuário).
- `atrium-storage` compõe `atrium-core` + `atrium-security` para persistir, migrar, versionar e restaurar `app-state.json` e backups `.atrium-backup`.
- `atrium-calculos` e `atrium-judicial` são independentes entre si; calculam/interpretam entradas sintéticas sem efeitos colaterais no domínio. O `atrium-judicial` concentra o cliente HTTP(S) de rede concreto (somente leitura, TLS verificado, allowlist fail-closed e mTLS opcional com identidade A1 decodificada em pure Rust).
- `atrium-server` é a única camada de domínio/servidor que abre socket HTTP e orquestra rotas (incluindo `atrium-judicial` para validação A1/PFX e diagnóstico read-only de coletores, e `atrium-core::projection` em `GET/POST /api/state`); `atrium-cli` reutiliza `atrium-server::ops`, `atrium-server::judicial_vault`/`judicial_diagnose` e `atrium-storage` sem duplicar regra de negócio. O `desktop/` prepara diretório isolado, chaves locais `0600` e `ATRIUM_BOOT_TOKEN`, faz sondagem de porta e valida `/api/health` em tempo constante.

## Mapa de crates

### `atrium-core` — domínio, contratos e projeção

- `AppState`: schema 12 (`schemaVersion`/`dataVersion`), coleções e metadados do Senda; validação de estado e sanitização de chaves perigosas.
- Entidades: processos, publicações, tarefas, contatos, agenda/compromissos, lançamentos financeiros, cálculos salvos, fontes/integrações, configurações.
- Numeração CNJ: normalização/formatação, validação estrutural e máscara de segredo de justiça.
- Publicações: estados de tratamento `untreated`/`in_review`/`treated`/`discarded`; `read`/`unread` distintos de tratamento e de ciência judicial.
- Privacidade e merge: publicação particular visível somente ao dono e nunca vira pendência de outros; segredo de justiça mascara nomes; deduplicação por identidades estáveis preservando associações e campos manuais melhores.
- Busca full-text determinística sobre coleções do estado.
- Regras de prazo: nunca inferir prazo por regex/heurística a partir de texto de publicação; somente data declarada pela fonte oficial ou confirmação humana (modelo `auto`/`manual`).
- **13 módulos puros de paridade de domínio** (merge `119dac9`): `act_remedies`, `duplicate_review`, `financial_triage_suggestions`, `monitoring_scope`, `office_insights`, `process_rows`, `publication_action_map`, `publication_funnel_weekly`, `source_status`, `task_insights`, `task_playbook`, `task_risk_suggestions` e `task_triage_suggestions`.
- **Motor puro fail-closed de projeção por principal (`src/projection/`, merge `4b9bb0c`):**
  - `mod.rs`: constantes, tipos públicos (`ProjectionStats`, `ProjectionResult`, `WriteMergePolicy`, `WriteMergeResult`, `ProjectionError`) e reexports em `lib.rs`.
  - `principal.rs`: `AccessMode` (`Enforced`/`Shadow`), `PrincipalRole`, `VisibilityScope`, `PrincipalContext`, permissões efetivas, `principal_tag()` e `etag_for_revision()`.
  - `access.rs`: fonte única de verdade para `js_truthy`/`is_suppressed`/`is_alias`, `record_private_info`, `classify_visibility`, `grant_valid`, `CREDENTIAL_SECRET_KEYS`, `ProcessIndex` (com fallback `suppressed_by_number`), `ContactIndex`, `AccessContext` e avaliação de `monitoredTermIds`.
  - `read.rs`: `project_state_for_principal` e redação de processos, contatos, `settings`, `sources`, `insights`/`stats`/`officeStats`, `audit`, `migrationHistory` e coleções dependentes (escopo privado, `captureSuppressed`, segregação financeira, `workspaceId`).
  - `write.rs`: `merge_projected_write` e guardas de imutabilidade (`workspaceId`), colisão de ID/CNJ oculto (`HiddenRecordCollision`), vínculos multi-referência, sub-itens aninhados, termos oficiais, tetos pós-mesclagem (`MAX_CALCULATIONS` = 200) e invariantes pós-sanitização (`CALC_GUARD_KEYS`). `calculations.rs` preserva metadados de escopo/vínculo/`externalId`/`promotedFromPrivateAt`.

### `atrium-security` — segurança e primitivas de conta

- AES-256-GCM para envelopes de estado, documentos e credenciais (compatível com o Senda).
- Derivação de chave (`scrypt`) e hash de senha; nunca armazenar senha em claro.
- Revisão opaca em base64url e tokens aleatórios; verificação em tempo constante.
- Sessões (`Session::step_up_valid_at` fail-closed contra skew futuro/zero e `SessionStore::revoke_all_for_user_in_workspace` isolado por `workspace_id`), CSRF obrigatório em toda mutação autenticada, TOTP RFC 6238 com anti-replay monotônico, códigos de recuperação, RBAC (`master_admin`, `admin`, papéis finos do Senda).
- Throttle de autenticação persistido em `security.json`; decisões por socket/identidade, nunca por `X-Forwarded-For` forjado.
- Lock de instância única por diretório de dados (`SHA-256` do caminho, recuperação de lock órfão por PID morto).
- Cofre de credenciais judiciais (`judicial_credentials`): envelope `atrium-judicial-credentials-v1` por workspace (AES-256-GCM), A1/PFX + senha, OAB/UF/titular opcionais, TOTP/`otpauth://`/QR SVG, `SecretBytes`/`SecretString` zeráveis e redigidos e rotação por re-encrypt.
- **Primitivas puras de gestão de conta (merge `7267c2c`, ainda sem ligação HTTP no `atrium-server`):**
  - `domain_token.rs` (interno): tokens HMAC-SHA256 com separação de domínio `<domínio>.<base64url(JSON)>.<base64url(MAC)>`, segredo ≥ 32 B, comparação em tempo constante e `Zeroizing`.
  - `mfa.rs`: `begin_mfa_enroll`, `confirm_mfa_enroll`, `rotate_mfa_totp`, `regenerate_recovery_codes`, `disable_mfa`, `verify_mfa_second_factor` (`MfaEnrollChallenge` com `issued_at_ms`, `PendingMfaEnroll`, `MfaConfig`).
  - `step_up.rs`: `StepUpScope` (`vault:write`, `account:mfa`, `account:password`, `office:ownership`, `backup:restore`), emissão/verificação/consumo com `StepUpReplayCache` limitado e `hydrate` validado.
  - `account.rs`: `WorkspaceAccounts`, `AccountRecord`, `InviteRecord`, `PendingPasswordReset`, troca/redefinição de senha com resposta uniforme (`PASSWORD_RESET_UNIFORM_MESSAGE`), convites (`MAX_TOTAL_INVITES = 512`), aprovação/suspensão/reativação, alteração de papel com RBAC estrito (inclusive `admin` legado e `revoke_invite`), transferência de titularidade com step-up e getters de persistência.
  - `session_snapshot.rs`: `seal_sessions_snapshot{,_bytes}` e `open_sessions_snapshot{,_bytes}` (envelope AES-256-GCM `atrium-sessions-snapshot-v1`, teto `MAX_SNAPSHOT_BYTES = 4 MiB`, precedência de `WorkspaceMismatch` e descarte seletivo de entradas individuais expiradas/corrompidas na hidratação).
  - Documentação completa da API em [`crates/atrium-security/docs/API.md`](crates/atrium-security/docs/API.md) (§15–§19).

### `atrium-storage` — persistência

- Escrita atômica: arquivo temporário `0600` + `fsync` + `rename`; serialização de mutações; revisão esperada e conflito `409` sem lost update.
- Backup `.atrium-backup`: formato `atrium-encrypted-backup-v1`, estado cifrado, checksum SHA-256, validação de `workspaceId`, restauração validada e migração (limites padrão: 16.000.000 B para estado, 10.000.000 B para restauração de backup).
- Migrações determinísticas 1→12 (espelho de `lib/state-migrations.mjs`), com backup pré-migração em `migrations/pre-migration/` e recusa a schema futuro (`422`).
- Recuperação de estado corrompido (quarentena em `recovery/` sem apagar o original); o lock de instância é adquirido por quem opera o store (`atrium-server`/`atrium-cli`).
- **Nota:** os arquivos do cofre judicial (`judicial-credentials.json`, `judicial-credentials-totp.json`, `judicial-credentials-audit.jsonl`) são hoje persistidos diretamente por `crates/atrium-server/src/judicial_vault.rs` sob `<ATRIUM_DATA_DIR>/workspaces/<workspaceId>/` (`0700`/`0600` atômico), usando os envelopes de `atrium-security`.

### `atrium-calculos`

- Cível/Financeira, Trabalhista, Previdenciário/CNIS e tempo de contribuição (`specs/calculations-previdenciario.md`, `specs/calculations-tempo.md`), com fator previdenciário `a=0,31` (homem) / `a=0,26` (mulher), sem acréscimo de +5 anos.
- Aritmética decimal exata, datas de calendário e índices; resultados auditáveis.
- LC 142 (`lc142*.rs`): perfil `lc142-constant-grade-v1`, **34/34** cenários do oráculo sintético.
- **Entregas da Onda 1 (merge `cb265b1`, `REV-CALCULOS2-R8`):**
  - `cnis_xlsx.rs` / `cnis_planilha.rs`: leitura XLSX em base64 com `calamine` (`dates`) + pré-validação ZIP/XML/limites.
  - `cnis_pdf.rs`: extração textual de PDF endurecida com `lopdf` compilado **sem `rayon`** (`default-features = false`; `rayon`, `rayon-core`, `crossbeam-deque`, `crossbeam-epoch` e `either` ausentes de `Cargo.lock`), pré-scan linear de cabeçalhos/xref/`ObjStm`/`/Length`/predictors PNG, pré-contagem linear `O(n)` de tokens totais (`MAX_TOKENS_CONTEUDO_PDF = 200_000`) antes de chamar diretamente `lopdf::content::Content::decode(bytes)` (`MAX_OPERACOES_CONTEUDO_PDF = 100_000`, `MAX_OPERANDOS_POR_OPERACAO = 4_096`), `operation.operands.first()` para `"Do"`/`"Tf"`/`"cs"`/`"CS"`, `catch_unwind`, sem `std::env::set_var` e com 60 execuções filhas em testes sob `ulimit -v 400000`/`1000000`.
  - `fabrica.rs` e `cnis_oficial.rs`: contratos tipados e cliente com transporte injetável `FabricaTransport` para Fábrica de Cálculos e CNIS oficial.
- **Limitações honestas:** OCR (binários externos), `lerDocumento` multipart/FormData, métodos Fábrica não portados, `FabricaEnvelope.raw`, `timeoutMs`, geração de PDF/relatórios, `Image XObject` (`/Subtype /Image` tratado como content stream pelo `pdf-extract 0.12.1`, `S-R7-2`), `DecodeParms` em array/referência, `BitsPerComponent < 8`, `MAX_XREF_ENTRIES = 16 000` e janela conservadora `BI..EI`.

### `atrium-judicial` — integrações somente leitura, A1/mTLS e multi-lote

- DJEN, DataJud, eproc, PJe e Domicílio Eletrônico/Central (PDPJ) em modo estritamente somente leitura.
- **Decodificador PKCS#12/PFX pure-Rust (`src/a1.rs`, merge `a6ba07f`, `REV-JUDICIAL-A1-R3`):**
  - `inspect_a1_pfx` e `load_a1_identity` (teto `A1_MAX_PFX_BYTES = 1 MiB`) usando decodificação recursiva em duas fases sob orçamento cumulativo `PfxBudget` (fórmula exata de `scrypt` `128 * r * (N + p + 1) <= 64 MiB`, teto PBKDF2/MAC, `SecretBag` nunca descriptografado, cobrança dupla para retry de senha vazia, chaves em `Zeroizing<Vec<u8>>`).
  - Zero dependências normais em `cc`, `ring`, `openssl-sys`, `aws-lc-sys` ou `rayon`; `p12-keystore` permanece restrito a `[dev-dependencies]`. Nota: `rustls::pki_types::PrivatePkcs8KeyDer<'static>` ainda não implementa `ZeroizeOnDrop` (limitação upstream documentada em `a1.rs`).
- **Transporte concreto (`src/http.rs`):** `ureq 3` + `rustls 0.23` + `rustls-rustcrypto`, TLS verificado, allowlist fail-closed, mTLS opcional via `A1Identity`, `execute_no_redirect` para validação hop-a-hop (`resolve_redirect_url` RFC 3986 §5.2.2), bloqueio de redirects cross-origin com mTLS ativo, `test_root_certs_der` restrito a `127.0.0.1`, cookies em memória, retry/`Retry-After` e redação de segredos.
- **Orquestradores (merge `a6ba07f`):**
  - `datajud.rs`: `run_datajud_batch_collection` (e `run_datajud_batch_collection_at` para override local de teste) com teto `DATAJUD_MAX_PROCESSES_PER_RUN = 250`, lotes de até 20 por alias, preservação de parciais, propagação de deadline monotônico e refresh opcional único da chave pública em `401`/`403`.
  - `djen.rs`: `collect_djen_workspace_terms` com janela por workspace (60/2 dias sem marca d'água global), orçamento de termos/páginas/itens, deduplicação por chave estável e preservação do marcador anterior em falha total/truncamento.
  - `eproc.rs`: `diagnose_eproc_tjrs_read_only` com mTLS/TOTP em memória, guarda `ReadOnlyViolation` (percent-decoding repetido com `utf8_chunks()`, remoção de marcas combinantes Unicode NFD, normalização de separadores e allowlist default-deny para `POST` TOTP), tratamento manual de `3xx` antes de seguir qualquer salto e classificação honesta (`SESSION_VALID`, `CAPTCHA_REQUIRED`, `TOTP_REQUIRED`, `AUTH_REQUIRED`, `RATE_LIMITED`, `PORTAL_UNAVAILABLE`).
- **Pendências:** fluxos autenticados ao vivo via navegador/sidecar para PJe SSO/PJeOffice `:8800`, obtenção de sessão Bearer/tenant do Domicílio Eletrônico, portais eproc fora do TJRS, CAPTCHA assistido por humano, agendamento/fila durável e validação manual ao vivo de Ricardo no TJRS.

### `atrium-server`

- `axum` + `tokio`; rotas reais implementadas na `main` (`c1a0285`):
  - `GET/HEAD /api/health` (expõe `bootToken` somente quando `ATRIUM_BOOT_TOKEN` está definido) e `GET/HEAD /api/version` (omite `bootToken`);
  - `GET /api/auth/status`, `POST /api/auth/setup`, `POST /api/auth/setup/verify`, `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/trusted-device/revoke`;
  - `GET/POST /api/state`;
  - `GET /api/system/api-metadata`;
  - `GET/POST /api/judicial/credentials`, `DELETE /api/judicial/credentials/{id}`, `POST /api/judicial/credentials/{id}/totp/verify`, `POST /api/judicial/collectors/diagnose`;
  - fallback de estáticos (allowlist + CSP com `script-src 'self' 'wasm-unsafe-eval'`), 404 de API e 405.
- **Projeção e guarda de escrita em `/api/state` (merge `c1a0285`):**
  - `principal_context_from_session` mapeia sessão → `PrincipalContext` de forma fail-closed (`PrincipalRole::Unknown` para papéis desconhecidos; `strict_legacy_office_role` preserva `secretary` e demais papéis legítimos sem promover desconhecidos a `associate`).
  - `GET /api/state` executa `project_state_for_principal` em `spawn_blocking` e compõe o `ETag` combinando `atrium_security::principal_tag` e `PrincipalContext::principal_tag()`, devolvendo `Vary: Cookie` e `Cache-Control: no-cache, private`.
  - `POST /api/state` valida `If-Match`/`expectedRevision` antes da mesclagem, executa `merge_projected_write` em `spawn_blocking` com criação privada permitida aos elegíveis e converte `ProjectionError` em pt-BR sem oráculo textual (`409 RECORD_CONFLICT`, `403 FORBIDDEN`, `400 INVALID_STATE`). Em `NEW_INSTALL` para administradores, bloqueia `contactMergeHistory` e qualquer payload onde `project_state_for_principal` oculte ou redija campos (`stats.total_hidden_or_redacted() > 0`).
- **Cofre judicial e diagnóstico (merges `fe27a82` e `c1a0285`):**
  - `judicial_vault.rs`: exige sessão + permissão administrativa + CSRF/`Origin`/`Content-Type: application/json` (`DELETE` sem corpo tolera ausência de `Content-Type`); valida A1/PFX via `atrium_judicial::a1::load_a1_identity` em `spawn_blocking` **antes** de adquirir o `Mutex` do cofre; recusa vencidos/não vigentes/inválidos com `400 INVALID_CREDENTIAL` e emite apenas metadados mascarados (`oab` e `hasPfx` únicos na saída, `certificate: CertificateMetadata`); aplica teto de gravação (`413 VAULT_TOO_LARGE`) e leitura sem TOCTOU (`.take(limit + 1)`); persiste `judicial-credentials.json`, `judicial-credentials-totp.json` e `judicial-credentials-audit.jsonl` (1.000 linhas) em `0700`/`0600` atômico.
  - `judicial_diagnose.rs`: sempre `readOnly: true`, redige segredos conhecidos (`cert.password()` apenas com `>= 4` chars para não corromper pt-BR), executa `tjrs`/`eproc` autenticado via `ConcreteHttpClient` com mTLS/TOTP (`dryRun: true` valida sem rede; `dryRun: false` usa `diagnose_eproc_tjrs_read_only`), `djen` via `collect_djen_workspace_terms` e `datajud` via `run_datajud_batch_collection` (teto 250 + refresh 401/403). Overrides de URL/CA de teste existem somente em `CollectorRuntime` (API Rust), nunca em HTTP ou CLI.
- **Pendências no servidor:** ligação HTTP das primitivas de gestão de conta já prontas em `atrium-security` (MFA de conta, step-up, troca/reset de senha, convites, aprovação, papéis, transferência de titularidade, snapshot cifrado de sessões), rotas HTTP de backup/restore (`/api/system/backup*`), administração de usuários/papéis, rotas dedicadas de `documents`/`communications` (`server_authoritative_documents` e `server_authoritative_communications` seguem `false`), famílias restantes do Senda e seleção multi-workspace (`ws-default`).

### `atrium-cli`

- Binário `atrium`: `version`/`--version`, `doctor`, `serve`, `state inspect`, `state migrate`, `backup create|list|restore`, `judicial credentials list|add|remove|verify-totp` e `judicial diagnose` (com metadados mascarados do A1 e zero segredos em `argv` — usa `--*-file`/`--*-env`/`--*-stdin` ou prompt `stty -echo`).
- Operações de escrita adquirem `WorkspaceLock` (`[ATRIUM_INSTANCE_LOCKED] pid=<pid>`) e `serve` sinaliza porta ocupada com `[ATRIUM_PORT_IN_USE]` (código `98`).
- **Pendências:** subcomandos `user`/`totp` de conta, redefinição de senha e rotação de chaves.

### `atrium-ui` (WASM)

- UI em Rust (`wasm-bindgen` + `web-sys` puro, `App -> HTML`) para `wasm32-unknown-unknown`, sem Node/JS no produto final. 8 telas Basic + Acesso + Credenciais.
- **Entregas da Onda 1 (merge `6d79b73`, `REV-UI-OPS-VAULT-R2`):**
  - Dispositivo confiável (`#auth-trust-browser` → `trustBrowser` no login/TOTP + revogação via `POST /api/auth/trusted-device/revoke` com `X-CSRF-Token`, mantendo indicador/alerta visível em falhas).
  - Mutações reais em `POST /api/state` (`If-Match`/ETag, `expectedRevision`, `X-CSRF-Token`, preservação de campos brutos não renderizados) para leitura/tratamento de publicações e status/criação rápida de tarefas, com `StateSnapshot` e reversão otimista em `409 REVISION_CONFLICT` (com `#reload-state`), `422 FUTURE_SCHEMA`, `423 RECOVERY_REQUIRED`, `401`, `403`, `429`, `5xx` e erro de rede.
  - Cofre judicial alinhado (`tjrs`/`eproc`/`pje`/`domicilio`, `holderName`, `CredentialMetadataRaw` tolerante a `oab`/`oabNumber` e `hasPfx`/`hasCertificate`, limite 1 MiB para `.pfx`/`.p12`, verificação inline `totp/verify` fail-closed) + painel de diagnóstico somente leitura (`POST /api/judicial/collectors/diagnose`, limpeza imediata de segredos no DOM, `escape_html` e fallback honesto em `404`).
  - Evidência local em Chromium headless sob CSP real: `<workspace>/entregas/atrium-rust/ui-ops-vault-browser.json` (15/15 passos).
- **Pendências:** decodificação de imagem QR na UI, telas para gestão de conta/MFA/senha/usuários (aguardam rotas HTTP), famílias restantes de rotas, deep-link/`history.pushState` e testes de navegador sob CSP no CI.

### `desktop/` (Tauri)

- Casca desktop Tauri 2 fora do workspace Cargo (`exclude = ["desktop"]` em `Cargo.toml`).
- **Entregas da Onda 1 (merge `4ccea70`, `REV-DESKTOP-KEYS`):**
  - `runtime_env.rs` (puro, sem Tauri, sem `unsafe`): isolamento de diretório `atrium-rust` (override `ATRIUM_DATA_DIR`), bootstrap atômico `0700`/`0600` de `runtime.env` (`ATRIUM_ENCRYPTION_KEY` 32 B e `ATRIUM_SESSION_SECRET` 48 B, falha fechado com dados existentes sem chave ou `runtime.env` corrompido/symlink/duplicado, aperta permissões frouxas para `0600`, valida `dev`+`ino`), `ATRIUM_BOOT_TOKEN` efêmero por tentativa (CSPRNG `/dev/urandom` em Unix; `BCryptGenRandom` isolado em `process_guard.rs` no Windows), remoção de aliases legados do processo filho, resolução de `ATRIUM_STATIC_DIR` e `SecretRedactor` nos logs (`server.log`, `output_tail`).
  - `startup.rs`: `constant_time_eq` sem saída antecipada e `health_body_has_token` exigindo `"ok": true` + `bootToken` em tempo constante; `lib.rs` restringe a linha de status a `HTTP/1.0 200` / `HTTP/1.1 200`.
  - Scripts (`build-ui.sh`, `build-server.sh`, `build-desktop.sh`, `validate-config.sh`) e [`desktop/README.md`](desktop/README.md) sincronizados.
- **Pendências:** build/testes Tauri completos em runners nativos com GTK/WebKit2GTK (Linux), MSVC/WebView2 (Windows) e Xcode (macOS); empacotamento automático do diretório gerado `desktop/ui-dist` em release, assinatura de instaladores e updater Ed25519 próprio.

## Estado de integração (realidade atual)

- `atrium-server` e `atrium-cli` integram `atrium-storage`, `atrium-security`, `atrium-core` (incluindo `projection`) e `atrium-judicial` (A1/PFX pure-Rust, mTLS TJRS, DJEN multi-página, DataJud multi-lote).
- `atrium-calculos` está integrado na `main` com XLSX/base64, PDF texto endurecido (`lopdf` sem `rayon`), Fábrica e CNIS oficial (`cb265b1`), faltando OCR, multipart e métodos Fábrica restantes.
- `atrium-security` já entrega as primitivas de gestão de conta/MFA/step-up/convites/sessões persistentes (`7267c2c`), ainda aguardando ligação HTTP no `atrium-server`.
- `atrium-ui` já opera trusted device, mutações em `/api/state` com `If-Match`/ETag e cofre/diagnóstico alinhados ao servidor (`6d79b73`).
- `atrium-qa` cobre propriedades, `qa-fuzz` (12 seções) e `qa-bench` (49 benchmarks) sobre todas as superfícies das Ondas 1 e 2 (`1d25c7f` + ajuste PFX em `c1a0285`).
- `desktop/` entrega bootstrap `0600`, isolamento `atrium-rust`, `bootToken` em tempo constante e `ATRIUM_STATIC_DIR` (`4ccea70`), faltando runners nativos/assinatura/updater.
- O ambiente isolado para validação manual controlada do Item 43 está pronto em [`scripts/start-test-env.sh`](scripts/start-test-env.sh) e [`docs/TEST_ENV.md`](docs/TEST_ENV.md).

## Invariantes globais (não negociáveis)

1. **Sem Node/JS no produto final.** Ferramentas de build/teste podem ser scripts.
2. **Sem dados reais ou segredos.** Fixtures sintéticas; nunca copiar `.env`, certificados, PFX, dumps ou dados de produção. Credenciais reais só em ambiente isolado com cofre cifrado ([`docs/TEST_ENV.md`](docs/TEST_ENV.md)).
3. **Publicação não é ciência.** Tratar uma publicação no ATRIUM não equivale a ciência judicial; nunca automatizar ciência, prazo fatal ou prática de ato.
4. **Sem inferência de prazo** por regex/heurística/texto de publicação; usar data declarada pela fonte oficial ou confirmação humana.
5. **Privacidade**: publicação particular visível só ao dono e nunca se torna pendência para terceiros; segredo de justiça mascara nomes; ACL, projeção e escopo privado são autoridade do backend.
6. **Backend como autoridade** para sessão, papel, CSRF, revisão, projeção e conteúdo; nada de confiar em valor do cliente.
7. **Compatibilidade de dados**: `.atrium-backup` schema 12 e migrações testadas contra fixtures sintéticas com o formato do Senda.
8. **Sem `unsafe`** (`unsafe_code = "forbid"` no workspace; única exceção isolada fora do workspace é `desktop/src-tauri/src/process_guard.rs` com `SAFETY:` para APIs Win32/macOS). Sem `unwrap()`/`expect()` em caminho de produção sem justificativa explícita; erros tipados e tratados.
9. **Sem o termo vetado** derivado de "cânone" em nenhum texto, código, comentário ou documento.
10. **Português do Brasil** em telas, mensagens, docs e relatórios.

## Contratos e fronteiras de integração (próximas fases)

- **Server ↔ Storage:** concluído no fluxo principal de `app-state.json` (incluindo migrações, quarentena e revisão otimista). Restam rotas HTTP de backup/restore (`/api/system/backup*`), seleção multi-workspace e eventual migração dos arquivos do cofre judicial para `atrium-storage`.
- **Server ↔ Security:** login/setup/TOTP/recuperação/trusted device/throttle/RBAC resolvido já ligados; **restam** as rotas HTTP para os novos módulos de `atrium-security` (`account`, `mfa`, `step_up`, `session_snapshot`), persistência/entrega de e-mail, equalização de latência e cruzamento de sessões hidratadas com contas suspensas no boot.
- **Server ↔ Core:** `CoreStateValidator`, `sanitize_state`, `project_state_for_principal` e `merge_projected_write` já estão ligados em `GET/POST /api/state`; restam rotas dedicadas de domínio (busca, tarefas, publicações, documentos, comunicações, merge/consolidação).
- **Server ↔ Judicial:** `load_a1_identity`, `diagnose_eproc_tjrs_read_only`, `collect_djen_workspace_terms` e `run_datajud_batch_collection` já estão ligados em `/api/judicial/*`; restam PJe SSO/PJeOffice `:8800`, Domicílio sem sessão em memória, portais eproc fora do TJRS, agendamento/fila durável e validação ao vivo de Ricardo no TJRS.
- **CLI ↔ Server/Storage:** `state inspect/migrate`, `backup create/list/restore`, `judicial credentials` e `judicial diagnose` ligados com `WorkspaceLock`; restam `user`/`totp` de conta, senha e rotação de chave.
- **UI ↔ Server:** auth, setup em duas etapas, trusted device/revogação, `POST /api/state` com `If-Match`/ETag/`409`/`422`/`423`, cofre judicial e diagnóstico de coletores ligados; restam decodificação de imagem QR, telas de conta/MFA/senha/usuários, rotas dedicadas de domínio, deep-link e CI de navegador sob CSP.
- **Desktop ↔ Server/UI:** contrato `ATRIUM_BOOT_TOKEN`/`bootToken`, bootstrap `0600` de chaves, isolamento `atrium-rust` e `ATRIUM_STATIC_DIR` concluídos; restam runners nativos (GTK/WebKit2GTK, MSVC/WebView2, Xcode), empacotamento de UI em release, assinatura e updater Ed25519 próprio.

## Paridade com o Senda

O Senda é a autoridade executável do comportamento existente:

- `Atrium-Senda/specs/*.md` — contratos de produto (ler a spec do domínio antes de portar).
- `Atrium-Senda/lib/state-migrations.mjs`, `lib/security.mjs`, `server.mjs` — persistência, segurança e rotas.
- `Atrium-Senda/lib/calc/`, `lib/judicial/`, `lib/publications/`, `lib/tasks/`, `lib/contacts/`, `lib/financial/` — módulos de domínio.
- `Atrium-Senda/js/views/ui-v2/`, `js/features/`, `css/views/ui-v2/` — UI e tokens.
- `Atrium-Senda/tests/` — casos e fixtures sintéticas de referência.

O port não precisa copiar a estrutura de arquivos do JS; deve preservar contratos observáveis (formatos persistidos, envelopes, respostas HTTP, regras de privacidade/prazo e comportamento da UI).

## Fluxo de integração

- Cada área trabalha em branch `feat/<area>` ou `fix/<area>` a partir de `main`, com commits pequenos e descritivos.
- A integração na `main` é feita após revisão independente e checagem (`scripts/ci.sh`), preferencialmente no Colab para builds pesados.
- Relatórios e evidências ficam em `<workspace>/entregas/atrium-rust/` (fora do repositório) e o estado consolidado nos itens do Orca.
