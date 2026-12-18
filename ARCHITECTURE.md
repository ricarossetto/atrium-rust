# Arquitetura — atrium-rust

Este documento descreve as fronteiras entre crates e os invariantes que todo port deve preservar em relação ao ATRIUM Senda (`Atrium-Senda`, main `d1b2aa7`, v3.5.1, schema de estado 12), no estado real da `main` do `atrium-rust` (`2dd844b`, 2026-12-18).

## Visão em camadas

```text
                         ┌─────────────────────────┐
                         │  atrium-ui (WASM/DOM)   │
                         └───────────┬─────────────┘
                                     │ HTTP/JSON (mesmos contratos do Senda)
┌───────────────┐       ┌────────────▼────────────┐      ┌──────────────────┐
│ atrium-cli    │──────▶│   atrium-server (axum)  │◀─────│ desktop/ (Tauri) │
└───────┬───────┘       └───────┬─────────────────┘      └──────────────────┘
        │                       │
        │              ┌────────▼─────────┐   ┌────────────────────┐
        │              │  atrium-storage  │──▶│  atrium-security   │
        │              └────────┬─────────┘   └─────────┬──────────┘
        │                       │                       │
        └──────────────────────▶│───────────▶ atrium-core ◀──────────┐
                                │                                    │
                    ┌───────────▼──────────┐          ┌──────────────▼─────────┐
                    │   atrium-calculos    │          │     atrium-judicial    │
                    └──────────────────────┘          └────────────────────────┘
```

- `atrium-core` não depende de rede, disco, relógio de sistema ou crates de segurança. É o contrato de domínio e de estado.
- `atrium-security` expõe primitivas criptográficas e de autenticação independentes de domínio (operam sobre bytes/JSON e metadados de usuário).
- `atrium-storage` compõe `atrium-core` + `atrium-security` para persistir, migrar, versionar e restaurar o estado.
- `atrium-calculos` e `atrium-judicial` são independentes entre si e do servidor; calculam/interpretam entradas sintéticas e não fazem efeitos colaterais no domínio. O `atrium-judicial` concentra o único cliente HTTP(S) de rede concreto, somente leitura e com TLS/allowlist.
- `atrium-server` é a única camada de domínio/servidor que abre socket HTTP e orquestra rotas; `atrium-cli` reutiliza `atrium-server::ops` e o `atrium-storage` sem duplicar regra de negócio (o `doctor` só testa configuração/estado e bind de porta pontualmente) e o desktop faz bind/sondagem de porta para lançar o servidor local.

## Mapa de crates

### `atrium-core` — domínio e contratos

- `AppState`: schema 12 (`schemaVersion`/`dataVersion`), coleções e metadados do Senda; validação de estado e sanitização de chaves perigosas.
- Entidades: processos, publicações, tarefas, contatos, agenda/compromissos, lançamentos financeiros, cálculos salvos, fontes/integrações, configurações.
- Numeração CNJ: normalização/formatação, validação estrutural e máscara de segredo de justiça.
- Publicações: estados de tratamento `untreated`/`in_review`/`treated`/`discarded`; `read`/`unread` distintos de tratamento e de ciência judicial.
- Privacidade e merge: publicação particular visível somente ao dono e nunca vira pendência de outros; segredo de justiça mascara nomes; deduplicação por identidades estáveis preservando associações e campos manuais melhores.
- Busca full-text determinística sobre coleções do estado.
- Regras de prazo: nunca inferir prazo por regex/heurística a partir de texto de publicação; somente data declarada pela fonte oficial ou confirmação humana (modelo `auto`/`manual`).
- **13 módulos puros de paridade de domínio presentes na main `2dd844b`** (incorporados pelo merge de paridade de domínio `119dac9`; determinísticos, sem rede/disco/relógio implícito, com `now` injetado quando necessário): `act_remedies`, `duplicate_review`, `financial_triage_suggestions`, `monitoring_scope`, `office_insights`, `process_rows`, `publication_action_map`, `publication_funnel_weekly`, `source_status`, `task_insights`, `task_playbook`, `task_risk_suggestions` e `task_triage_suggestions`. Eles produzem sugestões/playbooks/arquivos derivados e nunca criam prazo, ciência, tratamento ou tarefa por si sós; a persistência dos derivados e as rotas HTTP ficam no servidor.

### `atrium-security` — segurança

- AES-256-GCM para envelopes de estado, documentos e credenciais (formato e envelope compatíveis com o Senda; ver `lib/security.mjs`, `lib/documents/document-storage-provider.mjs`, `server.mjs`).
- Derivação de chave (scrypt) e hash de senha; nunca armazenar senha em claro.
- Revisão opaca em base64url e tokens aleatórios; verificação em tempo constante.
- Sessões, CSRF obrigatório em toda mutação autenticada, TOTP RFC 6238 com anti-replay monotônico, códigos de recuperação, RBAC (`master_admin`, `admin`, papéis finos do Senda).
- Throttle de autenticação persistido em `security.json`; decisões por socket/identidade, nunca por `X-Forwarded-For` forjado.
- Lock de instância única por diretório de dados (chave derivada do hash do caminho, recuperação de lock órfão por PID morto).
- Cofre de credenciais judiciais (`judicial_credentials`): envelope versionado `atrium-judicial-credentials-v1` por workspace (AES-256-GCM), certificado A1/PFX + senha, OAB/UF e titular opcionais, segredo TOTP/URI `otpauth`/payload de QR e geração de QR SVG; segredos em `SecretBytes`/`SecretString` zeráveis e redigidos, rotação por re-encrypt e helpers de arquivo atômico `0600`. O crate não valida criptograficamente o PFX (sandbox A1 do servidor/portal) nem decodifica imagem de QR (UI/servidor); a integração deve entregar o envelope ao `atrium-storage`.

### `atrium-storage` — persistência

- Escrita atômica: arquivo temporário `0600` + fsync + rename; serialização de mutações; revisão esperada e resposta de conflito 409 sem lost update.
- Backup `.atrium-backup`: formato `atrium-encrypted-backup-v1`, estado cifrado, checksum SHA-256, validação de `workspaceId`, restauração validada e migração; compatível com schema 12 produzido pelo Senda. Limites padrão: 16.000.000 bytes de estado (`MAX_STATE_PAYLOAD_BYTES`) e 10.000.000 bytes de restauração de backup (`MAX_BACKUP_RESTORE_BYTES`).
- Migrações determinísticas 1→12 (espelho de `lib/state-migrations.mjs`), com backup pré-migração em `migrations/pre-migration/` e recusa a schema futuro (422).
- Recuperação de estado corrompido (quarentena em `recovery/` sem apagar o original) e diretório de dados por workspace; o lock de instância não é adquirido pelo store, e sim por quem o opera (servidor/`ops` da CLI).

### `atrium-calculos`

- Cível/Financeira (atualização monetária, juros, multa, honorários, sucumbência conforme specs `calculations-civel.md` e `calculations.md`), Trabalhista (`calculations-trabalhista.md`), Previdenciário/CNIS e tempo de contribuição (`calculations-previdenciario.md`, `calculations-tempo.md`).
- Aritmética decimal exata (sem binário de ponto flutuante em dinheiro), datas de calendário e índices; resultados com memória de cálculo auditável.
- CNIS: parser de texto, extrato estruturado, CSV de planilha e portão de qualidade de texto de PDF; catálogos puros de séries, fontes e tabelas de atualização.
- Casos sintéticos e comparação com o oráculo JS sempre que possível; nunca usar dados reais.
- **Lacunas na main:** leitura de XLSX em base64, extração binária de PDF (o módulo `cnis_pdf` só avalia qualidade de texto já extraído), OCR, contratos da Fábrica de Cálculos e do CNIS oficial não estão no crate nesta main (a frente separada registrada no `CALCULOS2-RELATORIO.md` ainda não foi integrada). O crate não abre rede e não gera PDF/relatórios.

### `atrium-judicial` — integrações somente leitura

- DJEN (comunicações/Publicações), DataJud (metadados processuais), eproc (consulta por chave de acesso), PJe (pipeline nacional) e Domicílio Eletrônico/Central (PDPJ).
- Somente leitura: o enum de método só admite `GET` e `POST` de consulta; nenhuma função de escrita, ciência, peticionamento ou alteração em portal existe. Requisições e fluxos reais passam pelo trait `HttpClient` e pelo `ConcreteHttpClient`:
  - **Transporte concreto:** `ureq 3` + `rustls 0.23` com provider pure-Rust `rustls-rustcrypto` e raízes WebPKI/Mozilla; TLS sempre verificado; HTTPS obrigatório e allowlist de hosts fail-closed (allowlist vazia bloqueia tudo; HTTP só em `127.0.0.1` com flag explícita de teste); timeouts separados (conexão/leitura/escrita e teto total monotônico), limite de corpo (padrão 2 MiB pós-descompressão) e de cabeçalhos; redirecionamentos manuais hop-a-hop revalidando HTTPS/allowlist, bloqueando downgrade e preservando segredos (cross-origin limpa cabeçalhos sensíveis/cookies e bloqueia 307/308 de POST); cookies em memória por origem; retry/backoff limitado para 429/5xx/transporte com `Retry-After` em segundos/data HTTP; `Debug`/erros/URL/query redigidos e segredos removidos por valor exato.
  - **Fluxos concretos:** eproc público por chave em dois passos (GET do formulário, detecção de CAPTCHA sem POST, POST da consulta com cookies/Referer, resultado redigido); DataJud `_search` com chave pública fornecida em runtime (sem chave embutida), paginação/limites (`size` 1..=200, `from` 0..=10000, lote até 20), leitura opcional da chave na wiki oficial e exclusão de hits com sigilo; DJEN `fetch_djen_page` no endpoint oficial HTTPS com janela por workspace (60/2 dias) e fila de falhas; Domicílio/Central com listagem, ticket, API JSON, HTML e coleta paginada via GET, Bearer/tenant em memória e sem transformar ciência em prazo; PJe com guard default-deny, bloqueio de mutações e `GET` apenas em rotas confirmadas do registro.
- Normalização de números CNJ, datas, órgãos e partes; segredo de justiça e privacidade delegados a `atrium-core`.
- Fixtures sintéticas para cada parser e servidor HTTP local sintético (`127.0.0.1`) para o transporte; o domínio nunca depende de rede externa em testes.
- **Pendências:** fluxos autenticados A1/TOTP/navegador/sidecar (eproc autenticado, PJe autenticado/PJeOffice, obtenção de sessão PDPJ), CAPTCHA assistido por humano, agendamento/coletores duráveis, orquestração multi-lote do DataJud (teto de 250 processos) e qualquer rota HTTP no servidor.

### `atrium-server`

- axum + tokio; rotas reais implementadas na main: `GET/HEAD /api/health`, `GET/HEAD /api/version`, `GET /api/auth/status`, `POST /api/auth/setup`, `POST /api/auth/setup/verify`, `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/trusted-device/revoke`, `GET/POST /api/state` e `GET /api/system/api-metadata` (autenticado), mais fallback de estáticos/404 de API e 405.
- **Integração real:** `build_router` instancia `StorageStateRepository` (`atrium-storage::StateStore`, com `init()` no boot), `SecurityAuthService` (`security.json` 0600 atômico) e `CoreStateValidator` (`atrium_core::validate_state` + `sanitize_state`). Exige `ATRIUM_ENCRYPTION_KEY` (32 bytes em base64/base64url/hex; alias `AUTH_ENCRYPTION_KEY`) e falha fechado sem ela; `ATRIUM_SESSION_SECRET`/`AUTH_SESSION_SECRET` preserva os desafios de setup; `ATRIUM_BOOT_TOKEN` é devolvido somente em `GET /api/health` como `bootToken` (nunca em `/api/version`, logs ou `Debug`); `SETUP_BOOTSTRAP_TOKEN`/`ATRIUM_SETUP_BOOTSTRAP_TOKEN` restringe o setup inicial e, sem ele, o setup só é aceito de endereço loopback (e `bootstrapToken` enviado é recusado).
- **Autenticação real:** setup em duas etapas (`/api/auth/setup` devolve `setupToken`/`manualSecret`/`otpauthUrl`/`expiresAt`; `/api/auth/setup/verify` confirma TOTP ou `skipMfa`, gera até 8 códigos de recuperação exibidos uma vez e cria a sessão do responsável `master_admin`/`office_principal`); login com scrypt, TOTP anti-replay persistido, códigos de recuperação de uso único, `trustBrowser`/dispositivo confiável (`keller_trusted`) e throttle persistido por IP do socket em `security.json` (`429` + `Retry-After`); respostas genéricas sem enumeração; `Origin`/`Sec-Fetch-Site` validados quando presentes e `Content-Type: application/json` validado nas mutações públicas; sessão `HttpOnly`/`SameSite=Strict` (`atrium_session` + legado `keller_session`) com CSRF obrigatório em mutações autenticadas; permissões de escritório resolvidas via `RoleCatalog` do `atrium-security`.
- **Estado real:** `app-state.json` cifrado AES-256-GCM; `GET /api/state` exige sessão, devolve `stateStatus` (`NEW_INSTALL`/`READY`/`RECOVERY_REQUIRED`/`FUTURE_SCHEMA_ERROR`), estado sanitizado, revisão, `ETag` forte por principal (`state_etag` + `principal_tag`), `If-None-Match` forte/fraco/`*`/lista com `304` e `Vary: Cookie`; `POST /api/state` exige CSRF/JSON e valida `Origin`/`Sec-Fetch-Site` quando presentes, valida/sanitiza pelo `atrium-core`, aceita `expectedRevision`/`revision`/`If-Match`, grava com revisão otimista e responde `409 REVISION_CONFLICT` com `currentRevision`, `413` por limite (padrão 10 MiB via `ATRIUM_MAX_STATE_BYTES`), `422 FUTURE_SCHEMA` e `423` em recuperação sem sobrescrever; recuperação/schema futuro expõem `recoveryDetails` whitelistados. O boot executa `init()` (migrações 1→12 com backup pré-migração e quarentena); o `serve` adquire `WorkspaceLock` antes de abrir o socket, e os binários `atrium-server`/`atrium serve` imprimem `[ATRIUM_INSTANCE_LOCKED] pid=<pid>` e `[ATRIUM_PORT_IN_USE]` com código 98 de porta em uso.
- CSP, cabeçalhos de segurança e allowlist de estáticos (bloqueio de `..`, `/data/`, `.env`, `.git/`, `.github/`, `lib/`, `tests/`, `scripts/`, segmentos ocultos, extensões sensíveis e symlink para fora/área privada). `script-src` inclui `'wasm-unsafe-eval'` para o bundle WASM sob CSP `self`.
- **Estado atual (importante):** a integração real está concluída para o fluxo principal, mas o servidor ainda não expõe as demais famílias do Senda (judicial, cofre de credenciais, backup/restore HTTP, administração de usuários/papéis, recuperação/alteração de senha, MFA management, busca, tarefas, publicações, importação/sync, cálculos, documentos, IA e integrações externas). `GET /api/state` não projeta o estado por principal/escopo privado/`captureSuppressed`; permissões são resolvidas na sessão, porém não há guardas finas por rota; apenas `ws-default` é servido; sessões ficam em memória (não sobrevivem a reinício). Os adaptadores `FileStateRepository`/`ReferenceAuthService`/`SchemaVersionValidator` de `reference.rs` permanecem apenas para testes unitários e injeção de portas em `build_router_with_ports`.

### `atrium-cli`

- Binário `atrium`: `version`/`--version`, `doctor` (configuração, chave, estado cifrado/decifrabilidade/schema, diretórios e porta), `serve` (com `--host/--port/--data-dir/--static-dir`), `state inspect --data-dir` (metadados; nunca imprime conteúdo) e `state migrate --data-dir` (boot/migrações 1→12/quarentena), `backup create|list|restore` (por nome em `backups/` ou `--path` externo, com snapshot pré-restauração).
- Operações de escrita (`migrate`, backup/restore) exigem `ATRIUM_ENCRYPTION_KEY`, adquirem o lock de instância via `atrium-server::ops` e falham com `[ATRIUM_INSTANCE_LOCKED] pid=<pid>` se outro processo detiver o diretório; `serve` retorna código 98 com `[ATRIUM_PORT_IN_USE]` em porta ocupada.
- **Estado atual:** não existem ainda subcomandos `user`/`totp`/`password`/rotação de chaves; backup/restore existem apenas na CLI (sem rota HTTP equivalente) e operam no workspace padrão `ws-default`.

### `atrium-ui` (WASM)

- UI em Rust para `wasm32-unknown-unknown`, sem Node/JS no produto final. Escopo Basic: Dashboard, Processos, Publicações, Tarefas/Kanban, Agenda, Contatos, Cálculos, Integrações/Fontes, mais as telas de Acesso e Credenciais judiciais.
- Um único store/estado na UI (fluxo unidirecional); nenhuma regra de permissão, prazo ou persistência duplicada no cliente.
- Tokens e direção visual do Senda (`docs/ui-v2/VISUAL_IMPLEMENTATION_GUIDE.md`, `specs/ui-mode.md`): editorial jurídico, SVG próprio, sem emojis, light/dark, responsivo 390/860/desktop, foco visível, alvos de toque ≥ 44px no mobile.
- Estado real: falha de rede, 401/403/404/409/422/429/5xx e persistência nunca são mascarados como sucesso.
- **Estado real na main:** sessão real via `GET /api/auth/status`, setup em duas etapas (`POST /api/auth/setup` devolve `setupToken`/`manualSecret`/`otpauthUrl`/`expiresAt`/`qrDataUrl?`; `POST /api/auth/setup/verify` conclui com `{setupToken, code}` ou `{setupToken, skipMfa:true}`), `POST /api/auth/login` (com etapa TOTP quando `mfaRequired`/`requiresMfa`) e `POST /api/auth/logout` com `X-CSRF-Token`; o formulário aceita `bootstrapToken` opcional apenas em memória (enviado como `bootstrapToken` em `POST /api/auth/setup`, distinto de `ATRIUM_BOOT_TOKEN`/`bootToken` do desktop e de `/api/health`), exibe `recoveryCodes` uma única vez e oferece pré-visualização demo do desafio sem servidor. CSRF/senha/TOTP/`setupToken`/segredo ficam apenas em memória; consome as coleções de `GET /api/state` (envelope/revisão/`stateStatus`) e exibe fallback sintético identificado quando não há sessão/backend; tela de Credenciais administrativa cobre o contrato `GET|POST /api/judicial/credentials` e `DELETE /api/judicial/credentials/{id}`, mas o servidor atual responde 404 e a UI mostra o erro honesto. Ações de tratamento/leitura/kanban seguem locais com aviso.
- **Pendências:** o trusted device/revogação ainda não tem controle na UI (`trustedDevice` é desserializado nas respostas e `LoginRequest` prevê `trustBrowser`, mas a tela não oferece confiar no navegador nem chamar `/api/auth/trusted-device/revoke`); faltam rotas de MFA de conta/recuperação/alteração de senha e de domínio/cofre no servidor, projeção por principal no `/api/state`; também faltam consumir rotas reais de mutação com CSRF/revisão quando existirem, deep-link/`history.pushState` e validação HTTP completa sob CSP no CI (as validações locais em Chromium estão registradas em `ui-real-browser.json` e `ui-setup-browser.json`; setup em duas etapas revisado em `REV-UI-SETUP.md`).

### `desktop/` (Tauri)

- Casca desktop Tauri 2 adaptada de `Atrium-Senda/desktop/src-tauri` (janela, single-instance, ciclo do servidor local, espera do contrato `ATRIUM_BOOT_TOKEN`/`bootToken` no health), fora do workspace Cargo para não pesar o CI básico.
- **Estado atual:** código/config/scripts revisados (REV-DESKTOP-R2) e o contrato de `bootToken` já está implementado no `atrium-server` (`GET /api/health`); a casca ainda não foi compilada/executada na VPS por falta de dependências de sistema (`pkg-config`, compilador C, `webkit2gtk-4.1-dev` no Linux). O shell não gera/injeta `ATRIUM_ENCRYPTION_KEY` nem `ATRIUM_SESSION_SECRET` (sem a chave o servidor falha fechado); o `desktop/README.md` ainda descreve o servidor como esqueleto e precisa ser sincronizado. Empacotamento do dist da UI WASM, assinatura e updater próprios permanecem pendentes.

## Estado de integração (realidade atual)

- `atrium-server` e `atrium-cli` usam `atrium-storage`, `atrium-security` e `atrium-core` reais no fluxo principal (estado cifrado com ETag/409, setup em duas etapas, TOTP/recuperação/trusted device/throttle, migrações/quarentena/backup, validação/sanitização e lock).
- `atrium-calculos` está implementado e revisado, mas a paridade restante (XLSX base64, extração de PDF, Fábrica/CNIS oficial) não está na `main`.
- `atrium-judicial` tem cliente HTTPS concreto e fluxos read-only concretos, porém autenticação A1/navegador/sidecar, coletores agendados e rotas HTTP no servidor ainda não existem.
- O cofre de credenciais judiciais existe como primitiva revisada em `atrium-security` e como tela/contrato na UI, mas não é exposto por rotas do servidor nem usado pela CLI; não há integração de persistência/RBAC/revogação/auditoria no produto.
- `atrium-ui` já opera sessão e estado real no fluxo básico, acompanha o setup em duas etapas do servidor com `bootstrapToken` opcional em memória e exibe `recoveryCodes` uma vez, mas o trusted device/revogação ainda não tem controle na tela, as mutações de domínio permanecem locais e faltam rotas do cofre/domínio, projeção por principal e CI de navegador sob CSP.
- `desktop/` é casca Tauri com contrato de boot token compatível, pendente de libs de sistema, injeção de chaves, empacotamento e release.

## Invariantes globais (não negociáveis)

1. **Sem Node/JS no produto final.** Ferramentas de build/teste podem ser scripts.
2. **Sem dados reais ou segredos.** Fixtures sintéticas; nunca copiar `.env`, certificados, PFX, dumps ou dados de produção. Credenciais reais só em ambiente isolado com cofre cifrado.
3. **Publicação não é ciência.** Tratar uma publicação no ATRIUM não equivale a ciência judicial; nunca automatizar ciência, prazo fatal ou prática de ato.
4. **Sem inferência de prazo** por regex/heurística/texto de publicação; usar data declarada pela fonte oficial ou confirmação humana.
5. **Privacidade**: publicação particular visível só ao dono e nunca se torna pendência para terceiros; segredo de justiça mascara nomes; ACL e escopo privado são autoridade do backend.
6. **Backend como autoridade** para sessão, papel, CSRF, revisão e conteúdo; nada de confiar em valor do cliente.
7. **Compatibilidade de dados**: `.atrium-backup` schema 12 e migrações testadas contra fixtures sintéticas com o formato do Senda.
8. **Sem `unsafe`** (`unsafe_code = "forbid"` no workspace). Sem `unwrap()`/`expect()` em caminho de produção sem justificativa explícita; erros tipados e tratados.
9. **Sem o termo vetado** derivado de "cânone" em nenhum texto, código, comentário ou documento.
10. **Português do Brasil** em telas, mensagens, docs e relatórios.

## Contratos e fronteiras de integração (próximas fases)

- **Server ↔ Storage (concluído no fluxo principal):** `StorageStateRepository` implementa `StateRepository` sobre `atrium_storage::StateStore`; `init` no boot, load/save revisionado, 409/413/422/423/500, quarentena e saúde. Restam rotas HTTP de backup/restore/migração e seleção de workspaces.
- **Server ↔ Security (parcial):** `SecurityAuthService` implementa `AuthService` com `atrium-security` (scrypt, TOTP/anti-replay, recovery, trusted device, RBAC resolvido, throttle persistido, sessões/CSRF). Restam rotas de administração de usuários/papéis, `password/forgot|reset|change`, gestão de MFA/step-up, persistência de sessões entre reinícios, guardas finas por rota/projeção e o cofre de credenciais (`judicial_credentials`) no fluxo HTTP/CLI/UI/storage com RBAC por usuário, revogação e auditoria.
- **Server ↔ Core (parcial):** `CoreStateValidator` e `sanitize_state` aplicam validação e sanitização em `/api/state`; ainda faltam projeções por principal/escopo privado/`captureSuppressed`, regras de secretaria/financeiro e fluxos de domínio (publicações/tarefas/merge/prazos) nas rotas HTTP.
- **CLI ↔ Storage/Security:** `state inspect/migrate` e `backup create/list/restore` já chamam os crates reais com lock; `user`/`totp`/`password`/rotação de chave continuam pendentes.
- **UI ↔ Server:** a UI consome apenas contratos HTTP; sessão/estado reais e setup em duas etapas (`setup`/`setup/verify` com TOTP ou `skipMfa`, `bootstrapToken` opcional em memória, `recoveryCodes` exibidos uma vez e preview demo) já funcionam no fluxo básico; faltam mutações com CSRF/revisão (`If-Match`/`expectedRevision`), trusted device/revogação na UI, tratamento visível de 401/403/409/423/429 nas rotas que ainda não existem (domínio/cofre) e as próprias rotas HTTP do cofre e de domínio no servidor.
- **Desktop ↔ Server/UI:** o contrato `/api/health` com `bootToken` (`ATRIUM_BOOT_TOKEN`) já está implementado no servidor; faltam o shell gerar/injetar as chaves (`ATRIUM_ENCRYPTION_KEY`/`ATRIUM_SESSION_SECRET`), empacotar servidor + dist da UI e validar o build Tauri em runner/Colab.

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
