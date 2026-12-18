# Arquitetura — atrium-rust

Este documento descreve as fronteiras entre crates e os invariantes que todo port deve preservar em relação ao ATRIUM Senda (`Atrium-Senda`, main `d1b2aa7`, v3.5.1, schema de estado 12).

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
- `atrium-calculos` e `atrium-judicial` são independentes entre si e do servidor; recebem entradas sintéticas e não fazem efeitos colaterais.
- `atrium-server` é a única camada de domínio/servidor que abre socket, serve estáticos e orquestra rotas HTTP; `atrium-cli` usa os mesmos serviços sem duplicar regra de negócio (o `doctor` só testa bind de porta) e o desktop faz bind/sondagem de porta para lançar o servidor local.

## Mapa de crates

### `atrium-core` — domínio e contratos

- `AppState`: schema 12 (`schemaVersion`/`dataVersion`), coleções e metadados do Senda; validação de estado e sanitização de chaves perigosas.
- Entidades: processos, publicações, tarefas, contatos, agenda/compromissos, lançamentos financeiros, cálculos salvos, fontes/integrações, configurações.
- Numeração CNJ: normalização/formatação, validação estrutural e máscara de segredo de justiça.
- Publicações: estados de tratamento `untreated`/`in_review`/`treated`/`discarded`; `read`/`unread` distintos de tratamento e de ciência judicial.
- Privacidade e merge: publicação particular visível somente ao dono e nunca vira pendência de outros; segredo de justiça mascara nomes; deduplicação por identidades estáveis preservando associações e campos manuais melhores.
- Busca full-text determinística sobre coleções do estado.
- Regras de prazo: nunca inferir prazo por regex/heurística a partir de texto de publicação; somente data declarada pela fonte oficial ou confirmação humana (modelo `auto`/`manual`).

### `atrium-security` — segurança

- AES-256-GCM para envelopes de estado, documentos e credenciais (formato e envelope compatíveis com o Senda; ver `lib/security.mjs`, `lib/documents/document-storage-provider.mjs`, `server.mjs`).
- Derivação de chave (scrypt) e hash de senha; nunca armazenar senha em claro.
- Revisão opaca em base64url e tokens aleatórios; verificação em tempo constante.
- Sessões, CSRF obrigatório em toda mutação autenticada, TOTP RFC 6238 com anti-replay monotônico, códigos de recuperação, RBAC (`master_admin`, `admin`, papéis finos do Senda).
- Throttle de autenticação persistido em `security.json`; decisões por socket/identidade, nunca por `X-Forwarded-For` forjado.
- Lock de instância única por diretório de dados (chave derivada do hash do caminho, recuperação de lock órfão por PID morto).
- Cofre de credenciais judiciais (`judicial_credentials`): envelope versionado `atrium-judicial-credentials-v1` por workspace (AES-256-GCM), certificado A1/PFX + senha, OAB/UF e titular opcionais, segredo TOTP/URI `otpauth`/payload de QR e geração de QR SVG; segredos em `SecretBytes`/`SecretString` zeráveis e redigidos, rotação por re-encrypt e helpers de arquivo atômico `0600`. O crate não valida criptograficamente o PFX (sandbox A1 do servidor/portal) nem decodifica imagem de QR (UI/servidor); a integração deve entregar o envelope ao `atrium-storage`.

### `atrium-storage` — persistência

- Escrita atômica: arquivo temporário + fsync + rename; serialização de mutações; revisão esperada e resposta de conflito 409 sem lost update.
- Backup `.atrium-backup`: formato `atrium-encrypted-backup-v1`, estado cifrado, checksum SHA-256, validação de `workspaceId`, restauração validada e migração; compatível com schema 12 produzido pelo Senda.
- Migrações determinísticas 1→12 (espelho de `lib/state-migrations.mjs`), com backup pré-migração e recusa a schema futuro (422).
- Recuperação de estado corrompido e diretório de dados por workspace.

### `atrium-calculos`

- Cível/Financeira (atualização monetária, juros, multa, honorários, sucumbência conforme specs `calculations-civel.md` e `calculations.md`), Trabalhista (`calculations-trabalhista.md`), Previdenciário/CNIS e tempo de contribuição (`calculations-previdenciario.md`, `calculations-tempo.md`).
- Aritmética decimal exata (sem binário de ponto flutuante em dinheiro), datas de calendário e índices; resultados com memória de cálculo auditável.
- Casos sintéticos e comparação com o oráculo JS sempre que possível; nunca usar dados reais.

### `atrium-judicial`

- DJEN (comunicações/Publicações), DataJud (metadados processuais), eproc (consulta por chave de acesso), PJe (pipeline nacional) e Domicílio Eletrônico (PDPJ).
- Somente leitura: nenhuma função de escrita, ciência, peticionamento ou alteração em portal. Transporte HTTP abstrato/injetável (`HttpClient`), sem cliente TLS/rede concreto no crate; limites, timeouts, retry/backoff e allowlist de hosts são contrato para a integração concreta (Fase B), com parser determinístico.
- Normalização de números CNJ, datas, órgãos e partes; segredo de justiça e privacidade delegados a `atrium-core`.
- Fixtures sintéticas para cada parser; o domínio nunca depende de rede em testes.

### `atrium-server`

- axum + tokio; rotas reais implementadas: `GET/HEAD /api/health`, `GET/HEAD /api/version`, `GET /api/auth/status`, `POST /api/auth/setup`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET/POST /api/state`, `GET /api/system/api-metadata`, mais fallback de estáticos/404 de API.
- CSP, cabeçalhos de segurança e allowlist de estáticos (bloqueio de `..`, `/data/`, `.env`, `.git/`, `.github/`, `lib/`, `tests/`, `scripts/`, segmentos ocultos, extensões sensíveis e symlink para fora/área privada). `script-src` inclui `'wasm-unsafe-eval'` para o bundle WASM sob CSP `self`.
- Backend como autoridade: sessão, CSRF obrigatório em mutação autenticada, revisão/`ETag`/`If-Match`/`If-None-Match`, conflito 409 sem lost update.
- **Estado atual (importante):** usa portas/adaptadores de referência (`FileStateRepository` + `ReferenceAuthService` + validador de schema). Não há integração real concluída com `atrium-storage`, `atrium-security` completo nem projeções de domínio do `atrium-core`. O estado de referência não é cifrado; a auth de referência não cobre TOTP/recovery/RBAC fino/throttle persistido/scrypt de produção.

### `atrium-cli`

- Binário `atrium`: `version`/`--version`, `doctor`, `serve` (com `--host/--port/--data-dir/--static-dir`) e `state inspect --data-dir` (metadados somente; nunca imprime conteúdo sensível).
- **Estado atual:** não existem ainda subcomandos `state migrate`, `backup create|restore`, `user`/`totp`; dependem da integração com storage/security reais.

### `atrium-ui` (WASM)

- UI em Rust para `wasm32-unknown-unknown`, sem Node/JS no produto final. Escopo Basic: Dashboard, Processos, Publicações, Tarefas/Kanban, Agenda, Contatos, Cálculos, Integrações/Fontes.
- Um único store/estado na UI (fluxo unidirecional); nenhuma regra de permissão, prazo ou persistência duplicada no cliente.
- Tokens e direção visual do Senda (`docs/ui-v2/VISUAL_IMPLEMENTATION_GUIDE.md`, `specs/ui-mode.md`): editorial jurídico, SVG próprio, sem emojis, light/dark, responsivo 390/860/desktop, foco visível, alvos de toque ≥ 44px no mobile.
- Estado real: falha de rede, 401/403/409/5xx e persistência nunca são mascarados como sucesso.
- **Estado atual:** demo com dados sintéticos; sonda read-only (`GET /api/health`, `/api/auth/status`, `/api/state`) e resumo honesto do envelope. Não faz login real, não carrega coleções reais do estado e não envia mutações/CSRF.

### `desktop/` (Tauri)

- Casca desktop Tauri 2 adaptada de `Atrium-Senda/desktop/src-tauri` (janela, single-instance, ciclo do servidor local, espera do contrato `ATRIUM_BOOT_TOKEN`/`bootToken` no health), fora do workspace Cargo para não pesar o CI básico.
- **Estado atual:** código/config/scripts revisados (REV-DESKTOP-R2), mas o `atrium-server` atual ainda não implementa o contrato `ATRIUM_BOOT_TOKEN`/`bootToken` (pendente da Fase A) e a casca não foi compilada/executada na VPS por falta de dependências de sistema (`pkg-config`, compilador C, `webkit2gtk-4.1-dev` no Linux). O contrato depende do `atrium-server` final e do dist da UI WASM; updater/assinatura próprios permanecem pendentes.

## Estado de integração (realidade atual)

- `atrium-core`, `atrium-security`, `atrium-storage`, `atrium-calculos` e `atrium-judicial` estão implementados/testados/revisados como crates, mas **não estão totalmente integrados** ao servidor/CLI/UI.
- `atrium-server` expõe rotas úteis de referência (health/version/auth/state/metadata/estáticos), porém persiste estado em arquivo de referência não cifrado e usa auth simplificada; **não é produção nem integração real completa**.
- `atrium-ui` é uma demo Basic com dados sintéticos e sondagem read-only da API.
- O cofre de credenciais judiciais existe como primitiva revisada em `atrium-security`, mas ainda não é exposto por rotas do servidor, CLI ou UI.
- `desktop/` é casca Tauri pronta em código, pendente de build com libs de sistema e de integração com servidor/UI finais.
- Antes de declarar "pronto", cada integração precisa de wiring real, testes de contrato e revisão independente.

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

- **Server ↔ Storage:** `StateRepository` deve ser implementado por `atrium-storage::StateStore` (init no boot, load/save revisionado, 409/413/422/423/500, health recovery). O arquivo `state.reference.json` é temporário.
- **Server ↔ Security:** `AuthService` deve ser implementado por `atrium-security` (scrypt, TOTP, recovery, RBAC fino, throttle persistido, sessões/CSRF seguros). O `ReferenceAuthService` é temporário. O cofre de credenciais judiciais (`judicial_credentials`) deve atender os fluxos de cadastro/uso de A1/TOTP, com referência opaca na UI e segredo exposto só na fronteira do sandbox.
- **Server ↔ Core:** `StateValidator` e projeções devem usar `atrium-core` (validação/sanitização, privacidade/escopo, regras de prazo/publicação/tarefa, merge/auditoria). A validação atual só checa objeto/schema básico.
- **CLI ↔ Storage/Security:** `state inspect/migrate`, `backup create/restore`, `user/totp` devem chamar crates reais, sem duplicar regra.
- **UI ↔ Server:** UI consome apenas contratos HTTP; nunca grava estado localmente como autoridade. Mutação real exige CSRF + revisão (`If-Match`/`expectedRevision`) e tratamento visível de 401/403/409/423.
- **Desktop ↔ Server/UI:** o desktop deverá abrir a UI somente após `/api/health` válido com `bootToken` (contrato `ATRIUM_BOOT_TOKEN`); hoje o `atrium-server` ainda não implementa esse contrato (Fase A). Não duplica regra de negócio; empacota binário do servidor e dist da UI.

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
