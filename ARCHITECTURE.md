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
- `atrium-server` é a única camada que abre socket, serve estáticos e orquestra rotas HTTP. `atrium-cli` usa os mesmos serviços sem duplicar regra de negócio.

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

- AES-256-GCM para envelopes de estado, documentos e credenciais (formato e formato de envelope compatíveis com o Senda; ver `lib/security.mjs`, `lib/documents/document-storage-provider.mjs`, `server.mjs`).
- Derivação de chave (scrypt) e hash de senha; nunca armazenar senha em claro.
- Revisão opaca em base64url e tokens aleatórios; verificação em tempo constante.
- Sessões, CSRF obrigatório em toda mutação autenticada, TOTP RFC 6238 com anti-replay monotônico, códigos de recuperação, RBAC (`master_admin`, `admin`, papéis finos do Senda).
- Throttle de autenticação persistido em `security.json`; decisões por socket/identidade, nunca por `X-Forwarded-For` espufado.
- Lock de instância única por diretório de dados (chave derivada do hash do caminho, recuperação de lock órfão por PID morto).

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
- Somente leitura: nenhuma função de escrita, ciência, peticionamento ou alteração em portal. Clientes HTTP com limites, timeouts, retry/backoff e parser determinístico.
- Normalização de números CNJ, datas, órgãos e partes; segredo de justiça e privacidade delegados a `atrium-core`.
- Fixtures sintéticas para cada parser; o domínio nunca depende de rede em testes.

### `atrium-server`

- axum + tokio; rotas equivalentes às do Senda (`/api/health`, `/api/version`, autenticação, `/api/state`, etc.), com CSP, cabeçalhos de segurança e allowlist de estáticos (bloqueio de `..`, `data/`, `.env`, `.git/`, `lib/`, `tests/`).
- Backend como autoridade: sessão, papel, CSRF, revisão e conteúdo de publicação são resolvidos no servidor.
- Portas/adaptações explícitas para storage/security/core; testes de integração com diretório temporário sintético.

### `atrium-cli`

- Binário `atrium`: `serve` (opcionalmente delega ao servidor), `version`, `doctor`, `state inspect|migrate`, `backup create|restore`, `user`/`totp` operacionais conforme o Senda. Saída em português, sem segredos em log.

### `atrium-ui` (WASM)

- UI em Rust para `wasm32-unknown-unknown`, sem Node/JS no produto final. Escopo Basic: Dashboard, Processos, Publicações, Tarefas/Kanban, Agenda, Contatos, Cálculos, Integrações/Fontes.
- Um único store/estado na UI (fluxo unidirecional); nenhuma regra de permissão, prazo ou persistência duplicada no cliente.
- Tokens e direção visual do Senda (`docs/ui-v2/VISUAL_IMPLEMENTATION_GUIDE.md`, `specs/ui-mode.md`): editorial jurídico, SVG próprio, sem emojis, light/dark, responsivo 390/860/desktop, foco visível, alvos de toque ≥ 44px no mobile.
- Estado real: falha de rede, 409 e persistência nunca são mascarados como sucesso.

### `desktop/` (Tauri)

- Casca desktop Tauri 2 adaptada de `Atrium-Senda/desktop/src-tauri` (janela, single-instance, updater, shell, notificações), fora do workspace Cargo para não pesar o CI básico. O build Tauri é validado no Colab quando as bibliotecas de sistema estiverem disponíveis.

## Invariantes globais (não negociáveis)

1. **Sem Node/JS no produto final.** Ferramentas de build/teste podem ser scripts.
2. **Sem dados reais ou segredos.** Fixtures sintéticas; nunca copiar `.env`, certificados, PFX, dumps ou dados de produção.
3. **Publicação não é ciência.** Tratar uma publicação no ATRIUM não equivale a ciência judicial; nunca automatizar ciência, prazo fatal ou prática de ato.
4. **Sem inferência de prazo** por regex/heurística/texto de publicação; usar data declarada pela fonte oficial ou confirmação humana.
5. **Privacidade**: publicação particular visível só ao dono e nunca se torna pendência para terceiros; segredo de justiça mascara nomes; ACL e escopo privado são autoridade do backend.
6. **Backend como autoridade** para sessão, papel, CSRF, revisão e conteúdo de e-mail; nada de confiar em valor do cliente.
7. **Compatibilidade de dados**: `.atrium-backup` schema 12 e migrações testadas contra fixtures sintéticas com o formato do Senda.
8. **Sem `unsafe`** (`unsafe_code = "forbid"` no workspace). Sem `unwrap()`/`expect()` em caminho de produção sem justificativa explícita; erros tipados e tratados.
9. **Sem a palavra proibida** derivada de "cânone" em nenhum texto, código, comentário ou documento.
10. **Português do Brasil** em telas, mensagens, docs e relatórios.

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
