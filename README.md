# atrium-rust

ATRIUM — reescrita do **ATRIUM Senda** (v3.5.1, schema de estado 12) em Rust: núcleo de domínio, segurança, armazenamento, cálculos jurídicos, integrações judiciais somente leitura, servidor HTTP, CLI, UI WASM e casca desktop Tauri.

Port incremental, guiado por paridade com o Senda (`<workspace>/projetos/Atrium-Senda`), com dados sintéticos e sem tocar em produção. Este repositório documenta o estado real da `main` (commit `2dd844b`, 2026-12-18); funcionalidades só são consideradas disponíveis quando implementadas, testadas e revisadas.

## Estrutura do workspace

| Crate / pasta | Responsabilidade | Estado real (main 2dd844b) |
|---|---|---|
| `crates/atrium-core` | Modelo de domínio e contratos: estado schema 12, processos, publicações, tarefas, contatos, agenda, financeiro, cálculos salvos, CNJ, privacidade/merge, prazo sem inferência, busca full-text, validação/sanitização e 13 módulos puros de paridade de domínio (remediações do ato, playbook e mapa de providências, insights/risco/triagem de tarefas, revisão de duplicatas, funil semanal, escopo de monitoramento, insights do escritório, linhas de processo, situação de fontes, triagem financeira). | Implementado, testado e com revisão independente (REV-CORE-R2; paridade de domínio revisada em REV-CORE-R2). |
| `crates/atrium-security` | AES-256-GCM e envelopes (estado/documento/credencial/backup), base64url/ETag, sessão/CSRF, TOTP RFC 6238 anti-replay, códigos de recuperação, RBAC, throttle de autenticação, lock de instância e cofre de credenciais judiciais por workspace (A1/PFX + senha + OAB/UF + TOTP/otpauth, QR SVG e rotação por re-encrypt). | Implementado, testado e com revisão independente (REV-SECURITY-R2); cofre de credenciais judiciais com revisão independente aprovada. Rotas HTTP/CLI do cofre ainda não existem no servidor; a UI tem tela/contrato e mostra 404 honesto. |
| `crates/atrium-storage` | Persistência atômica do app-state cifrado (`app-state.json` AES-256-GCM), revisão otimista (409), backups `.atrium-backup` (schema 12), migrações 1→12, quarentena/recuperação e lock. | Implementado, testado e com revisão independente (REV-STORAGE-R2). |
| `crates/atrium-calculos` | Cálculos Cível/Financeiro, Trabalhista, Previdenciário/CNIS e tempo de contribuição, com LC 142 (34/34 cenários do oráculo sintético), parser de CNIS em texto, extrato, CSV de planilha, portão de qualidade de texto de PDF e catálogos de séries/tabelas. | Implementado, testado e com revisão independente (REV-CALCULOS-R3). **Lacunas na main:** leitura XLSX em base64, extração binária de PDF/OCR, contratos da Fábrica de Cálculos e do CNIS oficial não estão integrados (frente separada registrada no `CALCULOS2-RELATORIO.md`, pendente de merge). |
| `crates/atrium-judicial` | Integrações judiciais somente leitura: parsers/normalizadores de DJEN, DataJud, eproc (chave pública), PJe e Domicílio/Central (PDPJ); transporte HTTPS concreto `ConcreteHttpClient` (ureq 3 + rustls/rustls-rustcrypto, TLS verificado, allowlist fail-closed, redirects hop-a-hop, retry/Retry-After, redação de segredos) e fluxos read-only concretos (eproc, DataJud, DJEN, Domicílio/Central e PJe). | Implementado, testado e com revisão independente (REV-JUDICIAL-R2 e REV-JUDICIAL-NET-R2). **Pendências:** clientes autenticados A1/TOTP, navegador/sidecar, coletores agendados, orquestração multi-lote e rotas HTTP no servidor; testes usam servidor sintético local, sem portais reais. |
| `crates/atrium-server` | Servidor HTTP axum/tokio integrado a `atrium-storage` (estado cifrado, revisão/ETag/409, migrações, quarentena), `atrium-security` (scrypt, sessão/CSRF, setup em duas etapas com TOTP/recuperação, trusted device, throttle persistido, RBAC básico) e `atrium-core` (validação/sanitização). Exige `ATRIUM_ENCRYPTION_KEY`; publica `ATRIUM_BOOT_TOKEN`/`bootToken` apenas em `/api/health`; lock de instância e marcadores de porta/lock. | Implementado e revisado (REV-INTEGRATION-R2), com rotas limitadas: health/version/auth (setup, setup/verify, login, logout, trusted-device/revoke), `/api/state`, metadados e estáticos. **Faltam** rotas de domínio, cofre judicial, backup/restore, administração de usuários/papéis, recuperação de senha, projeção por principal no `/api/state` e sessões persistentes entre reinícios. |
| `crates/atrium-cli` | Binário `atrium` para operação local: `version`, `doctor`, `serve`, `state inspect`, `state migrate`, `backup create`, `backup list` e `backup restore`. Operações de escrita exigem `ATRIUM_ENCRYPTION_KEY`, adquirem o lock de instância e usam o storage real. | Implementado, testado e revisado (REV-INTEGRATION-R2). **Pendências:** comandos de usuários/TOTP, redefinição de senha e rotação de chaves; backup/restore existem só na CLI, sem rotas HTTP equivalentes. |
| `crates/atrium-ui` | Interface em Rust compilada para WASM (escopo Basic: Dashboard, Processos, Publicações, Tarefas/Kanban, Agenda, Contatos, Cálculos, Integrações/Fontes) + telas de Acesso e Credenciais judiciais; sessão real com setup em duas etapas (`POST /api/auth/setup` → desafio `setupToken`/`manualSecret`/`otpauthUrl`/`expiresAt`/`qrDataUrl?` → `POST /api/auth/setup/verify` com TOTP ou `skipMfa`), `bootstrapToken` opcional apenas em memória (distinto de `ATRIUM_BOOT_TOKEN`/`bootToken`), `recoveryCodes` exibidos uma vez, pré-visualização demo do desafio, login/TOTP/logout/CSRF em memória, consumo das coleções reais de `/api/state` e tela administrativa do cofre (contrato HTTP pronto). | Implementado e revisado (REV-UI-REAL-R2 e REV-UI-SETUP; evidência local `ui-setup-browser.json`). **Pendências:** trusted device/revogação de dispositivo confiável na tela (`trustedDevice` é desserializado nas respostas e `LoginRequest` prevê `trustBrowser`, mas a UI não oferece confiar no navegador nem revogar dispositivo), rotas de MFA de conta/recuperação/alteração de senha e gestão de usuários no servidor, mutações de tratamento/leitura/kanban (ainda locais), rotas de domínio e do cofre no servidor (UI mostra 404 honesto), projeção por principal no `/api/state`, deep-link e CI de navegador sob CSP. |
| `crates/atrium-qa` | QA: testes de propriedades (proptest), fuzz determinístico (8 seções, com contadores de cobertura) e microbenchmarks (std::time) para `atrium-security`, `atrium-server`, `atrium-core`, `atrium-storage`, `atrium-calculos`, `atrium-judicial` e renderização host de `atrium-ui`. | Implementado e revisado (REV-QA2-R2). **Pendências:** execução de DOM/navegador no CI, `libfuzzer`/AFL, oráculo JS e benchmarks mais profundos. |
| `desktop/` | Casca Tauri 2 (fora do workspace Cargo): sobe `atrium-server` e espera o contrato `ATRIUM_BOOT_TOKEN`/`bootToken` no `/api/health` para abrir a UI local. | Contrato `bootToken` **já implementado e testado** no `atrium-server`; casca revisada (REV-DESKTOP-R2), mas **não compilada na VPS** (faltam pkg-config/gcc/webkit2gtk-4.1-dev). O shell ainda não gera/injeta `ATRIUM_ENCRYPTION_KEY`/`ATRIUM_SESSION_SECRET` (o servidor falha fechado sem a chave) e o `desktop/README.md` está desatualizado. |

Detalhes em [`ARCHITECTURE.md`](ARCHITECTURE.md), matriz honesta em [`docs/PARITY.md`](docs/PARITY.md) e plano em [`docs/ROADMAP.md`](docs/ROADMAP.md).

## O que já está portado (evidenciado)

- **Core**: estado schema 12, validação/sanitização, entidades, CNJ, privacidade/segredo/escopo privado, merge/deduplicação de publicações, regras de prazo (sem inferência por texto), calendário, busca full-text, tarefas/contatos/recorrência e 13 módulos puros de paridade de domínio (sugestões/insights/playbooks/derivados sem efeitos colaterais).
- **Security**: AES-256-GCM, envelopes compatíveis, revisão/ETag, sessão/CSRF, TOTP anti-replay, códigos de recuperação, RBAC, throttle persistido, lock de instância e cofre de credenciais judiciais (envelope por workspace, segredos zerados/redigidos, rotação).
- **Storage**: escrita atômica, revisão otimista, backup `.atrium-backup` schema 12, migrações 1→12, quarentena/recuperação e saúde de armazenamento.
- **Cálculos**: motores cível/financeiro, trabalhista, previdenciário/CNIS/tempo/transições, LC 142 com oráculo sintético 34/34, parser de CNIS (texto/CSV) e portão de qualidade de texto de PDF.
- **Judicial**: parsers/normalizadores read-only (DJEN/DataJud/eproc/PJe/Domicílio/Central), `ConcreteHttpClient` HTTPS com TLS puro-Rust, allowlist fail-closed, redirects validados, timeouts, retry/Retry-After e redação; fluxos concretos read-only de eproc (dois passos), DataJud (`_search` com chave em runtime), DJEN (página JSON), Domicílio/Central (lista, ticket, API, HTML e coleta) e PJe (GET em rotas confirmadas sob guard default-deny).
- **Servidor/CLI**: integração real com storage/security/core; `ATRIUM_ENCRYPTION_KEY` obrigatória; rotas `/api/health`, `/api/version`, `/api/auth/status`, `/api/auth/setup`, `/api/auth/setup/verify`, `/api/auth/login`, `/api/auth/logout`, `/api/auth/trusted-device/revoke`, `GET/POST /api/state` e `/api/system/api-metadata`; ETag/`If-None-Match`/`If-Match`/409, 422/423/413; setup em duas etapas com TOTP/recuperação; trusted device e throttle persistido (`429` + `Retry-After`); lock de instância, `[ATRIUM_INSTANCE_LOCKED]` e `[ATRIUM_PORT_IN_USE]`/código 98; CLI com `state inspect/migrate` e `backup create/list/restore`.
- **UI WASM**: shell V2 com 8 telas Basic + Acesso + Credenciais; setup em duas etapas (`setup`/`setup/verify` com TOTP ou `skipMfa`), `bootstrapToken` opcional em memória, `recoveryCodes` exibidos uma vez, pré-visualização demo do desafio sem servidor, login/TOTP/logout e CSRF em memória; coleções reais de `/api/state` com fallback sintético identificado; tela administrativa do cofre (404 honesto enquanto o servidor não expõe as rotas); fallback de erro/conflito visível. Evidência de navegador local do setup em `ui-setup-browser.json` (`UI-SETUP-RELATORIO.md`, `REV-UI-SETUP.md`).
- **QA/CI**: proptest/fuzz/bench para security, server, core, storage, cálculos, judicial e UI host; `scripts/ci.sh`, `scripts/check-hygiene.sh`, workflow GitHub Actions e protocolo Colab.

## O que falta (não afirmar como concluído)

- **Rotas e fluxos do servidor ainda não portados**: famílias administrativas (usuários/convites/aprovação/papéis/equipes), `password/forgot|reset|change`, gestão de MFA/step-up, busca/tarefas/publicações/importação/sync/cálculos/escritório, `/api/judicial/*`, `/api/judicial/credentials`, `/api/integrations/*`, `/api/documents/*`, `/api/ai/*`, `/api/mail-admin/*`, backup/restore HTTP, diagnóstico/feedback/reset de fábrica, CORS configurável e resposta 503 de desligamento.
- **Projeção e autoridade por principal**: `GET /api/state` devolve o estado sanitizado sem projeção por usuário/papel/equipe, sem filtro `private`/`captureSuppressed`; permissões RBAC são resolvidas no login/sessão, mas não há guardas finas por rota nem administração de papéis. Apenas `ws-default` é atendido pelas rotas HTTP; sessões ficam em memória (novo login após reinício).
- **UI real — pendências**: o setup em duas etapas (`POST /api/auth/setup` → desafio → `POST /api/auth/setup/verify` com TOTP ou `skipMfa`), o `bootstrapToken` opcional em memória (distinto do `bootToken` do desktop/health), a exibição única de `recoveryCodes` e a pré-visualização demo já estão ligados na tela (REV-UI-SETUP; evidência local `ui-setup-browser.json`); contudo, o trusted device/revogação (`trustBrowser`/`trustedDevice`) ainda não tem controle na UI, ações de tratamento/leitura/kanban continuam locais; faltam rotas de domínio e HTTP do cofre no servidor, MFA de conta/recuperação/alteração de senha, projeção por principal no `/api/state`, deep-link/`pushState` e cobertura de navegador sob CSP no CI.
- **Cofre de credenciais judiciais**: a primitiva existe em `atrium-security` e a UI tem a tela/contrato; faltam persistência no `atrium-storage`, rotas HTTP/CLI, RBAC por usuário, revogação, auditoria, backup/restore e uso em ambiente controlado de credenciais reais.
- **Clientes judiciais autenticados e coletores**: fluxos autenticados A1/TOTP/navegador/sidecar (eproc autenticado, PJe autenticado/PJeOffice, Domicílio com obtenção de sessão Bearer/tenant), CAPTCHA assistido por humano, orquestração multi-lote do DataJud (teto de 250 processos), coletor DJEN multi-página com fila durável, agendamento/runner e smoke live em portais reais permanecem pendentes; nenhuma rota judicial foi exposta pelo servidor.
- **Cálculos**: XLSX em base64, extração binária de PDF (o crate só tem o portão de qualidade de texto já extraído), OCR, contratos da Fábrica de Cálculos/CNIS oficial, métodos Fábrica não portados, geração de PDF/relatórios e busca HTTP de séries não estão na `main`; a frente separada registrada no `CALCULOS2-RELATORIO.md` precisa ser integrada e revisada.
- **Ambiente de testes com credenciais reais** (item 43): OAB/A1/senha/QR-TOTP somente em ambiente isolado e cofre cifrado; nunca no repo/CI/logs.
- **Desktop release**: build Tauri em runner/Colab com libs de sistema, injeção de `ATRIUM_ENCRYPTION_KEY`/`ATRIUM_SESSION_SECRET` pelo shell, empacotamento servidor+UI dist, assinatura/updater próprios e sincronização do `desktop/README.md`.
- **Paridade ampla do Senda**: demais famílias de rotas/domínio, projeções de privacidade/secretaria/financeiro e consolidação de publicações/tarefas no fluxo HTTP.

## Requisitos e comandos

- Rust stable com `rustfmt`, `clippy` e alvo `wasm32-unknown-unknown` (`rust-toolchain.toml`).
- Na VPS: `export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"`.
- Para `serve`, `doctor`, `state migrate`, `backup create` e `backup restore` é obrigatória uma chave de workspace de 32 bytes em base64, base64url ou hexadecimal (64 caracteres) em `ATRIUM_ENCRYPTION_KEY` (alias compatível `AUTH_ENCRYPTION_KEY`). Sem ela o servidor falha fechado. `ATRIUM_SESSION_SECRET` (ou `AUTH_SESSION_SECRET`) preserva desafios de setup entre reinícios; `ATRIUM_BOOT_TOKEN` é devolvido apenas em `GET /api/health` como `bootToken` (contrato do shell desktop, distinto do `bootstrapToken` do setup); `SETUP_BOOTSTRAP_TOKEN`/`ATRIUM_SETUP_BOOTSTRAP_TOKEN` restringe o setup inicial via campo `bootstrapToken` e, sem ele, o setup só é aceito de loopback.

Comandos principais:

```bash
# Verificação completa (higiene + fmt + clippy + testes workspace + check wasm)
bash scripts/ci.sh

# Verificação rápida (sem WASM)
bash scripts/ci.sh --fast

# Testes do workspace
cargo test --workspace

# Higiene (segredos/arquivos proibidos/termo vetado)
bash scripts/check-hygiene.sh

# QA (atrium-qa)
cargo test -p atrium-qa --locked
cargo run --locked -p atrium-qa --bin qa-fuzz -- --iterations 1000 --seed 1
cargo run --locked -p atrium-qa --bin qa-bench -- --small

# CLI local (exige ATRIUM_ENCRYPTION_KEY para escrita/servidor)
cargo run --locked -p atrium-cli --bin atrium -- version
cargo run --locked -p atrium-cli --bin atrium -- state inspect --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- state migrate --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- backup create --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- backup list --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- backup restore --data-dir ./data --file <arquivo.atrium-backup>

# UI WASM (build)
cd crates/atrium-ui && ./build-wasm.sh
# ou: trunk build --release

# Desktop (fora do workspace; requer libs de sistema)
cargo check --manifest-path desktop/src-tauri/Cargo.toml
```

CI no GitHub Actions: `.github/workflows/ci.yml` roda validação dos scripts e `bash scripts/ci.sh`.

Colab: usar `scripts/run-colab-rust-ci.sh` com uma sessão própria já existente; ver [`docs/COLAB.md`](docs/COLAB.md) e [`docs/TESTING.md`](docs/TESTING.md).

## Dados, segurança e operação

- **Somente dados sintéticos** em código, testes, fixtures, logs e exemplos (`Advogada Teste`, `Cliente Teste`, `teste@example.test`, `OAB/RS 000000`).
- **Nunca** commitar `.env`, chaves, certificados, PFX/P12, tokens, dumps, dados de clientes ou credenciais reais.
- **Credenciais reais** (OAB, A1, senha, QR/TOTP, portais) só podem ser usadas em ambiente isolado, com cofre cifrado e acesso controlado; nunca em repositório, CI, chat ou relatório público.
- `state.reference.json` e a constante legada `auth.reference.json` pertencem aos adaptadores de referência (`reference.rs`/`ports.rs`), restritos a testes e injeção de portas (`FileStateRepository` é usado em testes; `AUTH_FILE_NAME` é apenas constante legada reexportada, sem uso pelo `ReferenceAuthService`); o servidor padrão persiste `app-state.json` cifrado e `security.json` (0600), com backups e quarentena no diretório de dados.
- O ATRIUM registra publicações e acompanha prazos informados; **não** pratica ato judicial, ciência, protocolo ou peticionamento automático.
- Integrações judiciais são **somente leitura**.
- Prazos: nunca inferir por regex/heurística a partir de texto; usar data declarada pela fonte oficial ou confirmação humana.

## Licença

Herda a licença do ATRIUM Senda: **Functional Source License 1.1 (FSL-1.1-ALv2)** — ver [`LICENSE`](LICENSE) e [`NOTICE.md`](NOTICE.md). Uso concorrente comercial (SaaS/hospedado/white-label) é proibido sem autorização.
