# Testes e CI — atrium-rust

Este documento explica como rodar a verificação local, o que cada etapa cobre e
quais são os critérios mínimos de aceitação para integrar o trabalho das frentes
do port para Rust. Todos os testes usam somente dados sintéticos.

## Pré-requisitos

- Rust stable (`rust-toolchain.toml`) com os componentes `rustfmt` e `clippy` e o
  alvo `wasm32-unknown-unknown`.
- `git`, `bash` e `python3` (usados apenas por scripts de CI/QA; o produto final
  não usa Node/JS).
- Na VPS, garanta o PATH user-local:

```bash
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
```

Se faltar componente ou alvo:

```bash
rustup component add rustfmt clippy
rustup target add wasm32-unknown-unknown
```

## Verificação completa local

```bash
bash scripts/ci.sh
```

Etapas executadas, nesta ordem:

| Etapa | Comando | O que verifica |
|---|---|---|
| higiene | `bash scripts/check-hygiene.sh` | segredos, arquivos proibidos, binários grandes e termo vetado nos arquivos versionados |
| fmt | `cargo fmt --all -- --check` | formatação obrigatória do workspace |
| clippy | `cargo clippy --workspace --all-targets -- -D warnings` | lints em todos os alvos, tratando warning como erro |
| test | `cargo test --workspace` | testes unitários, de integração e doc-tests do workspace |
| wasm | `cargo check -p atrium-ui --target wasm32-unknown-unknown` | compilação da UI para WebAssembly |

Opções aceitas por `scripts/ci.sh`:

- `--fast` ou `--no-wasm`: roda higiene, fmt, clippy e testes, sem a checagem
  WASM (útil em máquina sem o alvo instalado ou para retorno rápido).
- `--no-hygiene`: pula apenas `scripts/check-hygiene.sh` (use em casos
  excepcionais, por exemplo fora de um clone git; o normal é manter ligado).
- `--help`: mostra o uso.

Detalhes de execução:

- O script usa `set -euo pipefail` e encerra com o código da etapa que falhou
  (uso inválido retorna `2`). Cada etapa imprime um marcador estável
  `== [etapa:<nome>] ... ==`, também consumido pelo executor do Colab.
- Se `Cargo.lock` existir, clippy/test/check usam `--locked`; se o lock não
  existir, rodam sem a opção. `cargo fmt` não aceita `--locked`.
- Se `CARGO_TARGET_DIR` já estiver definido no ambiente, ele é respeitado; caso
  contrário, o script exporta `$PWD/target`.
- Sem `--fast`/`--no-wasm`, se o alvo `wasm32-unknown-unknown` não estiver
  instalado o script falha com orientação para instalar (não há mais skip
  silencioso da checagem WASM).
- Os testes de integração do servidor usam scrypt de produção e diretórios
  temporários; em `debug` a etapa `test` pode levar dezenas de segundos. O
  transporte judicial é testado contra servidor HTTP sintético em `127.0.0.1`;
  nenhum teste acessa portal real ou rede externa.

## Higiene do repositório

```bash
bash scripts/check-hygiene.sh
```

O script examina apenas arquivos versionados (`git ls-files`) e retorna `0` se
estiver limpo, `1` se houver violação e `2` em erro de uso/ambiente. Ele falha
se encontrar:

- `.env` ou `.env.*` versionado;
- chave/certificado privado com extensão `.pem`, `.key`, `.pfx`, `.p12`, `.p8`,
  `.jks` ou `.keystore`, ou cabeçalho PEM de chave privada em arquivo texto;
- arquivo versionado maior que 5 MiB (5.242.880 bytes). **Exceção explícita:**
  ícones justificados em `desktop/src-tauri/icons/` com extensão `.png`, `.ico`,
  `.icns`, `.jpg`, `.jpeg` ou `.webp`;
- diretório `target/` ou `node_modules/` versionado;
- tokens óbvios em arquivo texto (prefixos conhecidos de GitHub, GitLab, AWS,
  Google API, Slack, OpenAI, npm, PyPI e JWT);
- termo proibido derivado da raiz `can[oô]nic` (regex, sem escrever o adjetivo)
  no conteúdo ou no caminho dos arquivos versionados.

A saída lista os caminhos afetados sem imprimir o conteúdo das linhas
encontradas, para não vazar segredos em logs. Se um segredo real for detectado,
remova-o do versionamento, rotacione a credencial e avalie a limpeza do
histórico; nunca copie `.env`, certificados, dumps ou dados reais para fixtures,
testes ou logs.

## Testes dos próprios scripts de CI

```bash
bash scripts/test-ci-scripts.sh
```

Valida sintaxe shell, `py_compile` do script do Colab, ajuda e argumentos dos
scripts, dry-run sem chamar o CLI do Colab (inclusive sem o binário instalado),
validação do JSON de resultado pelo orquestrador (malformado, ausente,
`ok=false` com `exec rc=0`, `ok=true` sem etapas e caminhos normais),
encadeamento de etapas do script remoto (bundle sem marcadores, etapa ausente,
marcador desconhecido, `--fast`, `--no-hygiene`, falha de etapa, ref esperada e
symlink) e casos de falha/permissão do `check-hygiene.sh` em um repositório git
temporário.

## CI no GitHub Actions

`.github/workflows/ci.yml` instala a toolchain stable com `rustfmt`, `clippy` e
`wasm32-unknown-unknown`, valida a sintaxe dos scripts de CI e roda
`bash scripts/ci.sh` (incluindo a higiene). O runner precisa do checkout git
completo o bastante para `git ls-files` funcionar (o checkout padrão já atende).

## Colab

Para builds mais pesados (por exemplo Tauri ou validações longas), use uma
sessão Colab própria já existente e o protocolo de `docs/COLAB.md`. O script
`scripts/run-colab-rust-ci.sh` apenas orquestra upload, execução, download e
validação do JSON de resultado; ele não cria nem encerra sessões e nunca toca
em sessões alheias. Use `--expected-ref <branch|commit>` para garantir que o
bundle validado está na ref certa, mesmo que o `HEAD` do bundle aponte para
outra branch.

## Testes específicos das frentes integradas

```bash
# Integração real do servidor com storage/security/core (migração, quarentena,
# schema futuro, lock, setup em duas etapas, TOTP/recuperação, RBAC, throttle)
cargo test -p atrium-server --test real_integration --locked
cargo test -p atrium-server --test hardening --locked
cargo test -p atrium-server --test boot_token --locked
cargo test -p atrium-server --test http_api --locked

# CLI real (state inspect/migrate, backup create/list/restore, lock, código 98)
cargo test -p atrium-cli --test cli --locked

# Transporte judicial concreto e fluxos read-only (servidor sintético 127.0.0.1)
cargo test -p atrium-judicial --test transporte_real_sintetico --locked

# UI real no host (estado real, setup em duas etapas/bootstrapToken, auth, CSRF, credenciais, fallback)
cargo test -p atrium-ui --test real_ui --locked
cargo test -p atrium-ui --locked
```

## Critérios mínimos de aceitação do handoff

Antes de considerar uma frente pronta para integração na `main`, o handoff deve
comprovar (por testes automatizados e/ou evidência reproduzível em
`<workspace>/entregas/atrium-rust/`) os itens abaixo. É esperado que cada frente
detalhe no próprio relatório quais critérios já cobre; os que ainda dependem de
crate em implementação ficam registrados como lacuna, não como concluídos.

1. **Backup `.atrium-backup` schema 12**
   - Criar e restaurar backup com formato `atrium-encrypted-backup-v1`, estado
     cifrado, checksum SHA-256 e validação de `workspaceId`.
   - Compatibilidade com schema 12 produzido pelo Senda; migrações
     determinísticas 1→12 com backup pré-migração e recusa a schema futuro
     (erro 422); recuperação de estado corrompido com quarentena sem apagar o
     original.
   - Fixtures sintéticas, sem dados reais.

2. **Privacidade e ausência de automação de ciência/prazo/tarefa**
   - Publicação particular visível apenas ao dono e que nunca vira pendência de
     terceiros.
   - Segredo de justiça mascara nomes; ACL e escopo privado são autoridade do
     backend.
   - Tratar publicação não equivale a ciência judicial. Nenhuma criação
     automática de ciência, prazo fatal ou tarefa por regex/heurística a partir
     do texto da publicação; prazo só por data declarada pela fonte oficial ou
     confirmação humana (`auto`/`manual`).

3. **Cálculos sintéticos auditáveis**
   - Cível/Financeira, Trabalhista, Previdenciário/CNIS e tempo de
     contribuição com aritmética decimal exata (sem ponto flutuante em
     dinheiro), datas de calendário, índices e memória de cálculo auditável.
   - Casos sintéticos e comparação com o oráculo JS quando possível; nunca
     dados reais de cliente ou segurado.
   - Na main atual (`2dd844b`), XLSX em base64, extração binária de PDF/OCR e
     contratos Fábrica/CNIS oficial **não** são considerados critérios atendidos
     (frente separada pendente de integração); o que existe é o portão de
     qualidade de texto de PDF e o parser CSV de planilha.

4. **Parsers e transporte judicial somente leitura**
   - DJEN, DataJud, eproc (chave pública), PJe e Domicílio Eletrônico/Central
     (PDPJ) sem qualquer escrita, ciência, peticionamento ou alteração em
     portal; mutações bloqueadas por construção/guard.
   - `ConcreteHttpClient` com TLS verificado (ureq 3 + rustls/rustls-rustcrypto),
     allowlist fail-closed, HTTPS obrigatório, limite de corpo, timeouts,
     redirects validados hop-a-hop, retry/backoff limitado com `Retry-After` e
     redação de segredos; nenhum segredo/certificado em log, `Debug` ou erro.
   - Fluxos read-only concretos testados com servidor sintético local
     (`127.0.0.1`), parsers determinísticos com fixtures sintéticas e sem rede
     externa nem portais reais nos testes.
   - Normalização de CNJ, datas, órgãos e partes; privacidade e segredo de
     justiça delegados a `atrium-core`.
   - Fluxos autenticados A1/TOTP/navegador/sidecar permanecem fora até
     implementação e revisão próprias.

5. **Servidor: health, version, auth e state**
   - `ATRIUM_ENCRYPTION_KEY` obrigatória (falha fechado sem ela);
     `/api/health` com `bootToken` opcional vindo de `ATRIUM_BOOT_TOKEN` e
     `/api/version` sem expor o token.
   - Rotas `/api/health`, `/api/version`, setup em duas etapas
     (`setup`/`setup/verify` com TOTP/recuperação/`skipMfa`), login
     (TOTP/recuperação/trusted device/throttle persistido com `429` +
     `Retry-After`), logout/revogação com CSRF e `/api/state` com estado cifrado
     AES-256-GCM, revisão otimista, `ETag`/`If-None-Match`/`If-Match` e
     conflito 409 sem lost update, além de 413/422/423.
   - Backend como autoridade para sessão, papel, CSRF, revisão e conteúdo de
     publicação; CSP, cabeçalhos de segurança e allowlist de estáticos com
     bloqueio de path traversal (`..`, `data/`, `.env`, `.git/`, `lib/`,
     `tests/`).
   - Lock de instância no boot e marcadores `[ATRIUM_INSTANCE_LOCKED]`/porta
     ocupada (`98`); testes de integração com diretório temporário sintético.
   - Lacunas declaradas: rotas de domínio/administrativas/cofre/backup HTTP,
     projeção por principal/escopo privado e sessões persistentes.

6. **UI WASM**
   - `cargo check -p atrium-ui --target wasm32-unknown-unknown` (e
     `cargo test -p atrium-ui` no host) verdes via `scripts/ci.sh`.
   - Escopo Basic: Dashboard, Processos, Publicações, Tarefas/Kanban, Agenda,
     Contatos, Cálculos e Integrações/Fontes, mais Acesso e Credenciais; estado
     único/fluxo unidirecional, sem duplicar permissões, prazo ou persistência
     no cliente.
   - Fallback de rede/401/403/404/409/422/429/5xx durável (nunca mascarado como
     sucesso); sem Node/JS no produto final; sem emojis, com foco visível e
     alvos de toque adequados no mobile.
   - Cobertura host de estado real, setup em duas etapas (`POST /api/auth/setup`
     → desafio `setupToken`/`manualSecret`/`otpauthUrl`/`expiresAt`/`qrDataUrl?`
     → `POST /api/auth/setup/verify` com TOTP ou `skipMfa`), `bootstrapToken`
     opcional apenas em memória (distinto de `ATRIUM_BOOT_TOKEN`/`bootToken`),
     `recoveryCodes` exibidos uma vez, pré-visualização demo do desafio,
     auth/CSRF/credenciais e fallback; a UI ainda não tem trusted device/
     revogação na tela nem executa mutações reais (lacunas declaradas), e a
     validação de navegador sob CSP continua fora do CI (evidências locais em
     `ui-setup-browser.json` e `ui-real-browser.json`).

7. **Qualidade transversal**
   - `bash scripts/ci.sh` e `bash scripts/check-hygiene.sh` verdes.
   - Sem `unsafe` (`unsafe_code = "forbid"`), sem `unwrap()`/`expect()` em
     caminho de produção sem justificativa, mensagens e docs em português do
     Brasil, commits pequenos e revisão independente antes da `main`.

## QA (atrium-qa)

O crate `crates/atrium-qa` complementa as suítes dos crates (não substitui):

```bash
# Propriedades/invariantes (security, server, core, storage, cálculos, judicial, UI host)
cargo test -p atrium-qa --locked

# Fuzz determinístico (reprodutível por seed; 8 seções)
cargo run --locked -p atrium-qa --bin qa-fuzz -- --iterations 1000 --seed 1

# Microbenchmarks (use --release para números mais representativos)
cargo run --locked -p atrium-qa --bin qa-bench -- --small
```

Cobertura atual:
- `atrium-security`: AES-GCM/envelopes/tokens/revisão/ETag/TOTP/recovery/throttle/scrypt/política de senha/lock; o cofre de credenciais judiciais tem testes de integração e propriedades próprios no `atrium-security`.
- `atrium-server`: estáticos/path adversarial/schema/contrato HTTP com portas em memória e parsing de configuração.
- `atrium-core`: sanitização/validação, CNJ, privacidade, merge/dedupe e busca/segredo.
- `atrium-storage`: ciclo do store/revisão otimista/cifra em disco/backup/quarentena/schema futuro.
- `atrium-calculos`: decimal/calendário/fator previdenciário e smoke Cível/LC 142.
- `atrium-judicial`: parsers/normalizadores, guarda PJe default-deny, Domicílio (ciência/prazo como referência) e sigilo.
- `atrium-ui` (host): escaping, renderização das 10 telas × temas × estados, instalação nova, fallback demo e segredo.

O fuzz determinístico (`qa-fuzz`) tem 8 seções (aes-gcm/json, static-path, tokens-schema, core-json, storage-backup, calculos-parse, judicial-parsers, ui-render) e imprime contadores de cobertura que provam a execução das invariantes condicionais. O `qa-bench` mede primitivas de segurança/servidor, core, storage/backup, cálculos, judicial e render da UI, sem rede.

Lacunas conhecidas: `atrium-qa` roda no host — não cobre DOM/navegador real nem portais/rede externa; não usa `libfuzzer`/AFL nem oráculo JS; benchmarks usam `std::time::Instant` (não substituem `criterion`); o cofre judicial ainda não tem fuzz/bench dedicado no `atrium-qa` e não há cobertura de rede/TLS externa para `atrium-judicial` (o teste sintético de transporte usa servidor local).

Testes do cofre de credenciais judiciais (somente dados sintéticos):

```bash
cargo test -p atrium-security --test judicial_credentials
cargo test -p atrium-security --test judicial_credentials_property
```

## Matriz de CI atual (resumo)

| Camada | Comando/local | Observação |
|---|---|---|
| Higiene | `bash scripts/check-hygiene.sh` | versionados; segredos/arquivos proibidos/termo vetado. |
| Formatação | `cargo fmt --all -- --check` | workspace inteiro. |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | warnings viram erro. |
| Testes | `cargo test --workspace` | inclui crates e testes de integração existentes (servidor real, CLI, transporte judicial sintético, UI host). |
| WASM | `cargo check -p atrium-ui --target wasm32-unknown-unknown` | pula com `--fast/--no-wasm`. |
| QA dedicado | `cargo test -p atrium-qa --locked` + bins `qa-fuzz`/`qa-bench` | executado conforme necessidade; fuzz/bench rápidos localmente. |
| Scripts de CI | `bash scripts/test-ci-scripts.sh` | valida scripts de CI/Colab/higiene. |
| GitHub Actions | `.github/workflows/ci.yml` | valida scripts e roda `bash scripts/ci.sh`. |
| Colab | `scripts/run-colab-rust-ci.sh` | usa sessão própria existente; não cria/encerra sessões. |

## Lacunas conhecidas desta frente de CI/QA

- Testes de DOM/navegador real (WASM em Chromium sob CSP) não rodam no
  `cargo test`; as validações locais da UI real e do setup em duas etapas estão
  registradas em `<workspace>/entregas/atrium-rust/ui-real-browser.json` e
  `<workspace>/entregas/atrium-rust/ui-setup-browser.json`, mas a cobertura no CI
  permanece pendente.
- O instalador do `rustup` é baixado de `https://sh.rustup.rs` sem checksum ou
  assinatura fixada no script (comportamento padrão do rustup); é um risco de
  cadeia de suprimentos a considerar em endurecimento futuro.
- As actions do workflow (`actions/checkout`, `dtolnay/rust-toolchain`,
  `Swatinem/rust-cache`) ainda usam tags/refs móveis; pinar por SHA de commit é
  uma melhoria progressiva recomendada de cadeia de suprimentos.
- A revisão independente de código e a validação funcional dos critérios acima
  continuam sob responsabilidade das frentes de cada crate e do orquestrador;
  esta frente entrega a infraestrutura de verificação executável.
- O build Tauri permanece fora do workspace Cargo e só é validado no Colab
  quando as bibliotecas de sistema estiverem disponíveis.

## Testes com credenciais reais (futuro, controlado)

Quando houver integração real com portais/serviços autenticados:

- a primitiva de cofre já existe em `atrium-security::judicial_credentials` (A1/PFX+TOTP/QR, envelope por workspace, rotação) e a UI tem a tela/contrato; faltam as rotas do servidor, persistência/auditoria e o ambiente isolado;
- o transporte judicial concreto (`ConcreteHttpClient`) e os fluxos read-only públicos já existem, mas autenticação A1/TOTP/navegador/sidecar e coletores operacionais continuam pendentes;
- usar **somente ambiente isolado** (máquina/conta dedicada), com cofre cifrado e menor privilégio;
- carregar OAB/A1/certificado/senha/QR-TOTP por segredo local/variável de ambiente injetada no momento; nunca em arquivo versionado, fixture, log, screenshot ou relatório;
- preferir primeiro ambiente de homologação/sandbox; em produção/read-only real, validar apenas consultas permitidas;
- limpar artefatos temporários e revisar logs antes de compartilhar;
- registrar evidência sem dados pessoais/segredos (hash/IDs sintéticos, horários, código HTTP).
