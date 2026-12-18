# Testes e CI — atrium-rust

Este documento explica como rodar a verificação local, o que cada etapa cobre e
quais são os critérios mínimos de aceitação para integrar o trabalho das frentes
do port para Rust. Todos os testes usam somente dados sintéticos.

## Pré-requisitos

- Rust stable (`rust-toolchain.toml`) com os componentes `rustfmt` e `clippy` e o
  alvo `wasm32-unknown-unknown`.
- `git`, `bash` e `python3` (usados por scripts de CI/QA e pelo servidor mTLS
  sintético em loopback de `wire_all_integration.rs`; o produto final não usa
  Node/JS).
- `openssl` no `PATH` para os testes de integração que geram PKI/PFX sintéticos
  em `TempDir` em tempo de execução (`atrium-server`, `atrium-cli`,
  `atrium-qa`).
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
- Os testes de integração do servidor usam scrypt de produção, KDF PKCS#12 em
  pure Rust, diretórios temporários e servidores HTTP/mTLS sintéticos em
  `127.0.0.1`; nenhum teste acessa portal real ou rede externa.
- Segundo `SERVER-WIRE-ALL-RELATORIO.md` (commit `828d81a`, integrado em
  `c1a0285`), `cargo test --workspace --locked` registrou **837 testes
  aprovados, 0 falhas e 1 ignorado**.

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
validação do JSON de resultado pelo orquestrador, encadeamento de etapas do
script remoto e casos de falha/permissão do `check-hygiene.sh` em um
repositório git temporário.

## CI no GitHub Actions

`.github/workflows/ci.yml` instala a toolchain stable com `rustfmt`, `clippy` e
`wasm32-unknown-unknown`, valida a sintaxe dos scripts de CI e roda
`bash scripts/ci.sh` (incluindo a higiene). O runner precisa do checkout git
completo o bastante para `git ls-files` funcionar (o checkout padrão já atende).

## Colab

Para builds mais pesados (por exemplo Tauri ou validações longas), use uma
sessão Colab própria já existente e o protocolo de [`COLAB.md`](COLAB.md). O
script `scripts/run-colab-rust-ci.sh` apenas orquestra upload, execução,
download e validação do JSON de resultado; ele não cria nem encerra sessões e
nunca toca em sessões alheias. Use `--expected-ref <branch|commit>` para
garantir que o bundle validado está na ref certa, mesmo que o `HEAD` do bundle
aponte para outra branch.

## Testes específicos das frentes integradas (`main c1a0285`)

```bash
# Core: projeção por principal, escopo privado, segregação financeira e guardas de escrita
cargo test -p atrium-core --test projection_guard --locked

# Security: cofre judicial + gestão de conta/MFA/step-up/convites/snapshot de sessões
cargo test -p atrium-security --test judicial_credentials --locked
cargo test -p atrium-security --test judicial_credentials_property --locked
cargo test -p atrium-security --test account_security --locked

# Cálculos: PDF texto endurecido (inclui subprocessos sob ulimit), XLSX/CNIS, Fábrica e LC 142
cargo test -p atrium-calculos --test cnis_pdf --locked
cargo test -p atrium-calculos --release --test cnis_pdf --locked
cargo test -p atrium-calculos --test cnis_planilha_xlsx --locked
cargo test -p atrium-calculos --test cnis_oficial --locked
cargo test -p atrium-calculos --test fabrica --locked
cargo test -p atrium-calculos --test lc142_oracle --locked
cargo test -p atrium-calculos --test lc142_overlays_extra --locked

# Judicial: transporte sintético, A1/PFX pure-Rust, mTLS e multi-lote DJEN/DataJud/eproc TJRS
cargo test -p atrium-judicial --test transporte_real_sintetico --locked
cargo test -p atrium-judicial --test a1_mtls_lote_eproc --locked
cargo test -p atrium-judicial --test regressions_rev_r1 --locked

# Servidor: integração real, hardening, bootToken, cofre judicial, mTLS/TOTP e projeção
cargo test -p atrium-server --test real_integration --locked
cargo test -p atrium-server --test hardening --locked
cargo test -p atrium-server --test boot_token --locked
cargo test -p atrium-server --test http_api --locked
cargo test -p atrium-server --test judicial_vault_and_collectors --locked
cargo test -p atrium-server --test wire_all_integration --locked

# CLI real (state inspect/migrate, backup create/list/restore, judicial credentials/diagnose)
cargo test -p atrium-cli --test cli --locked
cargo test -p atrium-cli --test judicial_cli --locked

# UI real no host (auth, setup, trusted device, POST /api/state ETag, cofre e diagnóstico)
cargo test -p atrium-ui --test real_ui --locked
cargo test -p atrium-ui --locked

# Desktop (configuração e checagem standalone dos módulos puros; build Tauri completo exige libs nativas)
bash desktop/scripts/validate-config.sh
```

## Critérios mínimos de aceitação do handoff

Antes de considerar uma frente pronta para integração na `main`, o handoff deve
comprovar (por testes automatizados e/ou evidência reproduzível em
`<workspace>/entregas/atrium-rust/`) os itens abaixo.

1. **Backup `.atrium-backup` schema 12**
   - Criar e restaurar backup com formato `atrium-encrypted-backup-v1`, estado
     cifrado, checksum SHA-256 e validação de `workspaceId`.
   - Migrações determinísticas 1→12 com backup pré-migração, recusa a schema
     futuro (`422`) e recuperação de estado corrompido com quarentena sem
     apagar o original. Fixtures sintéticas, sem dados reais.

2. **Privacidade, projeção por principal e ausência de automação de ciência/prazo**
   - Publicação particular visível apenas ao dono e que nunca vira pendência de
     terceiros; segredo de justiça mascara nomes; ACL, escopo privado,
     `captureSuppressed` e segregação financeira aplicados pelo backend em
     `GET/POST /api/state` (`atrium-core::projection`).
   - Tratar publicação não equivale a ciência judicial; nenhuma criação
     automática de ciência, prazo fatal ou tarefa por regex/heurística.

3. **Cálculos sintéticos auditáveis**
   - Cível/Financeira, Trabalhista, Previdenciário/CNIS e tempo de
     contribuição com aritmética decimal exata, datas de calendário, índices e
     memória de cálculo auditável; LC 142 **34/34**; fator previdenciário
     `0,31`/`0,26` sem +5 anos.
   - Na `main` atual (`c1a0285`), leitura XLSX em base64 (`calamine`),
     extração textual de PDF endurecida (`lopdf` sem `rayon`, pré-contagem
     linear de 200.000 tokens e `Content::decode` direto), contratos da Fábrica
     e CNIS oficial **já estão integrados** (`cb265b1`). Permanecem fora: OCR,
     `lerDocumento` multipart, métodos Fábrica não portados e geração de
     PDF/relatórios, além das limitações declaradas (`Image XObject` `S-R7-2`,
     `DecodeParms` array/ref, `BitsPerComponent < 8`, `MAX_XREF_ENTRIES = 16 000`).

4. **Parsers, A1/mTLS e transporte judicial somente leitura**
   - DJEN, DataJud, eproc, PJe e Domicílio Eletrônico/Central (PDPJ) sem escrita,
     ciência, peticionamento ou alteração em portal; `ReadOnlyViolation` e
     checagem manual de redirects em `diagnose_eproc_tjrs_read_only`.
   - `ConcreteHttpClient` HTTPS (`ureq 3` + `rustls-rustcrypto`, mTLS opcional
     com `A1Identity` decodificada em pure Rust sob `PfxBudget`, sem
     `cc`/`ring`/`openssl-sys`/`aws-lc-sys`/`rayon` em deps normais), allowlist
     fail-closed, timeouts, retry/`Retry-After` e redação de segredos.
   - Testes locais com PKI/PFX sintéticos gerados em runtime e servidor mTLS em
     `127.0.0.1` (`openssl`/`python3`). Permanecem fora: fluxos autenticados
     ao vivo via navegador/sidecar para PJe SSO/PJeOffice `:8800`, Domicílio
     sem sessão Bearer/tenant em memória, portais eproc fora do TJRS e validação
     manual ao vivo de Ricardo no TJRS.

5. **Servidor: health, version, auth, state projetado e cofre judicial**
   - `ATRIUM_ENCRYPTION_KEY` obrigatória; `bootToken` em `/api/health` omitido
     de `/api/version`; setup em duas etapas, login/TOTP/recuperação/trusted
     device/throttle persistido (`429` + `Retry-After`), logout/revogação com
     CSRF.
   - `GET/POST /api/state` com projeção por principal, `merge_projected_write`,
     `ETag` por principal (`Vary: Cookie`, `Cache-Control: no-cache, private`),
     `409`/`413`/`422`/`423` e guarda fail-closed em `NEW_INSTALL` admin.
   - `/api/judicial/credentials` (`GET`/`POST`), `/{id}` (`DELETE`),
     `/{id}/totp/verify` (`POST`) e `/api/judicial/collectors/diagnose` (`POST`)
     com validação pure-Rust A1/PFX fora do `Mutex`, metadados mascarados, teto
     `413 VAULT_TOO_LARGE`, leitura sem TOCTOU e persistência atômica
     `0700`/`0600`.
   - Lacunas declaradas: rotas HTTP de gestão de conta/MFA/step-up/troca-reset
     de senha/convites/sessões persistentes (primitivas prontas em
     `atrium-security`), `/api/system/backup*`, administração de usuários/papéis,
     rotas dedicadas de `documents`/`communications` e famílias restantes do
     Senda.

6. **UI WASM**
   - `cargo check -p atrium-ui --target wasm32-unknown-unknown` e
     `cargo test -p atrium-ui --locked` verdes via `scripts/ci.sh`.
   - 8 telas Basic + Acesso + Credenciais; setup em duas etapas com
     `bootstrapToken` opcional em memória, `trustedDevice` (`trustBrowser` +
     revogação com CSRF), mutações reais em `POST /api/state` com
     `If-Match`/ETag e rollback em `409`/`422`/`423`, cofre judicial alinhado e
     painel de diagnóstico somente leitura com escape HTML e limpeza de
     segredos no DOM.
   - Evidências locais em Chromium headless sob CSP: `ui-real-browser.json`,
     `ui-setup-browser.json` e `ui-ops-vault-browser.json` (em
     `<workspace>/entregas/atrium-rust/`). Validação de navegador no CI,
     decodificação de imagem QR e telas de conta/MFA/senha/usuários seguem
     pendentes.

7. **Qualidade transversal**
   - `bash scripts/ci.sh` e `bash scripts/check-hygiene.sh` verdes.
   - Sem `unsafe` (`unsafe_code = "forbid"` no workspace), sem
     `unwrap()`/`expect()` em caminho de produção sem justificativa, mensagens e
     docs em português do Brasil, commits pequenos e revisão independente antes
     da `main`.

## QA (`atrium-qa`)

O crate `crates/atrium-qa` complementa as suítes dos crates (não substitui):

```bash
# Propriedades e contratos (inclui projeção, cofre, PDF/XLSX/Fábrica e server/UI Wave 2)
cargo test -p atrium-qa --locked

# Fuzz determinístico (reprodutível por seed; 12 seções e 13 contadores)
cargo run --locked -p atrium-qa --bin qa-fuzz -- --iterations 500 --seed 1

# Microbenchmarks (49 benchmarks; use --release para tempos representativos)
cargo run --locked -p atrium-qa --bin qa-bench -- --small
```

Cobertura atual (`1d25c7f` + ajuste PFX sintético em `c1a0285`; ver
[`../crates/atrium-qa/README.md`](../crates/atrium-qa/README.md)):

- `atrium-security`: AES-GCM/envelopes/tokens/revisão/ETag/TOTP/recovery/throttle/scrypt/política
  de senha/lock e **cofre judicial** (`vault_props.rs`: selagem/abertura,
  isolamento de `workspaceId`, adulteração, rotação `reencrypt_credential_envelope`,
  redação e `otpauth://` adversarial).
- `atrium-server` + `atrium-ui`: estáticos/path adversarial/schema/contrato HTTP,
  config e **contratos Wave 2** (`server_ui_wave2_props.rs`: rotas
  `/api/judicial/*` com PFX EC P-256 sintético gerado em runtime via `openssl`,
  anti-replay TOTP, diagnóstico `dry_run`, trusted device e parsers da UI).
- `atrium-core`: sanitização/validação, CNJ, privacidade, merge/dedupe,
  busca/segredo e **projeção multi-principal** (`projection_props.rs`: 12 papéis,
  `Enforced`/`Shadow`, teto `MAX_CALCULATIONS`, colisões 409, injeção financeira
  403 e proteção de `audit`).
- `atrium-storage`: ciclo do store/revisão otimista/cifra em disco/backup/quarentena/schema futuro.
- `atrium-calculos`: decimal/calendário/fator previdenciário, Cível/LC 142 e
  **PDF/XLSX/Fábrica/CNIS** (`calculos_wave2_props.rs`: ZIP `STORED` sintético
  em Rust puro, PDF mutado e allowlists da Fábrica).
- `atrium-judicial`: parsers/normalizadores, guarda PJe default-deny, Domicílio e sigilo.
- `atrium-ui` (host): escaping, renderização das 10 telas × temas × estados,
  instalação nova, fallback demo e segredo.

O fuzz determinístico (`qa-fuzz`) tem **12 seções** (`aes-gcm/json`,
`static-path`, `tokens-schema`, `core-json`, `storage-backup`,
`calculos-parse`, `judicial-parsers`, `ui-render`, `core-projection`,
`security-vault`, `calculos-wave2` e `ui-contracts`) e **13 contadores de
cobertura** (com `--iterations 500 --seed 1`, todas as 12 seções e 13
contadores são exercitados segundo `QA-WAVE2-RELATORIO.md`). O `qa-bench` mede
**49 benchmarks** com `std::time::Instant` cobrindo segurança, servidor, core e
projeção, storage/backup, cofre judicial (`vault_seal_bytes`, `vault_open_bytes`,
`vault_reencrypt`), cálculos (incluindo PDF, XLSX, previdenciário e LC 142),
judicial e UI (incluindo parse de credenciais, diagnóstico e estado grande).

Lacunas conhecidas de QA: `atrium-qa` roda no host — não cobre DOM/navegador
real nem portais/rede externa; não usa `libfuzzer`/AFL nem oráculo JS;
benchmarks usam `std::time::Instant` em vez de `criterion` (para avaliar
desempenho criptográfico, rodar com `--release`).

## Matriz de CI atual (resumo)

| Camada | Comando/local | Observação |
|---|---|---|
| Higiene | `bash scripts/check-hygiene.sh` | versionados; segredos/arquivos proibidos/termo vetado. |
| Formatação | `cargo fmt --all -- --check` | workspace inteiro. |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | warnings viram erro. |
| Testes | `cargo test --workspace` | inclui servidor/CLI reais, projeção, PDF/XLSX/Fábrica, A1/mTLS loopback e QA Wave 2. |
| WASM | `cargo check -p atrium-ui --target wasm32-unknown-unknown` | pula com `--fast/--no-wasm`. |
| QA dedicado | `cargo test -p atrium-qa --locked` + bins `qa-fuzz`/`qa-bench` | 12 seções de fuzz, 49 benchmarks e proptests Wave 2. |
| Scripts de CI | `bash scripts/test-ci-scripts.sh` | valida scripts de CI/Colab/higiene. |
| GitHub Actions | `.github/workflows/ci.yml` | valida scripts e roda `bash scripts/ci.sh`. |
| Colab | `scripts/run-colab-rust-ci.sh` | usa sessão própria existente; não cria/encerra sessões. |

## Lacunas conhecidas desta frente de CI/QA

- Testes de DOM/navegador real (WASM em Chromium sob CSP) não rodam no
  `cargo test`; as validações locais estão em
  `<workspace>/entregas/atrium-rust/ui-real-browser.json`,
  `ui-setup-browser.json` e `ui-ops-vault-browser.json`, mas a cobertura no CI
  permanece pendente.
- O instalador do `rustup` é baixado de `https://sh.rustup.rs` sem checksum ou
  assinatura fixada no script; risco conhecido de cadeia de suprimentos.
- As actions do workflow (`actions/checkout`, `dtolnay/rust-toolchain`,
  `Swatinem/rust-cache`) ainda usam tags/refs móveis; pinar por SHA é melhoria
  recomendada.
- O build Tauri completo permanece fora do workspace Cargo e exige runners
  nativos com GTK/WebKit2GTK (Linux), MSVC/WebView2 (Windows) e Xcode (macOS).

## Testes com credenciais reais (controlado — Item 43)

O ambiente isolado já está disponível via
[`../scripts/start-test-env.sh`](../scripts/start-test-env.sh) e documentado em
[`TEST_ENV.md`](TEST_ENV.md):

- as rotas HTTP/CLI do cofre judicial, validação pure-Rust de A1/PFX, metadados
  mascarados, TOTP anti-replay, diagnóstico mTLS/TOTP eproc TJRS e projeção por
  principal já estão implementados na `main` (`c1a0285`);
- usar **somente diretório isolado fora do repositório** (`0700`, chaves `0600`)
  e comandos sem segredos em `argv`, limpando tudo com `--wipe` ao final;
- nunca gravar OAB/A1/PFX/senha/QR-TOTP em arquivo versionado, fixture, log,
  screenshot ou relatório;
- a validação manual ao vivo de Ricardo no TJRS com credenciais reais continua
  pendente, assim como fluxos autenticados via navegador/sidecar para PJe
  SSO/PJeOffice `:8800`, Domicílio Eletrônico sem sessão Bearer/tenant em
  memória e portais eproc fora do TJRS.
