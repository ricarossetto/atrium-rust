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
  pure Rust (DER e BER RFC 7292), diretórios temporários e servidores HTTP/mTLS
  sintéticos em `127.0.0.1`; nenhum teste acessa portal real ou rede externa.
- Execução verificada na `main` `a7d0ac1` com
  `CARGO_BUILD_JOBS=1 cargo test --workspace --locked`: **1.035 testes
  aprovados, 0 falhas e 2 ignorados** (total `1.037` casos; os 2 ignorados são
  helpers de subprocesso em `atrium-judicial`, executados diretamente por seus
  testes pais):

| Crate | Aprovados | Falhas | Ignorados | Composição |
|---|---:|---:|---:|---|
| `atrium-calculos` | 146 | 0 | 0 | 11 unit + 135 integração |
| `atrium-cli` | 21 | 0 | 0 | 2 unit + 19 integração |
| `atrium-core` | 157 | 0 | 0 | 74 unit + 83 integração |
| `atrium-judicial` | 138 | 0 | 2 | 90 unit + 48 integração (`b3_helper_ulimit` e `b1_proxy_helper_subprocess` em subprocesso) |
| `atrium-qa` | 138 | 0 | 0 | 6 unit + 132 integração |
| `atrium-security` | 105 | 0 | 0 | 66 unit + 38 integração + 1 doc-test |
| `atrium-server` | 95 | 0 | 0 | 32 unit + 63 integração |
| `atrium-storage` | 88 | 0 | 0 | 15 unit + 73 integração |
| `atrium-ui` | 147 | 0 | 0 | 89 unit + 58 integração |
| **Total** | **1.035** | **0** | **2** | **9 crates** |

- Verificação da árvore normal Linux (`cargo tree --workspace --locked -e normal --target x86_64-unknown-linux-gnu`): **zero** ocorrências ativas de `cc`, `ring`, `aws-lc-sys`, `openssl-sys`, `rayon`, `rayon-core`, `crossbeam-deque`, `crossbeam-epoch` ou `either` (detalhes em [`../NOTICE.md`](../NOTICE.md)).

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

## Testes específicos das frentes integradas (`main a7d0ac1`)

```bash
# Core: projeção por principal (inclui "publications" legada), escopo privado e Wave 4
cargo test -p atrium-core --test projection_guard --locked
cargo test -p atrium-core --test task_parity_wave4 --locked

# Security: cofre judicial, gestão de conta/MFA/step-up/convites/sessões e otpauth-migration
cargo test -p atrium-security --test judicial_credentials --locked
cargo test -p atrium-security --test judicial_credentials_property --locked
cargo test -p atrium-security --test account_security --locked
cargo test -p atrium-security --test otpauth_migration --locked

# Storage: multi-workspace, fila durável, comunicações e documentos cifrados
cargo test -p atrium-storage --test workspace_registry --locked
cargo test -p atrium-storage --test collector_queue --locked
cargo test -p atrium-storage --test documents_and_communications --locked

# Cálculos: PDF texto endurecido, XLSX/CNIS, Fábrica, LC 142 (34/34), conferência e memorial HTML
cargo test -p atrium-calculos --test cnis_pdf --locked
cargo test -p atrium-calculos --test cnis_planilha_xlsx --locked
cargo test -p atrium-calculos --test cnis_oficial --locked
cargo test -p atrium-calculos --test fabrica --locked
cargo test -p atrium-calculos --test lc142_oracle --locked
cargo test -p atrium-calculos --test lc142_overlays_extra --locked
cargo test -p atrium-calculos --test wave4_parity_memorial --locked

# Judicial: transporte sintético, A1/PFX DER/BER, mTLS, sidecar loopback e runner multi-portal
cargo test -p atrium-judicial --test transporte_real_sintetico --locked
cargo test -p atrium-judicial --test a1_mtls_lote_eproc --locked
cargo test -p atrium-judicial --test a1_ber --locked
cargo test -p atrium-judicial --test sidecar_runner_multiportal --locked
cargo test -p atrium-judicial --test regressions_rev_r1 --locked

# Servidor (43 rotas): integração real, conta/sessões, operações Wave 3B, Wave 5, cofre e projeção
cargo test -p atrium-server --test real_integration --locked
cargo test -p atrium-server --test account_sessions_integration --locked
cargo test -p atrium-server --test wave3b_ops_integration --locked
cargo test -p atrium-server --test wave5_memorial_qr_audit --locked
cargo test -p atrium-server --test hardening --locked
cargo test -p atrium-server --test boot_token --locked
cargo test -p atrium-server --test http_api --locked
cargo test -p atrium-server --test judicial_vault_and_collectors --locked
cargo test -p atrium-server --test wire_all_integration --locked

# CLI real (state, backup, key rotate, user recovery, judicial credentials/queue/diagnose)
cargo test -p atrium-cli --test cli --locked
cargo test -p atrium-cli --test judicial_cli --locked
cargo test -p atrium-cli --test ops_cli --locked

# UI real no host (8+2 telas, conta/calc, Wave 3B, Wave 5 memorial/QR/auditoria/deep-links)
cargo test -p atrium-ui --test real_ui --locked
cargo test -p atrium-ui --test account_calc --locked
cargo test -p atrium-ui --test wave3b_polish --locked
cargo test -p atrium-ui --test wave5_memorial_qr_audit --locked
cargo test -p atrium-ui --locked

# E2E full-stack real em Chromium headless (ZERO HTTP mocks, CSP real, 7 etapas)
bash scripts/run-e2e-browser.sh --out <workspace>/entregas/atrium-rust/e2e-browser-result.json

# Desktop (configuração e validação dos scripts; build Tauri completo exige libs nativas)
bash desktop/scripts/validate-config.sh
```

## Suíte E2E full-stack real (`scripts/run-e2e-browser.sh` + `scripts/e2e-browser.mjs`)

- Compila o bundle WASM (`crates/atrium-ui/dist/atrium_ui_bg.wasm`, `948.166 bytes`, ~926 KiB / ~948 KB segundo `E2E-BROWSER-RELATORIO.md`) e `target/debug/atrium`, sobe instância efêmera `127.0.0.1` (`mktemp -d` `0700`, chave sintética apenas em memória) e valida a CSP HTTP real entregue pelo servidor.
- **ZERO HTTP mocks** (nenhum `page.route` simulado; requisições externas bloqueadas/contadas).
- **7 etapas reais executadas e aprovadas (`14.847 ms`, `<workspace>/entregas/atrium-rust/e2e-browser-result.json`):**
  1. `setup_deeplink_and_mfa_totp`
  2. `calculations_cnis_fator_and_memorial_html` (inclui `0,31`/`0,26` sem +5 anos e payload anti-XSS escapado no memorial HTML)
  3. `judicial_vault_pfx_migration_qr_and_audit` (PFX sintético, `inspect-qr`, `qrAccountIndex` e trilha sanitizada)
  4. `judicial_job_dryrun_documents_and_search`
  5. `encrypted_backup_create_and_list`
  6. `spa_deeplink_pushstate_popstate`
  7. `logout_and_post_session_hygiene`
- **Contadores da execução final:** `pageErrors: 0`, `cspViolations: 0`, `consoleErrors: 0`, `http5xx: 0`, `externalRequests: 0`, `storageLeaks: 0`, `xssDetected: 0`, `secretLeaks: 0`.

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
   - Na `main` atual (`a7d0ac1`), leitura XLSX em base64 (`calamine`),
     extração textual de PDF endurecida (`lopdf` sem `rayon`), contratos da
     Fábrica, CNIS oficial, `conferencia_indices`, `lc142_profile`/`persistence`/
     `snapshot_source`, `sha256` FIPS 180-4 em streaming e `memorial` JSON+HTML
     CSP-safe (`script-src 'none'`) **já estão integrados** (`ed5abf6`).
     Permanecem fora: OCR, `lerDocumento` multipart, métodos Fábrica não
     portados e limitações declaradas (`Image XObject` `S-R7-2`, `DecodeParms`
     array/ref, `BitsPerComponent < 8`, `MAX_XREF_ENTRIES = 16 000`).

4. **Parsers, A1/mTLS (DER/BER), 21 portais, sidecar loopback e runner read-only**
   - DJEN, DataJud, eproc (21 portais em `EPROC_PORTALS`), PJe e Domicílio
     Eletrônico/Central (PDPJ) sem escrita, ciência, peticionamento ou alteração
     em portal; `ReadOnlyViolation` e checagem manual de redirects em
     `diagnose_eproc_portal_read_only` / `diagnose_eproc_tjrs_read_only`.
   - `ConcreteHttpClient` HTTPS (`ureq 3` + `rustls-rustcrypto`, mTLS opcional
     com `A1Identity` decodificada em pure Rust DER/BER RFC 7292 sob
     `PfxBudget`, zero `cc`/`ring`/`openssl-sys`/`aws-lc-sys`/`rayon` ativos na
     árvore normal Linux), allowlist fail-closed, timeouts, retry/`Retry-After`,
     cliente sidecar loopback estrito (`127.0.0.1`/`[::1]`, `.proxy(None)`,
     `max_redirects(0)`) e orquestrador `collector_runner` sem marca d'água
     global.
   - Testes locais com PKI/PFX sintéticos (incluindo BER `0x80`+`EOC`, `0x24`,
     `0xa0`) gerados em runtime e servidor mTLS em `127.0.0.1`
     (`openssl`/`python3`). A1 ICP-Brasil BER + TOTP reais validados localmente
     em `dryRun: true`; chamadas ao vivo TJRS/DJEN a partir de VPS fora do
     Brasil sofrem bloqueio GeoIP (`403` Cloudflare/CloudFront).

5. **Servidor (43 rotas): auth/conta, state projetado, operações, cálculos e cofre judicial**
   - `ATRIUM_ENCRYPTION_KEY` obrigatória; `bootToken` em `/api/health` omitido
     de `/api/version`; setup em duas etapas, login/TOTP/MFA/step-up/troca-reset
     de senha (`PasswordResetDelivery`), convites, admin de usuários/papéis/
     titularidade e snapshot cifrado `sessions.enc.json` (`0600`).
   - `GET/POST /api/state` projetado (incluindo `"publications"` legada),
     backups com step-up `backup:restore`, CNIS/cálculos/memorial HTML,
     `/api/search` projetado/mascarado, comunicações, documentos, workspaces,
     cofre judicial (`inspect-qr`, `qrAccountIndex`, `audit`), fila durável
     (`dryRun`) e diagnóstico read-only.
   - Pendências declaradas: transporte SMTP externo real em
     `PasswordResetDelivery`, flags `server_authoritative_documents`/
     `communications` em `POST /api/state`, seleção multi-workspace em sessão
     além de `ws-default` e famílias restantes do Senda (IA, e-mail completo,
     Google/INPI, CORS configurável).

6. **UI WASM e E2E real**
   - `cargo check -p atrium-ui --target wasm32-unknown-unknown`,
     `cargo test -p atrium-ui --locked` (**147 passed**) e
     `bash scripts/run-e2e-browser.sh` (**7/7 etapas**, `0` mocks/erros/violações/vazamentos).
   - `8+2` variantes de `Screen` (`AccountTab::{Account,Admin,Backups}`), zero
     `localStorage` para segredos (somente `atrium_theme`), deep-links
     `pushState`/`replaceState`/`popstate` e listeners `Closure<dyn Fn(Event)>`.

7. **Qualidade transversal**
   - `bash scripts/ci.sh` e `bash scripts/check-hygiene.sh` verdes.
   - Sem `unsafe` (`unsafe_code = "forbid"` no workspace), sem
     `unwrap()`/`expect()` em caminho de produção sem justificativa, mensagens e
     docs em português do Brasil, commits pequenos e revisão independente antes
     da `main`.

## QA (`atrium-qa`)

O crate `crates/atrium-qa` complementa as suítes dos crates (não substitui):

```bash
# Propriedades e contratos (Ondas 1–5; 138 testes em 21 arquivos/alvos)
cargo test -p atrium-qa --locked

# Fuzz determinístico (reprodutível por seed; 20 seções e 24 contadores)
cargo run --locked -p atrium-qa --bin qa-fuzz -- --iterations 128 --seed 1

# Microbenchmarks (59 benchmarks únicos; use --release para tempos representativos)
cargo run --locked -p atrium-qa --bin qa-bench -- --iterations 20
```

Cobertura atual (`72edc90`, `REV-QA-WAVE4-R2`; ver
[`../crates/atrium-qa/README.md`](../crates/atrium-qa/README.md)):

- `atrium-security`: AES-GCM/envelopes/tokens/revisão/ETag/TOTP/recovery/throttle/scrypt/lock,
  cofre judicial (`vault_props.rs`) e `otpauth-migration://` (`security_migration_props.rs`).
- `atrium-server` + `atrium-ui`: estáticos/path adversarial/schema/contrato HTTP,
  config, `server_ui_wave2_props.rs`, `server_account_wave3_props.rs` e
  `ui_wave5_props.rs` (deep-links e sanitização de nome de arquivo do memorial).
- `atrium-core`: sanitização/validação, CNJ, privacidade, merge/dedupe,
  busca/segredo, `projection_props.rs` e `core_wave4_props.rs` (`task_assignees`,
  `task_context_brief` sob sigilo e `task_duplicate_review` com isolamento cross-workspace).
- `atrium-storage`: ciclo do store/backup/quarentena/schema futuro e
  `storage_wave3_props.rs` (multi-workspace, fila durável, comunicações e documentos).
- `atrium-calculos`: decimal/calendário/fator previdenciário, Cível/LC 142,
  `calculos_wave2_props.rs` (PDF/XLSX/Fábrica) e `calculos_wave4_props.rs`
  (conferência de índices, `json_ordenado`/SHA-256 e limites de `memorial.rs`).
- `atrium-judicial`: parsers/normalizadores, PJe default-deny, Domicílio, sigilo
  e `judicial_wave3_props.rs` (BER PKCS#12, sidecar loopback e `collector_runner`).
- `atrium-ui` (host): escaping, `8+2` telas × temas × estados, instalação nova,
  fallback demo e segredo.

O fuzz determinístico (`qa-fuzz`) tem **20 seções** (`aes-gcm/json`,
`static-path`, `tokens-schema`, `core-json`, `storage-backup`,
`calculos-parse`, `judicial-parsers`, `ui-render`, `core-projection`,
`security-vault`, `calculos-wave2`, `ui-contracts`, `judicial-ber-pfx`,
`judicial-sidecar`, `storage-wave3`, `ui-wave3-contracts`, `otpauth-migration`,
`calculos-memorial-xss`, `core-tasks-wave4` e `ui-wave5-deeplink`) e
**24 contadores de cobertura** (execução verificada com `--iterations 128 --seed 1`:
**24/24 > 0**, concluído sem falhas). O `qa-bench` mede **59 benchmarks únicos**
com `std::time::Instant` (verificado via `qa-bench --iterations 2 --json`).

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
| Testes | `cargo test --workspace --locked` | **1.035 passed, 0 failed, 2 ignored** (9 crates, `main a7d0ac1`). |
| WASM | `cargo check -p atrium-ui --target wasm32-unknown-unknown` | pula com `--fast/--no-wasm`. |
| QA dedicado | `cargo test -p atrium-qa --locked` + bins `qa-fuzz`/`qa-bench` | **20 seções / 24 contadores** de fuzz e **59 benchmarks únicos**. |
| E2E full-stack | `bash scripts/run-e2e-browser.sh` | **7 etapas reais** em Chromium headless sob CSP real (`0` mocks/erros/violações/vazamentos). |
| Scripts de CI | `bash scripts/test-ci-scripts.sh` | valida scripts de CI/Colab/higiene. |
| GitHub Actions | `.github/workflows/ci.yml` | valida scripts e roda `bash scripts/ci.sh`. |
| Colab | `scripts/run-colab-rust-ci.sh` | usa sessão própria existente; não cria/encerra sessões. |

## Lacunas conhecidas desta frente de CI/QA

- A suíte E2E full-stack real (`scripts/run-e2e-browser.sh` +
  `scripts/e2e-browser.mjs`, evidência em
  `<workspace>/entregas/atrium-rust/e2e-browser-result.json`) já valida 7 etapas
  em Chromium headless sob CSP real, mas **ainda não roda no GitHub Actions**.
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

- os decodificadores pure-Rust **BER PKCS#12 (RFC 7292 — `0x80`+`EOC`, `0x24`,
  `0xa0`)** e **`otpauth-migration://` protobuf** foram validados em ambiente
  isolado com certificado A1 ICP-Brasil real e TOTP real no `dryRun: true`
  local (sem registrar CPF, OAB, nome, senha, Base32, certificado ou caminho de
  cofre privado neste repositório);
- usar **somente diretório isolado fora do repositório** (`0700`, chaves `0600`)
  e comandos sem segredos em `argv`, limpando tudo com `--wipe` ao final;
- nunca gravar OAB/A1/PFX/senha/QR-TOTP em arquivo versionado, fixture, log,
  screenshot ou relatório;
- **bloqueio GeoIP:** chamadas ao vivo para TJRS (`eproc1g.tjrs.jus.br`) e DJEN
  (`comunicaapi.pje.jus.br`) a partir de VPS fora do Brasil retornam `403`
  (Cloudflare/CloudFront); a validação ao vivo somente leitura desses dois
  portais exige execução a partir de IP brasileiro (enquanto DataJud CNJ
  responde normalmente).
