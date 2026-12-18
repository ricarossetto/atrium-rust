# atrium-rust

ATRIUM — reescrita do **ATRIUM Senda** (v3.5.1, schema de estado 12) em Rust: núcleo de domínio, segurança, armazenamento, cálculos jurídicos, integrações judiciais somente leitura, servidor HTTP, CLI, UI WASM e casca desktop Tauri.

Port incremental, guiado por paridade com o Senda (`<workspace>/projetos/Atrium-Senda`), com dados sintéticos e sem tocar em produção. Este repositório documenta o estado real da `main` (commit `c1a0285`, 2026-12-19, após as entregas das Ondas 1 e 2); funcionalidades só são consideradas disponíveis quando implementadas, testadas e revisadas.

## Estrutura do workspace

| Crate / pasta | Responsabilidade | Estado real (main `c1a0285`) |
|---|---|---|
| `crates/atrium-core` | Modelo de domínio e contratos: estado schema 12, entidades, CNJ, privacidade/merge, prazo sem inferência, busca full-text, validação/sanitização, 13 módulos puros de paridade de domínio e motor puro fail-closed de projeção por principal (`src/projection/{mod,principal,access,read,write}.rs`). | Implementado, testado e revisado (`REV-CORE-R2`, `REV-CORE-PROJECTION-R3`, merge `4b9bb0c`). Projeção por principal e `merge_projected_write` já estão ligados em `GET/POST /api/state`. |
| `crates/atrium-security` | AES-256-GCM e envelopes, base64url/ETag, sessão/CSRF (`revoke_all_for_user_in_workspace`, `step_up_valid_at` fail-closed), TOTP RFC 6238 anti-replay, códigos de recuperação, RBAC, throttle, lock de instância, cofre de credenciais judiciais por workspace e primitivas puras de gestão de conta (`account.rs`, `mfa.rs`, `step_up.rs`, `session_snapshot.rs`, `domain_token.rs`). | Implementado, testado e revisado (`REV-SECURITY-R2`, `REV-SECURITY-ACCOUNT-R2`, merge `7267c2c`). Documentação atualizada em [`crates/atrium-security/docs/API.md`](crates/atrium-security/docs/API.md). **Pendência:** as rotas HTTP no `atrium-server` para gestão de conta/MFA/step-up/troca-reset de senha/convites/sessões persistentes ainda não estão ligadas. |
| `crates/atrium-storage` | Persistência atômica do `app-state.json` cifrado (AES-256-GCM), revisão otimista (409), backups `.atrium-backup` (schema 12), migrações 1→12, quarentena/recuperação e lock. | Implementado, testado e revisado (`REV-STORAGE-R2`). Os arquivos do cofre judicial (`judicial-credentials*.json` / `.jsonl`) são persistidos diretamente por `atrium-server/src/judicial_vault.rs` com escrita atômica `0700`/`0600`. |
| `crates/atrium-calculos` | Cálculos Cível/Financeiro, Trabalhista, Previdenciário/CNIS e tempo de contribuição; leitura XLSX/base64 (`calamine`), extração textual de PDF endurecida (`lopdf` sem `rayon` + pré-contagem linear de 200.000 tokens + `Content::decode` direto), contratos da Fábrica de Cálculos, CNIS oficial, LC 142 (**34/34** no oráculo sintético) e fator previdenciário `0,31`/`0,26` sem +5 anos. | Implementado, testado e revisado (`REV-CALCULOS-R3`, `REV-CALCULOS2-R8`, merge `cb265b1`). **Pendências/limites:** OCR, multipart `lerDocumento`, métodos Fábrica não portados, geração de PDF/relatórios, `Image XObject` (`/Subtype /Image` via `pdf-extract`), `DecodeParms` em array/referência, `BitsPerComponent < 8` e `MAX_XREF_ENTRIES = 16 000`. |
| `crates/atrium-judicial` | Integrações judiciais somente leitura: parsers/normalizadores (DJEN, DataJud, eproc, PJe, Domicílio/Central); transporte HTTPS `ConcreteHttpClient` (`ureq 3` + `rustls-rustcrypto`, mTLS opcional); decodificador PKCS#12/PFX recursivo pure-Rust sob `PfxBudget` (`src/a1.rs`, sem `cc`/`ring`/`openssl-sys`/`aws-lc-sys`/`rayon` em dependências normais; `p12-keystore` apenas em `[dev-dependencies]`); `run_datajud_batch_collection` (teto 250 + refresh em 401/403); `collect_djen_workspace_terms` (multi-página/orçamento) e `diagnose_eproc_tjrs_read_only` com `ReadOnlyViolation`. | Implementado, testado e revisado (`REV-JUDICIAL-R2`, `REV-JUDICIAL-NET-R2`, `REV-JUDICIAL-A1-R3`, merge `a6ba07f`). **Pendências:** fluxos autenticados ao vivo via navegador/sidecar para PJe SSO/PJeOffice `:8800`, Domicílio sem sessão Bearer/tenant em memória, portais eproc fora do TJRS e teste manual ao vivo de Ricardo no TJRS com credenciais reais. |
| `crates/atrium-server` | Servidor HTTP `axum`/`tokio` integrado a `storage`, `security`, `core` e `judicial`: health/version/auth/trusted-device, `GET/POST /api/state` com projeção por principal e `merge_projected_write` + ETag por principal (`Vary: Cookie`, `Cache-Control: no-cache, private`) + guarda fail-closed em `NEW_INSTALL`, cofre judicial (`/api/judicial/credentials`, `/{id}`, `/{id}/totp/verify`) com validação real pure-Rust A1/PFX e metadados mascarados, e diagnóstico ao vivo somente leitura (`/api/judicial/collectors/diagnose` com mTLS/TOTP eproc TJRS, multi-página DJEN, multi-lote DataJud 250). | Implementado, testado e revisado (`REV-INTEGRATION-R2`, `REV-TEST-ENV-SERVER-R2`, `REV-SERVER-WIRE-ALL-R2`, merges `fe27a82` e `c1a0285`). **Pendências:** rotas HTTP de gestão de conta/MFA/step-up/troca-reset de senha/convites/sessões persistentes, `/api/system/backup*`, administração de usuários/papéis, rotas dedicadas de `documents`/`communications`, famílias restantes do Senda e seleção multi-workspace (`ws-default`). |
| `crates/atrium-cli` | Binário `atrium`: `version`, `doctor`, `serve`, `state inspect`, `state migrate`, `backup create/list/restore`, `judicial credentials list/add/remove/verify-totp` e `judicial diagnose` (sem segredos em `argv`, metadados mascarados do A1). | Implementado, testado e revisado (`REV-INTEGRATION-R2`, `REV-TEST-ENV-SERVER-R2`, `REV-SERVER-WIRE-ALL-R2`). **Pendências:** subcomandos `user`/`totp` de conta, redefinição de senha e rotação de chaves. |
| `crates/atrium-ui` | Interface Rust/WASM (escopo Basic + Acesso + Credenciais): setup em duas etapas com `bootstrapToken` opcional em memória, `trustedDevice` (`trustBrowser` + revogação com CSRF), mutações reais em `POST /api/state` com `If-Match`/ETag e tratamento/rollback de `409`/`422`/`423`, cofre judicial alinhado (`tjrs`/`eproc`/`pje`/`domicilio`, `holderName`, `totp/verify`) e painel de diagnóstico somente leitura dos coletores. | Implementado, testado e revisado (`REV-UI-REAL-R2`, `REV-UI-SETUP`, `REV-UI-OPS-VAULT-R2`, merge `6d79b73`; evidência local `ui-ops-vault-browser.json`). **Pendências:** decodificação de imagem QR na UI, telas para gestão de conta/MFA/senha/usuários (aguardam rotas HTTP), famílias restantes de rotas, deep-link/`pushState` e execução de navegador sob CSP no CI. |
| `crates/atrium-qa` | QA no host: `proptest` (security, server, core + projeção, storage, cálculos + PDF/XLSX/Fábrica, judicial, UI host e contratos UI/server + cofre), `qa-fuzz` determinístico (**12 seções**, 13 contadores de cobertura) e `qa-bench` (**49 benchmarks** com `std::time::Instant`). | Implementado, testado e revisado (`REV-QA2-R2`, `REV-QA-WAVE2`, merge `1d25c7f`; teste PFX sintético ajustado em `c1a0285`). Ver [`crates/atrium-qa/README.md`](crates/atrium-qa/README.md). **Pendências:** DOM/navegador no CI, `libfuzzer`/AFL e oráculo JS. |
| `desktop/` | Casca Tauri 2 (fora do workspace Cargo): diretório de dados isolado `atrium-rust`, bootstrap atômico `0700`/`0600` de `ATRIUM_ENCRYPTION_KEY`/`ATRIUM_SESSION_SECRET` (`runtime.env`), `ATRIUM_BOOT_TOKEN` efêmero CSPRNG validado em tempo constante em `/api/health`, resolução de `ATRIUM_STATIC_DIR` e `SecretRedactor` nos logs. | Implementado e revisado (`REV-DESKTOP-R2`, `REV-DESKTOP-KEYS`, merge `4ccea70`); [`desktop/README.md`](desktop/README.md) sincronizado. **Pendências:** build/testes Tauri completos em runners nativos com GTK/WebKit2GTK (Linux), MSVC/WebView2 (Windows) e Xcode (macOS), empacotamento da UI em release, updater Ed25519 e assinatura de instaladores. |

Detalhes em [`ARCHITECTURE.md`](ARCHITECTURE.md), matriz honesta em [`docs/PARITY.md`](docs/PARITY.md), plano em [`docs/ROADMAP.md`](docs/ROADMAP.md), testes em [`docs/TESTING.md`](docs/TESTING.md) e ambiente isolado do Item 43 em [`docs/TEST_ENV.md`](docs/TEST_ENV.md).

## O que já está portado (evidenciado)

- **Core**: estado schema 12, validação/sanitização, entidades, CNJ, privacidade/segredo/escopo privado, merge/deduplicação de publicações, regras de prazo (sem inferência por texto), calendário, busca full-text, tarefas/contatos/recorrência, 13 módulos puros de paridade de domínio e motor puro fail-closed de projeção por principal (`src/projection/*`, com `captureSuppressed`, segregação financeira e mesclagem segura de escrita).
- **Security**: AES-256-GCM, envelopes compatíveis, revisão/ETag, sessão/CSRF (com `revoke_all_for_user_in_workspace` e `step_up_valid_at` fail-closed), TOTP anti-replay, códigos de recuperação, RBAC, throttle persistido, lock de instância, cofre de credenciais judiciais e primitivas puras de gestão de conta (`mfa.rs`, `step_up.rs`, `account.rs`, `session_snapshot.rs`, `domain_token.rs`).
- **Storage**: escrita atômica, revisão otimista, backup `.atrium-backup` schema 12, migrações 1→12, quarentena/recuperação e saúde de armazenamento.
- **Cálculos**: motores cível/financeiro, trabalhista, previdenciário/CNIS/tempo/transições, LC 142 com oráculo sintético **34/34**, fator previdenciário `0,31`/`0,26` sem +5 anos, parser CNIS texto/CSV, leitura XLSX/base64 (`calamine`), extração textual de PDF endurecida (`lopdf` sem `rayon`, pré-contagem linear de 200.000 tokens e `Content::decode` direto), contratos da Fábrica de Cálculos e CNIS oficial.
- **Judicial**: parsers/normalizadores read-only, `ConcreteHttpClient` HTTPS (com mTLS opcional via `A1Identity`), decodificador PKCS#12/PFX recursivo pure-Rust sob `PfxBudget`, `run_datajud_batch_collection` (teto 250 + refresh em 401/403), `collect_djen_workspace_terms` (multi-página/orçamento) e `diagnose_eproc_tjrs_read_only` com bloqueio `ReadOnlyViolation` e checagem manual de redirects.
- **Servidor/CLI**: rotas `/api/health`, `/api/version`, `/api/auth/{status,setup,setup/verify,login,logout,trusted-device/revoke}`, `GET/POST /api/state` (projeção por principal + `merge_projected_write` + ETag por principal + guarda em `NEW_INSTALL`), `/api/system/api-metadata`, `/api/judicial/credentials` (`GET`/`POST`), `/api/judicial/credentials/{id}` (`DELETE`), `/api/judicial/credentials/{id}/totp/verify` (`POST`) e `/api/judicial/collectors/diagnose` (`POST`); ambiente isolado em [`scripts/start-test-env.sh`](scripts/start-test-env.sh) e [`docs/TEST_ENV.md`](docs/TEST_ENV.md); CLI com `state inspect/migrate`, `backup create/list/restore`, `judicial credentials` e `judicial diagnose`.
- **UI WASM**: shell V2 com 8 telas Basic + Acesso + Credenciais; setup em duas etapas (`bootstrapToken` opcional em memória, `recoveryCodes` exibidos uma vez), `trustBrowser` e revogação com CSRF, mutações reais em `POST /api/state` com `If-Match`/ETag e rollback em `409`/`422`/`423`, cofre judicial alinhado e painel de diagnóstico somente leitura dos coletores.
- **Desktop**: casca Tauri 2 com diretório isolado `atrium-rust`, bootstrap atômico `0700`/`0600` (`runtime.env`), `ATRIUM_BOOT_TOKEN` efêmero CSPRNG validado em tempo constante, resolução de `ATRIUM_STATIC_DIR` e [`desktop/README.md`](desktop/README.md) atualizado.
- **QA/CI**: `proptest` e contratos em todas as camadas (incluindo projeção, cofre, PDF/XLSX/Fábrica e servidor/UI com PFX sintético real), `qa-fuzz` (12 seções), `qa-bench` (49 benchmarks), `scripts/ci.sh`, `scripts/check-hygiene.sh`, GitHub Actions e protocolo Colab. Segundo `SERVER-WIRE-ALL-RELATORIO.md` (sobre `828d81a`, integrado em `c1a0285`), a suíte do workspace somava **837 testes aprovados, 0 falhas, 1 ignorado**.

## O que falta (não afirmar como concluído)

- **Rotas HTTP de gestão de conta no `atrium-server`**: as primitivas puras de MFA de conta, step-up, troca/reset de senha, convites, aprovação, alteração de papel, transferência de titularidade e snapshot cifrado de sessões já existem em `atrium-security` (`7267c2c`), porém **ainda não têm rotas HTTP** no servidor (nem persistência/entrega de e-mail fora-de-banda/equalização de latência).
- **Backup/restore HTTP, administração de usuários/papéis e famílias restantes do Senda**: faltam `/api/system/backup*`, administração de usuários/papéis/equipes, rotas dedicadas de `documents`/`communications` (`server_authoritative_documents` e `server_authoritative_communications` seguem `false` em `POST /api/state`), busca (`/api/search`), importação/sync, cálculos HTTP, IA, e-mail, Google/INPI, feedback/reset de fábrica, CORS configurável, resposta 503 de desligamento e seleção multi-workspace no HTTP (`ws-default`).
- **Fluxos judiciais autenticados ao vivo e teste real**: fluxos via navegador/sidecar para PJe SSO/PJeOffice `:8800`, Domicílio Eletrônico sem sessão Bearer/tenant em memória e portais eproc fora do TJRS seguem pendentes (retornando status honesto `auth_required` / `not_implemented_live`), assim como a validação manual ao vivo de Ricardo no TJRS com credenciais reais usando [`docs/TEST_ENV.md`](docs/TEST_ENV.md).
- **Desktop Tauri em runners nativos e release**: build/testes completos da casca exigem runners nativos com GTK/WebKit2GTK (Linux), MSVC/WebView2 (Windows) e Xcode (macOS); empacotamento automático da UI em release, assinatura de instaladores e updater Ed25519 próprio permanecem pendentes.
- **UI**: decodificação de imagem QR no cliente, telas para gestão de conta/MFA/senha/usuários (após rotas HTTP), rotas dedicadas de domínio, deep-link/`pushState` e cobertura de navegador sob CSP no CI.
- **Cálculos**: OCR (binários externos), multipart `lerDocumento`, métodos Fábrica não portados, `FabricaEnvelope.raw`, `timeoutMs`, geração de PDF/relatórios e limitação conhecida de `Image XObject` no `pdf-extract` (`S-R7-2`).

## Requisitos e comandos

- Rust stable com `rustfmt`, `clippy` e alvo `wasm32-unknown-unknown` (`rust-toolchain.toml`).
- Para testes de integração que geram PKI/PFX sintéticos e sobem servidor mTLS em loopback (`atrium-server`, `atrium-cli`, `atrium-qa`), também são necessários `openssl` e `python3` no `PATH`.
- Na VPS: `export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"`.
- Para `serve`, `doctor`, `state migrate`, `backup create/restore` e escrita no cofre judicial é obrigatória uma chave de workspace de 32 bytes em base64, base64url ou hexadecimal (64 caracteres) em `ATRIUM_ENCRYPTION_KEY` (alias compatível `AUTH_ENCRYPTION_KEY`). Sem ela o servidor falha fechado. `ATRIUM_SESSION_SECRET` (ou `AUTH_SESSION_SECRET`) preserva desafios de setup entre reinícios; `ATRIUM_BOOT_TOKEN` é devolvido apenas em `GET /api/health` como `bootToken` (contrato do shell desktop, distinto do `bootstrapToken` do setup); `SETUP_BOOTSTRAP_TOKEN`/`ATRIUM_SETUP_BOOTSTRAP_TOKEN` restringe o setup inicial via campo `bootstrapToken` e, sem ele, o setup só é aceito de loopback.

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
cargo run --locked -p atrium-qa --bin qa-fuzz -- --iterations 500 --seed 1
cargo run --locked -p atrium-qa --bin qa-bench -- --small

# Ambiente isolado de testes do cofre judicial (fora do repo, modo 0700/0600)
bash scripts/start-test-env.sh
# Guia completo: docs/TEST_ENV.md

# CLI local (exige ATRIUM_ENCRYPTION_KEY para escrita/servidor/cofre)
cargo run --locked -p atrium-cli --bin atrium -- version
cargo run --locked -p atrium-cli --bin atrium -- state inspect --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- state migrate --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- backup create --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- backup list --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- backup restore --data-dir ./data --file <arquivo.atrium-backup>
cargo run --locked -p atrium-cli --bin atrium -- judicial credentials list --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- judicial diagnose --data-dir ./data --portal tjrs --dry-run

# UI WASM (build)
cd crates/atrium-ui && ./build-wasm.sh
# ou: trunk build --release

# Desktop (fora do workspace; requer libs nativas GTK/WebKit2GTK, MSVC/WebView2 ou Xcode)
cargo check --manifest-path desktop/src-tauri/Cargo.toml
```

CI no GitHub Actions: `.github/workflows/ci.yml` roda validação dos scripts e `bash scripts/ci.sh`.

Colab: usar `scripts/run-colab-rust-ci.sh` com uma sessão própria já existente; ver [`docs/COLAB.md`](docs/COLAB.md) e [`docs/TESTING.md`](docs/TESTING.md).

## Dados, segurança e operação

- **Somente dados sintéticos** em código, testes, fixtures, logs e exemplos (`Advogada Teste`, `Cliente Teste`, `teste@example.test`, `OAB/RS 000000`).
- **Nunca** commitar `.env`, chaves, certificados, PFX/P12, tokens, dumps, dados de clientes ou credenciais reais.
- **Credenciais reais** (OAB, A1, senha, QR/TOTP, portais) só podem ser usadas em ambiente isolado, com cofre cifrado e acesso controlado ([`docs/TEST_ENV.md`](docs/TEST_ENV.md)); nunca em repositório, CI, chat ou relatório público.
- `state.reference.json` e a constante legada `auth.reference.json` pertencem aos adaptadores de referência (`reference.rs`/`ports.rs`), restritos a testes e injeção de portas; o servidor padrão persiste `app-state.json` cifrado, `security.json` (`0600`) e, por workspace, `judicial-credentials.json`, `judicial-credentials-totp.json` e `judicial-credentials-audit.jsonl` (`0700`/`0600`), com backups e quarentena no diretório de dados.
- O ATRIUM registra publicações e acompanha prazos informados; **não** pratica ato judicial, ciência, protocolo ou peticionamento automático.
- Integrações judiciais são **somente leitura**.
- Prazos: nunca inferir por regex/heurística a partir de texto; usar data declarada pela fonte oficial ou confirmação humana.

## Licença

Herda a licença do ATRIUM Senda: **Functional Source License 1.1 (FSL-1.1-ALv2)** — ver [`LICENSE`](LICENSE) e [`NOTICE.md`](NOTICE.md). Uso concorrente comercial (SaaS/hospedado/white-label) é proibido sem autorização.
