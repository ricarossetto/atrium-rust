# atrium-rust

ATRIUM — reescrita do **ATRIUM Senda** (v3.5.1, schema de estado 12) em Rust: núcleo de domínio, segurança, armazenamento multi-workspace, cálculos jurídicos, integrações judiciais somente leitura, servidor HTTP, CLI, UI WASM e casca desktop Tauri 2.

Port incremental, guiado por paridade com o Senda (`<workspace>/projetos/Atrium-Senda`), com dados sintéticos e sem tocar em produção. Este repositório documenta o estado real da `main` (commit `a7d0ac1`, 2026-12-19, após integração das **Ondas 1–5** e da suíte **E2E full-stack real em Chromium headless**, Item 96); funcionalidades só são consideradas disponíveis quando implementadas, testadas e revisadas.

## Estrutura do workspace

| Crate / pasta | Responsabilidade | Estado real (main `a7d0ac1`) |
|---|---|---|
| `crates/atrium-core` | Modelo de domínio e contratos: estado schema 12, entidades, CNJ, privacidade/merge, prazo sem inferência, busca full-text, validação/sanitização, 13 módulos puros de paridade de domínio, módulos da Onda 4 (`task_assignees`, `task_context_brief`, `task_duplicate_review` com isolamento privado/workspace e `audit_entries`) e motor puro fail-closed de projeção por principal (`src/projection/{mod,principal,access,read,write}.rs`, com endurecimento da chave legada `"publications"`). | Implementado, testado e revisado (`REV-CORE-R2`, `REV-CORE-PROJECTION-R3`, `REV-CORE-WAVE4-R2`, merge `d31ab6f`). **157 testes aprovados, 0 falhas, 0 ignorados.** Ligado em `GET/POST /api/state` e `/api/search`. |
| `crates/atrium-security` | AES-256-GCM e envelopes, base64url/ETag, sessão/CSRF (`revoke_all_for_user_in_workspace`, `step_up_valid_at` fail-closed), TOTP RFC 6238 anti-replay, códigos de recuperação, RBAC, throttle, lock de instância, cofre de credenciais judiciais por workspace, primitivas de gestão de conta (`account.rs`, `mfa.rs`, `step_up.rs`, `session_snapshot.rs`, `domain_token.rs`) e decodificador protobuf pure-Rust `otpauth-migration://` (`otpauth_migration.rs`). | Implementado, testado e revisado (`REV-SECURITY-R2`, `REV-SECURITY-ACCOUNT-R2`, `REV-SECURITY-OTPAUTH-MIGRATION-R2`, merge `5acb433`). **105 testes aprovados (inclui 1 doc-test), 0 falhas, 0 ignorados.** Já integrado ao `atrium-server`, `atrium-cli` e `atrium-ui` (incluindo `sessions.enc.json`). |
| `crates/atrium-storage` | Persistência atômica cifrada (AES-256-GCM) do `app-state.json`, revisão otimista (409), backups `.atrium-backup` (schema 12), migrações 1→12, quarentena/recuperação, multi-workspace (`workspace_registry.rs`), fila durável de coletores (`collector_queue.rs`), comunicações (`communications_store.rs`), documentos cifrados (`documents_store.rs`) e proteção anti-symlink (`O_NOFOLLOW` + locks compartilhados em `atomic.rs`). | Implementado, testado e revisado (`REV-STORAGE-R2`, `REV-STORAGE-JOBS-MULTIWS-R2`, merge `a64bee8`). **88 testes aprovados, 0 falhas, 0 ignorados.** Os arquivos do cofre judicial (`judicial-credentials*.json` / `.jsonl`) permanecem persistidos por `atrium-server/src/judicial_vault.rs` (`0700`/`0600`). |
| `crates/atrium-calculos` | Cálculos Cível/Financeiro, Trabalhista, Previdenciário/CNIS e tempo de contribuição; XLSX/base64 (`calamine`), PDF texto endurecido (`lopdf` sem `rayon` + 200.000 tokens + `Content::decode` direto), Fábrica de Cálculos (`fabrica.rs`), conferência de índices (`conferencia_indices.rs`), LC 142 (**34/34** no oráculo sintético; `lc142_profile.rs`, `lc142_persistence.rs`, `lc142_snapshot_source.rs`), fator previdenciário `0,31`/`0,26` sem +5 anos, SHA-256 FIPS 180-4 em streaming (`sha256.rs`) e memorial estruturado JSON + HTML CSP-safe (`memorial.rs`). | Implementado, testado e revisado (`REV-CALCULOS-R3`, `REV-CALCULOS2-R8`, `REV-CALCULOS-WAVE4`, `REV-CALCULOS-POLISH`, merge `ed5abf6`). **146 testes aprovados, 0 falhas, 0 ignorados.** **Pendências/limites:** OCR, multipart `lerDocumento`, métodos Fábrica restantes, `Image XObject` (`S-R7-2`), `DecodeParms` array/ref, `BitsPerComponent < 8` e `MAX_XREF_ENTRIES = 16 000`. |
| `crates/atrium-judicial` | Integrações judiciais somente leitura: parsers/normalizadores (DJEN, DataJud, eproc, PJe, Domicílio/Central); `ConcreteHttpClient` HTTPS (`ureq 3` + `rustls-rustcrypto`, mTLS opcional); PKCS#12/PFX pure-Rust sob `PfxBudget` com hotfix BER RFC 7292 (`src/a1.rs`); eproc multi-portal (21 portais em `EPROC_PORTALS`); cliente sidecar loopback estrito read-only (`sidecar.rs`); orquestrador unificado read-only (`collector_runner.rs`); DataJud (teto 250 + refresh em 401/403) e DJEN multi-página. | Implementado, testado e revisado (`REV-JUDICIAL-A1-R3`, `REV-JUDICIAL-SIDECAR-RUNNER-R2`, `REV-A1-BER-HOTFIX`, merges `483bc7f` e `0e3f704`). **138 testes aprovados, 0 falhas, 2 ignorados** (helpers de subprocesso executados pelos testes pais). **Validado localmente** com A1 ICP-Brasil BER real no `dryRun: true`; chamadas ao vivo TJRS/DJEN a partir de VPS fora do Brasil sofrem bloqueio GeoIP (`403`). |
| `crates/atrium-server` | Servidor HTTP `axum`/`tokio` com **43 rotas**: health/version/metadata, auth/setup/MFA/step-up/troca-reset de senha/convites/sessões `sessions.enc.json`, admin de usuários/papéis/titularidade, `GET/POST /api/state` projetado, backups com step-up `backup:restore`, CNIS/cálculos/memorial HTML, `/api/search` projetado/mascarado, comunicações, documentos cifrados, workspaces, cofre judicial (`inspect-qr`, `qrAccountIndex`, `audit`), fila de jobs (`dryRun`) e diagnóstico somente leitura. | Implementado, testado e revisado (`REV-SERVER-WIRE-ALL-R2`, `REV-SERVER-ACCOUNT-R2`, `REV-SERVER-WAVE3B-R3`, `REV-SERVER-WAVE5-R2`, merge `3b23abc`). **95 testes aprovados, 0 falhas, 0 ignorados.** **Pendências:** transporte SMTP externo real (abstraído em `PasswordResetDelivery`), `server_authoritative_documents`/`communications` em `POST /api/state`, seleção multi-workspace além de `ws-default` em fluxos de sessão e famílias restantes do Senda (e-mail, IA, Google/INPI, CORS configurável). |
| `crates/atrium-cli` | Binário `atrium`: `version`, `doctor`, `serve`, `state inspect\|migrate`, `backup create\|list\|restore`, `key rotate` (multi-workspace atômico com `--dry-run` e rollback), `user list\|unlock\|reset-mfa`, `judicial credentials list\|inspect-qr\|add\|remove\|verify-totp` (`--qr-account-index`), `judicial queue list\|enqueue` e `judicial diagnose` (zero segredos em `argv`). | Implementado, testado e revisado (`REV-CLI-OPS-R3`, merge `3d2f526`). **21 testes aprovados, 0 falhas, 0 ignorados.** |
| `crates/atrium-ui` | Interface Rust/WASM (`8+2` variantes de `Screen`, `AccountTab::{Account,Admin,Backups}`): setup em duas etapas, `trustedDevice`, conta/MFA/step-up/senhas/convites/admin/backups, mutações reais em `POST /api/state` com `If-Match`/ETag e rollback, busca global, fila/comunicações/documentos/workspaces, importação CNIS/cálculos/memorial HTML seguro, inspeção/seleção QR `otpauth-migration://`, trilha de auditoria, deep-links `pushState`/`replaceState`/`popstate`, zero `localStorage` para segredos e listeners `Closure<dyn Fn(Event)>`. | Implementado, testado e revisado (`REV-UI-ACCOUNT-CALC-R2`, `REV-UI-WAVE3B-R2`, `REV-UI-WAVE5-R2`, Item 96 `f327863`). Bundle `atrium_ui_bg.wasm`: `948.166 bytes` (~926 KiB / ~948 KB segundo `E2E-BROWSER-RELATORIO.md`). **147 testes aprovados, 0 falhas, 0 ignorados.** Validada em **E2E full-stack real** em Chromium headless sob CSP real (0 mocks). |
| `crates/atrium-qa` | QA no host: `proptest` (security, migration, server, core + projeção + Wave 4, storage + Wave 3, cálculos + Wave 2/4, judicial + Wave 3, UI host + Wave 5 e contratos UI/server/cofre), `qa-fuzz` determinístico (**20 seções**, **24 contadores de cobertura**) e `qa-bench` (**59 benchmarks únicos** com `std::time::Instant`). | Implementado, testado e revisado (`REV-QA-WAVE2`, `REV-QA-WAVE3-R2`, `REV-QA-WAVE4-R2`, merge `72edc90`). **138 testes aprovados, 0 falhas, 0 ignorados.** Ver [`crates/atrium-qa/README.md`](crates/atrium-qa/README.md). **Pendências:** execução E2E/navegador no GitHub Actions, `libfuzzer`/AFL e oráculo JS. |
| `desktop/` | Casca Tauri 2 (fora do workspace Cargo): diretório isolado `atrium-rust`, bootstrap atômico `0700`/`0600` (`runtime.env`, `fchmod`, `atomic_create_private_file`, 7 entradas de detecção), `ATRIUM_BOOT_TOKEN` efêmero CSPRNG em tempo constante, `open_private_append_log` anti-symlink/`O_NOFOLLOW` com redação na fronteira de linha, `process_guard.rs`, `build-ui.sh --sync-only` e `validate-config.sh`. | Implementado e revisado (`REV-DESKTOP-KEYS`, `REV-DESKTOP-POLISH`, merge `af3d664`); [`desktop/README.md`](desktop/README.md) sincronizado. **Pendências:** build/empacotamento/assinatura nativa dos instaladores (Windows `.msi`/`.exe`, macOS `.dmg`, Linux `.AppImage`/`.deb`) em runners com toolchain de cada SO e updater Ed25519 próprio. |

Detalhes em [`ARCHITECTURE.md`](ARCHITECTURE.md), matriz honesta em [`docs/PARITY.md`](docs/PARITY.md), plano em [`docs/ROADMAP.md`](docs/ROADMAP.md), testes em [`docs/TESTING.md`](docs/TESTING.md) e ambiente isolado do Item 43 em [`docs/TEST_ENV.md`](docs/TEST_ENV.md).

## O que já está portado (evidenciado na `main` `a7d0ac1`)

- **Core**: estado schema 12, validação/sanitização, entidades, CNJ, privacidade/segredo/escopo privado, merge/deduplicação, regras de prazo (sem inferência por texto), calendário, busca full-text, tarefas/contatos/recorrência, 13 módulos puros anteriores + Wave 4 (`task_assignees`, `task_context_brief` com mascaramento de sigilo, `task_duplicate_review` com isolamento privado/workspace e `audit_entries`) e projeção fail-closed por principal (`src/projection/*`, incluindo endurecimento da chave legada `"publications"`).
- **Security**: AES-256-GCM, envelopes, revisão/ETag, sessão/CSRF, TOTP anti-replay, recovery codes, RBAC, throttle persistido, lock de instância, cofre de credenciais judiciais, primitivas de gestão de conta (`mfa`, `step_up`, `account`, `session_snapshot`, `domain_token`) e decodificador protobuf pure-Rust `otpauth-migration://`.
- **Storage**: escrita atômica com `O_NOFOLLOW`/locks compartilhados, revisão otimista, backup `.atrium-backup` schema 12, migrações 1→12, quarentena/recuperação, registro multi-workspace (`workspaces-registry.json`), fila durável cifrada (`collector-queue.enc.json`), `communications.enc.json` e `documents/` cifrados.
- **Cálculos**: motores cível/financeiro, trabalhista, previdenciário/CNIS/tempo/transições, LC 142 (**34/34** no oráculo sintético; perfil/persistência/snapshot), fator previdenciário **`0,31` (homem) / `0,26` (mulher)** sem acréscimo artificial de 5 anos (decisão deliberada item 37), XLSX/base64 (`calamine`), PDF texto endurecido (`lopdf` sem `rayon`), Fábrica de Cálculos, conferência de índices, SHA-256 FIPS 180-4 em streaming e memorial estruturado JSON + HTML CSP-safe (`script-src 'none'`).
- **Judicial**: parsers/normalizadores read-only, `ConcreteHttpClient` HTTPS (mTLS opcional), PKCS#12/PFX pure-Rust sob `PfxBudget` com suporte BER RFC 7292 (comprimento indefinido `0x80`+`EOC`, `0x24`, `0xa0`), 21 portais eproc (`EPROC_PORTALS`), cliente sidecar loopback estrito read-only (PJeOffice/Domicílio), orquestrador unificado `collector_runner`, DataJud (teto 250 + refresh em 401/403) e DJEN multi-página.
- **Servidor/CLI**: **43 rotas HTTP** cobrindo health/version/auth/MFA/step-up/senhas/convites/admin/ownership com `sessions.enc.json`, `GET/POST /api/state` projetado, backups com step-up, CNIS/cálculos/memorial HTML, `/api/search` projetado/mascarado, comunicações, documentos, workspaces, cofre judicial (`inspect-qr`, `qrAccountIndex`, `audit`), fila de jobs (`dryRun`) e diagnóstico read-only; CLI com `serve`, `doctor`, `state inspect|migrate`, `backup create|list|restore`, `key rotate`, `user list|unlock|reset-mfa`, `judicial credentials list|inspect-qr|add|remove|verify-totp`, `judicial queue list|enqueue` e `judicial diagnose`.
- **UI WASM**: `8+2` variantes de `Screen` (`AccountTab::{Account,Admin,Backups}`), setup em duas etapas, trusted device, gestão de conta/MFA/admin/backups, mutações `POST /api/state` (`If-Match`/ETag + rollback), busca global, fila/comunicações/documentos/workspaces, CNIS/cálculos/memorial HTML, seletor QR `otpauth-migration://`, auditoria, deep-links `pushState`/`replaceState`/`popstate`, zero `localStorage` para segredos (somente `atrium_theme`) e `Closure<dyn Fn(Event)>`.
- **E2E Full-Stack Real (Item 96)**: `scripts/run-e2e-browser.sh` + `scripts/e2e-browser.mjs` rodam **7 etapas reais** contra `atrium serve` e bundle WASM real sob CSP real (`0` HTTP mocks, `0` `pageErrors`, `0` `cspViolations`, `0` `consoleErrors`, `0` `http5xx`, `0` `externalRequests`, `0` `storageLeaks`, `0` `xssDetected`, `0` `secretLeaks`).
- **Desktop**: casca Tauri 2 polida (`runtime_env.rs`, `process_guard.rs`, `lib.rs`, `build-ui.sh --sync-only`, `validate-config.sh`) e [`desktop/README.md`](desktop/README.md) sincronizado.
- **QA/Testes**: suíte `CARGO_BUILD_JOBS=1 cargo test --workspace --locked` verificada na `main` `a7d0ac1` com **1.035 testes aprovados, 0 falhas e 2 ignorados** (helpers de subprocesso em `atrium-judicial`); `qa-fuzz` com **20 seções / 24 contadores**; `qa-bench` com **59 benchmarks únicos**; árvore normal Linux pure-Rust (zero `cc`, `ring`, `aws-lc-sys`, `openssl-sys`, `rayon` ativos).

## Pendências honestas (não afirmar como concluído)

- **Instaladores nativos Tauri 2**: build, empacotamento, assinatura e updater Ed25519 dos instaladores desktop (Windows `.msi`/`.exe`, macOS `.dmg`, Linux `.AppImage`/`.deb`) dependem de runners com toolchain nativo de cada sistema operacional (fora desta VPS).
- **Validação ao vivo TJRS/DJEN a partir de IP brasileiro**: o decodificador pure-Rust BER PKCS#12 + `otpauth-migration://` foi validado em ambiente isolado com certificado A1 ICP-Brasil real e TOTP real no `dryRun: true` local (sem expor dados pessoais), mas chamadas ao vivo para TJRS (`eproc1g.tjrs.jus.br`) e DJEN (`comunicaapi.pje.jus.br`) de VPS fora do Brasil sofrem bloqueio GeoIP (`403` Cloudflare/CloudFront); DataJud CNJ responde normalmente.
- **Transporte SMTP externo real**: a recuperação/redefinição de senha está abstraída pela porta `PasswordResetDelivery` (padrão `NoopAuditPasswordResetDelivery` sem envio de rede externo).
- **Paridade complementar**: OCR, multipart `lerDocumento`, métodos Fábrica não portados, `Image XObject` (`S-R7-2`) e limites de `atrium-calculos`; flags `server_authoritative_documents`/`server_authoritative_communications` em `POST /api/state` (seguem `false`); famílias restantes do Senda (IA, e-mail completo, Google/INPI, feedback/reset de fábrica, CORS configurável); execução do E2E Playwright no GitHub Actions e pin SHA das Actions.

## Requisitos e comandos

- Rust stable com `rustfmt`, `clippy` e alvo `wasm32-unknown-unknown` (`rust-toolchain.toml`).
- Para testes de integração que geram PKI/PFX sintéticos e sobem servidor mTLS em loopback (`atrium-server`, `atrium-cli`, `atrium-qa`), também são necessários `openssl` e `python3` no `PATH`.
- Para a suíte E2E full-stack real (`scripts/run-e2e-browser.sh`), são necessários `node`, `openssl` e Playwright/Chromium já instalados no host (zero downloads).
- Na VPS: `export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"`.
- Para `serve`, `doctor`, `state migrate`, `backup create/restore`, `key rotate`, `user reset-mfa`, fila durável e cofre judicial é obrigatória uma chave de workspace de 32 bytes em base64, base64url ou hexadecimal (64 caracteres) em `ATRIUM_ENCRYPTION_KEY` (alias compatível `AUTH_ENCRYPTION_KEY`). Sem ela o servidor falha fechado. `ATRIUM_SESSION_SECRET` (ou `AUTH_SESSION_SECRET`) preserva desafios de setup entre reinícios; `ATRIUM_BOOT_TOKEN` é devolvido apenas em `GET /api/health` como `bootToken` (contrato do shell desktop); `SETUP_BOOTSTRAP_TOKEN`/`ATRIUM_SETUP_BOOTSTRAP_TOKEN` restringe o setup inicial via campo `bootstrapToken`.

Comandos principais:

```bash
# Verificação completa (higiene + fmt + clippy + testes workspace + check wasm)
bash scripts/ci.sh

# Verificação rápida (sem WASM)
bash scripts/ci.sh --fast

# Testes do workspace (com limite de paralelismo recomendado na VPS)
CARGO_BUILD_JOBS=1 cargo test --workspace --locked

# Higiene (segredos/arquivos proibidos/termo vetado)
bash scripts/check-hygiene.sh

# QA (atrium-qa)
cargo test -p atrium-qa --locked
cargo run --locked -p atrium-qa --bin qa-fuzz -- --iterations 128 --seed 1
cargo run --locked -p atrium-qa --bin qa-bench -- --iterations 20

# E2E full-stack real em Chromium headless (ZERO HTTP mocks, CSP real)
bash scripts/run-e2e-browser.sh --out <workspace>/entregas/atrium-rust/e2e-browser-result.json

# Ambiente isolado de testes do cofre judicial (fora do repo, modo 0700/0600)
bash scripts/start-test-env.sh
# Guia completo: docs/TEST_ENV.md

# CLI local (exige ATRIUM_ENCRYPTION_KEY para escrita/servidor/cofre/rotação)
cargo run --locked -p atrium-cli --bin atrium -- version
cargo run --locked -p atrium-cli --bin atrium -- state inspect --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- state migrate --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- backup create --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- backup list --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- backup restore --data-dir ./data --file <arquivo.atrium-backup>
cargo run --locked -p atrium-cli --bin atrium -- key rotate --data-dir ./data --dry-run --new-key-env ATRIUM_NEW_KEY
cargo run --locked -p atrium-cli --bin atrium -- user list --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- judicial credentials list --data-dir ./data
cargo run --locked -p atrium-cli --bin atrium -- judicial credentials inspect-qr --qr-payload-file <qr.txt> --json
cargo run --locked -p atrium-cli --bin atrium -- judicial queue list --data-dir ./data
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
- `state.reference.json` e a constante legada `auth.reference.json` pertencem aos adaptadores de referência (`reference.rs`/`ports.rs`), restritos a testes e injeção de portas; o servidor padrão persiste `app-state.json` cifrado, `security.json` (`0600`), `sessions.enc.json` (`0600`), `workspaces-registry.json` e, por workspace, `collector-queue.enc.json`, `communications.enc.json`, `documents/`, `judicial-credentials.json`, `judicial-credentials-totp.json` e `judicial-credentials-audit.jsonl` (`0700`/`0600`), com backups e quarentena no diretório de dados.
- O ATRIUM registra publicações e acompanha prazos informados; **não** pratica ato judicial, ciência, protocolo ou peticionamento automático.
- Integrações judiciais são **somente leitura**.
- Prazos: nunca inferir por regex/heurística a partir de texto; usar data declarada pela fonte oficial ou confirmação humana.

## Licença

Herda a licença do ATRIUM Senda: **Functional Source License 1.1 (FSL-1.1-ALv2)** — ver [`LICENSE`](LICENSE) e [`NOTICE.md`](NOTICE.md). Uso concorrente comercial (SaaS/hospedado/white-label) é proibido sem autorização.
