# atrium-rust

ATRIUM — reescrita do **ATRIUM Senda** (v3.5.1, schema de estado 12) em Rust: núcleo de domínio, segurança, armazenamento, cálculos jurídicos, integrações judiciais somente leitura, servidor HTTP, CLI, UI WASM e casca desktop Tauri.

Port incremental, guiado por paridade com o Senda (`<workspace>/projetos/Atrium-Senda`), com dados sintéticos e sem tocar em produção. Este repositório documenta o estado real da `main`; funcionalidades só são consideradas disponíveis quando implementadas, testadas e revisadas.

## Estrutura do workspace

| Crate / pasta | Responsabilidade | Estado real (main 8bf624c) |
|---|---|---|
| `crates/atrium-core` | Modelo de domínio e contratos: estado schema 12, processos, publicações, tarefas, contatos, agenda, financeiro, cálculos salvos, CNJ, privacidade/merge, prazo sem inferência, busca full-text e validação/sanitização. | Implementado, testado e com revisão independente (REV-CORE-R2). |
| `crates/atrium-security` | AES-256-GCM e envelopes (estado/documento/credencial/backup), base64url/ETag, sessão/CSRF, TOTP RFC 6238 anti-replay, códigos de recuperação, RBAC, throttle de autenticação, lock de instância e cofre de credenciais judiciais por workspace (A1/PFX + senha + OAB/UF + TOTP/otpauth, QR SVG e rotação por re-encrypt). | Implementado, testado e com revisão independente (REV-SECURITY-R2); cofre de credenciais judiciais com revisão independente aprovada. |
| `crates/atrium-storage` | Persistência atômica do app-state JSON, revisão otimista (409), backups `.atrium-backup` (schema 12), migrações 1→12, quarentena/recuperação e lock. | Implementado, testado e com revisão independente (REV-STORAGE-R2). |
| `crates/atrium-calculos` | Cálculos Cível/Financeiro, Trabalhista, Previdenciário/CNIS e tempo de contribuição, com LC 142 (34/34 cenários do oráculo sintético). | Implementado, testado e com revisão independente (REV-CALCULOS-R3). |
| `crates/atrium-judicial` | Base read-only: DJEN, DataJud, eproc (chave pública), PJe e Domicílio Eletrônico (PDPJ); parsers/normalizadores e transporte HTTP injetável. | Implementado (parsers/transporte base), testado e com revisão independente (REV-JUDICIAL-R2). Clientes TLS/A1/coletores reais pendentes. |
| `crates/atrium-server` | Servidor HTTP axum/tokio: health/version, auth mínima, `/api/state` revisionado, CSP/segurança, estáticos com allowlist e proteção contra path traversal. | Implementado parcialmente, testado e com revisão independente (REV-SERVER). **Ainda usa adaptadores de referência** (não integração real com storage/security/core). |
| `crates/atrium-cli` | Binário `atrium` para operação local (`version`, `doctor`, `serve`, `state inspect`). | Implementado parcialmente, testado (REV-SERVER). Comandos de backup/restore/migração/usuários/TOTP pendentes. |
| `crates/atrium-ui` | Interface em Rust compilada para WASM (escopo Basic: Dashboard, Processos, Publicações, Tarefas/Kanban, Agenda, Contatos, Cálculos, Integrações/Fontes). | Demo funcional no host/wasm-check, revisada (REV-UI-R2). **Sem auth real, sem mutações/CSRF, sem consumo real das coleções do `/api/state`**. |
| `crates/atrium-qa` | QA: testes de propriedades (proptest), fuzz determinístico e microbenchmarks (std::time). | Implementado para `atrium-security` e `atrium-server`, revisado (REV-QA). Cobertura de core/calculos/judicial/ui fica para rodada futura. |
| `desktop/` | Casca Tauri 2 (fora do workspace Cargo): sobe `atrium-server` e espera o contrato `ATRIUM_BOOT_TOKEN`/`bootToken` no `/api/health` para abrir a UI local. | Casca implementada e revisada (REV-DESKTOP-R2). **O `atrium-server` atual ainda não implementa esse contrato** (pendente da Fase A) e a casca **não foi compilada na VPS** (faltam pkg-config/gcc/webkit2gtk-4.1-dev); build/teste Tauri no Colab/runner. |

Detalhes em [`ARCHITECTURE.md`](ARCHITECTURE.md), matriz honesta em [`docs/PARITY.md`](docs/PARITY.md) e plano em [`docs/ROADMAP.md`](docs/ROADMAP.md).

## O que já está portado (evidenciado)

- **Core**: estado schema 12, validação/sanitização, entidades, CNJ, privacidade/segredo/escopo privado, merge/deduplicação de publicações, regras de prazo (sem inferência por texto), calendário, busca full-text, tarefas/contatos/recorrência.
- **Security**: AES-256-GCM, envelopes compatíveis, revisão/ETag, sessão/CSRF, TOTP anti-replay, códigos de recuperação, RBAC, throttle persistido, lock de instância e cofre de credenciais judiciais (envelope por workspace, segredos zerados/redigidos, rotação).
- **Storage**: escrita atômica, revisão otimista, backup `.atrium-backup` schema 12, migrações 1→12, quarentena/recuperação e saúde de armazenamento.
- **Cálculos**: motores cível/financeiro, trabalhista, previdenciário/CNIS/tempo/transições, LC 142 com oráculo sintético 34/34.
- **Judicial**: parsers/normalizadores read-only (DJEN/DataJud/eproc/PJe/Domicílio) com testes sintéticos.
- **Servidor/CLI**: rotas `/api/health`, `/api/version`, auth mínima, `/api/state` revisionado, metadados da API, CSP/allowlist de estáticos e CLI básica.
- **UI WASM**: shell V2 com 8 telas Basic, dados sintéticos, sonda read-only de health/auth/state e tratamento visível de erro/conflito.
- **QA/CI**: proptest/fuzz/bench para security+server; `scripts/ci.sh`, `scripts/check-hygiene.sh`, workflow GitHub Actions e protocolo Colab.

## O que falta (não afirmar como concluído)

- **Integração real servidor/CLI + storage/security/core** (item 44): o servidor ainda usa adaptadores de referência; falta wiring de `StateStore`, auth completa, validação/projeção do core, backup/restore/migrate na CLI.
- **Clientes judiciais reais** (itens 43/45): TLS/A1, coletores operacionais read-only, conectores autenticados reais, rate limit/auditoria de produção.
- **Integração do cofre de credenciais** (item 46): a primitiva existe em `atrium-security` (cofre por workspace, A1/PFX+TOTP/QR, envelope AES-256-GCM, rotação); faltam wiring no servidor/CLI/UI, RBAC por usuário, revogação, backup/restore e uso no ambiente controlado de credenciais reais.
- **UI real** (item 47): login/setup/CSRF, consumo real de coleções autorizadas, mutações com revisão, gestão segura de credenciais.
- **Ambiente de testes com credenciais reais** (item 43): OAB/A1/senha/QR-TOTP somente em ambiente isolado e cofre cifrado; nunca no repo/CI/logs.
- **Desktop release** (item pendente): build Tauri em runner/Colab com libs de sistema, empacotamento servidor+UI, assinatura/updater próprios.
- **Paridade ampla do Senda**: rotas/famílias não portadas (importação, busca HTTP, documentos, e-mail, IA, integrações Google/INPI, admin/diagnóstico completo, etc.).

## Requisitos e comandos

- Rust stable com `rustfmt`, `clippy` e alvo `wasm32-unknown-unknown` (`rust-toolchain.toml`).
- Na VPS: `export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"`.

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
- O ATRIUM registra publicações e acompanha prazos informados; **não** pratica ato judicial, ciência, protocolo ou peticionamento automático.
- Integrações judiciais são **somente leitura**.
- Prazos: nunca inferir por regex/heurística a partir de texto; usar data declarada pela fonte oficial ou confirmação humana.

## Licença

Herda a licença do ATRIUM Senda: **Functional Source License 1.1 (FSL-1.1-ALv2)** — ver [`LICENSE`](LICENSE) e [`NOTICE.md`](NOTICE.md). Uso concorrente comercial (SaaS/hospedado/white-label) é proibido sem autorização.
