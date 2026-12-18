# atrium-rust

ATRIUM — reescrita do **ATRIUM Senda** (v3.5.1, schema de estado 12) em Rust: núcleo de domínio, segurança, armazenamento, cálculos jurídicos, integrações judiciais somente leitura, servidor HTTP, CLI, UI WASM e aplicativo desktop Tauri.

Repositório privado em construção. O port é incremental e guiado por paridade com o Senda (`<workspace>/projetos/Atrium-Senda`), sempre com dados sintéticos e sem tocar em produção.

## Estrutura do workspace

| Crate / pasta | Responsabilidade |
|---|---|
| `crates/atrium-core` | Modelo de domínio e contratos compartilhados: processos, publicações, tarefas, contatos, agenda, cálculos salvos, numeração CNJ, privacidade/merge, busca full-text e validação do estado (schema 12). |
| `crates/atrium-security` | AES-256-GCM e envelopes de estado/documento, revisão base64url, sessão/CSRF, TOTP RFC 6238 anti-replay, RBAC, throttle de autenticação e lock de instância. |
| `crates/atrium-storage` | Persistência atômica do app-state JSON, revisão otimista (409), backups `.atrium-backup` (schema 12), migrações e recuperação. |
| `crates/atrium-calculos` | Cálculos Cível/Financeira, Trabalhista, Previdenciário/CNIS e tempo de contribuição. |
| `crates/atrium-judicial` | Integrações judiciais somente leitura: DJEN, DataJud, eproc (chave pública), PJe e Domicílio Eletrônico; parsers e normalizadores. |
| `crates/atrium-server` | Servidor HTTP em axum/tokio: rotas equivalentes, health/version/auth/state, CSP, estáticos com allowlist e proteção contra path traversal. |
| `crates/atrium-cli` | Binário `atrium` para operação local (servir, inspecionar estado, backup/restauração, migração, diagnóstico). |
| `crates/atrium-ui` | Interface em Rust compilada para WASM (escopo Basic: Dashboard, Processos, Publicações, Tarefas/Kanban, Agenda, Contatos, Cálculos, Integrações/Fontes). |
| `desktop/` | Casca Tauri 2 adaptada de `Atrium-Senda/desktop/src-tauri` (fora do workspace Cargo até o port da UI). |

Detalhes de arquitetura, fronteiras e invariantes em [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Requisitos e comandos

- Rust stable com `rustfmt`, `clippy` e alvo `wasm32-unknown-unknown` (`rust-toolchain.toml`).
- Verificação completa: `bash scripts/ci.sh` (fmt check, clippy com `-D warnings`, testes do workspace e `cargo check` da UI para wasm32).
- Verificação rápida sem WASM: `bash scripts/ci.sh --fast`.
- Testes: `cargo test --workspace`.
- Build/edição de UI WASM: ver `crates/atrium-ui/README.md`.

## Dados e segurança

- Nenhum dado real de cliente, segredo, `.env`, chave ou certificado entra no repositório, em testes ou em logs. Fixtures são sintéticas (`Advogada Teste`, `Cliente Teste`, `teste@example.test`, `OAB/RS 000000`).
- O ATRIUM registra publicações e acompanha prazos informados; nunca pratica ato judicial, ciência ou envio automático em nome do escritório.
- Integrações judiciais são estritamente somente leitura.

## Licença

Herda a licença do ATRIUM Senda: **Functional Source License 1.1 (FSL-1.1-ALv2)** — ver [`LICENSE`](LICENSE) e [`NOTICE.md`](NOTICE.md). Uso concorrente comercial (SaaS/hospedado/white-label) é proibido sem autorização.
