# NOTICE — desktop (casca Tauri 2)

Este diretório adapta material do repositório `Atrium-Senda` (mesmo projeto
ATRIUM, licença FSL-1.1 — ATRIUM Senda Edition, no
arquivo `LICENSE` da raiz).

- `src-tauri/icons/*`: ícones do ATRIUM copiados de
  `Atrium-Senda/desktop/src-tauri/icons/` (arquivos idênticos verificados por
  comparação byte a byte). Uso interno do mesmo produto ATRIUM, sem branding de
  terceiros.
- `www/index.html`, `www/emblem.png` e `www/startup.js`: tela local de
  abertura/erro copiada/adaptada sem alterações funcionais da tela local do
  desktop do Senda, sem Node e sem dados reais; os comandos IPC usados
  (`startup_status`, `retry_startup`) são implementados em
  `src-tauri/src/lib.rs`.
- `src-tauri/src/process_guard.rs` e `src-tauri/src/startup.rs`: lógica de
  ciclo de vida do processo/servidor adaptada da casca do Senda para o binário
  Rust `atrium-server` (sem dependência de Node/`server.mjs`).
- `src-tauri/nsis/installer.nsi`: template NSIS do Tauri 2.13.1
  (`tauri-apps/tauri`, licença Apache-2.0 OR MIT), adaptado para incluir a
  página de opções do ATRIUM (autostart e bandeja). O restante do instalador
  continua sendo gerado pelo Tauri.

Nenhum arquivo `.env`, segredo, certificado, chave de assinatura ou dado real
foi copiado do Senda ou de terceiros.
