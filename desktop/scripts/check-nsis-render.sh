#!/usr/bin/env bash
# Renderiza installer.nsi com Handlebars 6.3.0 (versão do Cargo.lock do
# tauri-cli 2.13.1) e valida caminhos reais de colisão/File/backup/restore/Delete.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/atrium-nsis-render-target}"

if ! command -v cargo >/dev/null 2>&1; then
  echo "ERRO: cargo não encontrado para renderizar installer.nsi com Handlebars." >&2
  exit 1
fi

CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
CARGO_TARGET_DIR="${TARGET_DIR}" \
  cargo run --quiet --locked \
  --manifest-path "${SCRIPT_DIR}/nsis-render-check/Cargo.toml" -- \
  "${REPO_ROOT}/desktop/src-tauri/nsis/installer.nsi"
