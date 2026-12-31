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

# Prova negativa 1: sem o guard {{#if this}} o recurso raiz gera resources_dirs
# vazio e o renderizador precisa recusar o caminho terminado em barra.
TMP_BAD="$(mktemp -t atrium-nsis-bad-XXXXXX.nsi)"
trap 'rm -f "${TMP_BAD}" "${TMP_BAD_ANC:-}"' EXIT
python3 - "${REPO_ROOT}/desktop/src-tauri/nsis/installer.nsi" "${TMP_BAD}" <<'PYBAD'
from pathlib import Path
import sys
src = Path(sys.argv[1]).read_text(encoding="utf-8")
old = '''    {{#each resources_dirs}}
    {{#if this}}
    RMDir "$INSTDIR\\\\{{this}}"
    {{/if}}
    {{/each}}'''
new = '''    {{#each resources_dirs}}
    RMDir "$INSTDIR\\\\{{this}}"
    {{/each}}'''
assert old in src, "bloco resources_dirs de rollback não encontrado para prova negativa"
Path(sys.argv[2]).write_text(src.replace(old, new, 1), encoding="utf-8")
PYBAD
if CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" CARGO_TARGET_DIR="${TARGET_DIR}" \
  cargo run --quiet --locked --manifest-path "${SCRIPT_DIR}/nsis-render-check/Cargo.toml" -- \
  "${TMP_BAD}" >/dev/null 2>&1; then
  echo "ERRO: renderizador aceitou resources_dirs vazio sem guard (barra final)." >&2
  exit 1
fi
echo "NSIS render negative check OK: resources_dirs vazio sem guard rejeitado"

# Prova negativa 2: o mesmo para resources_ancestors (pai vazio no fixture).
TMP_BAD_ANC="$(mktemp -t atrium-nsis-bad-anc-XXXXXX.nsi)"
python3 - "${REPO_ROOT}/desktop/src-tauri/nsis/installer.nsi" "${TMP_BAD_ANC}" <<'PYANC'
from pathlib import Path
import sys
src = Path(sys.argv[1]).read_text(encoding="utf-8")
old = '''  {{#each resources_ancestors}}
  {{#if this}}
  RMDir /REBOOTOK "$INSTDIR\\\\{{this}}"
  {{/if}}
  {{/each}}'''
new = '''  {{#each resources_ancestors}}
  RMDir /REBOOTOK "$INSTDIR\\\\{{this}}"
  {{/each}}'''
assert old in src, "bloco resources_ancestors não encontrado para prova negativa"
Path(sys.argv[2]).write_text(src.replace(old, new, 1), encoding="utf-8")
PYANC
if CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" CARGO_TARGET_DIR="${TARGET_DIR}" \
  cargo run --quiet --locked --manifest-path "${SCRIPT_DIR}/nsis-render-check/Cargo.toml" -- \
  "${TMP_BAD_ANC}" >/dev/null 2>&1; then
  echo "ERRO: renderizador aceitou resources_ancestors vazio sem guard (barra final)." >&2
  exit 1
fi
echo "NSIS render negative check OK: resources_ancestors vazio sem guard rejeitado"
