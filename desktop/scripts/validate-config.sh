#!/usr/bin/env bash
# Valida os JSON do desktop (tauri.conf.json e capabilities) e referências de caminho.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SRC_TAURI="${DESKTOP_DIR}/src-tauri"

echo "== python3 -m json.tool: tauri.conf.json =="
python3 -m json.tool "${SRC_TAURI}/tauri.conf.json" >/dev/null

echo "== python3 -m json.tool: capabilities/default.json =="
python3 -m json.tool "${SRC_TAURI}/capabilities/default.json" >/dev/null

echo "== caminhos referenciados =="
[[ -d "${DESKTOP_DIR}/www" ]] || { echo "ERRO: desktop/www ausente" >&2; exit 1; }
[[ -d "${DESKTOP_DIR}/resources/bin" ]] || { echo "ERRO: desktop/resources/bin ausente" >&2; exit 1; }
for icon in 32x32.png 64x64.png 128x128.png 128x128@2x.png icon.png icon.ico icon.icns; do
  [[ -f "${SRC_TAURI}/icons/${icon}" ]] || { echo "ERRO: ícone ausente: ${icon}" >&2; exit 1; }
done

echo "Configuração desktop válida."
