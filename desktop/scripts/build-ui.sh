#!/usr/bin/env bash
# Compila a UI Rust para WebAssembly e, quando houver assets em
# crates/atrium-ui/dist, sincroniza-os para desktop/ui-dist/.
#
# O crate atrium-ui ainda é um esqueleto (sem assets em dist/): o script
# compila o alvo wasm32 e avisa quando o dist ainda não existe.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${DESKTOP_DIR}/.." && pwd)"

cd "${ROOT_DIR}"

if ! rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
  echo "ERRO: instale o alvo WASM primeiro: rustup target add wasm32-unknown-unknown" >&2
  exit 1
fi

echo "== cargo build --release --locked -p atrium-ui --target wasm32-unknown-unknown =="
cargo build --release --locked -p atrium-ui --target wasm32-unknown-unknown

DIST_DIR="${ROOT_DIR}/crates/atrium-ui/dist"
if [[ ! -d "${DIST_DIR}" ]]; then
  echo "AVISO: ${DIST_DIR} ainda não existe (crate atrium-ui em construção)." >&2
  echo "AVISO: o frontendDist do shell continua em desktop/www (tela local de abertura)." >&2
  exit 0
fi

DEST_DIR="${DESKTOP_DIR}/ui-dist"
rm -rf "${DEST_DIR}"
mkdir -p "${DEST_DIR}"
cp -R "${DIST_DIR}/." "${DEST_DIR}/"
echo "UI WASM sincronizada em ${DEST_DIR}; use --config '{\"build\":{\"frontendDist\":\"../ui-dist\"}}' no Tauri CLI para servi-la diretamente."
