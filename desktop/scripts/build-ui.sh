#!/usr/bin/env bash
# Gera (ou sincroniza) o bundle WASM de crates/atrium-ui/dist para
# desktop/ui-dist/, mantendo desktop/www como tela local de abertura/erro.
#
# O crate atrium-ui já gera o bundle real via crates/atrium-ui/build-wasm.sh
# (Trunk ou wasm-bindgen-cli na versão travada no Cargo.lock raiz). A pasta
# dist/ é ignorada pelo Git, então em um clone limpo este script tenta gerá-la
# com build-wasm.sh quando a ferramenta estiver instalada; caso contrário,
# valida a compilação wasm32 e orienta como gerar o bundle completo.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${DESKTOP_DIR}/.." && pwd)"
UI_DIR="${ROOT_DIR}/crates/atrium-ui"
DIST_DIR="${UI_DIR}/dist"
DEST_DIR="${DESKTOP_DIR}/ui-dist"

cd "${ROOT_DIR}"

if ! rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
  echo "ERRO: instale o alvo WASM primeiro: rustup target add wasm32-unknown-unknown" >&2
  exit 1
fi

if [[ ! -f "${DIST_DIR}/index.html" ]]; then
  if command -v trunk >/dev/null 2>&1 || command -v wasm-bindgen >/dev/null 2>&1; then
    echo "== bash crates/atrium-ui/build-wasm.sh =="
    bash "${UI_DIR}/build-wasm.sh"
  else
    echo "== cargo build --release --locked -p atrium-ui --target wasm32-unknown-unknown =="
    cargo build --release --locked -p atrium-ui --target wasm32-unknown-unknown
    echo "AVISO: ${DIST_DIR}/index.html ainda não foi gerado (trunk/wasm-bindgen ausentes)." >&2
    echo "AVISO: gere o bundle com crates/atrium-ui/build-wasm.sh e rode este script novamente." >&2
    echo "AVISO: enquanto isso, desktop/www segue como tela local de abertura/erro." >&2
    exit 0
  fi
fi

if [[ ! -f "${DIST_DIR}/index.html" ]]; then
  echo "ERRO: ${DIST_DIR}/index.html não foi encontrado após o build da UI." >&2
  exit 1
fi

rm -rf "${DEST_DIR}"
mkdir -p "${DEST_DIR}"
cp -R "${DIST_DIR}/." "${DEST_DIR}/"
echo "UI WASM sincronizada em ${DEST_DIR} (a partir de ${DIST_DIR})."
echo "Em dev, o shell desktop detecta desktop/ui-dist (ou crates/atrium-ui/dist) e repassa ATRIUM_STATIC_DIR ao atrium-server."
echo "Para empacotar ui-dist em resource_dir/ui-dist mantendo desktop/www em frontendDist:"
echo "  cargo tauri build --config '{\"bundle\":{\"resources\":{\"../resources/bin\":\"bin\",\"../ui-dist\":\"ui-dist\"}}}'"
