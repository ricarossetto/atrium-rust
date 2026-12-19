#!/usr/bin/env bash
# Gera e sincroniza o bundle WASM de crates/atrium-ui/dist para
# desktop/ui-dist/, mantendo desktop/www como tela local de abertura/erro.
#
# Uso: desktop/scripts/build-ui.sh [--sync-only]
#   (sem flags)  Quando trunk ou wasm-bindgen estão disponíveis, sempre recompila
#                via crates/atrium-ui/build-wasm.sh antes de sincronizar. Se as
#                ferramentas estiverem ausentes, usa dist/ pré-existente como
#                fallback com aviso (ou compila apenas o alvo wasm32 e orienta).
#   --sync-only  Apenas sincroniza um crates/atrium-ui/dist já gerado, sem
#                invocar build-wasm.sh nem exigir wasm32-unknown-unknown.
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${DESKTOP_DIR}/.." && pwd)"
UI_DIR="${ROOT_DIR}/crates/atrium-ui"
DIST_DIR="${UI_DIR}/dist"
DEST_DIR="${DESKTOP_DIR}/ui-dist"

SYNC_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --sync-only) SYNC_ONLY=1 ;;
    -h|--help)
      echo "Uso: $0 [--sync-only]"
      exit 0
      ;;
    *)
      echo "ERRO: argumento desconhecido: ${arg}. Uso: $0 [--sync-only]" >&2
      exit 2
      ;;
  esac
done

cd "${ROOT_DIR}"

require_wasm_target() {
  if ! rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
    echo "ERRO: instale o alvo WASM primeiro: rustup target add wasm32-unknown-unknown" >&2
    exit 1
  fi
}

if [[ "${SYNC_ONLY}" -eq 1 ]]; then
  if [[ ! -f "${DIST_DIR}/index.html" ]]; then
    echo "ERRO: --sync-only exige ${DIST_DIR}/index.html já gerado." >&2
    exit 1
  fi
elif command -v trunk >/dev/null 2>&1 || command -v wasm-bindgen >/dev/null 2>&1; then
  require_wasm_target
  echo "== bash crates/atrium-ui/build-wasm.sh =="
  bash "${UI_DIR}/build-wasm.sh"
elif [[ -f "${DIST_DIR}/index.html" ]]; then
  echo "AVISO: trunk/wasm-bindgen ausentes no PATH; sincronizando ${DIST_DIR} pré-existente (pode estar desatualizado)." >&2
  echo "AVISO: use --sync-only quando a sincronização sem rebuild for intencional." >&2
else
  require_wasm_target
  echo "== cargo build --release --locked -p atrium-ui --target wasm32-unknown-unknown =="
  cargo build --release --locked -p atrium-ui --target wasm32-unknown-unknown
  echo "AVISO: ${DIST_DIR}/index.html ainda não foi gerado (trunk/wasm-bindgen ausentes)." >&2
  echo "AVISO: gere o bundle com crates/atrium-ui/build-wasm.sh e rode este script novamente." >&2
  echo "AVISO: enquanto isso, desktop/www segue como tela local de abertura/erro." >&2
  exit 0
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
echo "  cd desktop/src-tauri"
echo "  cargo tauri build --config '{\"bundle\":{\"resources\":{\"../resources/bin\":\"bin\",\"../ui-dist\":\"ui-dist\"}}}'"
