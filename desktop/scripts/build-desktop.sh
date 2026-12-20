#!/usr/bin/env bash
# Compila o aplicativo desktop Tauri 2 do atrium-rust.
# Uso: desktop/scripts/build-desktop.sh [--with-ui|--skip-ui]
#   1. Compila e copia atrium-server para desktop/resources/bin/.
#   2. Gera/sincroniza a UI WASM por padrão (crates/atrium-ui/dist -> desktop/ui-dist),
#      garantindo que bundle.resources ("../ui-dist": "ui-dist") esteja pronto.
#   3. Compila o crate desktop/src-tauri (cargo build --release --locked).
#
# desktop/www permanece em frontendDist como tela local de abertura/erro; o
# servidor atrium-server recebe ATRIUM_STATIC_DIR apontando para ui-dist/dist.
# Este script NÃO gera instaladores: para isso use o Tauri CLI
# (`cargo tauri build` em desktop/src-tauri) no Colab/runner com as libs de sistema.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${DESKTOP_DIR}/.." && pwd)"

WITH_UI=1
for arg in "$@"; do
  case "${arg}" in
    --with-ui) WITH_UI=1 ;;
    --skip-ui) WITH_UI=0 ;;
    *)
      echo "ERRO: argumento desconhecido: ${arg}. Uso: $0 [--with-ui|--skip-ui]" >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s 2>/dev/null || echo unknown)" == "Linux" ]]; then
  if command -v pkg-config >/dev/null 2>&1; then
    if ! pkg-config --exists webkit2gtk-4.1; then
      echo "AVISO: pkg-config não encontrou webkit2gtk-4.1." >&2
      echo "AVISO: no Debian/Ubuntu instale: sudo apt-get install -y build-essential pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev" >&2
    fi
  else
    echo "AVISO: pkg-config ausente; o build Tauri provavelmente falhará (veja desktop/README.md)." >&2
  fi
elif [[ "$(uname -s 2>/dev/null || echo unknown)" == "Darwin" ]]; then
  if ! command -v xcode-select >/dev/null 2>&1; then
    echo "AVISO: Xcode Command Line Tools ausentes; o build Tauri falhará no macOS." >&2
  fi
fi

if [[ "${WITH_UI}" -eq 0 && ! -f "${DESKTOP_DIR}/ui-dist/index.html" ]]; then
  echo "ERRO: ${DESKTOP_DIR}/ui-dist/index.html ausente com --skip-ui; remova --skip-ui ou execute desktop/scripts/build-ui.sh antes." >&2
  exit 1
fi

bash "${SCRIPT_DIR}/build-server.sh"
if [[ "${WITH_UI}" -eq 1 ]]; then
  bash "${SCRIPT_DIR}/build-ui.sh"
fi
if [[ ! -f "${DESKTOP_DIR}/ui-dist/index.html" ]]; then
  echo "ERRO: ${DESKTOP_DIR}/ui-dist/index.html ausente após build-ui.sh; o empacotamento release exige ui-dist." >&2
  exit 1
fi

echo "== cargo build --release --locked (desktop/src-tauri) =="
cd "${ROOT_DIR}"
cargo build --release --locked --manifest-path "${DESKTOP_DIR}/src-tauri/Cargo.toml"
echo "Binário desktop compilado em ${CARGO_TARGET_DIR:-${DESKTOP_DIR}/src-tauri/target}/release/"
