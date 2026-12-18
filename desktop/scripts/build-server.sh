#!/usr/bin/env bash
# Compila o servidor local Rust (atrium-server) e copia o binário para
# desktop/resources/bin/, de onde o shell Tauri o empacota e executa com
# ATRIUM_DATA_DIR isolado (atrium-rust), chaves locais em runtime.env (0600),
# ATRIUM_BOOT_TOKEN efêmero e ATRIUM_STATIC_DIR resolvido para a UI WASM.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${DESKTOP_DIR}/.." && pwd)"

if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  case "${CARGO_TARGET_DIR}" in
    /*) TARGET_DIR="${CARGO_TARGET_DIR}" ;;
    *) TARGET_DIR="${ROOT_DIR}/${CARGO_TARGET_DIR}" ;;
  esac
else
  TARGET_DIR="${ROOT_DIR}/target"
fi
# Normaliza para absoluto antes de mudar de diretório, para o cargo e o script
# concordarem sobre o diretório de saída.
export CARGO_TARGET_DIR="${TARGET_DIR}"

cd "${ROOT_DIR}"

echo "== cargo build --release --locked -p atrium-server =="
cargo build --release --locked -p atrium-server

BIN_NAME="atrium-server"
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*) BIN_NAME="atrium-server.exe" ;;
esac

SRC="${TARGET_DIR}/release/${BIN_NAME}"
if [[ ! -f "${SRC}" ]]; then
  echo "ERRO: binário não encontrado em ${SRC}" >&2
  exit 1
fi

DEST_DIR="${DESKTOP_DIR}/resources/bin"
mkdir -p "${DEST_DIR}"
cp "${SRC}" "${DEST_DIR}/${BIN_NAME}"
echo "Servidor copiado para ${DEST_DIR}/${BIN_NAME}"
