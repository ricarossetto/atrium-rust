#!/usr/bin/env bash
# Compila o servidor local Rust (atrium-server) e copia o binário para
# desktop/resources/bin/, de onde o shell Tauri o empacota e executa.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${DESKTOP_DIR}/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"

cd "${ROOT_DIR}"

echo "== cargo build --release -p atrium-server =="
cargo build --release -p atrium-server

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
