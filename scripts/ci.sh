#!/usr/bin/env bash
# Verificação de qualidade do workspace atrium-rust.
# Uso: scripts/ci.sh [--fast]
#   --fast  roda apenas fmt + clippy + testes unitários leves (sem wasm)
set -euo pipefail

cd "$(dirname "$0")/.."

FAST=0
if [[ "${1:-}" == "--fast" ]]; then
  FAST=1
fi

echo "== cargo fmt --check =="
cargo fmt --all -- --check

echo "== cargo clippy (workspace, -D warnings) =="
cargo clippy --workspace --all-targets -- -D warnings

echo "== cargo test (workspace) =="
cargo test --workspace

if [[ "$FAST" -eq 0 ]]; then
  if rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
    echo "== cargo check -p atrium-ui --target wasm32-unknown-unknown =="
    cargo check -p atrium-ui --target wasm32-unknown-unknown
  else
    echo "AVISO: alvo wasm32-unknown-unknown não instalado; pulando checagem da UI WASM." >&2
  fi
fi

echo "CI concluído com sucesso."
