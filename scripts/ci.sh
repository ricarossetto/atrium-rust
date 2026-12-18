#!/usr/bin/env bash
# Verificação de qualidade do workspace atrium-rust.
#
# Uso:
#   bash scripts/ci.sh [opções]
#
# Opções:
#   --fast, --no-wasm   executa higiene, fmt, clippy e testes; não verifica o wasm32
#   --no-hygiene        não executa scripts/check-hygiene.sh
#   -h, --help          mostra esta ajuda
#
# Etapas (nesta ordem):
#   1. higiene: scripts/check-hygiene.sh (segredos, arquivos proibidos e termo vetado)
#   2. cargo fmt --all -- --check
#   3. cargo clippy --workspace --all-targets -- -D warnings
#   4. cargo test --workspace
#   5. cargo check -p atrium-ui --target wasm32-unknown-unknown
#      (pulada com --fast/--no-wasm)
#
# Detalhes:
# - `set -euo pipefail`: qualquer falha encerra com o código da etapa que falhou.
# - `Cargo.lock`: quando existe, clippy/test/check usam `--locked` (fmt não aceita
#   a opção). Se o lock estiver ausente, os comandos rodam sem `--locked`.
# - `CARGO_TARGET_DIR`: se já estiver definido no ambiente, é respeitado; caso
#   contrário, o script exporta `$PWD/target` para os comandos cargo.
# - Requer Rust stable com rustfmt, clippy e (sem --fast/--no-wasm) o alvo
#   wasm32-unknown-unknown. Exemplo:
#     rustup component add rustfmt clippy
#     rustup target add wasm32-unknown-unknown
# - Mensagens em português do Brasil. Cada etapa imprime um marcador estável
#   `== [etapa:<nome>] ... ==` que também é lido por scripts/colab-rust-ci.py.
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
  cat <<'EOF'
Uso: bash scripts/ci.sh [--fast | --no-wasm] [--no-hygiene] [--help]

  --fast, --no-wasm   roda higiene, fmt, clippy e testes; pula a checagem WASM
  --no-hygiene        pula scripts/check-hygiene.sh
  -h, --help          mostra esta ajuda

Saída: 0 em sucesso; código da etapa que falhou em caso de erro; 2 uso inválido.
EOF
}

NO_WASM=0
RUN_HYGIENE=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fast|--no-wasm)
      NO_WASM=1
      ;;
    --no-hygiene)
      RUN_HYGIENE=0
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERRO: opção desconhecida: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  export CARGO_TARGET_DIR
else
  export CARGO_TARGET_DIR="$PWD/target"
fi
echo "Cargo target dir: $CARGO_TARGET_DIR"

LOCK_ARGS=()
if [[ -f Cargo.lock ]]; then
  LOCK_ARGS=(--locked)
fi

CURRENT_STAGE="inicialização"
on_error() {
  local code=$?
  echo "ERRO: a etapa '$CURRENT_STAGE' falhou (código $code)." >&2
  exit "$code"
}
trap on_error ERR

if [[ "$RUN_HYGIENE" -eq 1 ]]; then
  CURRENT_STAGE="higiene"
  echo "== [etapa:higiene] scripts/check-hygiene.sh =="
  bash scripts/check-hygiene.sh
else
  echo "AVISO: higiene do repositório ignorada (--no-hygiene)." >&2
fi

CURRENT_STAGE="fmt"
echo "== [etapa:fmt] cargo fmt --all -- --check =="
cargo fmt --all -- --check

CURRENT_STAGE="clippy"
echo "== [etapa:clippy] cargo clippy --workspace --all-targets -- -D warnings =="
cargo clippy "${LOCK_ARGS[@]}" --workspace --all-targets -- -D warnings

CURRENT_STAGE="test"
echo "== [etapa:test] cargo test --workspace =="
cargo test "${LOCK_ARGS[@]}" --workspace

if [[ "$NO_WASM" -eq 0 ]]; then
  CURRENT_STAGE="wasm"
  if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed 2>/dev/null | grep -qx 'wasm32-unknown-unknown'; then
      echo "ERRO: alvo wasm32-unknown-unknown não instalado." >&2
      echo "Instale com: rustup target add wasm32-unknown-unknown (ou use --fast/--no-wasm)." >&2
      exit 1
    fi
  fi
  echo "== [etapa:wasm] cargo check -p atrium-ui --target wasm32-unknown-unknown =="
  cargo check "${LOCK_ARGS[@]}" -p atrium-ui --target wasm32-unknown-unknown
else
  echo "AVISO: checagem WASM pulada (--fast/--no-wasm)." >&2
fi

CURRENT_STAGE="conclusão"
echo "CI concluído com sucesso."
