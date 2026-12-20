#!/usr/bin/env bash
# Build WASM de crates/atrium-ui sem Node.
#
# Preferência: Trunk (processa index.html, CSS, assets e wasm-bindgen).
# Alternativa: wasm-bindgen-cli + cargo build --target wasm32-unknown-unknown.
# Este script não instala ferramentas e não faz push.
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

CRATE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$CRATE_DIR/../.." && pwd)"
DIST_DIR="$CRATE_DIR/dist"

locked_wasm_bindgen_version() {
  local lock="$REPO_ROOT/Cargo.lock"
  if [ ! -f "$lock" ]; then
    return 0
  fi
  awk '
    /^name = "wasm-bindgen"$/ { found = 1; next }
    found && /^version = / {
      gsub(/"/, "", $3)
      print $3
      exit
    }
  ' "$lock" | tr -d '\r'
}

if command -v trunk >/dev/null 2>&1; then
  cd "$CRATE_DIR"
  trunk build --release
  echo "Build Trunk concluído em $DIST_DIR"
  echo "Valide o HTML gerado sob CSP script-src 'self': se o Trunk emitir auto-init inline, use data-no-auto-init com loader externo ou hash/nonce na CSP."
  exit 0
fi

if command -v wasm-bindgen >/dev/null 2>&1; then
  LOCKED_VERSION="$(locked_wasm_bindgen_version)"
  CLI_VERSION="$(wasm-bindgen --version | awk '{print $2; exit}' | tr -d '\r')"
  if [ -z "$LOCKED_VERSION" ]; then
    echo "AVISO: não foi possível ler a versão de wasm-bindgen em $REPO_ROOT/Cargo.lock; atualize o Cargo.lock antes do build." >&2
    exit 1
  fi
  if [ "$CLI_VERSION" != "$LOCKED_VERSION" ]; then
    cat >&2 <<EOF
wasm-bindgen-cli $CLI_VERSION é incompatível com o crate (Cargo.lock fixa wasm-bindgen $LOCKED_VERSION).
Instale a versão correspondente e repita:
  cargo install wasm-bindgen-cli --version $LOCKED_VERSION --locked
EOF
    exit 1
  fi
  cargo build --release -p atrium-ui --target wasm32-unknown-unknown --manifest-path "$REPO_ROOT/Cargo.toml"
  mkdir -p "$DIST_DIR/assets"
  wasm-bindgen --target web --no-typescript --out-dir "$DIST_DIR" --out-name atrium_ui \
    "$REPO_ROOT/target/wasm32-unknown-unknown/release/atrium_ui.wasm"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz --strip-debug "$DIST_DIR/atrium_ui_bg.wasm" -o "$DIST_DIR/atrium_ui_bg.wasm"
  fi
  cp "$CRATE_DIR/styles.css" "$DIST_DIR/styles.css"
  cp "$CRATE_DIR/assets/favicon.ico" "$DIST_DIR/favicon.ico"
  cp -R "$CRATE_DIR/assets/." "$DIST_DIR/assets/"
  cat > "$DIST_DIR/bootstrap.js" <<'EOF'
import init from "./atrium_ui.js";

init();
EOF
  sed \
    -e '/data-trunk rel="rust"/d' \
    -e 's/<link data-trunk rel="css" href="styles.css">/<link rel="stylesheet" href="styles.css">/' \
    -e '/data-trunk rel="copy-dir"/d' \
    -e '/data-trunk rel="copy-file"/d' \
    "$CRATE_DIR/index.html" > "$DIST_DIR/index.html"
  awk '
    {
      if ($0 ~ /<\/body>/) {
        print "    <script type=\"module\" src=\"./bootstrap.js\"></script>"
      }
      print
    }
  ' "$DIST_DIR/index.html" > "$DIST_DIR/index.html.tmp"
  mv "$DIST_DIR/index.html.tmp" "$DIST_DIR/index.html"
  echo "Build wasm-bindgen concluído em $DIST_DIR (loader externo bootstrap.js; compatível com script-src 'self')"
  exit 0
fi

cat <<'EOF' >&2
Nenhuma ferramenta de build WASM encontrada (trunk ou wasm-bindgen).

Instale uma das opções e repita:
  cargo install wasm-bindgen-cli --version 0.2.130 --locked
  ./build-wasm.sh
ou:
  cargo install trunk
  trunk build --release

Validação sem gerar bundle (host e wasm32):
  cargo test -p atrium-ui --locked
  cargo clippy -p atrium-ui --all-targets -- -D warnings
  cargo check -p atrium-ui --target wasm32-unknown-unknown --locked
EOF
exit 1
