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

if command -v trunk >/dev/null 2>&1; then
  cd "$CRATE_DIR"
  trunk build --release
  echo "Build Trunk concluído em $DIST_DIR"
  exit 0
fi

if command -v wasm-bindgen >/dev/null 2>&1; then
  cargo build --release -p atrium-ui --target wasm32-unknown-unknown --manifest-path "$REPO_ROOT/Cargo.toml"
  mkdir -p "$DIST_DIR/assets"
  wasm-bindgen --target web --out-dir "$DIST_DIR" --out-name atrium_ui \
    "$REPO_ROOT/target/wasm32-unknown-unknown/release/atrium_ui.wasm"
  cp "$CRATE_DIR/styles.css" "$DIST_DIR/styles.css"
  cp -R "$CRATE_DIR/assets/." "$DIST_DIR/assets/"
  sed \
    -e '/data-trunk rel="rust"/d' \
    -e 's/<link data-trunk rel="css" href="styles.css">/<link rel="stylesheet" href="styles.css">/' \
    -e '/data-trunk rel="copy-dir"/d' \
    "$CRATE_DIR/index.html" > "$DIST_DIR/index.html"
  sed -i \
    -e 's#</body>#<script type="module">import init from "./atrium_ui.js"; init();</script>\\n  </body>#' \
    "$DIST_DIR/index.html"
  echo "Build wasm-bindgen concluído em $DIST_DIR"
  exit 0
fi

cat <<'EOF' >&2
Nenhuma ferramenta de build WASM encontrada (trunk ou wasm-bindgen).

Instale uma das opções e repita:
  cargo install wasm-bindgen-cli --version 0.2.130
  ./build-wasm.sh
ou:
  cargo install trunk
  trunk build --release

Validação sem gerar bundle (host e wasm32):
  cargo test -p atrium-ui
  cargo clippy -p atrium-ui --all-targets -- -D warnings
  cargo check -p atrium-ui --target wasm32-unknown-unknown
EOF
exit 1
