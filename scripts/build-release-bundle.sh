#!/usr/bin/env bash
# Empacota release local do ATRIUM (UI WASM + binário `atrium` + `atrium-installer`)
# e executa smoke test opcional de instalação limpa em diretório temporário.
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO_ROOT/dist-release"
PLATFORM=""
VERSION=""
SMOKE_TEST=0

usage() {
  cat <<'EOF'
Uso: bash scripts/build-release-bundle.sh [opções]

Opções:
  --out-dir <DIR>       Diretório de saída dos artefatos (padrão: ./dist-release)
  --platform <ID>       Plataforma alvo (windows-x64, windows-arm64, macos-arm64,
                        macos-x64, linux-x64, linux-arm64; padrão: autodetect)
  --version <SEMVER>    Versão SemVer gravada no bundle (padrão: Cargo.toml)
  --smoke-test          Executa instalação limpa em /tmp e valida estado, UI e --version
  -h, --help            Exibe esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      [[ $# -ge 2 ]] || { echo "Erro: --out-dir exige argumento." >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --platform)
      [[ $# -ge 2 ]] || { echo "Erro: --platform exige argumento." >&2; exit 2; }
      PLATFORM="$2"
      shift 2
      ;;
    --version)
      [[ $# -ge 2 ]] || { echo "Erro: --version exige argumento." >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --smoke-test)
      SMOKE_TEST=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Erro: opção desconhecida '$1'." >&2
      usage >&2
      exit 2
      ;;
  esac
done

detect_platform() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os:$arch" in
    Linux:x86_64) echo "linux-x64" ;;
    Linux:aarch64|Linux:arm64) echo "linux-arm64" ;;
    Darwin:arm64|Darwin:aarch64) echo "macos-arm64" ;;
    Darwin:x86_64) echo "macos-x64" ;;
    MINGW*:x86_64|MSYS*:x86_64|CYGWIN*:x86_64) echo "windows-x64" ;;
    MINGW*:aarch64|MSYS*:aarch64|MINGW*:arm64) echo "windows-arm64" ;;
    *)
      echo "Erro: plataforma não reconhecida ($os / $arch). Informe --platform." >&2
      exit 1
      ;;
  esac
}

detect_workspace_version() {
  awk '
    /^\[workspace\.package\]/ { in_pkg = 1; next }
    /^\[/ { in_pkg = 0 }
    in_pkg && /^version[[:space:]]*=/ {
      gsub(/"/, "", $3)
      print $3
      exit
    }
  ' "$REPO_ROOT/Cargo.toml" | tr -d '\r'
}

if [[ -z "$PLATFORM" ]]; then
  PLATFORM="$(detect_platform)"
fi
if [[ -z "$VERSION" ]]; then
  VERSION="$(detect_workspace_version)"
fi
if [[ -z "$VERSION" ]]; then
  echo "Erro: não foi possível detectar a versão em Cargo.toml." >&2
  exit 1
fi

EXE_EXT=""
case "$PLATFORM" in
  windows-x64|windows-arm64) EXE_EXT=".exe" ;;
  macos-arm64|macos-x64|linux-x64|linux-arm64) EXE_EXT="" ;;
  *)
    echo "Erro: plataforma inválida '$PLATFORM'." >&2
    exit 2
    ;;
esac

cd "$REPO_ROOT"
mkdir -p "$OUT_DIR"

echo "[1/4] Compilando UI WASM..."
bash "$REPO_ROOT/crates/atrium-ui/build-wasm.sh"

echo "[2/4] Compilando atrium e atrium-installer (--release)..."
cargo build --release --locked -p atrium-cli -p atrium-installer

ATRIUM_BIN="$REPO_ROOT/target/release/atrium${EXE_EXT}"
INSTALLER_BIN="$REPO_ROOT/target/release/atrium-installer${EXE_EXT}"
UI_DIST="$REPO_ROOT/crates/atrium-ui/dist"

if [[ ! -f "$ATRIUM_BIN" ]]; then
  echo "Erro: binário atrium não encontrado em $ATRIUM_BIN" >&2
  exit 1
fi
if [[ ! -f "$INSTALLER_BIN" ]]; then
  echo "Erro: binário atrium-installer não encontrado em $INSTALLER_BIN" >&2
  exit 1
fi
if [[ ! -f "$UI_DIST/index.html" ]]; then
  echo "Erro: UI WASM incompleta (ausente $UI_DIST/index.html)" >&2
  exit 1
fi

BUNDLE_ZIP="$OUT_DIR/atrium-${PLATFORM}.zip"
ARTIFACT_JSON="$OUT_DIR/artifact-${PLATFORM}.json"
INSTALLER_OUT="$OUT_DIR/atrium-installer-${PLATFORM}${EXE_EXT}"

echo "[3/4] Empacotando ${BUNDLE_ZIP}..."
"$INSTALLER_BIN" release-pack \
  --binary "$ATRIUM_BIN" \
  --ui-dist "$UI_DIST" \
  --platform "$PLATFORM" \
  --version "$VERSION" \
  --out "$BUNDLE_ZIP" \
  --include-file "$REPO_ROOT/LICENSE" \
  --include-file "$REPO_ROOT/NOTICE.md" \
  --json > "$ARTIFACT_JSON"

cp "$INSTALLER_BIN" "$INSTALLER_OUT"
chmod +x "$INSTALLER_OUT"

echo "[4/4] Gerando SHA256SUMS.txt..."
(
  cd "$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "atrium-${PLATFORM}.zip" "atrium-installer-${PLATFORM}${EXE_EXT}" > SHA256SUMS.txt
  else
    shasum -a 256 "atrium-${PLATFORM}.zip" "atrium-installer-${PLATFORM}${EXE_EXT}" > SHA256SUMS.txt
  fi
)

echo "Artefatos prontos em: $OUT_DIR"
cat "$OUT_DIR/SHA256SUMS.txt"

if [[ "$SMOKE_TEST" -eq 1 ]]; then
  SMOKE_TMP="$(mktemp -d -t atrium-release-smoke-XXXXXX)"
  cleanup_smoke() {
    rm -rf "$SMOKE_TMP"
  }
  trap cleanup_smoke EXIT

  SMOKE_INSTALL_DIR="$SMOKE_TMP/install"
  SMOKE_DATA_DIR="$SMOKE_TMP/data"
  SMOKE_HOME="$SMOKE_TMP/home"
  SMOKE_BIN_DIR="$SMOKE_TMP/bin"
  mkdir -p "$SMOKE_HOME" "$SMOKE_BIN_DIR"
  SMOKE_SHA256="$(awk -v name="atrium-${PLATFORM}.zip" '
    { file = $2; sub(/^\*/, "", file) }
    file == name { print $1; exit }
  ' "$OUT_DIR/SHA256SUMS.txt")"
  if [[ ! "$SMOKE_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Erro [smoke]: SHA-256 de atrium-${PLATFORM}.zip ausente em SHA256SUMS.txt." >&2
    exit 1
  fi
  echo "[smoke] Executando instalação limpa em $SMOKE_TMP..."
  HOME="$SMOKE_HOME" USERPROFILE="$SMOKE_HOME" LOCALAPPDATA="$SMOKE_HOME" \
    "$INSTALLER_OUT" install \
      --bundle "$BUNDLE_ZIP" \
      --sha256 "$SMOKE_SHA256" \
      --bundle-version "$VERSION" \
      --install-dir "$SMOKE_INSTALL_DIR" \
      --data-dir "$SMOKE_DATA_DIR" \
      --bin-dir "$SMOKE_BIN_DIR" \
      --no-shortcuts \
      --no-service \
      --yes \
      --json > "$SMOKE_TMP/install-report.json"

  if [[ ! -f "$SMOKE_INSTALL_DIR/install-state.json" ]]; then
    echo "Erro [smoke]: install-state.json ausente." >&2
    exit 1
  fi
  if [[ ! -f "$SMOKE_INSTALL_DIR/releases/${VERSION}/ui-dist/index.html" ]]; then
    echo "Erro [smoke]: ui-dist/index.html ausente na release instalada." >&2
    exit 1
  fi
  INSTALLED_BIN="$SMOKE_INSTALL_DIR/releases/${VERSION}/bin/atrium${EXE_EXT}"
  if [[ ! -f "$INSTALLED_BIN" ]]; then
    echo "Erro [smoke]: binário instalado ausente em $INSTALLED_BIN." >&2
    exit 1
  fi
  echo "[smoke] Validando boot do binário instalado (--version)..."
  "$INSTALLED_BIN" --version
  echo "[smoke] Validando subcomando 'atrium update status --json'..."
  "$INSTALLED_BIN" update status --install-dir "$SMOKE_INSTALL_DIR" --json > "$SMOKE_TMP/update-status.json"
  echo "[smoke] Smoke test aprovado!"
fi
