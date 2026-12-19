#!/usr/bin/env bash
# Orquestrador E2E full-stack real em Chromium headless para atrium-rust (Item 96).
#
# Compila o bundle WASM (crates/atrium-ui/dist) e o binário atrium (atrium-cli),
# sobe uma instância efêmera isolada em 127.0.0.1 com mktemp -d e chave sintética
# gerada apenas em memória, executa scripts/e2e-browser.mjs (ZERO HTTP mocks),
# verifica CSP real do servidor e encerra/limpa tudo em trap EXIT/INT/TERM.
#
# Uso:
#   bash scripts/run-e2e-browser.sh [opções]
#
# Opções:
#   --skip-build          Reusa target/debug/atrium e crates/atrium-ui/dist existentes
#   --out <caminho>       Grava o relatório JSON sanitizado no caminho informado
#   --keep-logs-on-fail   Preserva o log do servidor (modo 0600) em falha; data/ é sempre removido
#   -h, --help            Exibe esta ajuda
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
UI_DIST_DIR="$REPO_ROOT/crates/atrium-ui/dist"
ATRIUM_BIN="$REPO_ROOT/target/debug/atrium"
E2E_SCRIPT="$SCRIPT_DIR/e2e-browser.mjs"

SKIP_BUILD=0
OUT_PATH=""
KEEP_LOGS_ON_FAIL=0

usage() {
  cat <<'EOF'
Uso: bash scripts/run-e2e-browser.sh [opções]

Opções:
  --skip-build          Reusa target/debug/atrium e crates/atrium-ui/dist já compilados
  --out <caminho>       Salva relatório JSON sanitizado no caminho informado
  --keep-logs-on-fail   Mantém cópia 0600 do log do servidor se a suíte falhar
  -h, --help            Exibe esta ajuda

Requer node, openssl e Playwright/Chromium já instalados localmente no host.
Nunca baixa pacotes/navegadores da internet e nunca imprime chaves/segredos.
EOF
}

die() {
  echo "ERRO: $*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --out)
      [[ $# -ge 2 ]] || die "--out exige um caminho."
      OUT_PATH="$2"
      shift 2
      ;;
    --keep-logs-on-fail)
      KEEP_LOGS_ON_FAIL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "opção desconhecida: $1 (use --help)."
      ;;
  esac
done

command -v node >/dev/null 2>&1 || die "node não encontrado no PATH."
command -v openssl >/dev/null 2>&1 || die "openssl não encontrado no PATH."
[[ -f "$E2E_SCRIPT" ]] || die "script não encontrado: $E2E_SCRIPT"

resolve_playwright_module() {
  if [[ -n "${PLAYWRIGHT_MODULE:-}" ]]; then
    if node -e 'require.resolve(process.argv[1])' "$PLAYWRIGHT_MODULE" >/dev/null 2>&1; then
      printf '%s\n' "$PLAYWRIGHT_MODULE"
      return 0
    fi
    die "PLAYWRIGHT_MODULE='$PLAYWRIGHT_MODULE' não pôde ser carregado pelo Node."
  fi

  local candidates=("$REPO_ROOT/node_modules/playwright")
  if command -v npm >/dev/null 2>&1; then
    local global_root
    global_root="$(npm root -g 2>/dev/null || true)"
    if [[ -n "$global_root" ]]; then
      candidates+=("$global_root/playwright")
    fi
  fi
  candidates+=(
    "$HOME/projetos/atrium-pro/node_modules/playwright"
    "$HOME/bateria/base-6185-3/node_modules/playwright"
  )

  local candidate
  for candidate in "${candidates[@]}"; do
    if [[ -d "$candidate" ]] && node -e 'require.resolve(process.argv[1])' "$candidate" >/dev/null 2>&1; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done

  return 1
}

PW_MODULE="$(resolve_playwright_module || true)"
if [[ -z "$PW_MODULE" ]]; then
  die "Playwright não encontrado localmente. Defina PLAYWRIGHT_MODULE apontando para uma instalação existente (sem downloads)."
fi

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
  echo "[e2e] Compilando WASM (crates/atrium-ui/build-wasm.sh)..."
  (cd "$REPO_ROOT" && bash crates/atrium-ui/build-wasm.sh)
  echo "[e2e] Compilando atrium-cli (CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS)..."
  (cd "$REPO_ROOT" && cargo build -p atrium-cli --locked)
else
  echo "[e2e] --skip-build ativo: reutilizando artefatos existentes."
fi

[[ -d "$UI_DIST_DIR" && -f "$UI_DIST_DIR/index.html" ]] \
  || die "bundle WASM ausente em $UI_DIST_DIR (execute sem --skip-build)."
[[ -x "$ATRIUM_BIN" ]] \
  || die "binário ausente ou sem permissão de execução: $ATRIUM_BIN (execute sem --skip-build)."

pick_free_port() {
  node -e '
    const net = require("node:net");
    const srv = net.createServer();
    srv.unref();
    srv.on("error", (err) => { console.error(err.message); process.exit(1); });
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(() => console.log(addr.port));
    });
  '
}

generate_hex_32() {
  openssl rand -hex 32
}

generate_b64url_48() {
  openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n'
}

TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"
mkdir -p "$TMP_DIR/data"
chmod 700 "$TMP_DIR/data"
SERVER_LOG="$TMP_DIR/server.log"
: > "$SERVER_LOG"
chmod 600 "$SERVER_LOG"
SERVER_PID=""
EXIT_STATUS=0

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [[ -n "$SERVER_PID" ]]; then
    if kill -0 "$SERVER_PID" 2>/dev/null; then
      kill -TERM "$SERVER_PID" 2>/dev/null || true
      local waited=0
      while kill -0 "$SERVER_PID" 2>/dev/null && (( waited < 40 )); do
        sleep 0.1
        waited=$((waited + 1))
      done
      if kill -0 "$SERVER_PID" 2>/dev/null; then
        kill -KILL "$SERVER_PID" 2>/dev/null || true
      fi
    fi
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
  fi

  if (( rc != 0 && KEEP_LOGS_ON_FAIL == 1 )) && [[ -s "$SERVER_LOG" ]]; then
    local saved_log="${TMPDIR:-/tmp}/atrium-e2e-server-fail-$$.log"
    saved_log="${saved_log//\/\//\/}"
    cp "$SERVER_LOG" "$saved_log" 2>/dev/null || true
    chmod 600 "$saved_log" 2>/dev/null || true
    echo "[e2e] Log do servidor preservado (sem chaves/segredos): $saved_log" >&2
  fi

  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf -- "$TMP_DIR"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

PORT="$(pick_free_port)"
[[ "$PORT" =~ ^[0-9]+$ ]] && (( 10#$PORT >= 1 && 10#$PORT <= 65535 )) \
  || die "não foi possível reservar uma porta TCP livre em 127.0.0.1."

BASE_URL="http://127.0.0.1:$PORT"
ENC_KEY="$(generate_hex_32)"
SESS_SECRET="$(generate_b64url_48)"

echo "[e2e] Iniciando atrium serve em $BASE_URL (diretório efêmero 0700)..."
env \
  -u ATRIUM_BOOT_TOKEN \
  -u SETUP_BOOTSTRAP_TOKEN \
  -u ATRIUM_SETUP_BOOTSTRAP_TOKEN \
  -u AUTH_ENCRYPTION_KEY \
  -u AUTH_SESSION_SECRET \
  ATRIUM_ENCRYPTION_KEY="$ENC_KEY" \
  ATRIUM_SESSION_SECRET="$SESS_SECRET" \
  ATRIUM_ENV="local-e2e" \
  "$ATRIUM_BIN" serve \
  --host 127.0.0.1 \
  --port "$PORT" \
  --data-dir "$TMP_DIR/data" \
  --static-dir "$UI_DIST_DIR" \
  >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
unset ENC_KEY SESS_SECRET

wait_and_verify_server() {
  node -e '
    const baseUrl = process.argv[1];
    const timeoutMs = 20000;
    const deadline = Date.now() + timeoutMs;

    async function sleep(ms) {
      return new Promise((resolve) => setTimeout(resolve, ms));
    }

    (async () => {
      let ready = false;
      let lastErr = "";
      while (Date.now() < deadline) {
        try {
          const res = await fetch(`${baseUrl}/api/auth/status`, { redirect: "manual" });
          if (res.ok) {
            ready = true;
            break;
          }
          lastErr = `HTTP ${res.status}`;
        } catch (err) {
          lastErr = err && err.message ? err.message : String(err);
        }
        await sleep(150);
      }
      if (!ready) {
        console.error(`Servidor não respondeu em ${baseUrl}/api/auth/status dentro de ${timeoutMs}ms (${lastErr}).`);
        process.exit(1);
      }

      const rootRes = await fetch(`${baseUrl}/`, { redirect: "manual" });
      if (!rootRes.ok) {
        console.error(`GET / retornou HTTP ${rootRes.status}.`);
        process.exit(1);
      }
      const csp = rootRes.headers.get("content-security-policy") || "";
      if (!csp) {
        console.error("Cabeçalho Content-Security-Policy ausente em GET /.");
        process.exit(1);
      }
      if (!csp.includes("script-src '\''self'\'' '\''wasm-unsafe-eval'\''")) {
        console.error(`CSP sem script-src self + wasm-unsafe-eval: ${csp}`);
        process.exit(1);
      }
      if (!csp.includes("frame-ancestors '\''none'\''")) {
        console.error(`CSP sem frame-ancestors none: ${csp}`);
        process.exit(1);
      }
      console.log(`[e2e] Servidor pronto em ${baseUrl} com CSP verificada.`);
    })().catch((err) => {
      console.error(err && err.message ? err.message : String(err));
      process.exit(1);
    });
  ' "$BASE_URL"
}

if ! wait_and_verify_server; then
  if [[ -s "$SERVER_LOG" ]]; then
    echo "[e2e] Saída inicial do servidor:" >&2
    tail -n 30 "$SERVER_LOG" >&2 || true
  fi
  exit 1
fi

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
  die "processo atrium encerrou inesperadamente durante a inicialização."
fi

NODE_ARGS=(--base-url "$BASE_URL")
if [[ -n "$OUT_PATH" ]]; then
  NODE_ARGS+=(--out "$OUT_PATH")
fi

echo "[e2e] Executando suíte Playwright/Chromium real (ZERO HTTP mocks)..."
set +e
PLAYWRIGHT_MODULE="$PW_MODULE" node "$E2E_SCRIPT" "${NODE_ARGS[@]}"
EXIT_STATUS=$?
set -e

if (( EXIT_STATUS == 0 )); then
  echo "[e2e] Suíte E2E concluída com sucesso (exit 0)."
else
  echo "[e2e] Suíte E2E falhou (exit $EXIT_STATUS)." >&2
fi

exit "$EXIT_STATUS"
