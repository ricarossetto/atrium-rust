#!/usr/bin/env bash
# Sobe ou limpa um ambiente local 100% isolado do atrium-server para testes do
# cofre judicial, mantendo dados e chaves fora do repositório git.
#
# Uso:
#   bash scripts/start-test-env.sh [opções]
#
# Opções:
#   --dir <DIR>     Diretório isolado fora do repositório (padrão: /tmp/atrium-test-env)
#   --port <PORTA>  Porta TCP em 127.0.0.1 (padrão: 4179)
#   --no-build      Reaproveita target/debug/atrium-server se já compilado
#   --init-only     Cria o diretório 0700 e o arquivo 0600 de chaves sem subir o servidor
#   --clean|--wipe  Recusa se houver instância ativa (lock) e apaga o diretório isolado
#   -h, --help      Exibe esta ajuda
#
# Segurança:
#   - Nunca imprime ATRIUM_ENCRYPTION_KEY nem ATRIUM_SESSION_SECRET no stdout/stderr.
#   - Recusa diretórios dentro do repositório git.
#   - Cria diretórios com modo 0700 e o arquivo de chaves com modo 0600.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DEFAULT_ENV_DIR="/tmp/atrium-test-env"
ENV_DIR="$DEFAULT_ENV_DIR"
PORT="${ATRIUM_PORT:-4179}"
MODE="start"
NO_BUILD=0
MARKER_FILE=".atrium-test-env"

usage() {
  cat <<'EOF'
Uso: bash scripts/start-test-env.sh [opções]

Opções:
  --dir <DIR>       Diretório isolado fora do repositório (padrão: /tmp/atrium-test-env)
  --port <PORTA>    Porta TCP em 127.0.0.1 (padrão: 4179)
  --no-build        Não recompila se target/debug/atrium-server já existir
  --init-only       Apenas prepara o diretório 0700 e o arquivo 0600 de chaves
  --clean, --wipe   Recusa se houver instância ativa (lock) e apaga o diretório isolado
  -h, --help        Exibe esta ajuda

As chaves nunca são exibidas no terminal; ficam apenas em <DIR>/env.sh (modo 0600).
EOF
}

die() {
  echo "ERRO: $*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 ]] || die "--dir exige um caminho."
      ENV_DIR="$2"
      shift 2
      ;;
    --port)
      [[ $# -ge 2 ]] || die "--port exige um número de porta."
      PORT="$2"
      shift 2
      ;;
    --no-build)
      NO_BUILD=1
      shift
      ;;
    --init-only)
      MODE="init"
      shift
      ;;
    --clean|--wipe)
      MODE="wipe"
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

[[ -n "$ENV_DIR" ]] || die "--dir não pode ser vazio."

[[ "$PORT" =~ ^[0-9]+$ ]] && (( 10#$PORT >= 1 && 10#$PORT <= 65535 )) \
  || die "porta inválida: '$PORT' (use 1..65535)."
PORT="$((10#$PORT))"

resolve_abs() {
  if command -v readlink >/dev/null 2>&1; then
    readlink -m -- "$1"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"
  else
    die "readlink ou python3 necessário para validar caminhos."
  fi
}

compute_lock_file() {
  local data_dir="$1"
  local hash=""
  if command -v sha256sum >/dev/null 2>&1; then
    hash="$(printf '%s' "$data_dir" | sha256sum | cut -c1-16)"
  elif command -v openssl >/dev/null 2>&1; then
    hash="$(printf '%s' "$data_dir" | openssl dgst -sha256 | awk '{print substr($NF, 1, 16)}')"
  elif command -v python3 >/dev/null 2>&1; then
    hash="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$data_dir")"
  fi
  if [[ -n "$hash" ]]; then
    local tmp_base="${TMPDIR:-/tmp}"
    tmp_base="${tmp_base%/}"
    printf '%s/atrium-instance-%s.lock\n' "$tmp_base" "$hash"
  fi
}

REPO_ABS="$(resolve_abs "$REPO_ROOT")"
TARGET_ABS="$(resolve_abs "$ENV_DIR")"
HOME_ABS=""
if [[ -n "${HOME:-}" ]]; then
  HOME_ABS="$(resolve_abs "$HOME")"
fi

if [[ -z "$TARGET_ABS" || "$TARGET_ABS" == "/" || "$TARGET_ABS" == "/tmp" || "$TARGET_ABS" == "/var/tmp" || "$TARGET_ABS" == "/home" || ( -n "$HOME_ABS" && "$TARGET_ABS" == "$HOME_ABS" ) ]]; then
  die "diretório inseguro recusado: '$TARGET_ABS'."
fi

if [[ "$TARGET_ABS" == "$REPO_ABS" || "$TARGET_ABS" == "$REPO_ABS/"* || "$REPO_ABS" == "$TARGET_ABS/"* ]]; then
  die "o diretório isolado deve ficar fora do repositório git e não pode ser ancestral dele ('$REPO_ABS')."
fi

if [[ "$MODE" == "wipe" ]]; then
  if [[ ! -e "$TARGET_ABS" ]]; then
    echo "Ambiente já está limpo: $TARGET_ABS não existe."
    exit 0
  fi
  if [[ ! -f "$TARGET_ABS/$MARKER_FILE" ]]; then
    die "recusando remover '$TARGET_ABS': marcador $MARKER_FILE ausente."
  fi
  # O lock temporário depende do TMPDIR do servidor; o PID dentro dos dados, não.
  for LOCK_FILE in "$(compute_lock_file "$TARGET_ABS/data")" "$TARGET_ABS/data/atrium-instance.pid"; do
    if [[ -n "$LOCK_FILE" && -f "$LOCK_FILE" ]]; then
      LOCK_PID="$(head -n 1 "$LOCK_FILE" 2>/dev/null | tr -d '[:space:]' || true)"
      if [[ "$LOCK_PID" =~ ^[0-9]+$ ]] && (( 10#$LOCK_PID > 0 )); then
        if [[ -d "/proc/$LOCK_PID" ]] || kill -0 "$LOCK_PID" 2>/dev/null; then
          die "recusando remover '$TARGET_ABS': instância ativa (PID $LOCK_PID) detectada em $LOCK_FILE. Encerre o servidor antes."
        fi
      fi
    fi
  done
  rm -rf -- "$TARGET_ABS"
  echo "Ambiente isolado removido com segurança: $TARGET_ABS"
  exit 0
fi

generate_hex_32() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_hex(32))'
  else
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

generate_b64url_48() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(48)).decode().rstrip("="))'
  else
    head -c 48 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
  fi
}

umask 077
mkdir -p "$TARGET_ABS/data"
chmod 700 "$TARGET_ABS" "$TARGET_ABS/data"

if [[ ! -f "$TARGET_ABS/$MARKER_FILE" ]]; then
  printf 'atrium-test-env\n' > "$TARGET_ABS/$MARKER_FILE"
  chmod 600 "$TARGET_ABS/$MARKER_FILE"
fi

ENV_FILE="$TARGET_ABS/env.sh"
if [[ ! -f "$ENV_FILE" ]]; then
  ENC_KEY="$(generate_hex_32)"
  SESS_SECRET="$(generate_b64url_48)"
  TMP_ENV="$ENV_FILE.tmp.$$"
  {
    printf '# Arquivo privado do ambiente isolado ATRIUM (modo 0600).\n'
    printf '# Nunca copie este arquivo para o repositório git.\n'
    printf 'export ATRIUM_ENCRYPTION_KEY=%q\n' "$ENC_KEY"
    printf 'export ATRIUM_SESSION_SECRET=%q\n' "$SESS_SECRET"
    printf 'export ATRIUM_DATA_DIR=%q\n' "$TARGET_ABS/data"
    printf 'export ATRIUM_HOST=127.0.0.1\n'
    printf 'export ATRIUM_PORT=%q\n' "$PORT"
    printf 'export ATRIUM_ENV=local-test\n'
  } > "$TMP_ENV"
  chmod 600 "$TMP_ENV"
  mv "$TMP_ENV" "$ENV_FILE"
  unset ENC_KEY SESS_SECRET
fi
chmod 600 "$ENV_FILE"

STATIC_DIR="$REPO_ABS/crates/atrium-ui/dist"
if [[ -d "$STATIC_DIR" ]]; then
  STATIC_ARGS_MSG="servindo UI em $STATIC_DIR"
else
  STATIC_ARGS_MSG="UI não compilada (crates/atrium-ui/dist ausente; somente API ativa)"
fi

echo "Ambiente isolado pronto:"
echo "  diretório: $TARGET_ABS (modo 0700)"
echo "  dados:     $TARGET_ABS/data (modo 0700)"
echo "  chaves:    $ENV_FILE (modo 0600; valores ocultos)"
echo "  endereço:  http://127.0.0.1:$PORT"
echo "  estáticos: $STATIC_ARGS_MSG"

if [[ "$MODE" == "init" ]]; then
  echo "Modo --init-only concluído. Para limpar depois: bash scripts/start-test-env.sh --wipe --dir '$TARGET_ABS'"
  exit 0
fi

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
SERVER_BIN="$REPO_ABS/target/debug/atrium-server"
if [[ "$NO_BUILD" -eq 0 || ! -x "$SERVER_BIN" ]]; then
  echo "Compilando atrium-server..."
  (cd "$REPO_ABS" && CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" cargo build -p atrium-server --locked)
fi

# Carrega chaves sem imprimi-las.
# shellcheck source=/dev/null
source "$ENV_FILE"
export ATRIUM_HOST="127.0.0.1"
export ATRIUM_PORT="$PORT"
export ATRIUM_DATA_DIR="$TARGET_ABS/data"
export ATRIUM_STATIC_DIR="$STATIC_DIR"
export ATRIUM_ENV="local-test"

echo "Iniciando atrium-server em http://127.0.0.1:$PORT (Ctrl+C para encerrar)..."
exec "$SERVER_BIN"
