#!/usr/bin/env bash
# Orquestra a CI Rust do atrium-rust em uma sessão Colab JÁ EXISTENTE.
#
# Uso:
#   bash scripts/run-colab-rust-ci.sh [--dry-run] <bundle> <sessao>
#
# O que faz:
#   1. valida que o bundle e o script remoto existem localmente;
#   2. confirma (via `colab sessions`) que a sessão informada está ativa;
#   3. envia o bundle para /tmp/atrium-rust.bundle e o script para
#      /tmp/colab-rust-ci.py na sessão;
#   4. executa scripts/colab-rust-ci.py com `colab exec -s <sessao> --file ...`;
#   5. baixa /tmp/atrium-rust-ci-result.json para
#      <workspace>/bateria/atrium-rust-<timestamp>.json e imprime um resumo;
#   6. termina com o código de saída da CI (ou 1 em falha de infraestrutura).
#
# IMPORTANTE: este script NÃO cria e NÃO encerra sessões Colab; também não usa
# `colab stop --all`. A sessão informada deve ser uma sessão própria já aberta
# pelo orquestrador, que continua responsável por encerrá-la ao final.
#
# Opções:
#   --dry-run   valida argumentos/arquivos locais e imprime os comandos que
#               seriam executados, sem chamar o CLI do Colab;
#   -h, --help  mostra esta ajuda.
#
# Variáveis de ambiente opcionais:
#   COLAB_BIN            caminho do CLI (padrão: ~/.local/bin/colab)
#   COLAB_EXEC_TIMEOUT   timeout de inatividade do `colab exec` em segundos
#                        (padrão: 3600; 0 = sem limite)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COLAB_BIN="${COLAB_BIN:-$HOME/.local/bin/colab}"
REMOTE_BUNDLE="/tmp/atrium-rust.bundle"
REMOTE_SCRIPT="/tmp/colab-rust-ci.py"
REMOTE_RESULT="/tmp/atrium-rust-ci-result.json"
OUT_DIR="<workspace>/bateria"
COLAB_EXEC_TIMEOUT="${COLAB_EXEC_TIMEOUT:-3600}"

usage() {
  cat <<'EOF'
Uso: bash scripts/run-colab-rust-ci.sh [--dry-run] <bundle> <sessao>

  <bundle>    caminho local de um git bundle do atrium-rust
  <sessao>    nome de uma sessão Colab já existente e própria (não é criada
              nem encerrada por este script)
  --dry-run   imprime o plano sem chamar o CLI do Colab
  -h, --help  mostra esta ajuda

Saída: 0 se a CI passar; código da CI se falhar; 1 erro de infraestrutura;
2 uso inválido.
EOF
}

DRY_RUN=0
ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        ARGS+=("$1")
        shift
      done
      break
      ;;
    -*)
      echo "ERRO: opção desconhecida: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      ARGS+=("$1")
      ;;
  esac
  shift
done

if [[ "${#ARGS[@]}" -ne 2 ]]; then
  echo "ERRO: informe exatamente <bundle> e <sessao>." >&2
  usage >&2
  exit 2
fi

BUNDLE="${ARGS[0]}"
SESSION="${ARGS[1]}"
SCRIPT_FILE="$SCRIPT_DIR/colab-rust-ci.py"

if [[ -z "$SESSION" || "$SESSION" =~ [[:space:]] || "$SESSION" == -* ]]; then
  echo "ERRO: nome de sessão inválido: '$SESSION'." >&2
  exit 2
fi

if [[ ! -f "$BUNDLE" || ! -r "$BUNDLE" ]]; then
  echo "ERRO: bundle não encontrado ou sem leitura: $BUNDLE" >&2
  exit 1
fi
if [[ ! -s "$BUNDLE" ]]; then
  echo "ERRO: bundle vazio: $BUNDLE" >&2
  exit 1
fi
if [[ ! -f "$SCRIPT_FILE" || ! -r "$SCRIPT_FILE" ]]; then
  echo "ERRO: script de CI não encontrado: $SCRIPT_FILE" >&2
  exit 1
fi
if [[ ! -x "$COLAB_BIN" ]]; then
  echo "ERRO: CLI do Colab não encontrado ou não executável: $COLAB_BIN" >&2
  exit 1
fi
if ! [[ "$COLAB_EXEC_TIMEOUT" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
  echo "ERRO: COLAB_EXEC_TIMEOUT inválido: $COLAB_EXEC_TIMEOUT" >&2
  exit 2
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="$OUT_DIR/atrium-rust-$STAMP.json"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] Nenhuma interação com o Colab será feita."
  echo "[dry-run] Bundle: $BUNDLE"
  echo "[dry-run] Sessão: $SESSION (será apenas usada, nunca criada/encerrada)"
  echo "[dry-run] Validando sessão com: $COLAB_BIN sessions"
  echo "[dry-run] 1) $COLAB_BIN upload -s $SESSION $BUNDLE $REMOTE_BUNDLE"
  echo "[dry-run] 2) $COLAB_BIN upload -s $SESSION $SCRIPT_FILE $REMOTE_SCRIPT"
  echo "[dry-run] 3) $COLAB_BIN exec -s $SESSION --file $SCRIPT_FILE --timeout $COLAB_EXEC_TIMEOUT"
  echo "[dry-run] 4) $COLAB_BIN download -s $SESSION $REMOTE_RESULT $OUT_FILE"
  echo "[dry-run] Resultado local esperado: $OUT_FILE"
  exit 0
fi

# Confirma que a sessão existe entre as sessões ativas, sem tocar nas demais.
echo "==> Validando sessão Colab '$SESSION'..."
set +e
sessions_output="$("$COLAB_BIN" sessions 2>&1)"
sessions_status=$?
set -e
if [[ "$sessions_status" -ne 0 ]]; then
  echo "ERRO: falha ao listar sessões do Colab (código $sessions_status):" >&2
  echo "$sessions_output" >&2
  exit 1
fi

sessions_clean="$(printf '%s\n' "$sessions_output" | sed -E $'s/\x1B\\[[0-9;]*[A-Za-z]//g')"
found=0
while IFS= read -r line; do
  if [[ "$line" =~ ^\[([^]]+)\] ]]; then
    if [[ "${BASH_REMATCH[1]}" == "$SESSION" ]]; then
      found=1
      break
    fi
  fi
done <<< "$sessions_clean"

if [[ "$found" -ne 1 ]]; then
  echo "ERRO: sessão '$SESSION' não encontrada entre as sessões ativas." >&2
  echo "Confira com 'colab sessions' e use apenas uma sessão própria já existente." >&2
  exit 1
fi
echo "==> Sessão '$SESSION' encontrada."

echo "==> Enviando bundle para $REMOTE_BUNDLE..."
"$COLAB_BIN" upload -s "$SESSION" "$BUNDLE" "$REMOTE_BUNDLE"

echo "==> Enviando script para $REMOTE_SCRIPT..."
"$COLAB_BIN" upload -s "$SESSION" "$SCRIPT_FILE" "$REMOTE_SCRIPT"

echo "==> Executando CI na sessão '$SESSION' (timeout $COLAB_EXEC_TIMEOUT s sem saída)..."
exec_rc=0
"$COLAB_BIN" exec -s "$SESSION" --file "$SCRIPT_FILE" --timeout "$COLAB_EXEC_TIMEOUT" || exec_rc=$?

mkdir -p "$OUT_DIR"
echo "==> Baixando resultado para $OUT_FILE..."
if ! "$COLAB_BIN" download -s "$SESSION" "$REMOTE_RESULT" "$OUT_FILE"; then
  echo "ERRO: falha ao baixar $REMOTE_RESULT da sessão '$SESSION'." >&2
  exit 1
fi

echo
echo "==> Resultado salvo em $OUT_FILE"
if command -v python3 >/dev/null 2>&1; then
  if ! python3 - "$OUT_FILE" <<'PY'
import json
import sys

path = sys.argv[1]
try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except Exception as exc:  # noqa: BLE001
    print(f"[aviso] não foi possível ler o JSON de resultado: {exc}")
    raise SystemExit(0)

status = "PASSOU" if data.get("ok") else "FALHOU"
print("=== Resumo salvo no arquivo ===")
print(f"Resultado geral: {status}")
print(f"Commit: {data.get('commit') or '?'} (branch {data.get('branch') or '?'})")
print(f"Duração total: {float(data.get('duration_seconds') or 0.0):.2f}s")
if data.get("error"):
    print(f"Erro: {data.get('error')}")
for stage in data.get("stages", []):
    name = stage.get("name", "?")
    stage_status = stage.get("status", "?")
    duration = float(stage.get("duration_seconds") or 0.0)
    reason = stage.get("reason")
    suffix = f" — {reason}" if reason else ""
    print(f"  - {name}: {stage_status} ({duration:.2f}s){suffix}")
PY
  then
    echo "[aviso] falha ao imprimir o resumo do JSON (arquivo preservado em $OUT_FILE)." >&2
  fi
fi

if [[ "$exec_rc" -ne 0 ]]; then
  echo "==> A CI terminou com falha (código $exec_rc). Resultado preservado em $OUT_FILE."
  exit "$exec_rc"
fi

echo "==> CI concluída com sucesso. Lembrete: encerre apenas a sua própria sessão quando terminar."
