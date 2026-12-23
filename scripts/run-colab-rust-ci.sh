#!/usr/bin/env bash
# Orquestra a CI Rust do atrium-rust em uma sessão Colab JÁ EXISTENTE.
#
# Uso:
#   bash scripts/run-colab-rust-ci.sh [--dry-run] [--expected-ref <ref>] \
#     <bundle> <sessao>
#
# O que faz:
#   1. valida que o bundle e o script remoto existem localmente;
#   2. confirma (via `colab sessions`) que a sessão informada está ativa;
#   3. envia o bundle para /tmp/atrium-rust.bundle e o script para
#      /tmp/colab-rust-ci.py na sessão;
#   4. executa scripts/colab-rust-ci.py com `colab exec -s <sessao> --file ...`
#      (com --env ATRIUM_CI_EXPECTED_REF=<ref> quando --expected-ref é usado);
#   5. baixa /tmp/atrium-rust-ci-result.json para
#      <ATRIUM_CI_OUT_DIR>/atrium-rust-<timestamp>.json;
#   6. valida o JSON baixado (existência, JSON objeto, `ok: true`,
#      `exit_code: 0`, `stages` não vazio e coerente) e imprime um resumo;
#   7. termina com o código de saída da CI (ou 1 em falha de validação ou
#      infraestrutura). JSON ausente, malformado ou com `ok: false` nunca é
#      tratado como sucesso, mesmo que o `colab exec` retorne 0.
#
# IMPORTANTE: este script NÃO cria e NÃO encerra sessões Colab; também não usa
# `colab stop --all`. A sessão informada deve ser uma sessão própria já aberta
# por quem executa o script, que continua responsável por encerrá-la ao final.
#
# Opções:
#   --dry-run                valida argumentos/arquivos locais e imprime os
#                            comandos que seriam executados, sem chamar o CLI
#                            do Colab (funciona mesmo sem o CLI instalado);
#   --expected-ref <ref>     branch/tag/commit esperado no bundle; é aplicado e
#                            validado no clone remoto (env ATRIUM_CI_EXPECTED_REF);
#   -h, --help               mostra esta ajuda.
#
# Variáveis de ambiente opcionais:
#   COLAB_BIN            caminho do CLI (padrão: ~/.local/bin/colab)
#   COLAB_EXEC_TIMEOUT   timeout de inatividade do `colab exec` em segundos
#                        (padrão: 3600; 0 = sem limite)
#   ATRIUM_CI_OUT_DIR    diretório local do JSON baixado
#                        (padrão: ${TMPDIR:-/tmp}/atrium-colab-ci)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COLAB_BIN="${COLAB_BIN:-$HOME/.local/bin/colab}"
REMOTE_BUNDLE="/tmp/atrium-rust.bundle"
REMOTE_SCRIPT="/tmp/colab-rust-ci.py"
REMOTE_RESULT="/tmp/atrium-rust-ci-result.json"
OUT_DIR="${ATRIUM_CI_OUT_DIR:-${TMPDIR:-/tmp}/atrium-colab-ci}"
COLAB_EXEC_TIMEOUT="${COLAB_EXEC_TIMEOUT:-3600}"

usage() {
  cat <<'EOF'
Uso: bash scripts/run-colab-rust-ci.sh [--dry-run] [--expected-ref <ref>] <bundle> <sessao>

  <bundle>              caminho local de um git bundle do atrium-rust
  <sessao>              nome de uma sessão Colab já existente e própria (não é
                        criada nem encerrada por este script)
  --expected-ref <ref>  branch/tag/commit esperado no bundle; aplicado e
                        validado no clone remoto (evita testar o HEAD errado)
  --dry-run             imprime o plano sem chamar o CLI do Colab
  -h, --help            mostra esta ajuda

Saída: 0 se a CI passar e o JSON validar; código da CI/JSON se falhar; 1 erro
de infraestrutura/validação; 2 uso inválido.
EOF
}

DRY_RUN=0
EXPECTED_REF=""
ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      ;;
    --expected-ref)
      if [[ $# -lt 2 ]]; then
        echo "ERRO: --expected-ref exige um valor." >&2
        usage >&2
        exit 2
      fi
      EXPECTED_REF="$2"
      shift
      ;;
    --expected-ref=*)
      EXPECTED_REF="${1#*=}"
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

if [[ ! "$SESSION" =~ ^[A-Za-z0-9._-]+$ || "$SESSION" == -* ]]; then
  echo "ERRO: nome de sessão inválido: '$SESSION'." >&2
  exit 2
fi

if [[ -n "$EXPECTED_REF" ]]; then
  if [[ "$EXPECTED_REF" =~ [[:space:]] || "$EXPECTED_REF" == -* || "$EXPECTED_REF" == *"="* ]]; then
    echo "ERRO: --expected-ref inválido: '$EXPECTED_REF'." >&2
    exit 2
  fi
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
if ! [[ "$COLAB_EXEC_TIMEOUT" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
  echo "ERRO: COLAB_EXEC_TIMEOUT inválido: $COLAB_EXEC_TIMEOUT" >&2
  exit 2
fi

STAMP="$(date -u +%Y%m%dT%H%M%S%NZ)"
OUT_FILE="$OUT_DIR/atrium-rust-$STAMP.json"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] Nenhuma interação com o Colab será feita."
  echo "[dry-run] Bundle: $BUNDLE"
  echo "[dry-run] Sessão: $SESSION (será apenas usada, nunca criada/encerrada)"
  if [[ -n "$EXPECTED_REF" ]]; then
    echo "[dry-run] Ref esperada: $EXPECTED_REF (validada no clone remoto)"
  fi
  echo "[dry-run] Validando sessão com: $COLAB_BIN sessions"
  echo "[dry-run] 1) $COLAB_BIN upload -s $SESSION $BUNDLE $REMOTE_BUNDLE"
  echo "[dry-run] 2) $COLAB_BIN upload -s $SESSION $SCRIPT_FILE $REMOTE_SCRIPT"
  echo "[dry-run] 3) $COLAB_BIN exec -s $SESSION --file $SCRIPT_FILE --timeout $COLAB_EXEC_TIMEOUT${EXPECTED_REF:+ --env ATRIUM_CI_EXPECTED_REF=$EXPECTED_REF}"
  echo "[dry-run] 4) $COLAB_BIN download -s $SESSION $REMOTE_RESULT $OUT_FILE"
  echo "[dry-run] 5) validação do JSON baixado e resumo"
  echo "[dry-run] Resultado local esperado: $OUT_FILE"
  exit 0
fi

if [[ ! -x "$COLAB_BIN" ]]; then
  echo "ERRO: CLI do Colab não encontrado ou não executável: $COLAB_BIN" >&2
  exit 1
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

exec_args=(
  exec
  -s "$SESSION"
  --file "$SCRIPT_FILE"
  --timeout "$COLAB_EXEC_TIMEOUT"
)
if [[ -n "$EXPECTED_REF" ]]; then
  exec_args+=(--env "ATRIUM_CI_EXPECTED_REF=$EXPECTED_REF")
fi

echo "==> Executando CI na sessão '$SESSION' (timeout $COLAB_EXEC_TIMEOUT s sem saída)..."
exec_rc=0
"$COLAB_BIN" "${exec_args[@]}" || exec_rc=$?

mkdir -p "$OUT_DIR"
echo "==> Baixando resultado para $OUT_FILE..."
if ! "$COLAB_BIN" download -s "$SESSION" "$REMOTE_RESULT" "$OUT_FILE"; then
  echo "ERRO: falha ao baixar $REMOTE_RESULT da sessão '$SESSION'." >&2
  if [[ "$exec_rc" -ne 0 ]]; then
    exit "$exec_rc"
  fi
  exit 1
fi

echo
echo "==> Resultado salvo em $OUT_FILE"

if [[ ! -f "$OUT_FILE" || ! -r "$OUT_FILE" ]]; then
  echo "ERRO: JSON de resultado não foi criado ou não pode ser lido: $OUT_FILE" >&2
  if [[ "$exec_rc" -ne 0 ]]; then
    exit "$exec_rc"
  fi
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERRO: python3 não encontrado; não é possível validar o JSON de resultado." >&2
  if [[ "$exec_rc" -ne 0 ]]; then
    exit "$exec_rc"
  fi
  exit 1
fi

set +e
python3 - "$OUT_FILE" "$exec_rc" <<'PY'
import json
import sys

path = sys.argv[1]
try:
    exec_rc = int(sys.argv[2])
except (IndexError, ValueError):
    exec_rc = 0


def fail(message: str, code: int = 1) -> None:
    print(f"[erro] {message}", file=sys.stderr)
    raise SystemExit(code)


try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except Exception as exc:  # noqa: BLE001
    fail(f"JSON de resultado inválido em {path}: {exc}", 1)

if not isinstance(data, dict):
    fail(f"JSON de resultado deve ser um objeto: {path}", 1)

ok = data.get("ok")
exit_code = data.get("exit_code")
stages = data.get("stages")
status = "PASSOU" if (ok is True and exec_rc == 0) else "FALHOU"

print("=== Resumo salvo no arquivo ===")
print(f"Resultado geral: {status}")
print(f"Commit: {data.get('commit') or '?'} (branch {data.get('branch') or '?'})")
try:
    duration = float(data.get("duration_seconds") or 0.0)
except (TypeError, ValueError):
    duration = 0.0
print(f"Duração total: {duration:.2f}s")
if data.get("error"):
    print(f"Erro: {data.get('error')}")
if isinstance(stages, list):
    for stage in stages:
        if not isinstance(stage, dict):
            continue
        name = stage.get("name", "?")
        stage_status = stage.get("status", "?")
        try:
            stage_duration = float(stage.get("duration_seconds") or 0.0)
        except (TypeError, ValueError):
            stage_duration = 0.0
        reason = stage.get("reason")
        suffix = f" — {reason}" if reason else ""
        print(f"  - {name}: {stage_status} ({stage_duration:.2f}s){suffix}")

if exec_rc != 0:
    if ok is True:
        fail(
            f"resultado contraditório: colab exec retornou {exec_rc}, "
            "mas o JSON indica ok=true.",
            exec_rc,
        )
    fail(
        f"a execução remota falhou (exec_rc={exec_rc}; "
        f"ok={ok!r}, exit_code={exit_code!r}).",
        exec_rc,
    )

if ok is True:
    if not isinstance(exit_code, int) or isinstance(exit_code, bool) or exit_code != 0:
        fail(
            f"JSON incoerente: ok=true exige exit_code=0 (recebido {exit_code!r}).",
            1,
        )
    if not isinstance(stages, list) or not stages:
        fail("JSON incoerente: ok=true exige a lista 'stages' não vazia.", 1)
    has_pass = False
    for stage in stages:
        if not isinstance(stage, dict):
            fail("JSON incoerente: etapa inválida na lista 'stages'.", 1)
        name = stage.get("name")
        stage_status = stage.get("status")
        if not isinstance(name, str) or not name:
            fail("JSON incoerente: etapa sem nome na lista 'stages'.", 1)
        if stage_status == "pass":
            has_pass = True
        elif stage_status == "skipped":
            if not stage.get("reason"):
                fail(
                    f"JSON incoerente: etapa '{name}' pulada sem motivo.",
                    1,
                )
        else:
            fail(
                f"JSON incoerente: etapa '{name}' com status {stage_status!r} "
                "em resultado ok=true.",
                1,
            )
    if not has_pass:
        fail("JSON incoerente: ok=true sem nenhuma etapa com status 'pass'.", 1)
    raise SystemExit(0)

if isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code > 0:
    failure_code = exit_code
else:
    failure_code = 1
fail(
    f"o resultado da CI indica falha (ok={ok!r}, exit_code={exit_code!r}).",
    failure_code,
)
PY
json_rc=$?
set -e

final_rc=0
if [[ "$exec_rc" -ne 0 ]]; then
  final_rc="$exec_rc"
elif [[ "$json_rc" -ne 0 ]]; then
  final_rc="$json_rc"
fi

if [[ "$final_rc" -ne 0 ]]; then
  echo "==> A CI falhou ou o resultado não pôde ser validado (código $final_rc). Resultado preservado em $OUT_FILE." >&2
  exit "$final_rc"
fi

echo "==> CI concluída com sucesso. Lembrete: encerre apenas a sua própria sessão quando terminar."
