#!/usr/bin/env bash
# Testes rápidos dos próprios scripts de CI/QA (não executam builds Rust).
# Uso: bash scripts/test-ci-scripts.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PASSED=0
FAILED=0
TMP_DIR="$(mktemp -d -t atrium-ci-scripts-XXXXXX)"
TMP_REPO="$(mktemp -d -t atrium-ci-hygiene-XXXXXX)"

cleanup() {
  rm -rf "$TMP_DIR" "$TMP_REPO"
}
trap cleanup EXIT

pass() {
  echo "OK: $*"
  PASSED=$((PASSED + 1))
}

fail_test() {
  echo "FALHOU: $*" >&2
  FAILED=$((FAILED + 1))
}

assert_exit() {
  local expected="$1"
  local label="$2"
  shift 2
  local rc=0
  "$@" >"$TMP_DIR/out" 2>"$TMP_DIR/err" || rc=$?
  if [[ "$rc" -eq "$expected" ]]; then
    pass "$label"
  else
    fail_test "$label (esperado código $expected, obtido $rc)"
    sed -n '1,20p' "$TMP_DIR/err" >&2
  fi
}

assert_output_contains() {
  local file="$1"
  local needle="$2"
  local label="$3"
  if grep -Fq -- "$needle" "$file"; then
    pass "$label"
  else
    fail_test "$label (não encontrado: $needle em $file)"
  fi
}

# 1. Sintaxe dos scripts shell e compilação do script Python.
assert_exit 0 "bash -n dos scripts shell" \
  bash -n scripts/ci.sh scripts/check-hygiene.sh scripts/run-colab-rust-ci.sh
PYTHONPYCACHEPREFIX="$TMP_DIR/pycache" python3 -m py_compile scripts/colab-rust-ci.py
pass "py_compile de scripts/colab-rust-ci.py"

# 2. Ajuda e opções inválidas do scripts/ci.sh.
assert_exit 0 "ci.sh --help" bash scripts/ci.sh --help
assert_output_contains "$TMP_DIR/out" "Uso: bash scripts/ci.sh" "ci.sh --help mostra uso"
assert_exit 2 "ci.sh opção inválida" bash scripts/ci.sh --opcao-inexistente
assert_output_contains "$TMP_DIR/err" "opção desconhecida" "ci.sh informa opção desconhecida"

# 3. Higiene: ajuda e execução no repositório atual.
assert_exit 0 "check-hygiene.sh --help" bash scripts/check-hygiene.sh --help
assert_output_contains "$TMP_DIR/out" "Uso: bash scripts/check-hygiene.sh" "check-hygiene --help mostra uso"

# 4. run-colab-rust-ci.sh: ajuda, validação de argumentos e dry-run sem chamar o Colab.
assert_exit 0 "run-colab --help" bash scripts/run-colab-rust-ci.sh --help
assert_output_contains "$TMP_DIR/out" "Uso: bash scripts/run-colab-rust-ci.sh" "run-colab --help mostra uso"
assert_exit 2 "run-colab sem argumentos" bash scripts/run-colab-rust-ci.sh
assert_exit 1 "run-colab bundle inexistente" bash scripts/run-colab-rust-ci.sh /caminho/inexistente.bundle sessao-teste

printf 'bundle sintetico de teste\n' >"$TMP_DIR/fake.bundle"
cat >"$TMP_DIR/colab-falso" <<'EOF'
#!/usr/bin/env bash
echo "CHAMADO: $*" >>"${FAKE_COLAB_LOG:?}"
exit 99
EOF
chmod +x "$TMP_DIR/colab-falso"
FAKE_COLAB_LOG="$TMP_DIR/colab-chamadas.log"
export FAKE_COLAB_LOG
rc=0
COLAB_BIN="$TMP_DIR/colab-falso" bash scripts/run-colab-rust-ci.sh --dry-run "$TMP_DIR/fake.bundle" sessao-teste >"$TMP_DIR/out" 2>"$TMP_DIR/err" || rc=$?
if [[ "$rc" -eq 0 && ! -e "$FAKE_COLAB_LOG" ]]; then
  pass "run-colab --dry-run não chama o CLI do Colab"
else
  fail_test "run-colab --dry-run chamou o CLI ou falhou (rc=$rc)"
  sed -n '1,20p' "$TMP_DIR/err" >&2
fi
assert_output_contains "$TMP_DIR/out" "upload -s sessao-teste" "run-colab --dry-run mostra upload"
assert_output_contains "$TMP_DIR/out" "exec -s sessao-teste --file" "run-colab --dry-run mostra exec"
assert_output_contains "$TMP_DIR/out" "download -s sessao-teste" "run-colab --dry-run mostra download"
assert_output_contains "$TMP_DIR/out" "<workspace>/bateria/atrium-rust-" "run-colab --dry-run mostra destino do resultado"

# 5. check-hygiene.sh em repositório git temporário (não mexe no repo real).
cp scripts/check-hygiene.sh "$TMP_REPO/scripts-check-hygiene.sh"
mkdir -p "$TMP_REPO/scripts"
mv "$TMP_REPO/scripts-check-hygiene.sh" "$TMP_REPO/scripts/check-hygiene.sh"
printf 'conteudo sintetico limpo\n' >"$TMP_REPO/README.md"
(
  cd "$TMP_REPO"
  git init -q
  git add -A
  git -c user.name=Teste -c user.email=teste@example.test commit -qm base
)
assert_exit 0 "check-hygiene passa em repo limpo" bash "$TMP_REPO/scripts/check-hygiene.sh"

run_hygiene_fail_case() {
  local label="$1"
  local setup_cmd="$2"
  local cleanup_cmd="$3"
  (
    cd "$TMP_REPO"
    eval "$setup_cmd"
    git add -A
    local rc=0
    bash scripts/check-hygiene.sh >"$TMP_DIR/out" 2>"$TMP_DIR/err" || rc=$?
    eval "$cleanup_cmd"
    if [[ "$rc" -eq 1 ]]; then
      pass "check-hygiene detecta $label"
    else
      fail_test "check-hygiene não detectou $label (código $rc)"
      sed -n '1,20p' "$TMP_DIR/err" >&2
      exit 1
    fi
  )
}

run_hygiene_fail_case ".env versionado" "printf 'X=1\n' > .env" "git rm -q -f .env"
run_hygiene_fail_case "chave .pem versionada" "printf 'sintetico\n' > chave.pem" "git rm -q -f chave.pem"
run_hygiene_fail_case "arquivo > 5 MiB" \
  "python3 -c 'from pathlib import Path; Path(\"grande.bin\").write_bytes(b\"0\" * (5 * 1024 * 1024 + 1))'" \
  "git rm -q -f grande.bin"
run_hygiene_fail_case "token óbvio" \
  "python3 -c 'from pathlib import Path; Path(\"token.txt\").write_text(\"gh\" + \"p_\" + \"A\" * 36 + \"\\n\", encoding=\"utf-8\")'" \
  "git rm -q -f token.txt"
run_hygiene_fail_case "termo proibido" \
  "python3 -c 'from pathlib import Path; Path(\"termo.txt\").write_text(\"ca\" + \"n\" + chr(0xf4) + \"nic\\n\", encoding=\"utf-8\")'" \
  "git rm -q -f termo.txt"
run_hygiene_fail_case "diretório target versionado" \
  "mkdir -p target && printf 'x\n' > target/artefato.txt" \
  "git rm -q -f target/artefato.txt; rmdir target 2>/dev/null || true"

# Exceção documentada: ícone grande em desktop/src-tauri/icons/ deve passar.
(
  cd "$TMP_REPO"
  mkdir -p desktop/src-tauri/icons
  python3 -c 'from pathlib import Path; Path("desktop/src-tauri/icons/icone.png").write_bytes(b"0" * (5 * 1024 * 1024 + 1))'
  git add -A
  rc=0
  bash scripts/check-hygiene.sh >"$TMP_DIR/out" 2>"$TMP_DIR/err" || rc=$?
  git rm -q -f desktop/src-tauri/icons/icone.png
  rmdir desktop/src-tauri/icons desktop/src-tauri desktop 2>/dev/null || true
  if [[ "$rc" -eq 0 ]]; then
    pass "check-hygiene permite ícone grande justificado"
  else
    fail_test "check-hygiene rejeitou ícone grande justificado (código $rc)"
    sed -n '1,20p' "$TMP_DIR/err" >&2
  fi
)

echo
if (( FAILED > 0 )); then
  echo "Testes dos scripts de CI: $PASSED passaram, $FAILED falharam." >&2
  exit 1
fi
echo "Testes dos scripts de CI: $PASSED passaram, 0 falharam."
