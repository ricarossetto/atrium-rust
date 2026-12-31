#!/usr/bin/env bash
# Testes rápidos dos próprios scripts de CI/QA (não compilam crates Rust).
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
    sed -n '1,30p' "$TMP_DIR/err" >&2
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

assert_output_lacks() {
  local file="$1"
  local needle="$2"
  local label="$3"
  if grep -Fq -- "$needle" "$file"; then
    fail_test "$label (encontrado indevidamente: $needle em $file)"
  else
    pass "$label"
  fi
}

# 1. Sintaxe dos scripts shell (um `bash -n` por arquivo) e compilação do Python.
for script in scripts/*.sh desktop/scripts/*.sh; do
  assert_exit 0 "bash -n $script" bash -n "$script"
done
assert_output_contains "scripts/test-ci-scripts.sh" "for script in scripts/*.sh desktop/scripts/*.sh" \
  "test-ci-scripts valida bash -n arquivo por arquivo em loop"
assert_output_contains ".github/workflows/ci.yml" "for f in scripts/*.sh desktop/scripts/*.sh" \
  "ci.yml valida bash -n arquivo por arquivo em loop"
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
assert_exit 0 "check-hygiene.sh no repositório atual" bash scripts/check-hygiene.sh

# 4. run-colab-rust-ci.sh: ajuda, validação de argumentos e dry-run sem chamar o Colab.
assert_exit 0 "run-colab --help" bash scripts/run-colab-rust-ci.sh --help
assert_output_contains "$TMP_DIR/out" "Uso: bash scripts/run-colab-rust-ci.sh" "run-colab --help mostra uso"
assert_exit 2 "run-colab sem argumentos" bash scripts/run-colab-rust-ci.sh
assert_exit 1 "run-colab bundle inexistente" bash scripts/run-colab-rust-ci.sh /caminho/inexistente.bundle sessao-teste

printf 'bundle sintetico de teste\n' >"$TMP_DIR/fake.bundle"
assert_exit 2 "run-colab rejeita sessão com caractere inválido" \
  bash scripts/run-colab-rust-ci.sh "$TMP_DIR/fake.bundle" 'sessao]x'
assert_exit 2 "run-colab rejeita --expected-ref inválido" \
  bash scripts/run-colab-rust-ci.sh --expected-ref 'ref com espaço' "$TMP_DIR/fake.bundle" sessao-teste

FAKE_COLAB_DRY="$TMP_DIR/colab-falso-dry"
cat >"$FAKE_COLAB_DRY" <<'EOF'
#!/usr/bin/env bash
echo "CHAMADO: $*" >>"${FAKE_COLAB_LOG:?}"
exit 99
EOF
chmod +x "$FAKE_COLAB_DRY"
FAKE_COLAB_LOG="$TMP_DIR/colab-chamadas-dry.log"
export FAKE_COLAB_LOG
rc=0
COLAB_BIN="$FAKE_COLAB_DRY" bash scripts/run-colab-rust-ci.sh --dry-run "$TMP_DIR/fake.bundle" sessao-teste >"$TMP_DIR/out" 2>"$TMP_DIR/err" || rc=$?
if [[ "$rc" -eq 0 && ! -e "$FAKE_COLAB_LOG" ]]; then
  pass "run-colab --dry-run não chama o CLI do Colab"
else
  fail_test "run-colab --dry-run chamou o CLI ou falhou (rc=$rc)"
  sed -n '1,20p' "$TMP_DIR/err" >&2
fi
assert_output_contains "$TMP_DIR/out" "upload -s sessao-teste" "run-colab --dry-run mostra upload"
assert_output_contains "$TMP_DIR/out" "exec -s sessao-teste --file" "run-colab --dry-run mostra exec"
assert_output_contains "$TMP_DIR/out" "download -s sessao-teste" "run-colab --dry-run mostra download"
assert_output_contains "$TMP_DIR/out" "${TMPDIR:-/tmp}/atrium-colab-ci/atrium-rust-" "run-colab --dry-run mostra destino do resultado"

# Dry-run deve funcionar mesmo sem o CLI do Colab instalado/caminho válido.
rm -f "$FAKE_COLAB_LOG"
rc=0
COLAB_BIN="$TMP_DIR/colab-nao-existe" bash scripts/run-colab-rust-ci.sh --dry-run --expected-ref feat/ci \
  "$TMP_DIR/fake.bundle" sessao-teste >"$TMP_DIR/out" 2>"$TMP_DIR/err" || rc=$?
if [[ "$rc" -eq 0 ]]; then
  pass "run-colab --dry-run funciona sem binário do Colab"
else
  fail_test "run-colab --dry-run deveria funcionar sem binário do Colab (rc=$rc)"
  sed -n '1,20p' "$TMP_DIR/err" >&2
fi
assert_output_contains "$TMP_DIR/out" "ATRIUM_CI_EXPECTED_REF=feat/ci" "run-colab --dry-run mostra ref esperada"

# 5. run-colab-rust-ci.sh com CLI falsa: validação do JSON de resultado.
FAKE_COLAB="$TMP_DIR/colab-falso"
cat >"$FAKE_COLAB" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "CHAMADO: $*" >>"${FAKE_COLAB_LOG:?}"
cmd="${1:-}"
case "$cmd" in
  sessions)
    printf '[sessao-teste] endpoint-falso | Hardware: CPU | Shape: Standard | Variant: DEFAULT\n'
    printf '[outra-sessao] endpoint-outro | Hardware: CPU | Shape: Standard | Variant: DEFAULT\n'
    ;;
  upload)
    exit 0
    ;;
  exec)
    exit "${FAKE_EXEC_RC:-0}"
    ;;
  download)
    if [[ "${FAKE_DOWNLOAD_RC:-0}" -ne 0 ]]; then
      exit "$FAKE_DOWNLOAD_RC"
    fi
    if [[ "${FAKE_DOWNLOAD_MISSING:-0}" == "1" ]]; then
      exit 0
    fi
    local_path="${!#}"
    cp "${FAKE_JSON_FILE:?}" "$local_path"
    ;;
  *)
    echo "comando inesperado: $*" >&2
    exit 64
    ;;
esac
EOF
chmod +x "$FAKE_COLAB"
FAKE_COLAB_LOG="$TMP_DIR/colab-chamadas.log"
RUNNER_OUT="$TMP_DIR/runner.out"
RUNNER_ERR="$TMP_DIR/runner.err"
RUNNER_OUT_DIR="$TMP_DIR/runner-out"

cat >"$TMP_DIR/result-ok.json" <<'JSON'
{
  "schema": "atrium-rust-ci-result-v1",
  "ok": true,
  "exit_code": 0,
  "duration_seconds": 0.25,
  "commit": "abc123",
  "branch": "feat/ci",
  "stages": [
    {"name": "higiene", "status": "pass", "duration_seconds": 0.01},
    {"name": "fmt", "status": "pass", "duration_seconds": 0.01},
    {"name": "clippy", "status": "pass", "duration_seconds": 0.01},
    {"name": "test", "status": "pass", "duration_seconds": 0.01},
    {"name": "wasm", "status": "skipped", "duration_seconds": 0.0, "reason": "pulada por --fast/--no-wasm"}
  ]
}
JSON
cat >"$TMP_DIR/result-fail.json" <<'JSON'
{
  "schema": "atrium-rust-ci-result-v1",
  "ok": false,
  "exit_code": 5,
  "duration_seconds": 0.1,
  "commit": "abc123",
  "branch": "feat/ci",
  "error": "etapas obrigatórias não concluídas: fmt.",
  "stages": [
    {"name": "fmt", "status": "fail", "exit_code": 5},
    {"name": "clippy", "status": "skipped", "reason": "não alcançada (etapa anterior falhou)"}
  ]
}
JSON
cat >"$TMP_DIR/result-empty-stages.json" <<'JSON'
{"ok": true, "exit_code": 0, "stages": []}
JSON
printf '{not json\n' >"$TMP_DIR/result-malformado.json"

runner_case() {
  local expected_rc="$1"
  local label="$2"
  local expect_success="$3"
  shift 3
  local rc=0
  : >"$FAKE_COLAB_LOG"
  env \
    COLAB_BIN="$FAKE_COLAB" \
    ATRIUM_CI_OUT_DIR="$RUNNER_OUT_DIR" \
    FAKE_COLAB_LOG="$FAKE_COLAB_LOG" \
    FAKE_EXEC_RC="${FAKE_EXEC_RC:-0}" \
    FAKE_DOWNLOAD_RC="${FAKE_DOWNLOAD_RC:-0}" \
    FAKE_DOWNLOAD_MISSING="${FAKE_DOWNLOAD_MISSING:-0}" \
    FAKE_JSON_FILE="${FAKE_JSON_FILE:-}" \
    "$@" >"$RUNNER_OUT" 2>"$RUNNER_ERR" || rc=$?
  if [[ "$rc" -eq "$expected_rc" ]]; then
    pass "$label (código $rc)"
  else
    fail_test "$label: esperado código $expected_rc, obtido $rc"
    sed -n '1,30p' "$RUNNER_ERR" >&2
  fi
  if [[ "$expect_success" == "1" ]]; then
    if grep -Fq "CI concluída com sucesso" "$RUNNER_OUT"; then
      pass "$label anuncia sucesso"
    else
      fail_test "$label não anunciou sucesso"
    fi
  else
    if grep -Fq "CI concluída com sucesso" "$RUNNER_OUT" "$RUNNER_ERR"; then
      fail_test "$label anunciou sucesso indevidamente"
    else
      pass "$label não anuncia sucesso"
    fi
  fi
}

FAKE_EXEC_RC=0
FAKE_DOWNLOAD_RC=0
FAKE_DOWNLOAD_MISSING=0
FAKE_JSON_FILE="$TMP_DIR/result-ok.json"
runner_case 0 "run-colab caminho normal ok=true" 1 \
  bash scripts/run-colab-rust-ci.sh --expected-ref feat/ci "$TMP_DIR/fake.bundle" sessao-teste
if compgen -G "$RUNNER_OUT_DIR/atrium-rust-*.json" >/dev/null; then
  pass "run-colab salva o JSON no diretório de saída"
else
  fail_test "run-colab não salvou o JSON no diretório de saída"
fi
if grep -Fq -- "--env ATRIUM_CI_EXPECTED_REF=feat/ci" "$FAKE_COLAB_LOG"; then
  pass "run-colab encaminha --expected-ref via ATRIUM_CI_EXPECTED_REF"
else
  fail_test "run-colab não encaminhou ATRIUM_CI_EXPECTED_REF"
fi
if grep -Eq '(^| )new( |$)|(^| )stop( |$)' "$FAKE_COLAB_LOG"; then
  fail_test "run-colab chamou new/stop indevidamente"
else
  pass "run-colab não cria nem encerra sessões"
fi

FAKE_JSON_FILE="$TMP_DIR/result-malformado.json"
FAKE_EXEC_RC=0
runner_case 1 "run-colab JSON malformado com exec rc=0" 0 \
  bash scripts/run-colab-rust-ci.sh "$TMP_DIR/fake.bundle" sessao-teste
assert_output_contains "$RUNNER_ERR" "JSON" "run-colab informa erro de JSON malformado"

FAKE_JSON_FILE="$TMP_DIR/result-fail.json"
FAKE_EXEC_RC=0
runner_case 5 "run-colab JSON ok=false com exec rc=0" 0 \
  bash scripts/run-colab-rust-ci.sh "$TMP_DIR/fake.bundle" sessao-teste

FAKE_JSON_FILE="$TMP_DIR/result-fail.json"
FAKE_EXEC_RC=2
runner_case 2 "run-colab JSON de falha com exec rc=2 preserva exec" 0 \
  bash scripts/run-colab-rust-ci.sh "$TMP_DIR/fake.bundle" sessao-teste
FAKE_EXEC_RC=0

FAKE_JSON_FILE="$TMP_DIR/result-empty-stages.json"
FAKE_EXEC_RC=0
runner_case 1 "run-colab JSON ok=true sem stages" 0 \
  bash scripts/run-colab-rust-ci.sh "$TMP_DIR/fake.bundle" sessao-teste

FAKE_JSON_FILE="$TMP_DIR/result-ok.json"
FAKE_EXEC_RC=0
FAKE_DOWNLOAD_MISSING=1
runner_case 1 "run-colab JSON ausente após download" 0 \
  bash scripts/run-colab-rust-ci.sh "$TMP_DIR/fake.bundle" sessao-teste
FAKE_DOWNLOAD_MISSING=0

FAKE_JSON_FILE="$TMP_DIR/result-ok.json"
FAKE_EXEC_RC=0
FAKE_DOWNLOAD_RC=3
runner_case 1 "run-colab falha no download do JSON" 0 \
  bash scripts/run-colab-rust-ci.sh "$TMP_DIR/fake.bundle" sessao-teste
FAKE_DOWNLOAD_RC=0

FAKE_JSON_FILE="$TMP_DIR/result-ok.json"
FAKE_EXEC_RC=0
runner_case 1 "run-colab sessão inexistente" 0 \
  bash scripts/run-colab-rust-ci.sh "$TMP_DIR/fake.bundle" sessao-inexistente

# 6. Validação de etapas obrigatórias e extração de bundle no script remoto.
python_rc=0
PYTHONPYCACHEPREFIX="$TMP_DIR/pycache" python3 - "$REPO_ROOT" "$TMP_DIR" <<'PY' || python_rc=$?
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
tmp_root = Path(sys.argv[2])
base = tmp_root / "colab-unit"
base.mkdir(parents=True, exist_ok=True)

spec = importlib.util.spec_from_file_location(
    "colab_rust_ci", repo_root / "scripts" / "colab-rust-ci.py"
)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

STAGES = ["higiene", "fmt", "clippy", "test", "wasm"]


def markers(names):
    lines = ["#!/usr/bin/env bash"]
    for name in names:
        lines.append(f'echo "== [etapa:{name}] teste =="')
    return "\n".join(lines) + "\nexit 0\n"


MARKERS_ALL = markers(STAGES)
MARKERS_FAST = markers(["higiene", "fmt", "clippy", "test"])
MARKERS_NO_HYGIENE = markers(["fmt", "clippy", "test", "wasm"])
MARKERS_MISSING_FMT = markers(["higiene", "clippy", "test", "wasm"])
MARKERS_UNKNOWN = markers(STAGES + ["etapa-extra"])
MARKERS_FAIL_FMT = (
    '#!/usr/bin/env bash\n'
    'echo "== [etapa:higiene] teste =="\n'
    'echo "== [etapa:fmt] teste =="\n'
    'exit 7\n'
)
NO_MARKERS_OK = "#!/usr/bin/env bash\nexit 0\n"
NO_MARKERS_FAIL = "#!/usr/bin/env bash\nexit 5\n"


def make_repo(name: str, script_body: str) -> Path:
    repo = base / name
    (repo / "scripts").mkdir(parents=True, exist_ok=True)
    (repo / "scripts" / "ci.sh").write_text(script_body, encoding="utf-8")
    return repo


def run_case(name: str, script_body: str, ci_args=None):
    repo = make_repo(name, script_body)
    env = os.environ.copy()
    result = {}
    rc = mod.run_ci(repo, env, result, list(ci_args or []), base / f"{name}.log")
    return rc, result


# Bundle sem marcadores: exit 0 não pode virar sucesso.
rc, result = run_case("sem-marcadores", NO_MARKERS_OK)
assert rc != 0, f"sem marcadores deveria falhar, rc={rc}"
assert result.get("ok") is False, result
assert "marcador" in str(result.get("error", "")).lower(), result.get("error")
assert not any(s.get("status") == "pass" for s in result.get("stages", [])), result

# Bundle sem marcadores com exit != 0 preserva o código e falha.
rc, result = run_case("sem-marcadores-falha", NO_MARKERS_FAIL)
assert rc == 5, rc
assert result.get("ok") is False, result
assert any(s.get("name") == "ci" and s.get("status") == "fail" for s in result["stages"])

# Caminho normal: todas as etapas obrigatórias observadas e aprovadas.
rc, result = run_case("normal", MARKERS_ALL)
assert rc == 0, (rc, result)
assert result.get("ok") is True, result
assert all(
    s["status"] == "pass" for s in result["stages"] if s["name"] in STAGES
), result

# --fast dispensa wasm, mas exige as demais etapas.
rc, result = run_case("fast-ok", MARKERS_FAST, ["--fast"])
assert rc == 0 and result.get("ok") is True, (rc, result)
wasm = next(s for s in result["stages"] if s["name"] == "wasm")
assert wasm["status"] == "skipped" and "--fast" in wasm.get("reason", ""), wasm

# --fast sem marcadores continua sendo falha.
rc, result = run_case("fast-sem-marcadores", NO_MARKERS_OK, ["--fast"])
assert rc != 0 and result.get("ok") is False, (rc, result)

# --no-hygiene dispensa higiene com motivo explícito.
rc, result = run_case("no-hygiene", MARKERS_NO_HYGIENE, ["--no-hygiene"])
assert rc == 0 and result.get("ok") is True, (rc, result)
higiene = next(s for s in result["stages"] if s["name"] == "higiene")
assert higiene["status"] == "skipped" and "--no-hygiene" in higiene.get(
    "reason", ""
), higiene

# Etapa obrigatória ausente mesmo com exit 0 deve falhar.
rc, result = run_case("falta-fmt", MARKERS_MISSING_FMT)
assert rc != 0 and result.get("ok") is False, (rc, result)
assert "fmt" in result.get("error", ""), result.get("error")

# Marcador de etapa desconhecido deve falhar.
rc, result = run_case("marcador-desconhecido", MARKERS_UNKNOWN)
assert rc != 0 and result.get("ok") is False, (rc, result)
assert "desconhecid" in result.get("error", "").lower(), result.get("error")

# Falha real em etapa preserva o código e marca as seguintes como puladas.
rc, result = run_case("falha-fmt", MARKERS_FAIL_FMT)
assert rc == 7 and result.get("ok") is False, (rc, result)
fmt = next(s for s in result["stages"] if s["name"] == "fmt")
assert fmt["status"] == "fail" and fmt["exit_code"] == 7, fmt
clippy = next(s for s in result["stages"] if s["name"] == "clippy")
assert clippy["status"] == "skipped" and "anterior" in clippy.get("reason", ""), clippy

# Extração real de bundle sem marcadores: exit 0 sem etapas observadas falha.
src = base / "src-repo"
(src / "scripts").mkdir(parents=True)
(src / "scripts" / "ci.sh").write_text(NO_MARKERS_OK, encoding="utf-8")
git_common = ["git", "-C", str(src)]


def git(*args):
    subprocess.run(
        ["git", "-C", str(src), "-c", "user.name=Teste", "-c", "user.email=teste@example.test", *args],
        check=True,
        capture_output=True,
        text=True,
    )


git("init", "-q", "-b", "main")
git("add", "-A")
git("commit", "-qm", "base sem marcadores")
git("checkout", "-qb", "feat/ci")
(src / "scripts" / "ci.sh").write_text(MARKERS_ALL, encoding="utf-8")
git("add", "-A")
git("commit", "-qm", "feat/ci com marcadores")
git("checkout", "-q", "main")

bundle = base / "atrium-rust.bundle"
subprocess.run(
    ["git", "-C", str(src), "bundle", "create", str(bundle), "--all"],
    check=True,
    capture_output=True,
    text=True,
)

workdir = base / "work"
workdir.mkdir()
env = os.environ.copy()
mod.BUNDLE_PATH = bundle
mod.REPO_DIR = base / "repo-clone"
mod.FULL_LOG_PATH = base / "bundle-ci.log"
mod.RESULT_PATH = base / "bundle-result.json"

repo = mod.ensure_repo(env, workdir, "")
result = {}
rc = mod.run_ci(repo, env, result, [], base / "bundle-sem-marcadores.log")
assert rc != 0 and result.get("ok") is False, (rc, result)
assert "marcador" in str(result.get("error", "")).lower(), result.get("error")

# Ref esperada força o checkout da branch certa, mesmo com HEAD do bundle em main.
repo = mod.ensure_repo(env, workdir, "feat/ci")
branch = subprocess.run(
    ["git", "-C", str(repo), "rev-parse", "--abbrev-ref", "HEAD"],
    env=env, text=True, capture_output=True, check=True,
).stdout.strip()
assert branch == "feat/ci", branch
result = {}
rc = mod.run_ci(repo, env, result, [], base / "bundle-ref-ok.log")
assert rc == 0 and result.get("ok") is True, (rc, result)

# Ref esperada inexistente deve falhar.
try:
    mod.ensure_repo(env, workdir, "ref-inexistente")
except RuntimeError as exc:
    assert "ref esperada" in str(exc)
else:
    raise AssertionError("ref inexistente deveria falhar")

# Symlink no caminho do repo é recusado.
symlink_repo = base / "repo-symlink"
symlink_repo.symlink_to(base / "alvo-qualquer")
mod.REPO_DIR = symlink_repo
try:
    mod.ensure_repo(env, workdir, "")
except RuntimeError as exc:
    assert "symlink" in str(exc)
else:
    raise AssertionError("symlink em REPO_DIR deveria ser recusado")

print("OK: validação de etapas, bundle sem marcadores, ref esperada e symlink")
PY

if [[ "$python_rc" -eq 0 ]]; then
  pass "colab-rust-ci.py exige etapas obrigatórias e valida bundle/ref/symlink"
else
  fail_test "colab-rust-ci.py falhou nos testes de etapas/bundle/ref/symlink (código $python_rc)"
fi

# 7. check-hygiene.sh em repositório git temporário (não mexe no repo real).
mkdir -p "$TMP_REPO/scripts"
cp scripts/check-hygiene.sh "$TMP_REPO/scripts/check-hygiene.sh"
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

run_hygiene_ok_case() {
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
    if [[ "$rc" -eq 0 ]]; then
      pass "check-hygiene permite $label"
    else
      fail_test "check-hygiene rejeitou $label (código $rc)"
      sed -n '1,20p' "$TMP_DIR/err" >&2
      exit 1
    fi
  )
}

run_hygiene_fail_case ".env versionado" "printf 'X=1\n' > .env" "git rm -q -f .env"
run_hygiene_fail_case ".env.* aninhado" \
  "mkdir -p config && printf 'X=1\n' > config/.env.production" \
  "git rm -q -f config/.env.production; rmdir config 2>/dev/null || true"
run_hygiene_fail_case "atrium.env versionado" \
  "printf 'X=1\n' > atrium.env" "git rm -q -f atrium.env"
run_hygiene_fail_case "runtime.env versionado" \
  "printf 'X=1\n' > runtime.env" "git rm -q -f runtime.env"
run_hygiene_fail_case "secrets.env versionado" \
  "printf 'X=1\n' > secrets.env" "git rm -q -f secrets.env"
run_hygiene_fail_case "ATRIUM_ENCRYPTION_KEY em texto" \
  "python3 -c 'from pathlib import Path; Path(\"chave.txt\").write_text(\"ATRIUM_ENCRYPTION_KEY=\" + \"a1\" * 32 + \"\\n\")'" \
  "git rm -q -f chave.txt"
run_hygiene_fail_case "ATRIUM_SESSION_SECRET em texto" \
  "python3 -c 'from pathlib import Path; Path(\"sessao.txt\").write_text(\"ATRIUM_SESSION_SECRET=\" + \"b2\" * 32 + \"\\n\")'" \
  "git rm -q -f sessao.txt"
run_hygiene_fail_case "ATRIUM_ENCRYPTION_KEY entre aspas" \
  "python3 -c 'from pathlib import Path; Path(\"aspas.txt\").write_text(\"ATRIUM_ENCRYPTION_KEY=\\\"\" + \"ab\" * 32 + \"\\\"\\n\")'" \
  "git rm -q -f aspas.txt"
run_hygiene_fail_case "ATRIUM_SESSION_SECRET com espaços ao redor do igual" \
  "python3 -c 'from pathlib import Path; Path(\"espacos.txt\").write_text(\"ATRIUM_SESSION_SECRET = \" + \"cd\" * 32 + \"\\n\")'" \
  "git rm -q -f espacos.txt"
run_hygiene_fail_case "AUTH_ENCRYPTION_KEY alias em texto" \
  "python3 -c 'from pathlib import Path; Path(\"auth-chave.txt\").write_text(\"AUTH_ENCRYPTION_KEY=\" + \"ef\" * 32 + \"\\n\")'" \
  "git rm -q -f auth-chave.txt"
run_hygiene_fail_case "AUTH_SESSION_SECRET alias entre aspas" \
  "python3 -c 'from pathlib import Path; Path(\"auth-sessao.txt\").write_text(\"AUTH_SESSION_SECRET = \\\"\" + \"12\" * 32 + \"\\\"\\n\")'" \
  "git rm -q -f auth-sessao.txt"
run_hygiene_ok_case "exemplo de atribuição curta de ambiente" \
  "printf 'ATRIUM_ENCRYPTION_KEY=\"valor-sintetico-curto\"\\nAUTH_SESSION_SECRET=\"curto\"\\n' > exemplo.txt" \
  "git rm -q -f exemplo.txt"
run_hygiene_fail_case "chave .pem versionada" "printf 'sintetico\n' > chave.pem" "git rm -q -f chave.pem"
run_hygiene_fail_case "cabeçalho PEM de chave privada em texto" \
  "python3 -c 'from pathlib import Path; Path(\"cabecalho.txt\").write_text(\"-----BE\" + \"GIN RSA PRIVATE KEY-----\\n\", encoding=\"utf-8\")'" \
  "git rm -q -f cabecalho.txt"
run_hygiene_fail_case "arquivo > 5 MiB" \
  "python3 -c 'from pathlib import Path; Path(\"grande.bin\").write_bytes(b\"0\" * (5 * 1024 * 1024 + 1))'" \
  "git rm -q -f grande.bin"
run_hygiene_ok_case "arquivo exatamente no limite de 5 MiB" \
  "python3 -c 'from pathlib import Path; Path(\"limite.bin\").write_bytes(b\"0\" * (5 * 1024 * 1024))'" \
  "git rm -q -f limite.bin"
run_hygiene_fail_case "token óbvio" \
  "python3 -c 'from pathlib import Path; Path(\"token.txt\").write_text(\"gh\" + \"p_\" + \"A\" * 36 + \"\\n\", encoding=\"utf-8\")'" \
  "git rm -q -f token.txt"
run_hygiene_fail_case "termo proibido no conteúdo" \
  "python3 -c 'from pathlib import Path; Path(\"termo.txt\").write_text(\"ca\" + \"n\" + chr(0xf4) + \"nic\\n\", encoding=\"utf-8\")'" \
  "git rm -q -f termo.txt"
run_hygiene_ok_case "API padrão de resolução final de caminho" \
  "python3 -c 'from pathlib import Path; Path(\"api.rs\").write_text(\"std::fs::canoni\" + \"calize(p);\\n\", encoding=\"utf-8\")'" \
  "git rm -q -f api.rs"
run_hygiene_fail_case "termo proibido ao lado da API padrão" \
  "python3 -c 'from pathlib import Path; Path(\"api.rs\").write_text(\"std::fs::canoni\" + \"calize(p); // ca\" + \"n\" + chr(0xf4) + \"nic\\n\", encoding=\"utf-8\")'" \
  "git rm -q -f api.rs"
FORBIDDEN_PATH="$(python3 -c 'print("ca" + "n" + chr(0xf4) + "nic.txt")')"
run_hygiene_fail_case "termo proibido no caminho" \
  "printf 'x\n' > \"$FORBIDDEN_PATH\"" \
  "git rm -q -f -- \"$FORBIDDEN_PATH\""
run_hygiene_fail_case "diretório target versionado" \
  "mkdir -p target && printf 'x\n' > target/artefato.txt" \
  "git rm -q -f target/artefato.txt; rmdir target 2>/dev/null || true"
run_hygiene_fail_case "diretório node_modules versionado" \
  "mkdir -p node_modules/pkg && printf 'x\n' > node_modules/pkg/index.js" \
  "git rm -q -f node_modules/pkg/index.js; rmdir node_modules/pkg node_modules 2>/dev/null || true"

# Caminho interno e identificadores bloqueados. Os números são sintéticos e só
# entram na lista por ATRIUM_HYGIENE_EXTRA_HASHES, como prefixo de SHA-256.
run_hygiene_fail_case "caminho interno da máquina de desenvolvimento" \
  "printf '/home/%s/projeto\n' or''ca > caminho.txt" \
  "git rm -q -f caminho.txt"
run_hygiene_ok_case "outro diretório home" \
  "printf '/home/usuario/projeto\n' > caminho.txt" \
  "git rm -q -f caminho.txt"

synthetic_hash() {
  printf '%s:%s' "${#1}" "$(python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:int(sys.argv[2])])' "$1" "$2")"
}
export ATRIUM_HYGIENE_EXTRA_HASHES
ATRIUM_HYGIENE_EXTRA_HASHES="$(synthetic_hash 00001021120268210001 64) $(synthetic_hash 00001031120268210 12) $(synthetic_hash 000042 64)"
run_hygiene_fail_case "número de processo bloqueado com pontuação" \
  "printf 'proc 0000102-11.2026.8.21.0001.\n' > id.txt" "git rm -q -f id.txt"
run_hygiene_fail_case "número de processo bloqueado sem pontuação" \
  "printf 'x00001021120268210001y\n' > id.txt" "git rm -q -f id.txt"
run_hygiene_fail_case "prefixo de 17 dígitos dentro de número completo" \
  "printf 'id:0000103-11.2026.8.21.0999\n' > id.txt" "git rm -q -f id.txt"
run_hygiene_fail_case "registro profissional bloqueado" \
  "printf 'OAB/RS 000.042\n' > id.txt" "git rm -q -f id.txt"
run_hygiene_fail_case "identificador bloqueado no nome do arquivo" \
  "printf 'x\n' > 0000102-11.2026.8.21.0001.txt" "git rm -q -f 0000102-11.2026.8.21.0001.txt"
run_hygiene_ok_case "identificadores sintéticos fora da lista" \
  "printf '0000101-11.2026.8.21.0001 OAB/RS 000000 1000042 0000421\n' > id.txt" "git rm -q -f id.txt"
(
  cd "$TMP_REPO"
  printf 'OAB 000042\n' > indexado.txt
  git add indexado.txt
  printf 'limpo\n' > indexado.txt
  rc=0
  bash scripts/check-hygiene.sh >"$TMP_DIR/out" 2>"$TMP_DIR/err" || rc=$?
  git rm -q -f indexado.txt
  [[ "$rc" -eq 1 ]] && ! grep -Fq "000042" "$TMP_DIR/out" "$TMP_DIR/err"
) && pass "check-hygiene detecta identificador no índice sem imprimir o valor" \
  || fail_test "check-hygiene não detectou identificador no índice ou imprimiu o valor"
ATRIUM_HYGIENE_EXTRA_HASHES="6:invalido"
assert_exit 2 "check-hygiene recusa lista de hashes inválida" bash "$TMP_REPO/scripts/check-hygiene.sh"
unset ATRIUM_HYGIENE_EXTRA_HASHES

# Segredo no índice mesmo com working tree limpo (git grep --cached).
(
  cd "$TMP_REPO"
  python3 -c 'from pathlib import Path; Path("indexado.txt").write_text("gh" + "p_" + "A" * 36 + "\n", encoding="utf-8")'
  git add indexado.txt
  printf 'conteudo limpo no working tree\n' > indexado.txt
  rc=0
  bash scripts/check-hygiene.sh >"$TMP_DIR/out" 2>"$TMP_DIR/err" || rc=$?
  git rm -q -f indexado.txt
  if [[ "$rc" -eq 1 ]]; then
    pass "check-hygiene detecta segredo no índice mesmo com working tree limpo"
  else
    fail_test "check-hygiene não detectou segredo no índice (código $rc)"
    sed -n '1,20p' "$TMP_DIR/err" >&2
  fi
)

# Exceção documentada: ícone grande em desktop/src-tauri/icons/ deve passar.
run_hygiene_ok_case "ícone grande justificado" \
  "mkdir -p desktop/src-tauri/icons && python3 -c 'from pathlib import Path; Path(\"desktop/src-tauri/icons/icone.png\").write_bytes(b\"0\" * (5 * 1024 * 1024 + 1))'" \
  "git rm -q -f desktop/src-tauri/icons/icone.png; rmdir desktop/src-tauri/icons desktop/src-tauri desktop 2>/dev/null || true"

# 8. desktop/scripts/build-desktop.sh --skip-ui exige ui-dist/index.html antes de compilar servidor.
FAKE_DESKTOP_ROOT="$TMP_DIR/fake-desktop"
mkdir -p "$FAKE_DESKTOP_ROOT/desktop/scripts"
cp desktop/scripts/build-desktop.sh "$FAKE_DESKTOP_ROOT/desktop/scripts/build-desktop.sh"
FAKE_BUILD_SERVER_LOG="$TMP_DIR/build-server-called.log"
cat >"$FAKE_DESKTOP_ROOT/desktop/scripts/build-server.sh" <<EOF
#!/usr/bin/env bash
echo "CHAMADO" >>"$FAKE_BUILD_SERVER_LOG"
exit 99
EOF
chmod +x "$FAKE_DESKTOP_ROOT/desktop/scripts/build-server.sh"

rm -f "$FAKE_BUILD_SERVER_LOG"
assert_exit 1 "build-desktop.sh --skip-ui falha sem ui-dist/index.html" \
  bash "$FAKE_DESKTOP_ROOT/desktop/scripts/build-desktop.sh" --skip-ui
assert_output_contains "$TMP_DIR/err" "ui-dist/index.html ausente com --skip-ui" \
  "build-desktop.sh --skip-ui orienta sobre ui-dist/index.html"
assert_output_contains "$TMP_DIR/err" "desktop/scripts/build-ui.sh" \
  "build-desktop.sh --skip-ui orienta a executar build-ui.sh"
if [[ ! -e "$FAKE_BUILD_SERVER_LOG" ]]; then
  pass "build-desktop.sh --skip-ui não dispara build-server.sh sem ui-dist"
else
  fail_test "build-desktop.sh --skip-ui disparou build-server.sh indevidamente"
fi

mkdir -p "$FAKE_DESKTOP_ROOT/desktop/ui-dist"
rm -f "$FAKE_BUILD_SERVER_LOG"
assert_exit 1 "build-desktop.sh --skip-ui falha com diretório ui-dist vazio" \
  bash "$FAKE_DESKTOP_ROOT/desktop/scripts/build-desktop.sh" --skip-ui
if [[ ! -e "$FAKE_BUILD_SERVER_LOG" ]]; then
  pass "build-desktop.sh --skip-ui não dispara build-server.sh com ui-dist vazio"
else
  fail_test "build-desktop.sh --skip-ui disparou build-server.sh com ui-dist vazio"
fi

# 9. scripts/build-release-bundle.sh --help e validação do workflow release-installers.yml (6 alvos).
assert_exit 0 "build-release-bundle.sh --help" bash scripts/build-release-bundle.sh --help
assert_output_contains "$TMP_DIR/out" "Uso: bash scripts/build-release-bundle.sh" \
  "build-release-bundle.sh --help mostra uso"
assert_exit 2 "build-release-bundle.sh opção inválida" \
  bash scripts/build-release-bundle.sh --opcao-inexistente

# A limpeza do ambiente de teste recusa um servidor vivo mesmo com outro TMPDIR.
WIPE_DIR="$TMP_DIR/ambiente"
mkdir -p "$WIPE_DIR/data" "$TMP_DIR/outro-tmp"
touch "$WIPE_DIR/.atrium-test-env"
echo "$$" >"$WIPE_DIR/data/atrium-instance.pid"
assert_exit 1 "start-test-env.sh --wipe recusa instância viva" \
  env TMPDIR="$TMP_DIR/outro-tmp" bash scripts/start-test-env.sh --wipe --dir "$WIPE_DIR"
assert_output_contains "$TMP_DIR/err" "instância ativa" "start-test-env.sh informa a instância ativa"
echo 4294967295 >"$WIPE_DIR/data/atrium-instance.pid"
assert_exit 0 "start-test-env.sh --wipe limpa sem instância viva" \
  env TMPDIR="$TMP_DIR/outro-tmp" bash scripts/start-test-env.sh --wipe --dir "$WIPE_DIR"

RELEASE_WF=".github/workflows/release-installers.yml"
if [[ -f "$RELEASE_WF" ]]; then
  pass "workflow release-installers.yml existe"
  for plat in windows-x64 windows-arm64 macos-arm64 macos-x64 linux-x64 linux-arm64; do
    assert_output_contains "$RELEASE_WF" "platform: $plat" \
      "release-installers.yml declara alvo $plat"
  done
  assert_output_contains "$RELEASE_WF" "assemble-and-sign:" \
    "release-installers.yml declara job assemble-and-sign"
  assert_output_contains "$RELEASE_WF" "release-sign" \
    "release-installers.yml assina manifesto com atrium-installer release-sign"
  assert_output_contains "$RELEASE_WF" "--use-embedded-keys" \
    "release-installers.yml verifica o manifesto com a chave embutida"
  assert_output_contains "$RELEASE_WF" "desktop-windows-x64:" \
    "release-installers.yml declara job desktop-windows-x64"
  assert_output_contains "$RELEASE_WF" "cargo tauri build --bundles nsis" \
    "release-installers.yml gera instalador NSIS Windows x64"
  assert_output_contains "$RELEASE_WF" "atrium-server.exe desktop/resources/bin/atrium-server.exe" \
    "release-installers.yml empacota atrium-server no desktop"
  assert_output_contains "$RELEASE_WF" "desktop/scripts/build-ui.sh --sync-only" \
    "release-installers.yml empacota a UI WASM no desktop"
  assert_output_contains "$RELEASE_WF" 'cargo install tauri-cli --version "2.13.1"' \
    "release-installers.yml fixa Tauri CLI compatível com o template NSIS"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumOptionsPage" \
    "template NSIS inclui página de opções do ATRIUM"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "--autostart" \
    "template NSIS grava autostart com --autostart"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "MinimizeToTray" \
    "template NSIS grava preferência de bandeja"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "Software\\br.adv.atrium.rust\\Desktop" \
    "template NSIS usa chave própria do desktop atrium-rust"
  assert_output_contains "desktop/src-tauri/src/desktop_settings.rs" 'r"HKCU\Software\br.adv.atrium.rust\Desktop"' \
    "desktop_settings consulta a chave própria com colmeia HKCU explícita no reg.exe"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumInstallRuntimeDlls" \
    "template NSIS copia VC runtime por lista explícita com verificação"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumCheckInstallDir" \
    "template NSIS detecta colisão em pasta de outro produto"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumDetectOwnRun" \
    "template NSIS reconhece comando próprio anterior no autostart"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumMarkerIsOwn" \
    "template NSIS valida posse/conteúdo do marcador de instalação"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumBackupExisting" \
    "template NSIS faz backup dos destinos antes de alterar arquivos"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumRollbackInstall" \
    "template NSIS restaura backup em falha de instalação"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumPromotePath" \
    "template NSIS extrai em staging e promove destinos com Rename"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" ".onInstFailed" \
    "template NSIS captura aborto nativo de instalação para rollback"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumMarkerV1ExpectedAnsi" \
    "template NSIS restringe compatibilidade V1 à conversão ANSI esperada"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumMarkerExtra" \
    "template NSIS rejeita conteúdo adicional no marcador legado"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumStageCleanupFailed" \
    "template NSIS verifica e registra falha ao remover staging"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumDiagnosticFailed" \
    "template NSIS verifica retorno de FileWriteUTF16LE do diagnóstico"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumWriteFailureLog" \
    "template NSIS registra falha de instalação em log no TEMP"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumBackupCleanupFailed" \
    "template NSIS verifica remoção do backup temporário"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumRefreshShortcutIcon" \
    "template NSIS grava IconFile/IconIndex explícitos nos atalhos"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumCheckShortcutTarget" \
    "template NSIS só atualiza atalho cujo alvo é próprio"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "Function AtriumLaunch" \
    "template NSIS relança com fallback Exec quando RunAsUser falha"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "Function AtriumIsElevated" \
    "template NSIS restringe fallback Exec a processo não elevado"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "Function AtriumHashFile" \
    "template NSIS usa hash SHA-256 independente no inventário de backup"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumPresenceMap" \
    "template NSIS conserva presença original em memória para validar marcador"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "IShellLink::SetIconLocation" \
    "template NSIS preserva alvo/argumentos ao definir o ícone via COM"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumWritePresence" \
    "template NSIS registra presença/ausência verificada no backup"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumCreateOrUpdateStartMenuShortcutOwn" \
    "template NSIS respeita /UPDATE /NS e atalho alheio no Menu Iniciar"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumCreateDesktopShortcut" \
    "template NSIS atualiza o ícone do atalho de área de trabalho criado na tela final"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumCleanupBackupDir" \
    "template NSIS centraliza verificação de remoção do backup nas rotas"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumRuntimeTmpCleanupFailed" \
    "template NSIS verifica remoção do runtime tmp e registra sobra"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "atrium-rust-commit-leftover.log" \
    "template NSIS registra sobra após sucesso sem invalidar a instalação"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" 'modification=$AtriumModificationObserved' \
    "template NSIS captura modification antes do rollback no log"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "install-failure.log\" w" \
    "template NSIS trunca o log a cada falha em vez de anexar no início"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" '$AtriumPreviousInstallDir == $INSTDIR' \
    "template NSIS limita limpeza de MainBinaryName legado à pasta reconhecida"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" '{{#if this}}' \
    "template NSIS ignora resources_dirs/resources_ancestors vazios (sem barra final)"
  assert_output_contains "desktop/scripts/check-nsis-render.sh" "NSIS render negative check" \
    "render check tem prova negativa para resources_dirs vazio sem guard"
  assert_output_contains "desktop/scripts/check-nsis-render.sh" "resources_ancestors vazio sem guard" \
    "render check tem prova negativa para resources_ancestors vazio sem guard"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumMarkRollbackFailed" \
    "template NSIS registra arquivo cuja restauração falhou"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "rollback-failed.txt" \
    "template NSIS preserva backup e diagnóstico quando a restauração falha"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "FileReadUTF16LE" \
    "template NSIS lê marcador V2 em UTF-16LE"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumCompareFiles" \
    "template NSIS compara conteúdo dos runtimes/backup"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" '!insertmacro AtriumCheckCollisionPath "$INSTDIR\\{{this.[1]}}"' \
    "template NSIS gera checagem de colisão para todos os destinos renderizados"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" '!insertmacro AtriumBackupPath "$INSTDIR\\{{this.[1]}}"' \
    "template NSIS inclui todos os destinos renderizados no backup"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" '!insertmacro AtriumRestorePath "$INSTDIR\\{{this.[1]}}"' \
    "template NSIS inclui todos os destinos renderizados no rollback"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "ATRIUM_RUST_INSTALL_V2" \
    "template NSIS grava marcador V2 em UTF-16LE"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "FileWriteUTF16LE" \
    "template NSIS usa codificação explícita no marcador"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "SetOverwrite try" \
    "template NSIS captura falhas nativas de File para acionar rollback"
  assert_output_contains "desktop/scripts/validate-config.sh" "check-nsis-render.sh" \
    "validate-config renderiza o template com Handlebars e valida caminhos"
  assert_output_lacks "desktop/src-tauri/nsis/installer.nsi" '!insertmacro AtriumCheckCollisionPath "$INSTDIR\{{this.[1]}}"' \
    "template NSIS não usa barra única que escapa a expressão Handlebars"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "AtriumIsActiveInstall" \
    "template NSIS protege registro/preferências/cofre na desinstalação de instalação inativa"
  assert_output_lacks "desktop/src-tauri/nsis/installer.nsi" "AtriumDeleteTempRuntimeDll" \
    "template NSIS não usa temporário fixo .atrium-tmp"
  assert_output_lacks "desktop/src-tauri/nsis/installer.nsi" "bin\.atrium-tmp" \
    "template NSIS não referencia bin\.atrium-tmp fixo"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "vcruntime140.dll" \
    "template NSIS lista vcruntime140.dll do bundle"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" "msvcp140_atomic_wait.dll" \
    "template NSIS lista os demais runtimes VC++ do bundle"
  assert_output_lacks "desktop/src-tauri/nsis/installer.nsi" 'CopyFiles /SILENT "$INSTDIR\*.dll" "$INSTDIR\bin"' \
    "template NSIS não copia curinga *.dll da raiz para bin"
  assert_output_lacks "desktop/src-tauri/nsis/installer.nsi" 'Delete "$INSTDIR\bin\*.dll"' \
    "template NSIS não apaga curinga bin\\*.dll"
  assert_output_contains "desktop/src-tauri/tauri.conf.json" '"installerIcon": "icons/icon.ico"' \
    "config define installerIcon do NSIS"
  assert_output_contains "desktop/src-tauri/tauri.conf.json" '"uninstallerIcon": "icons/icon.ico"' \
    "config define uninstallerIcon do NSIS"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" 'MUI_ICON "${INSTALLERICON}"' \
    "template NSIS usa MUI_ICON do instalador"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" 'MUI_UNICON "${UNINSTALLERICON}"' \
    "template NSIS usa MUI_UNICON do desinstalador"
  assert_output_contains "desktop/src-tauri/tauri.conf.json" '"mainBinaryName": "atrium-rust-desktop"' \
    "config fixa mainBinaryName atrium-rust-desktop"
  assert_output_contains "desktop/src-tauri/tauri.conf.json" '"productName": "ATRIUM Rust"' \
    "config usa productName próprio ATRIUM Rust"
  assert_output_contains "$RELEASE_WF" "desktop_windows_x64" \
    "release-installers.yml inclui o instalador desktop no manifesto assinado"
  assert_output_contains "$RELEASE_WF" "hashlib.sha256(desktop_setup.read_bytes())" \
    "release-installers.yml calcula SHA-256 do instalador desktop para o manifesto"
  assert_output_contains "desktop/src-tauri/Cargo.toml" 'atrium-installer = { path = "../../crates/atrium-installer" }' \
    "desktop reutiliza a biblioteca atrium-installer (manifesto Ed25519)"
  assert_output_contains "crates/atrium-installer/src/manifest.rs" "pub desktop_windows_x64: Option<DesktopArtifact>" \
    "manifesto tem campo aditivo opcional desktop_windows_x64"
  assert_output_contains "crates/atrium-installer/src/desktop_update.rs" "pub fn check_for_desktop_update" \
    "atrium-installer expõe verificação de atualização do desktop"
  assert_output_contains "crates/atrium-installer/src/desktop_update.rs" "pub fn stage_desktop_installer" \
    "atrium-installer expõe download/verificação SHA-256 do instalador desktop"
  assert_output_contains "desktop/src-tauri/src/lib.rs" "Verificar atualizações" \
    "bandeja do desktop tem item Verificar atualizações"
  assert_output_contains "desktop/src-tauri/src/lib.rs" "Instalar atualização v" \
    "bandeja do desktop oferece instalar atualização pendente"
  assert_output_contains "desktop/src-tauri/src/lib.rs" "start_startup_check" \
    "desktop checa atualização no início"
  assert_output_contains "desktop/src-tauri/src/desktop_updater.rs" "check_for_desktop_update" \
    "updater do desktop usa a verificação Ed25519 compartilhada"
  assert_output_contains "desktop/src-tauri/src/desktop_updater.rs" "stage_desktop_installer" \
    "updater do desktop usa o staging com SHA-256 compartilhado"
  assert_output_contains "desktop/src-tauri/src/desktop_updater.rs" "with_embedded_release_keys" \
    "updater do desktop usa a chave Ed25519 embutida existente"
  assert_output_contains "desktop/src-tauri/src/desktop_updater.rs" "ATRIUM_DESKTOP_UPDATE_FEED_URL" \
    "updater do desktop aceita feed HTTPS próprio para validação"
  assert_output_contains "desktop/src-tauri/src/desktop_updater.rs" '"/S", "/UPDATE", "/R", "/ARGS"' \
    "updater executa o NSIS em modo silencioso com /UPDATE e /R"
  assert_output_contains "desktop/src-tauri/src/desktop_settings.rs" "CheckUpdatesOnStartup" \
    "checagem no início é configurável no registro próprio do desktop"
  assert_output_contains "desktop/src-tauri/src/desktop_settings.rs" "ATRIUM_DESKTOP_UPDATE_CHECK" \
    "checagem no início pode ser desligada por variável de ambiente"
  assert_output_contains "desktop/src-tauri/nsis/installer.nsi" 'DeleteRegValue HKCU "${ATRIUM_SETTINGS_KEY}" "CheckUpdatesOnStartup"' \
    "desinstalador remove configuração CheckUpdatesOnStartup"
  python3 - <<'PY' && pass "template NSIS sem BOM UTF-8" || fail_test "template NSIS contém BOM UTF-8"
from pathlib import Path
assert not Path("desktop/src-tauri/nsis/installer.nsi").read_bytes().startswith(b"\xef\xbb\xbf")
PY
  assert_output_contains "$RELEASE_WF" "rm -rf desktop/src-tauri/target/release/bundle/nsis" \
    "release-installers.yml limpa bundle NSIS antes de gerar"
  assert_output_contains "$RELEASE_WF" 'COUNT="$(find "$NSIS_DIR"' \
    "release-installers.yml exige exatamente um instalador NSIS"
  # Executa o comando real de SHA256SUMS.txt do workflow sobre arquivos sintéticos.
  SUMS_ROOT="$TMP_DIR/sums"
  mkdir -p "$SUMS_ROOT/final-release"
  for name in atrium-linux-x64.zip atrium-installer-linux-x64 artifact-linux-x64.json LICENSE NOTICE.md manifest.json manifest.signed.json atrium-desktop-windows-x64-setup.exe; do
    printf '%s\n' "$name" >"$SUMS_ROOT/final-release/$name"
  done
  sed -n '/^          ($/,/^          )$/p' "$RELEASE_WF" >"$SUMS_ROOT/sums.sh"
  assert_exit 0 "release-installers.yml gera SHA256SUMS.txt" \
    env -C "$SUMS_ROOT" bash -euo pipefail sums.sh
  for name in atrium-linux-x64.zip atrium-installer-linux-x64 artifact-linux-x64.json LICENSE NOTICE.md manifest.json manifest.signed.json atrium-desktop-windows-x64-setup.exe; do
    assert_output_contains "$SUMS_ROOT/final-release/SHA256SUMS.txt" "  $name" \
      "SHA256SUMS.txt cobre $name"
  done
  # Sem o instalador desktop (job desktop falhou), o CLI continua gerando SHA256SUMS.
  rm -f "$SUMS_ROOT/final-release/atrium-desktop-windows-x64-setup.exe"
  assert_exit 0 "release-installers.yml gera SHA256SUMS.txt sem instalador desktop" \
    env -C "$SUMS_ROOT" bash -euo pipefail sums.sh

  # Executa o gerador real de manifest.json do workflow: campo desktop aditivo
  # quando o instalador existe e ausente quando o job desktop falha.
  MANIFEST_ROOT="$TMP_DIR/manifest"
  mkdir -p "$MANIFEST_ROOT/final-release"
  for plat in windows-x64 windows-arm64 macos-arm64 macos-x64 linux-x64 linux-arm64; do
    python3 - "$MANIFEST_ROOT/final-release/artifact-$plat.json" "$plat" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
plat = sys.argv[2]
path.write_text(json.dumps({
    "sha256": "a" * 64,
    "size_bytes": 123,
    "binary_rel_path": "bin/atrium.exe" if plat.startswith("windows") else "bin/atrium",
    "ui_dir_rel_path": "ui-dist",
}), encoding="utf-8")
PY
  done
  sed -n '/^          python3 - "\$VERSION" "\$CHANNEL" "\$BASE_URL" <<.PY./,/^          PY$/p' "$RELEASE_WF" \
    | sed 's/^          //' > "$MANIFEST_ROOT/manifest_gen.sh"
  printf 'setup desktop sintetico\n' > "$MANIFEST_ROOT/final-release/atrium-desktop-windows-x64-setup.exe"
  assert_exit 0 "release-installers.yml gera manifest.json com desktop" \
    env -C "$MANIFEST_ROOT" VERSION=0.2.0 CHANNEL=stable BASE_URL=https://github.com/ricarossetto/atrium-rust/releases/download/v0.2.0 \
    bash -euo pipefail manifest_gen.sh
  python3 - "$MANIFEST_ROOT/final-release/manifest.json" "$MANIFEST_ROOT/final-release/atrium-desktop-windows-x64-setup.exe" <<'PY' \
    && pass "manifest.json inclui desktop_windows_x64 com URL, SHA-256 e tamanho" \
    || fail_test "manifest.json sem desktop_windows_x64 correto"
import hashlib, json, pathlib, sys
manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
setup = pathlib.Path(sys.argv[2]).read_bytes()
assert manifest["schema_version"] == 1
assert len(manifest["artifacts"]) == 6
assert manifest["desktop_windows_x64"] == {
    "url": "https://github.com/ricarossetto/atrium-rust/releases/download/v0.2.0/atrium-desktop-windows-x64-setup.exe",
    "sha256": hashlib.sha256(setup).hexdigest(),
    "size_bytes": len(setup),
}
PY
  rm -f "$MANIFEST_ROOT/final-release/atrium-desktop-windows-x64-setup.exe"
  assert_exit 0 "release-installers.yml gera manifest.json sem desktop" \
    env -C "$MANIFEST_ROOT" VERSION=0.2.0 CHANNEL=stable BASE_URL=https://github.com/ricarossetto/atrium-rust/releases/download/v0.2.0 \
    bash -euo pipefail manifest_gen.sh
  python3 - "$MANIFEST_ROOT/final-release/manifest.json" <<'PY' \
    && pass "manifest.json sem job desktop não contém desktop_windows_x64" \
    || fail_test "manifest.json sem job desktop contém desktop_windows_x64"
import json, pathlib, sys
manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert "desktop_windows_x64" not in manifest
assert len(manifest["artifacts"]) == 6
PY
else
  fail_test "workflow $RELEASE_WF não encontrado"
fi

echo
if (( FAILED > 0 )); then
  echo "Testes dos scripts de CI: $PASSED passaram, $FAILED falharam." >&2
  exit 1
fi
echo "Testes dos scripts de CI: $PASSED passaram, 0 falharam."
