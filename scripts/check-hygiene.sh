#!/usr/bin/env bash
# Higiene do repositório atrium-rust: falha se houver segredo, arquivo proibido
# ou termo vetado entre os arquivos versionados (`git ls-files`).
#
# Uso:
#   bash scripts/check-hygiene.sh [--help]
#
# Verificações (somente arquivos versionados; conteúdo e tamanho conferidos
# tanto no índice quanto no working tree):
#   1. `.env`, `.env.*`, `atrium.env`, `runtime.env` ou `*.env` versionado;
#   2. chaves/certificados privados: extensões .pem, .key, .pfx, .p12, .p8,
#      .pkcs8, .jks, .keystore e cabeçalho de chave privada PEM em arquivo texto;
#   3. arquivo versionado maior que 5 MiB (5.242.880 bytes). Exceção explícita:
#      ícones justificados em desktop/src-tauri/icons/ com extensões .png,
#      .ico, .icns, .jpg, .jpeg ou .webp;
#   4. diretórios target/ ou node_modules/ versionados;
#   5. tokens óbvios (GitHub, GitLab, AWS, Google API, Slack, OpenAI, npm,
#      PyPI e JWT) em arquivo texto;
#   6. termo proibido derivado da raiz `can[oô]nic` (busca por regex, sem
#      escrever o adjetivo por extenso) no conteúdo e no caminho dos arquivos;
#   7. identificadores reais bloqueados (número de processo e registro
#      profissional), comparados por prefixo de SHA-256, com ou sem pontuação,
#      no conteúdo e no caminho dos arquivos;
#   8. caminho interno da máquina de desenvolvimento (`/home/<usuário interno>`).
#
# ATRIUM_HYGIENE_EXTRA_HASHES acrescenta itens `<dígitos>:<prefixo hex>`,
# separados por espaço, à lista do item 7. Nunca remove os itens embutidos.
#
# Saída em pt-BR e sem imprimir o conteúdo das linhas encontradas (para não
# vazar segredos em logs). Códigos: 0 = limpo; 1 = violação; 2 = erro de
# uso/ambiente (por exemplo, fora de um repositório git).
set -euo pipefail

usage() {
  cat <<'EOF'
Uso: bash scripts/check-hygiene.sh [--help]

Verifica os arquivos versionados (git ls-files) e falha (código 1) se encontrar:
  - .env, .env.*, atrium.env, runtime.env ou *.env versionado;
  - chave/certificado privado (.pem, .key, .pfx, .p12, .p8, .pkcs8, .jks,
    .keystore ou cabeçalho PEM de chave privada);
  - arquivo acima de 5 MiB (exceção: ícones em desktop/src-tauri/icons/ com
    extensão .png, .ico, .icns, .jpg, .jpeg ou .webp);
  - diretório target/ ou node_modules/ versionado;
  - tokens óbvios e atribuições de chave/segredo de ambiente (ATRIUM_*/AUTH_*) em arquivo texto;
  - termo proibido derivado da raiz `can[oô]nic` (regex) em arquivo ou caminho;
  - identificador real bloqueado (comparado por prefixo de SHA-256);
  - caminho interno da máquina de desenvolvimento.

Códigos de saída: 0 = limpo, 1 = violação, 2 = erro de uso/ambiente.
EOF
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  "")
    ;;
  *)
    echo "ERRO: opção desconhecida: $1" >&2
    usage >&2
    exit 2
    ;;
esac

cd "$(dirname "$0")/.."

if ! command -v git >/dev/null 2>&1; then
  echo "ERRO: git não encontrado no PATH." >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERRO: python3 não encontrado no PATH." >&2
  exit 2
fi

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "ERRO: este script precisa rodar dentro de um repositório git." >&2
  exit 2
fi

TRACKED_FILES=()
while IFS= read -r -d '' file; do
  TRACKED_FILES+=("$file")
done < <(git ls-files -z)

LARGE_LIMIT=$((5 * 1024 * 1024))
FORBIDDEN_TERM_REGEX='can[oô]nic'
PRIVATE_KEY_HEADER_REGEX='-----BEGIN ([A-Z]+ )?PRIVATE KEY-----'
ENV_SECRET_REGEX="(ATRIUM|AUTH)_(ENCRYPTION_KEY|SESSION_SECRET)[[:space:]]*=[[:space:]]*[\"']?[A-Za-z0-9+/=_-]{32,}"
TOKEN_REGEX='(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})'

# Colchetes evitam que o próprio script contenha o caminho vetado.
INTERNAL_PATH_REGEX='/home/[o]rca'

# Identificadores reais bloqueados: `<quantidade de dígitos>:<prefixo SHA-256>`.
# O prefixo é truncado de propósito. O espaço de valores possíveis é pequeno e um
# digest completo permitiria recuperar o número por força bruta; o prefixo curto
# corresponde a muitos valores e não identifica nenhum. Em falso positivo, troque
# o dado sintético por outro.
BLOCKED_ID_HASHES="20:1b3aba 17:c17359 6:b6b"
BLOCKED_ID_HASHES+=" ${ATRIUM_HYGIENE_EXTRA_HASHES:-}"

FAILURES=0
declare -A REPORTED_CONTENT=()

fail() {
  echo "FALHA: $*" >&2
  FAILURES=$((FAILURES + 1))
}

# Procura um regex ERE no conteúdo dos arquivos versionados (índice e working
# tree) e informa apenas os caminhos encontrados (não imprime a linha, para não
# vazar segredos).
scan_content() {
  local message="$1"
  local pattern="$2"
  local output status file key
  local mode

  for mode in working cached; do
    set +e
    if [[ "$mode" == "cached" ]]; then
      output=$(git grep --cached -I -l -i -E -- "$pattern" 2>&1)
    else
      output=$(git grep -I -l -i -E -- "$pattern" 2>&1)
    fi
    status=$?
    set -e

    case "$status" in
      0)
        while IFS= read -r file; do
          [[ -n "$file" ]] || continue
          key="$message::$file"
          if [[ -z "${REPORTED_CONTENT[$key]:-}" ]]; then
            REPORTED_CONTENT[$key]=1
            fail "$message em $file"
          fi
        done <<< "$output"
        ;;
      1)
        ;;
      *)
        echo "ERRO: git grep falhou (código $status): $output" >&2
        exit 2
        ;;
    esac
  done
}

for file in "${TRACKED_FILES[@]}"; do
  lower="${file,,}"
  base="${lower##*/}"

  case "$base" in
    .env|.env.*|*.env)
      fail "arquivo de ambiente versionado: $file"
      ;;
  esac

  case "$lower" in
    *.pem|*.key|*.pfx|*.p12|*.p8|*.pkcs8|*.jks|*.keystore)
      fail "possível chave/certificado privado versionado: $file"
      ;;
  esac

  case "/$lower/" in
    */target/*|*/node_modules/*)
      fail "diretório de build/dependências versionado: $file"
      ;;
  esac

  index_size=$(git cat-file -s ":$file" 2>/dev/null || echo 0)
  work_size=0
  if [[ -f "$file" && ! -L "$file" ]]; then
    work_size=$(stat -c '%s' -- "$file" 2>/dev/null || wc -c < "$file")
  fi
  size="$index_size"
  if (( work_size > size )); then
    size="$work_size"
  fi
  if (( size > LARGE_LIMIT )); then
    case "$lower" in
      desktop/src-tauri/icons/*.png|desktop/src-tauri/icons/*.ico|desktop/src-tauri/icons/*.icns|desktop/src-tauri/icons/*.jpg|desktop/src-tauri/icons/*.jpeg|desktop/src-tauri/icons/*.webp)
        # Exceção documentada: ícones binários justificados da casca desktop.
        ;;
      *)
        fail "arquivo versionado acima de 5 MiB (${size} bytes): $file"
        ;;
    esac
  fi

  if [[ "$lower" =~ $FORBIDDEN_TERM_REGEX ]]; then
    fail "caminho de arquivo versionado contém termo proibido: $file"
  fi
done

scan_content "cabeçalho de chave privada PEM" "$PRIVATE_KEY_HEADER_REGEX"
scan_content "token/segredo óbvio" "$TOKEN_REGEX"
scan_content "chave/segredo de ambiente" "$ENV_SECRET_REGEX"
# A API padrão de resolução final de caminho do Rust contém a raiz vetada por
# coincidência. Só essa chamada exata é permitida; o resto da linha continua
# sujeito à mesma regra. O token é montado em duas partes para o próprio script
# não conter o termo.
ALLOWED_PATH_API="std::fs::canoni""calize"

scan_forbidden_term() {
  local message="termo proibido (raiz vetada)"
  local output status file key mode body

  for mode in working cached; do
    set +e
    if [[ "$mode" == "cached" ]]; then
      output=$(git grep --cached -I -l -i -E -- "$FORBIDDEN_TERM_REGEX" 2>&1)
    else
      output=$(git grep -I -l -i -E -- "$FORBIDDEN_TERM_REGEX" 2>&1)
    fi
    status=$?
    set -e

    case "$status" in
      0)
        while IFS= read -r file; do
          [[ -n "$file" ]] || continue
          if [[ "$mode" == "cached" ]]; then
            body=$(git show ":$file")
          else
            body=$(cat -- "$file")
          fi
          if sed "s|$ALLOWED_PATH_API||g" <<<"$body" | grep -I -q -i -E -- "$FORBIDDEN_TERM_REGEX"; then
            key="$message::$file"
            if [[ -z "${REPORTED_CONTENT[$key]:-}" ]]; then
              REPORTED_CONTENT[$key]=1
              fail "$message em $file"
            fi
          fi
        done <<< "$output"
        ;;
      1)
        ;;
      *)
        echo "ERRO: git grep falhou (código $status): $output" >&2
        exit 2
        ;;
    esac
  done
}

scan_forbidden_term
scan_content "caminho interno da máquina de desenvolvimento" "$INTERNAL_PATH_REGEX"

# Identificadores bloqueados: lê índice e working tree e informa só o arquivo.
scan_blocked_ids() {
  local output file
  if ! output=$(python3 -I - "$BLOCKED_ID_HASHES" <<'PY'
import hashlib
import os
import re
import subprocess
import sys

blocked = {}
for item in sys.argv[1].split():
    match = re.fullmatch(r"([1-9][0-9]?):([0-9a-f]{3,64})", item)
    if not match:
        sys.exit("item de hash inválido (esperado <dígitos>:<prefixo hex>)")
    blocked.setdefault(int(match[1]), set()).add(match[2])

# Números longos: grupos ligados por pontuação simples (ex.: 0000000-00.0000.0.00.0000).
RUN = re.compile(rb"[0-9]+(?:[.\-/ ][0-9]+)*")
# Números curtos: só o número isolado, com ou sem ponto de milhar e zeros à esquerda.
SHORT = re.compile(rb"(?<![0-9])[0-9]{1,3}(?:\.[0-9]{3})+(?![0-9])|(?<![0-9])[0-9]+(?![0-9])")
LONG_MIN = 14


def is_blocked(digits, size):
    digest = hashlib.sha256(digits).hexdigest()
    return any(digest.startswith(prefix) for prefix in blocked[size])


def has_blocked_id(data):
    long_sizes = [size for size in blocked if size >= LONG_MIN]
    short_sizes = [size for size in blocked if size < LONG_MIN]
    seen = set()
    for match in RUN.finditer(data):
        digits = re.sub(rb"[^0-9]", b"", match[0])
        for size in long_sizes:
            for start in range(len(digits) - size + 1):
                window = digits[start : start + size]
                if window not in seen:
                    seen.add(window)
                    if is_blocked(window, size):
                        return True
    for match in SHORT.finditer(data):
        digits = match[0].replace(b".", b"")
        for size in short_sizes:
            extra = len(digits) - size
            if 0 <= extra <= 4 and not digits[:extra].strip(b"0"):
                value = digits[extra:]
                if value not in seen:
                    seen.add(value)
                    if is_blocked(value, size):
                        return True
    return False


def is_text(data):
    return b"\0" not in data[:8000]


found = set()
entries = []
listing = subprocess.run(["git", "ls-files", "-s", "-z"], check=True, capture_output=True).stdout
for raw in listing.split(b"\0"):
    if raw:
        meta, name = raw.split(b"\t", 1)
        mode, oid, _stage = meta.split()
        if mode != b"160000":
            entries.append((oid, name))

batch = subprocess.run(
    ["git", "cat-file", "--batch"],
    input=b"".join(oid + b"\n" for oid, _ in entries),
    check=True,
    capture_output=True,
).stdout
offset = 0
for oid, name in entries:
    end = batch.index(b"\n", offset)
    header = batch[offset:end].split()
    if len(header) != 3 or header[0] != oid:
        sys.exit("resposta inesperada de git cat-file")
    size = int(header[2])
    data = batch[end + 1 : end + 1 + size]
    offset = end + 1 + size + 1
    if has_blocked_id(name) or (is_text(data) and has_blocked_id(data)):
        found.add(name)
        continue
    if os.path.isfile(name) and not os.path.islink(name):
        with open(name, "rb") as handle:
            current = handle.read()
        if current != data and is_text(current) and has_blocked_id(current):
            found.add(name)

for name in sorted(found):
    sys.stdout.write(name.decode("utf-8", "backslashreplace").replace("\n", "\\n") + "\n")
PY
  ); then
    echo "ERRO: falha ao verificar identificadores bloqueados." >&2
    exit 2
  fi
  while IFS= read -r file; do
    [[ -n "$file" ]] || continue
    fail "identificador real bloqueado em $file"
  done <<< "$output"
}
scan_blocked_ids

TOTAL=${#TRACKED_FILES[@]}

if (( FAILURES > 0 )); then
  echo "Higiene FALHOU: $FAILURES problema(s) em $TOTAL arquivo(s) versionado(s)." >&2
  exit 1
fi

echo "Higiene OK: $TOTAL arquivo(s) versionado(s) verificado(s)."
