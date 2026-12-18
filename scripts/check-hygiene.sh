#!/usr/bin/env bash
# Higiene do repositório atrium-rust: falha se houver segredo, arquivo proibido
# ou termo vetado entre os arquivos versionados (`git ls-files`).
#
# Uso:
#   bash scripts/check-hygiene.sh [--help]
#
# Verificações (somente arquivos versionados; conteúdo e tamanho conferidos
# tanto no índice quanto no working tree):
#   1. `.env` ou `.env.*` versionado;
#   2. chaves/certificados privados: extensões .pem, .key, .pfx, .p12, .p8,
#      .jks, .keystore e cabeçalho de chave privada PEM em arquivo texto;
#   3. arquivo versionado maior que 5 MiB (5.242.880 bytes). Exceção explícita:
#      ícones justificados em desktop/src-tauri/icons/ com extensões .png,
#      .ico, .icns, .jpg, .jpeg ou .webp;
#   4. diretórios target/ ou node_modules/ versionados;
#   5. tokens óbvios (GitHub, GitLab, AWS, Google API, Slack, OpenAI, npm,
#      PyPI e JWT) em arquivo texto;
#   6. termo proibido derivado da raiz `can[oô]nic` (busca por regex, sem
#      escrever o adjetivo por extenso) no conteúdo e no caminho dos arquivos.
#
# Saída em pt-BR e sem imprimir o conteúdo das linhas encontradas (para não
# vazar segredos em logs). Códigos: 0 = limpo; 1 = violação; 2 = erro de
# uso/ambiente (por exemplo, fora de um repositório git).
set -euo pipefail

usage() {
  cat <<'EOF'
Uso: bash scripts/check-hygiene.sh [--help]

Verifica os arquivos versionados (git ls-files) e falha (código 1) se encontrar:
  - .env ou .env.* versionado;
  - chave/certificado privado (.pem, .key, .pfx, .p12, .p8, .jks, .keystore
    ou cabeçalho PEM de chave privada);
  - arquivo acima de 5 MiB (exceção: ícones em desktop/src-tauri/icons/ com
    extensão .png, .ico, .icns, .jpg, .jpeg ou .webp);
  - diretório target/ ou node_modules/ versionado;
  - tokens óbvios em arquivo texto;
  - termo proibido derivado da raiz `can[oô]nic` (regex) em arquivo ou caminho.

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
TOKEN_REGEX='(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})'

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
    .env|.env.*)
      fail "arquivo de ambiente versionado: $file"
      ;;
  esac

  case "$lower" in
    *.pem|*.key|*.pfx|*.p12|*.p8|*.jks|*.keystore)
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
scan_content "termo proibido (raiz vetada)" "$FORBIDDEN_TERM_REGEX"

TOTAL=${#TRACKED_FILES[@]}

if (( FAILURES > 0 )); then
  echo "Higiene FALHOU: $FAILURES problema(s) em $TOTAL arquivo(s) versionado(s)." >&2
  exit 1
fi

echo "Higiene OK: $TOTAL arquivo(s) versionado(s) verificado(s)."
