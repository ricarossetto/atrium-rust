#!/usr/bin/env bash
# Valida os JSON do desktop (tauri.conf.json e capabilities) e confere os
# caminhos/valores declarados no config (frontendDist, resources, ícones).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SRC_TAURI="${DESKTOP_DIR}/src-tauri"

PYTHON=()
if command -v python3 >/dev/null 2>&1; then
  PYTHON=(python3)
elif command -v python >/dev/null 2>&1; then
  PYTHON=(python)
elif command -v py >/dev/null 2>&1; then
  PYTHON=(py -3)
else
  echo "ERRO: python3/python/py não encontrado para validar o config desktop." >&2
  exit 1
fi

echo "== ${PYTHON[*]} -m json.tool: tauri.conf.json =="
"${PYTHON[@]}" -m json.tool "${SRC_TAURI}/tauri.conf.json" >/dev/null

echo "== ${PYTHON[*]} -m json.tool: capabilities/default.json =="
"${PYTHON[@]}" -m json.tool "${SRC_TAURI}/capabilities/default.json" >/dev/null

"${PYTHON[@]}" - "${SRC_TAURI}" <<'PY'
import json
import sys
from pathlib import Path

src_tauri = Path(sys.argv[1])
conf = json.loads((src_tauri / "tauri.conf.json").read_text(encoding="utf-8"))
cap = json.loads((src_tauri / "capabilities" / "default.json").read_text(encoding="utf-8"))

assert conf["productName"] == "ATRIUM Rust", "productName próprio deve ser ATRIUM Rust (não colidir com ATRIUM legado/Pro)"
assert conf.get("mainBinaryName") == "atrium-rust-desktop", "mainBinaryName deve ser atrium-rust-desktop"
assert conf["version"], "version ausente"
assert conf["identifier"] and conf["identifier"] != "br.adv.atriumsenda", "identifier próprio obrigatório"
assert conf["identifier"] == "br.adv.atrium.rust", "identifier deve ser br.adv.atrium.rust"
assert conf["bundle"].get("publisher") == "ATRIUM Rust", "publisher deve ser ATRIUM Rust (evita Software\\ATRIUM legado/Pro)"

frontend = (src_tauri / conf["build"]["frontendDist"]).resolve()
assert frontend.is_dir(), f"frontendDist inexistente: {frontend}"
assert (frontend / "index.html").is_file(), f"frontendDist sem index.html: {frontend}"

icons = conf["bundle"]["icon"]
assert icons, "bundle.icon vazio"
for icon in icons:
    path = (src_tauri / icon).resolve()
    assert path.is_file(), f"ícone ausente: {icon}"

csp = conf["app"]["security"].get("csp", "")
for directive in ("object-src 'none'", "base-uri 'self'", "frame-ancestors 'none'"):
    assert directive in csp, f"CSP deve incluir {directive}"

windows_cfg = conf["bundle"].get("windows", {})
assert windows_cfg.get("bundleVCRuntime") is True, "bundle.windows.bundleVCRuntime deve ser true"
nsis = windows_cfg.get("nsis", {})
assert nsis.get("installMode") == "currentUser", "NSIS installMode deve ser currentUser"
assert "PortugueseBR" in nsis.get("languages", []), "NSIS deve incluir PortugueseBR"
template = nsis.get("template")
assert template == "nsis/installer.nsi", "bundle.windows.nsis.template deve apontar para nsis/installer.nsi"
template_path = (src_tauri / template).resolve()
assert template_path.is_file(), f"template NSIS ausente: {template}"
template_raw = template_path.read_bytes()
assert not template_raw.startswith(b"\xef\xbb\xbf"), "template NSIS deve ser UTF-8 sem BOM (Tauri adiciona o BOM ao renderizar)"
template_text = template_raw.decode("utf-8")
for marker in (
    "AtriumOptionsPage",
    "Autostart",
    "MinimizeToTray",
    "CheckUpdatesOnStartup",
    "--autostart",
    "Software\\br.adv.atrium.rust\\Desktop",
    "CopyFiles /SILENT \"$INSTDIR\\*.dll\" \"$INSTDIR\\bin\"",
):
    assert marker in template_text, f"template NSIS não contém {marker}"

resources = conf["bundle"].get("resources", {})
assert resources, "bundle.resources ausente"
assert "../resources/bin" in resources, "bundle.resources deve mapear ../resources/bin"
assert resources.get("../ui-dist") == "ui-dist", "bundle.resources deve mapear ../ui-dist -> ui-dist"
for source in resources:
    path = (src_tauri / source).resolve()
    if source == "../ui-dist" and not path.exists():
        print("Info: desktop/ui-dist ainda não gerado (checkout limpo); build-desktop.sh gera via build-ui.sh.")
        continue
    assert path.exists(), f"recurso ausente: {source}"

assert cap["identifier"] == "default", "capability default ausente"
assert "main" in cap["windows"], "capability não cobre a janela main"
assert "shell:allow-open" not in cap["permissions"], "shell plugin removido; permissão não deve existir"

desktop_dir = src_tauri.parent
repo_root = desktop_dir.parent
ui_candidates = [
    desktop_dir / "ui-dist",
    repo_root / "crates" / "atrium-ui" / "dist",
]
found_ui = next((p for p in ui_candidates if (p / "index.html").is_file()), None)
if found_ui is not None:
    print(f"UI WASM pronta para ATRIUM_STATIC_DIR: {found_ui}")
else:
    print("Info: nenhum bundle UI WASM encontrado ainda (desktop/ui-dist ou crates/atrium-ui/dist); rode desktop/scripts/build-ui.sh quando precisar servir a UI.")

print(f"Configuração desktop válida: {conf['productName']} {conf['version']} ({conf['identifier']})")
PY
