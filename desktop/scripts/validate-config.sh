#!/usr/bin/env bash
# Valida os JSON do desktop (tauri.conf.json e capabilities) e confere os
# caminhos/valores declarados no config (frontendDist, resources, ícones).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SRC_TAURI="${DESKTOP_DIR}/src-tauri"

echo "== python3 -m json.tool: tauri.conf.json =="
python3 -m json.tool "${SRC_TAURI}/tauri.conf.json" >/dev/null

echo "== python3 -m json.tool: capabilities/default.json =="
python3 -m json.tool "${SRC_TAURI}/capabilities/default.json" >/dev/null

python3 - "${SRC_TAURI}" <<'PY'
import json
import sys
from pathlib import Path

src_tauri = Path(sys.argv[1])
conf = json.loads((src_tauri / "tauri.conf.json").read_text(encoding="utf-8"))
cap = json.loads((src_tauri / "capabilities" / "default.json").read_text(encoding="utf-8"))

assert conf["productName"] == "ATRIUM", "productName deve ser ATRIUM"
assert conf["version"], "version ausente"
assert conf["identifier"] and conf["identifier"] != "br.adv.atriumsenda", "identifier próprio obrigatório"

frontend = (src_tauri / conf["build"]["frontendDist"]).resolve()
assert frontend.is_dir(), f"frontendDist inexistente: {frontend}"

icons = conf["bundle"]["icon"]
assert icons, "bundle.icon vazio"
for icon in icons:
    path = (src_tauri / icon).resolve()
    assert path.is_file(), f"ícone ausente: {icon}"

resources = conf["bundle"].get("resources", {})
assert resources, "bundle.resources ausente"
for source in resources:
    path = (src_tauri / source).resolve()
    assert path.exists(), f"recurso ausente: {source}"

assert cap["identifier"] == "default", "capability default ausente"
assert "main" in cap["windows"], "capability não cobre a janela main"
assert "shell:allow-open" not in cap["permissions"], "shell plugin removido; permissão não deve existir"

print(f"Configuração desktop válida: {conf['productName']} {conf['version']} ({conf['identifier']})")
PY
