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
assert nsis.get("installerIcon") == "icons/icon.ico", "NSIS installerIcon deve ser icons/icon.ico"
assert nsis.get("uninstallerIcon") == "icons/icon.ico", "NSIS uninstallerIcon deve ser icons/icon.ico"
for icon_key in ("installerIcon", "uninstallerIcon"):
    icon_path = (src_tauri / nsis[icon_key]).resolve()
    assert icon_path.is_file(), f"{icon_key} inexistente: {nsis[icon_key]}"

ico = (src_tauri / "icons" / "icon.ico").read_bytes()
assert len(ico) >= 6 and ico[:2] == b"\x00\x00" and ico[2:4] == b"\x01\x00", "icon.ico inválido"
ico_count = int.from_bytes(ico[4:6], "little")
assert ico_count >= 6, f"icon.ico deve ter tamanhos múltiplos (16/24/32/48/64/256); encontrado {ico_count}"
ico_sizes = set()
for idx in range(ico_count):
    entry = ico[6 + idx * 16 : 6 + (idx + 1) * 16]
    assert len(entry) == 16, "entrada ICO truncada"
    width = entry[0] or 256
    height = entry[1] or 256
    ico_sizes.add((width, height))
for required in ((16, 16), (32, 32), (48, 48), (256, 256)):
    assert required in ico_sizes, f"icon.ico sem tamanho {required[0]}x{required[1]}: {sorted(ico_sizes)}"
template_path = (src_tauri / template).resolve()
assert template_path.is_file(), f"template NSIS ausente: {template}"
template_raw = template_path.read_bytes()
assert not template_raw.startswith(b"\xef\xbb\xbf"), "template NSIS deve ser UTF-8 sem BOM (Tauri adiciona o BOM ao renderizar)"
def _normalize_nsis_newlines(text):
    return text.replace("\r\n", "\n").replace("\r", "\n")
# No Windows o checkout pode trazer CRLF (sem eol=lf para .nsi); toda a
# análise e o interpretador abaixo comparam literais multi-linha em LF.
template_text = _normalize_nsis_newlines(template_raw.decode("utf-8"))
assert "\r" not in template_text, "template NSIS deve ser normalizado para LF antes da análise"
for marker in (
    "AtriumOptionsPage",
    "Autostart",
    "MinimizeToTray",
    "CheckUpdatesOnStartup",
    "--autostart",
    "Software\\br.adv.atrium.rust\\Desktop",
    'MUI_ICON "${INSTALLERICON}"',
    'MUI_UNICON "${UNINSTALLERICON}"',
    "AtriumInstallRuntimeDlls",
    "AtriumCheckInstallDir",
    "AtriumDetectOwnRun",
    "AtriumMarkerIsOwn",
    "ATRIUM_RUST_INSTALL_V1",
    "ATRIUM_RUST_INSTALL_V2",
    "FileReadUTF16LE",
    "FileWriteUTF16LE",
    "AtriumBackupExisting",
    "AtriumRollbackInstall",
    "AtriumRollbackFailedPath",
    "AtriumMarkRollbackFailed",
    "rollback-failed.txt",
    "AtriumCompareFiles",
    "AtriumPromotePath",
    "AtriumRefreshShortcutIcon",
    "AtriumCreateOrUpdateStartMenuShortcutOwn",
    "AtriumCreateDesktopShortcut",
    "AtriumCheckShortcutTarget",
    "AtriumWritePresence",
    "AtriumLaunch",
    "AtriumIsElevated",
    "AtriumPresenceMap",
    "AtriumHashFile",
    "AtriumStageDir",
    "AtriumCleanupStage",
    ".onInstFailed",
    "AtriumMarkerV1ExpectedAnsi",
    "AtriumMarkerExtra",
    "AtriumMarkerV1Match",
    "AtriumStageCleanupFailed",
    "AtriumDiagnosticFailed",
    "AtriumRollbackReason",
    "AtriumRollbackDiagText",
    "AtriumBackupCleanupFailed",
    "AtriumRuntimeTmpCleanupFailed",
    "AtriumModificationObserved",
    "AtriumCleanupBackupDir",
    "AtriumExitCode",
    "AtriumWriteFailureLog",
    "atrium-rust-install-failure.log",
    "atrium-rust-commit-leftover.log",
    "atrium-rust-launch-failure.log",
    "atrium-rust-shortcut-refresh.log",
    "instalacao_confirmada_com_sobras",
    "AtriumPromotePath",
    "SetOverwrite try",
    "nsExec::ExecToStack",
    "AtriumIsActiveInstall",
    "!insertmacro AtriumCheckCollisionPath \"$INSTDIR\\\\{{this.[1]}}\"",
    "!insertmacro AtriumBackupPath \"$INSTDIR\\\\{{this.[1]}}\"",
    "!insertmacro AtriumRestorePath \"$INSTDIR\\\\{{this.[1]}}\"",
    "vcruntime140.dll",
    "msvcp140_atomic_wait.dll",
):
    assert marker in template_text, f"template NSIS não contém {marker}"
for forbidden in (
    "CopyFiles /SILENT \"$INSTDIR\\*.dll\" \"$INSTDIR\\bin\"",
    "Delete \"$INSTDIR\\bin\\*.dll\"",
    "AtriumDeleteTempRuntimeDll",
    ".atrium-tmp",
):
    assert forbidden not in template_text, f"template NSIS ainda usa operação ampla em DLLs: {forbidden}"
import re as _re
assert not _re.search(r"(?<!\\)\\\{\{", template_text), (
    "expressão Handlebars escapada com barra única no template; use barra dupla"
)
cleanup_backup_body = template_text.split("Function AtriumCleanupBackupDir", 1)[1].split("FunctionEnd", 1)[0]
assert 'RMDir /r "$AtriumBackupDir"' in cleanup_backup_body
assert r'${If} ${FileExists} "$AtriumBackupDir"' in cleanup_backup_body
assert '$AtriumBackupCleanupFailed 1' in cleanup_backup_body
assert 'StrCpy $AtriumBackupDir ""' in cleanup_backup_body
assert 'StrCpy $AtriumBackupCleanupFailed 0' in cleanup_backup_body
assert (
    cleanup_backup_body.index('RMDir /r "$AtriumBackupDir"')
    < cleanup_backup_body.index(r'${If} ${FileExists} "$AtriumBackupDir"')
    < cleanup_backup_body.index('StrCpy $AtriumBackupDir ""')
), "remoção do backup deve conferir existência antes de limpar o caminho"
assert template_text.count('RMDir /r "$AtriumBackupDir"') == 1, (
    "remoção do backup deve ficar centralizada em AtriumCleanupBackupDir"
)
cleanup_rt_body = template_text.split("Function AtriumCleanupRuntimeTmp", 1)[1].split("FunctionEnd", 1)[0]
assert 'RMDir /r "$AtriumRuntimeTmpDir"' in cleanup_rt_body
assert r'${If} ${FileExists} "$AtriumRuntimeTmpDir"' in cleanup_rt_body
assert '$AtriumRuntimeTmpCleanupFailed 1' in cleanup_rt_body
assert 'StrCpy $AtriumRuntimeTmpDir ""' in cleanup_rt_body
assert 'StrCpy $AtriumRuntimeTmpCleanupFailed 0' in cleanup_rt_body
assert (
    cleanup_rt_body.index('RMDir /r "$AtriumRuntimeTmpDir"')
    < cleanup_rt_body.index(r'${If} ${FileExists} "$AtriumRuntimeTmpDir"')
    < cleanup_rt_body.index('StrCpy $AtriumRuntimeTmpDir ""')
), "remoção do runtime tmp deve conferir existência antes de limpar o caminho"
rollback_body = template_text.split("Function AtriumRollbackInstall", 1)[1].split("FunctionEnd", 1)[0]
assert '$AtriumRollbackFailed = 0' in rollback_body, "rollback deve condicionar limpeza ao sucesso"
assert 'Call AtriumCleanupBackupDir' in rollback_body and "rollback-failed.txt" in rollback_body
assert rollback_body.index('$AtriumRollbackFailed = 0') < rollback_body.index('Call AtriumCleanupBackupDir')
assert rollback_body.index('Call AtriumCleanupBackupDir') < rollback_body.index("rollback-failed.txt")
fail_body = template_text.split("Function AtriumFailInstall", 1)[1].split("FunctionEnd", 1)[0]
assert fail_body.index('$AtriumRollbackFailed = 0') < fail_body.index("Call AtriumLaunch")
assert '$AtriumRelaunchOld = 1' in fail_body
assert fail_body.index('StrCpy $AtriumModificationObserved $AtriumModificationStarted') < fail_body.index('Call AtriumRollbackInstall')
commit_body = template_text.split("Function AtriumCommitInstall", 1)[1].split("FunctionEnd", 1)[0]
assert commit_body.index('StrCpy $AtriumModificationObserved $AtriumModificationStarted') < commit_body.index('Call AtriumCleanupRuntimeTmp')
assert 'Call AtriumCleanupRuntimeTmp' in commit_body and 'Call AtriumCleanupStage' in commit_body and 'Call AtriumCleanupBackupDir' in commit_body
assert 'instalacao_confirmada_com_sobras' in commit_body and 'atrium-rust-commit-leftover.log' in commit_body
assert 'Call AtriumWriteFailureLog' in commit_body and 'SetErrorLevel 4' in commit_body
assert 'Call AtriumFailInstall' not in commit_body and 'AtriumRollbackInstall' not in commit_body, (
    "sobras após sucesso não podem acionar rollback nem invalidar a instalação confirmada"
)
assert commit_body.index('Call AtriumCleanupBackupDir') < commit_body.index('StrCpy $AtriumExitCode 4') < commit_body.index('Call AtriumWriteFailureLog')
log_body = template_text.split("Function AtriumWriteFailureLog", 1)[1].split("FunctionEnd", 1)[0]
assert r'FileOpen $AtriumMarkerHandle "$TEMP\atrium-rust-install-failure.log" w' in log_body
assert 'modification=$AtriumModificationObserved' in log_body
assert 'runtime_tmp_cleanup_failed=$AtriumRuntimeTmpCleanupFailed' in log_body
assert 'backup=$AtriumBackupDir' in log_body and 'stage=$AtriumStageDir' in log_body and 'runtime_tmp=$AtriumRuntimeTmpDir' in log_body
prep_fail_body = template_text.split('Call AtriumBackupExisting', 1)[1].split('Call AtriumFailInstall', 1)[0]
assert 'Call AtriumCleanupBackupDir' in prep_fail_body
assert 'RMDir /r "$AtriumBackupDir"' not in prep_fail_body
assert prep_fail_body.index('Call AtriumCleanupBackupDir') < prep_fail_body.index('StrCpy $AtriumStageDir ""')
section_install = template_text.split("Section Install", 1)[1].split("SectionEnd", 1)[0]
assert section_install.index('StrCpy $AtriumRelaunchOld $AtriumInstallRecognized') < section_install.index('Call AtriumBackupExisting')
assert section_install.count('Call AtriumFailInstall') >= 5, "falhas nativas de File/WriteUninstaller devem chamar AtriumFailInstall"
assert section_install.count('StrCpy $AtriumModificationStarted 1') == 1
arm_pos = section_install.index('StrCpy $AtriumModificationStarted 1')
assert section_install.index('SetOutPath "$AtriumStageDir"') < section_install.index('!insertmacro AtriumPromotePath')
assert section_install.index('SetOutPath "$AtriumStageDir"') < section_install.index('File /oname=${MAINBINARYNAME}.exe')
assert section_install.index('File /oname=${MAINBINARYNAME}.exe') < arm_pos
assert section_install.rfind('File /a "/oname=') < arm_pos
assert arm_pos < section_install.index('!insertmacro AtriumPromotePath')
assert section_install.index('StrCpy $AtriumModificationStarted 1') < section_install.index('!insertmacro AtriumPromotePath')
failed_body = template_text.split("Function .onInstFailed", 1)[1].split("FunctionEnd", 1)[0]
assert 'Call AtriumFailInstall' in failed_body
cleanup_body = template_text.split("Function AtriumCleanupStage", 1)[1].split("FunctionEnd", 1)[0]
assert 'SetOutPath "$TEMP"' in cleanup_body and cleanup_body.index('SetOutPath "$TEMP"') < cleanup_body.index('RMDir /r "$AtriumStageDir"')
assert '${If} ${FileExists} "$AtriumStageDir"' in cleanup_body and '$AtriumStageCleanupFailed 1' in cleanup_body
rollback_body2 = rollback_body
assert rollback_body2.count('FileWriteUTF16LE') == 1 and 'StrCpy $AtriumDiagnosticFailed 1' in rollback_body2
fail_body2 = fail_body
assert 'Call AtriumCleanupStage' in fail_body2 and 'Call AtriumCleanupBackupDir' in fail_body2
assert 'RMDir /r "$AtriumBackupDir"' not in fail_body2
assert '$AtriumBackupCleanupFailed = 1' in fail_body2 and 'O backup temporário não pôde ser removido; remova-o manualmente.' in fail_body2
assert '$AtriumRuntimeTmpCleanupFailed = 1' in fail_body2 and 'O temporário de runtime não pôde ser removido; remova-o manualmente.' in fail_body2
assert '$AtriumStageCleanupFailed = 1' in fail_body2 and 'A área temporária do staging não pôde ser removida' in fail_body2
assert 'Call AtriumWriteFailureLog' in fail_body2 and 'SetErrorLevel $AtriumExitCode' in fail_body2
assert 'StrCpy $AtriumModificationStarted 1' not in fail_body2
assert fail_body2.index('StrCpy $AtriumExitCode 2') < fail_body2.index('StrCpy $AtriumExitCode 3') < fail_body2.index('StrCpy $AtriumExitCode 4')
legacy_bin = template_text.split('ReadRegStr $OldMainBinaryName', 1)[1].split('WriteRegStr SHCTX "${UNINSTKEY}" "MainBinaryName"', 1)[0]
assert '$OldMainBinaryName != "${PRODUCTNAME}.exe"' in legacy_bin
assert legacy_bin.index('$OldMainBinaryName != "${PRODUCTNAME}.exe"') < legacy_bin.index('StrCpy $OldMainBinaryName ""')
assert '$AtriumInstallRecognized = 1' in legacy_bin
assert '$AtriumPreviousInstallDir == $INSTDIR' in legacy_bin
assert '$OldMainBinaryName == "${PRODUCTNAME}.exe"' in legacy_bin
assert legacy_bin.index('$AtriumInstallRecognized = 1') < legacy_bin.index('Delete "$INSTDIR\\$OldMainBinaryName"')
marker_body = template_text.split("Function AtriumMarkerIsOwn", 1)[1].split("FunctionEnd", 1)[0]
assert 'FileRead $AtriumMarkerHandle $AtriumMarkerExtra' in marker_body
assert marker_body.count('ReadRegStr $AtriumRegLocation SHCTX "${UNINSTKEY}" "InstallLocation"') >= 2
checkdir_body = template_text.split("Function AtriumCheckInstallDir", 1)[1].split("FunctionEnd", 1)[0]
assert checkdir_body.index('ReadRegStr $AtriumRegLocation') < checkdir_body.index('FileExists} "$INSTDIR\\uninstall.exe"')
assert checkdir_body.index('FileExists} "$INSTDIR\\uninstall.exe"') < checkdir_body.index('AtriumCheckCollisionPath "$INSTDIR\\${MAINBINARYNAME}.exe"')
assert r'!insertmacro AtriumPromotePath "$AtriumStageDir\${MAINBINARYNAME}.exe" "$INSTDIR\${MAINBINARYNAME}.exe"' in section_install
assert 'Call AtriumCleanupStage' in template_text
assert '.onInstFailed' in template_text
shortcut_target = template_text.split("Function AtriumCheckShortcutTarget", 1)[1].split("FunctionEnd", 1)[0]
assert '!insertmacro IsShortcutTarget "$AtriumShortcutPath" "$INSTDIR\\${MAINBINARYNAME}.exe"' in shortcut_target
assert '$OldMainBinaryName' in shortcut_target
shortcut_refresh = template_text.split("Function AtriumRefreshShortcutIcon", 1)[1].split("FunctionEnd", 1)[0]
assert 'Call AtriumCheckShortcutTarget' in shortcut_refresh
assert '${IShellLink::SetIconLocation}' in shortcut_refresh and '${IPersistFile::Save}' in shortcut_refresh
assert 'CreateShortcut' not in shortcut_refresh
assert "${IPersistFile::Load} $1 '(s, ${STGM_READWRITE}).r2'" in shortcut_refresh
assert shortcut_refresh.index('${If} $2 = 0') < shortcut_refresh.index('${IShellLink::SetIconLocation}')
assert shortcut_refresh.index('${If} $3 = 0') < shortcut_refresh.index('${IPersistFile::Save}')
assert 'atrium-rust-shortcut-refresh.log' in shortcut_refresh
start_wrapper = template_text.split("Function AtriumCreateOrUpdateStartMenuShortcutOwn", 1)[1].split("FunctionEnd", 1)[0]
assert '$UpdateMode = 1' in start_wrapper and '$NoShortcutMode = 1' in start_wrapper
assert '$AtriumShortcutTargetOwn = 0' in start_wrapper and 'Call AtriumRefreshShortcutIcon' in start_wrapper
assert section_install.index('Call AtriumCreateOrUpdateStartMenuShortcutOwn') < section_install.index('!ifmacrodef NSIS_HOOK_POSTINSTALL')
assert 'Call AtriumCreateDesktopShortcut' in section_install
assert 'AtriumRefreshAllShortcutIcons' not in template_text
assert 'MUI_FINISHPAGE_SHOWREADME_FUNCTION AtriumCreateDesktopShortcut' in template_text
launch_body = template_text.split("Function AtriumLaunch", 1)[1].split("FunctionEnd", 1)[0]
assert 'nsis_tauri_utils::RunAsUser' in launch_body and 'Exec ' in launch_body
assert 'Pop $AtriumLaunchResult' in launch_body
assert 'Call AtriumIsElevated' in launch_body
assert launch_body.index('Call AtriumIsElevated') < launch_body.index('nsis_tauri_utils::RunAsUser'), (
    "AtriumLaunch deve validar a elevação antes de chamar o plugin RunAsUser"
)
assert launch_body.index('nsis_tauri_utils::RunAsUser') < launch_body.index('Exec ')
assert '$AtriumIsElevated == "unknown"' in launch_body
assert '$AtriumIsElevated == "0"' in launch_body
assert '$AtriumIsElevated <> 1' not in launch_body, "fallback não pode aceitar elevação desconhecida"
assert launch_body.index('${If} $AtriumIsElevated == "0"') < launch_body.index('Exec ')
assert 'atrium-rust-launch-failure.log' in launch_body
assert template_text.count('Call AtriumLaunch') >= 4
elev_body = template_text.split("Function AtriumIsElevated", 1)[1].split("FunctionEnd", 1)[0]
assert 'OpenProcessToken' in elev_body and 'GetTokenInformation' in elev_body and 'i 20' in elev_body
assert 'StrCpy $AtriumIsElevated "unknown"' in elev_body
assert elev_body.index('StrCpy $AtriumIsElevated "unknown"') < elev_body.index('OpenProcessToken')
assert 'StrCpy $AtriumIsElevated 0' not in elev_body, "consulta inconclusiva não pode virar não elevado"
assert '${If} $5 <> 0' in elev_body and '${AndIf} $4 >= 4' in elev_body
assert '${If} $6 == 0' in elev_body and '${ElseIf} $6 == 1' in elev_body
assert 'StrCpy $AtriumIsElevated "0"' in elev_body and 'StrCpy $AtriumIsElevated "1"' in elev_body
desktop_refresh = template_text.split("Function AtriumCreateDesktopShortcut", 1)[1].split("FunctionEnd", 1)[0]
assert '$UpdateMode = 1' in desktop_refresh and '$NoShortcutMode = 1' in desktop_refresh
assert '$AtriumShortcutTargetOwn = 0' in desktop_refresh
assert 'Call CreateOrUpdateDesktopShortcut' in desktop_refresh and 'Call AtriumRefreshShortcutIcon' in desktop_refresh
backup_path = template_text.split("!macro AtriumBackupPath PATH", 1)[1].split("!macroend", 1)[0]
assert 'Call AtriumHashFile' in backup_path
assert 'StrCpy $AtriumMarkerValue "P|$AtriumHashValue"' in backup_path
assert '!insertmacro AtriumWritePresence "${PATH}" "$AtriumMarkerValue" "P"' in backup_path
assert '!insertmacro AtriumWritePresence "${PATH}" "A" "A"' in backup_path
presence_macro = template_text.split("!macro AtriumWritePresence PATH VALUE STATE", 1)[1].split("!macroend", 1)[0]
assert 'StrCpy $AtriumPresenceMap "$AtriumPresenceMap${STATE}"' in presence_macro
hash_body = template_text.split("Function AtriumHashFile", 1)[1].split("FunctionEnd", 1)[0]
assert 'certutil.exe' in hash_body and 'SHA256' in hash_body
assert 'cmd.exe' not in hash_body and 'findstr.exe' not in hash_body, (
    "hash deve chamar certutil direto no nsExec, sem interpolar caminho em cmd.exe"
)
assert "nsExec::ExecToStack '\"$SYSDIR\\certutil.exe\" -hashfile \"$AtriumHashPath\" SHA256'" in hash_body
assert '${If} $AtriumHashCode != "0"' in hash_body
assert hash_body.index('Pop $AtriumHashCode') < hash_body.index('${If} $AtriumHashCode != "0"'), (
    "retorno do produtor certutil deve ser conferido separadamente"
)
assert 'StrCpy $AtriumHashValue "$AtriumHashOutput" 64' not in hash_body
assert 'StrCpy $AtriumHashValue "$AtriumHashOutput" 64' not in template_text, (
    "não pode truncar a saída antes de validar a linha completa"
)
assert 'Call AtriumHashLineCheck' in hash_body
assert 'Call AtriumHex64Check' in template_text.split("Function AtriumHashLineCheck", 1)[1].split("FunctionEnd", 1)[0]
assert 'StrCpy $AtriumHashLine "$AtriumHashLine$AtriumHashChar"' in hash_body
assert '$AtriumHashCandidates != 1' in hash_body and '$AtriumHashCandidates > 1' in hash_body
hex_body = template_text.split("Function AtriumHex64Check", 1)[1].split("FunctionEnd", 1)[0]
assert 'StrLen $AtriumHashLen "$AtriumHexValue"' in hex_body and '$AtriumHashLen != 64' in hex_body
for hex_char in "0123456789abcdefABCDEF":
    assert f'$AtriumHashChar == "{hex_char}"' in hex_body, f"validacão hex sem {hex_char}"
assert 'StrCpy $AtriumHexOk 0' in hex_body and 'StrCpy $AtriumHexOk 1' in hex_body
restore_path = template_text.split("!macro AtriumRestorePath PATH", 1)[1].split("!macroend", 1)[0]
assert '$AtriumPresence == "P"' in restore_path and '$AtriumPresence == "A"' in restore_path
assert 'StrCpy $AtriumExpectedPresence $AtriumPresenceMap 1 $AtriumRestoreOffset' in restore_path
assert restore_path.index('$AtriumExpectedPresence == ""') < restore_path.index('Delete "${PATH}"')
assert restore_path.index('$AtriumPresence != $AtriumExpectedPresence') < restore_path.index('Delete "${PATH}"')
assert restore_path.index('$AtriumPresence == "A"') < restore_path.index('Delete "${PATH}"')
assert '$AtriumPresenceLen != 66' in restore_path and '$AtriumStoredHashLen != 64' in restore_path
assert '$AtriumPresencePrefix != "P|"' in restore_path, "restauração deve conferir o token P| completo"
assert 'FileRead $AtriumMarkerHandle $AtriumPresenceExtra' in restore_path
assert restore_path.index('FileRead $AtriumMarkerHandle $AtriumPresenceExtra') > restore_path.index('FileRead $AtriumMarkerHandle $AtriumPresenceLine')
assert restore_path.index('$AtriumPresenceExtra != ""') < restore_path.index('Delete "${PATH}"'), (
    "conteúdo extra no marcador deve ser rejeitado antes de tocar no ativo"
)
assert 'Call AtriumHex64Check' in restore_path
assert restore_path.index('Call AtriumHex64Check') < restore_path.index('CopyFiles /SILENT "$AtriumBackupDir\\b-$AtriumRestoreSeq')
assert restore_path.index('$AtriumHashValue != $AtriumStoredHash') < restore_path.index('CopyFiles /SILENT "$AtriumBackupDir\\b-$AtriumRestoreSeq')
assert '!insertmacro AtriumMarkRollbackFailed "${PATH}"' in restore_path
for _reason in ("backup_absent", "source_untrusted", "copy_failed"):
    assert f'!insertmacro AtriumMarkRollbackFailed "${{PATH}}" "{_reason}"' in restore_path, (
        f"restauração deve distinguir o motivo {_reason}"
    )
assert '"backup_absent"' in restore_path and '"source_untrusted"' in restore_path
assert '"copy_failed"' in restore_path
assert '"inventory_mismatch"' in rollback_body
assert '"backup_absent"' in rollback_body and '"source_untrusted"' in rollback_body and '"copy_failed"' in rollback_body
assert 'Falha ao restaurar arquivo: $AtriumRollbackFailedPath' in rollback_body
assert 'diretório de backup ausente' in rollback_body
assert 'marcador ou cópia de backup ausente, divergente ou não confiável' in rollback_body
assert 'a cópia de origem foi validada pelo marcador/hash' in rollback_body
assert 'Backup preservado para recuperação manual' not in template_text
assert 'backup íntegro' not in template_text
assert 'rollback_reason=$AtriumRollbackReason' in log_body
assert 'rollback_file=$AtriumRollbackFailedPath' in log_body
assert 'diretório de backup $AtriumBackupDir ausente' in fail_body
assert 'conteúdo de backup rejeitado' in fail_body
assert 'fonte validada pelo marcador/hash' in fail_body
assert 'não restaure cópia sem conferir marcador e hash' in fail_body
assert 'refaça a cópia manualmente só a partir dessa cópia conferida' in fail_body
assert 'diagnóstico no log de falha' in fail_body
assert 'O rollback não restaurou o arquivo e a pasta pode conter versões misturadas' in fail_body
assert 'o ativo não foi substituído' not in template_text
assert 'os arquivos anteriores serão restaurados' not in template_text
assert 'o rollback será executado' in template_text
assert 'O rollback não restaurou este arquivo; a pasta pode conter versões misturadas.' in rollback_body
_log_writes = _re.findall(r'FileWriteUTF16LE \$AtriumMarkerHandle "([^"]*)"', log_body)
assert len(_log_writes) >= 5, 'log de falha deve usar escritas separadas'
assert all(len(_w) <= 400 for _w in _log_writes), 'escrita do log de falha longa demais para NSIS'
assert _log_writes[0].endswith('rollback_failed=$AtriumRollbackFailed$\\r$\\n'), (
    'rollback_failed deve permanecer na primeira escrita com CRLF'
)
assert 'runtime_tmp_cleanup_failed=$AtriumRuntimeTmpCleanupFailed$\\r$\\n' in _log_writes[2], (
    'runtime_tmp_cleanup_failed deve permanecer na terceira escrita com CRLF'
)
assert 'error_notes=$AtriumErrorNotesText' in log_body
assert 'rollback_error=$AtriumRollbackErrorText' in log_body

def _expand_nsis_text(text, env):
    text = text.replace('$\\r', '\r').replace('$\\n', '\n').replace('$\\t', '\t')
    return _re.sub(
        r'\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))',
        lambda m: str(env.get(m.group(1) or m.group(2), '')),
        text,
    )

_long_inst = 'C:\\' + 'i' * 177
_long_temp = 'C:\\' + 't' * 177
_long_backup = _long_temp + '\\atrium-rust-backup-1234-1234567-0'
_long_stage = _long_inst + '\\.atrium-rust-stage-1234-1234567-0'
_long_runtime = _long_inst + '\\bin\\.atrium-rust-rt-1234-1234567-0'
_long_file = _long_inst + '\\' + 'f' * (242 - len(_long_inst) - 1)
assert len(_long_inst) == 180 and len(_long_temp) == 180
assert len(_long_backup) >= 214 and len(_long_file) == 242
_long_env = {
    'INSTDIR': _long_inst,
    'TEMP': _long_temp,
    'SYSDIR': 'C:\\Windows\\System32',
    'AtriumBackupDir': _long_backup,
    'AtriumStageDir': _long_stage,
    'AtriumRuntimeTmpDir': _long_runtime,
    'AtriumRollbackFailedPath': _long_file,
    'AtriumCollisionFile': _long_file,
    'AtriumBackupFailed': _long_file,
    'DEST': _long_file,
    'PATH': _long_file,
    'AtriumExitCode': '3',
    'AtriumModificationObserved': '1',
    'AtriumRollbackFailed': '1',
    'AtriumRollbackReason': 'copy_failed',
    'AtriumDiagnosticFailed': '1',
    'AtriumStageCleanupFailed': '1',
    'AtriumBackupCleanupFailed': '1',
    'AtriumRuntimeTmpCleanupFailed': '1',
    'AtriumPresenceLine': 'P|' + 'a' * 64,
    'AtriumPresenceExtra': '',
    'AtriumPresencePrefix': 'P|',
    'AtriumPresence': 'P',
    'AtriumExpectedPresence': 'P',
    'AtriumStoredHash': 'a' * 64,
    'AtriumHashValue': 'a' * 64,
    'AtriumHashPath': _long_file,
    'AtriumCompareA': _long_file,
    'AtriumCompareB': _long_file,
    'AtriumRollbackDiagText': '',
    'AtriumErrorText': '',
    'AtriumRollbackErrorText': '',
    'AtriumErrorNotesText': '',
    'AtriumDllError': 'diretório temporário exclusivo ' + _long_runtime,
    'AtriumCurrentDll': 'vcruntime140_threads.dll',
    'AtriumMarkerValue': 'P|' + 'a' * 64,
    'AtriumLaunchExe': _long_file,
    'AtriumLaunchArgs': '--x',
    'AtriumLaunchResult': '1',
    'AtriumIsElevated': '0',
    'AtriumLaunchFallbackUsed': '0',
    'AtriumShortcutPath': _long_file,
    'MAINBINARYNAME': 'atrium-rust-desktop',
    'PRODUCTNAME': 'ATRIUM Rust',
    'BUNDLEID': 'br.adv.atrium.rust',
    'VERSION': '0.1.0-beta.5',
}
# Mensagens de erro e diálogo: análise sequencial em unidades UTF-16 até cada
# FileWriteUTF16LE e janela final medida separadamente (após o parser de blocos).
assert '$AtriumBackupSeq <> $AtriumRestoreSeq' in template_text.split("Function AtriumRollbackInstall", 1)[1].split("FunctionEnd", 1)[0]
assert 'AtriumMarkerV1ExpectedAnsi' in template_text
for loop_name in ("resources_dirs", "resources_ancestors"):
    loop_blocks = _re.findall(
        r"\{\{#each " + loop_name + r"\}\}(.*?)\{\{/each\}\}",
        template_text,
        _re.S,
    )
    assert loop_blocks, f"loop {loop_name} ausente no template"
    for block in loop_blocks:
        assert "{{#if this}}" in block, (
            f"loop {loop_name} deve ignorar entrada vazia (barra final em $INSTDIR/$AtriumStageDir)"
        )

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

# Provas negativas novas: modelo fiel do contrato implementado no NSIS.
import re as _re_neg

_HEX = set("0123456789abcdefABCDEF")

def _robust_hash(exit_code, output):
    if exit_code != 0:
        return ""
    candidates = []
    for line in output.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if len(line) == 64 and all(ch in _HEX for ch in line):
            candidates.append(line)
    return candidates[0] if len(candidates) == 1 else ""

def _old_nsis_hash(exit_code, output):
    if exit_code != 0:
        return ""
    selected = "\n".join(
        line for line in output.splitlines() if line and line[0] in _HEX
    )
    value = selected[:64]
    return value if len(value) == 64 else ""

_valid_hash = "a" * 64
_hash_cases = (
    ("valido", 0, "SHA256 hash of file C:\\x:\n" + _valid_hash + "\nCertUtil: -hashfile command completed successfully.\n", _valid_hash),
    ("produtor em erro com linha valida", 1, _valid_hash + "\n", ""),
    ("mensagem localizada", 0, "Hash SHA256 do arquivo C:\\x:\n" + _valid_hash.upper() + "\nCertUtil: -hashfile concluido\n", _valid_hash.upper()),
    ("linha longa 65 hex", 0, "b" * 65 + "\n", ""),
    ("linha 64 hex com sufixo", 0, _valid_hash + "f\n", ""),
    ("diagnostico CertUtil FAILED", 0, "CertUtil: -hashfile command FAILED: 0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)\n", ""),
    ("duas linhas candidatas", 0, _valid_hash + "\n" + "b" * 64 + "\n", ""),
    ("diagnostico antes de hash valido", 0, "CertUtil: -hashfile command FAILED: 0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)\n" + _valid_hash + "\n", _valid_hash),
)
for _name, _code, _out, _expected in _hash_cases:
    assert _robust_hash(_code, _out) == _expected, (
        f"prova negativa de hash falhou em '{_name}': {_robust_hash(_code, _out)!r} != {_expected!r}"
    )
# O parser antigo (findstr + corte em 64) aceitava o diagnóstico e truncava linha longa:
assert _old_nsis_hash(0, _hash_cases[5][2]).startswith("CertUtil: -hashfile command FAILED")
assert _old_nsis_hash(0, "b" * 65) == "b" * 64
# Caminho com %VAR% literal não passa por cmd.exe (/d /s /c) — certutil direto acima.
assert "/d /s /c" not in hash_body and "cmd.exe" not in hash_body

def _marker_parse(line, extra=""):
    if extra != "":
        return None
    if line == "A":
        return ("A", None)
    if len(line) == 66 and line.startswith("P|") and all(ch in _HEX for ch in line[2:]):
        return ("P", line[2:])
    return None

assert _marker_parse("P|" + _valid_hash) == ("P", _valid_hash)
assert _marker_parse("A") == ("A", None)
assert _marker_parse("PX" + _valid_hash) is None, "separador P| incompleto deve ser rejeitado"
assert _marker_parse("P|" + _valid_hash + "f") is None, "conteúdo extra deve ser rejeitado"
assert _marker_parse("P|" + _valid_hash, "EXTRA") is None, "linha extra no marcador deve ser rejeitada"
assert _marker_parse("P|" + "g" * 64) is None
print("NSIS hash negative check OK: produtor em erro, mensagens localizadas, linha longa, separador invalido e %VAR% literal")

def _elevated_model(open_ok, info_ok, length_ok, token_value):
    if not open_ok:
        return "unknown"
    if not info_ok or not length_ok:
        return "unknown"
    if token_value == 0:
        return "0"
    if token_value == 1:
        return "1"
    return "unknown"

def _launch_model(elevation, plugin_result):
    events = []
    fallback = 0
    if elevation == "unknown":
        return events, fallback, "unknown"
    events.append("RunAsUser")
    if plugin_result == 0:
        return events, fallback, None
    if elevation == "0":
        events.append("Exec")
        fallback = 1
    return events, fallback, elevation

assert _elevated_model(False, True, True, 1) == "unknown", "falha em OpenProcessToken deve ser desconhecida"
assert _elevated_model(True, False, True, 1) == "unknown", "falha em GetTokenInformation deve ser desconhecida"
assert _elevated_model(True, True, False, 1) == "unknown", "ReturnLength inválido deve ser desconhecido"
assert _elevated_model(True, True, True, 0) == "0"
assert _elevated_model(True, True, True, 1) == "1"
_events, _fallback, _elev = _launch_model("1", 1)
assert _events == ["RunAsUser"] and _fallback == 0 and _elev == "1", (
    "ensaio elevado sem shell não pode cair para Exec nem registrar elevated=0"
)
_events, _fallback, _elev = _launch_model("0", 1)
assert _events == ["RunAsUser", "Exec"] and _fallback == 1 and _elev == "0"
_events, _fallback, _elev = _launch_model("unknown", 0)
assert _events == [] and _fallback == 0 and _elev == "unknown", (
    "elevação desconhecida não pode chamar o plugin nem Exec"
)
print("NSIS elevation negative check OK: falha de token desconhecida, ensaio elevado sem shell e fallback apenas em 0")

import re
from pathlib import Path

HEX = set("0123456789abcdefABCDEF")
VALID_HASH = "a" * 64

TOKEN_RE = re.compile(r'"(?:[^"]*)"|\'(?:[^\']*)\'|\S+')
CTL_RE = re.compile(r'^\s*\$\{(If|IfNot|ElseIf|Else|EndIf|AndIf|OrIf|AndIfNot|OrIfNot)\}\s*(.*)$')

def extract_function(text, name):
    marker = f"Function {name}"
    start = text.index(marker)
    body_start = text.index("\n", start) + 1
    end = text.index("\nFunctionEnd", body_start)
    return text[body_start:end]

def parse_block(lines, i, stop_set):
    nodes = []
    while i < len(lines):
        line = lines[i].strip()
        if not line or line.startswith(';'):
            i += 1
            continue
        m = CTL_RE.match(line)
        if m:
            kind, arg = m.group(1), m.group(2).strip()
            if kind in stop_set:
                return nodes, i, kind, arg
            if kind in ('If', 'IfNot'):
                conds, i = parse_chain(lines, i, kind, arg)
                branches = []
                body, i, ek, earg = parse_block(lines, i, {'ElseIf', 'Else', 'EndIf'})
                branches.append((conds, body))
                else_body = []
                while ek == 'ElseIf':
                    conds2, i = parse_chain(lines, i, 'If', earg)
                    body2, i, ek, earg = parse_block(lines, i, {'ElseIf', 'Else', 'EndIf'})
                    branches.append((conds2, body2))
                if ek == 'Else':
                    else_body, i, ek, earg = parse_block(lines, i + 1, {'EndIf'})
                assert ek == 'EndIf', f"EndIf ausente: {line}"
                nodes.append(('if', branches, else_body))
                i += 1
                continue
        if re.match(r'^[A-Za-z_][A-Za-z0-9_]*:$', line):
            nodes.append(('label', line[:-1]))
            i += 1
            continue
        nodes.append(('stmt', line))
        i += 1
    return nodes, i, None, None

def parse_chain(lines, i, first_kind, first_arg):
    neg = first_kind in ('IfNot',)
    conds = [('and', neg, first_arg)]
    i += 1
    while i < len(lines):
        line = lines[i].strip()
        m = CTL_RE.match(line)
        if m and m.group(1) in ('AndIf', 'OrIf', 'AndIfNot', 'OrIfNot'):
            kind = m.group(1)
            op = 'or' if kind.startswith('Or') else 'and'
            conds.append((op, kind.endswith('Not'), m.group(2).strip()))
            i += 1
        else:
            break
    return conds, i

def compile_ins(nodes, ins, labels):
    for node in nodes:
        if node[0] == 'label':
            labels[node[1]] = len(ins)
        elif node[0] == 'stmt':
            ins.append(('stmt', node[1]))
        else:
            _, branches, else_body = node
            end_jumps = []
            for conds, body in branches:
                jf = len(ins)
                ins.append(['condjump', conds, None])
                compile_ins(body, ins, labels)
                je = len(ins)
                ins.append(['jmp', None])
                end_jumps.append(je)
                ins[jf][2] = len(ins)
            compile_ins(else_body, ins, labels)
            end = len(ins)
            for je in end_jumps:
                ins[je][1] = end

def compile_function(body):
    lines = body.splitlines()
    nodes, _, _, _ = parse_block(lines, 0, set())
    ins = []
    labels = {}
    compile_ins(nodes, ins, labels)
    return {'ins': ins, 'labels': labels}

def funcs_from_text(text):
    return {name: compile_function(extract_function(text, name))
            for name in ('AtriumHex64Check', 'AtriumHashLineCheck', 'AtriumHashFile',
                         'AtriumIsElevated', 'AtriumLaunch')}

def _u16_len(text):
    return len(text.encode('utf-16-le')) // 2

_NSIS_MAX_STRLEN = 1024

def _parse_len_nodes(text, name):
    body = extract_function(text, name)
    nodes, _, _, _ = parse_block(body.splitlines(), 0, set())
    return nodes

def _merge_len_env(states):
    keys = set()
    for st in states:
        keys.update(st)
    return {
        key: max((st.get(key, '') for st in states), key=_u16_len)
        for key in keys
    }

_LEN_FUNCS = (
    'AtriumWriteFailureLog', 'AtriumRollbackInstall', 'AtriumCleanupRuntimeTmp',
    'AtriumCleanupStage', 'AtriumCleanupBackupDir', 'AtriumFailInstall',
    'AtriumCommitInstall', 'AtriumLaunch', 'AtriumWriteMarker',
)

# Macros de restauração não estão expandidos no template; para o pior caso,
# caminhos atribuídos por macro/limpeza nunca encurtam o valor já modelado.
_STICKY_PATH_VARS = {
    'INSTDIR', 'TEMP', 'AtriumBackupDir', 'AtriumStageDir',
    'AtriumRuntimeTmpDir', 'AtriumRollbackFailedPath', 'AtriumCollisionFile',
    'AtriumBackupFailed', 'AtriumHashPath', 'AtriumCompareA', 'AtriumCompareB',
    'AtriumLaunchExe', 'AtriumShortcutPath',
}

def _seed_failure_env(text, base):
    env = dict(base)
    best = ''
    for rhs in re.findall(r'StrCpy \$AtriumErrorText "([^"]*)"', text):
        if rhs.startswith('$AtriumErrorText'):
            continue
        expanded = _expand_nsis_text(rhs, env)
        if _u16_len(expanded) > _u16_len(best):
            best = expanded
    assert best, 'mensagem inicial de AtriumErrorText não encontrada no template'
    env['AtriumErrorText'] = best
    for name in ('AtriumRollbackErrorText', 'AtriumErrorNotesText',
                 'AtriumRollbackDiagText', 'AtriumDialogText'):
        env[name] = ''
    return env

def _simulate_len_nodes(nodes, env, funcs, seen, state):
    env = dict(env)
    for node in nodes:
        kind = node[0]
        if kind == 'label':
            continue
        if kind == 'if':
            branch_envs = [
                _simulate_len_nodes(body, env, funcs, seen, state)
                for _conds, body in node[1]
            ]
            branch_envs.append(_simulate_len_nodes(node[2], env, funcs, seen, state))
            env = _merge_len_env(branch_envs)
            continue
        line = node[1].strip()
        if line.startswith('Call '):
            target = line.split(None, 1)[1].strip()
            if target in funcs and target not in seen:
                env = _simulate_len_nodes(funcs[target], env, funcs, seen | {target}, state)
            continue
        if line == 'Return' or line.startswith('Return '):
            return env
        m = re.match(r'^FileWriteUTF16LE\s+\$[A-Za-z0-9_]+\s+"([^"]*)"\s*$', line)
        if m:
            expanded = _expand_nsis_text(m.group(1), env)
            state['writes'].append(expanded)
            assert _u16_len(expanded) < _NSIS_MAX_STRLEN, (
                f'escrita NSIS excede NSIS_MAX_STRLEN ({_u16_len(expanded)}): {expanded[:120]!r}...'
            )
            continue
        m = re.match(r'^MessageBox\s+\S+\s+"([^"]*)"\s*$', line)
        if m:
            expanded = _expand_nsis_text(m.group(1), env)
            state['dialogs'].append(expanded)
            assert _u16_len(expanded) < _NSIS_MAX_STRLEN, (
                f'janela NSIS excede NSIS_MAX_STRLEN ({_u16_len(expanded)}): {expanded[:120]!r}...'
            )
            continue
        m = re.match(r'^StrCpy\s+\$([A-Za-z_][A-Za-z0-9_]*)\s+"([^"]*)"\s*$', line)
        if m:
            var, rhs = m.groups()
            expanded = _expand_nsis_text(rhs, env)
            if var not in _STICKY_PATH_VARS or _u16_len(expanded) >= _u16_len(env.get(var, '')):
                env[var] = expanded
            continue
    return env

def _length_analysis(text):
    seed_env = _seed_failure_env(text, _long_env)
    funcs = {name: _parse_len_nodes(text, name) for name in _LEN_FUNCS}
    state = {'writes': [], 'dialogs': []}
    final_envs = {}
    for entry in ('AtriumFailInstall', 'AtriumCommitInstall',
                  'AtriumRollbackInstall', 'AtriumLaunch', 'AtriumWriteMarker'):
        final_envs[entry] = _simulate_len_nodes(
            funcs[entry], seed_env, funcs, {entry}, state
        )
    max_write = max((_u16_len(w) for w in state['writes']), default=0)
    for write in re.findall(r'FileWriteUTF16LE\s+\$[A-Za-z0-9_]+\s+"([^"]*)"', text):
        expanded = _expand_nsis_text(write, seed_env)
        max_write = max(max_write, _u16_len(expanded))
        assert _u16_len(expanded) < _NSIS_MAX_STRLEN, (
            f'escrita NSIS excede NSIS_MAX_STRLEN ({_u16_len(expanded)}): {expanded[:120]!r}...'
        )
    max_dialog = max((_u16_len(d) for d in state['dialogs']), default=0)
    return {
        'max_write': max_write,
        'max_dialog': max_dialog,
        'writes': state['writes'],
        'dialogs': state['dialogs'],
        'env': final_envs['AtriumFailInstall'],
    }

def _eval_len_condition(expr, env):
    expr = expr.strip()
    if expr == '${Silent}':
        return False
    if expr == '${Errors}':
        return False
    m = re.match(r'^(\S+)\s*(==|!=|<>|>=|<=|=|>|<)\s*(.+)$', expr)
    assert m, f'condição não suportada no diálogo: {expr!r}'
    left_raw, op, right_raw = m.group(1), m.group(2), m.group(3).strip()
    right_quoted = (
        len(right_raw) >= 2 and right_raw[0] == right_raw[-1]
        and right_raw[0] in ('"', "'")
    )
    if right_quoted:
        right_raw = right_raw[1:-1]
    left = _expand_nsis_text(left_raw, env)
    right = _expand_nsis_text(right_raw, env)
    if right_quoted:
        if op in ('==', '='):
            return left == right
        if op in ('!=', '<>'):
            return left != right
        raise AssertionError(f'operador inválido para string no diálogo: {expr!r}')
    try:
        lv = int(left) if left.strip() != '' else 0
        rv = int(right) if right.strip() != '' else 0
    except ValueError:
        lv, rv = left, right
    return {
        '==': lv == rv, '=': lv == rv, '!=': lv != rv, '<>': lv != rv,
        '>=': lv >= rv, '<=': lv <= rv, '>': lv > rv, '<': lv < rv,
    }[op]

def _eval_len_conds(conds, env):
    result = None
    for op, neg, expr in conds:
        val = _eval_len_condition(expr, env)
        if neg:
            val = not val
        if result is None:
            result = val
        elif op == 'and':
            result = result and val
        else:
            result = result or val
    return bool(result)

def _run_dialog_nodes(nodes, env, messages):
    env = dict(env)
    for node in nodes:
        if node[0] == 'label':
            continue
        if node[0] == 'if':
            chosen = node[2]
            for conds, body in node[1]:
                if _eval_len_conds(conds, env):
                    chosen = body
                    break
            env = _run_dialog_nodes(chosen, env, messages)
            continue
        line = node[1].strip()
        m = re.match(r'^StrCpy\s+\$([A-Za-z_][A-Za-z0-9_]*)\s+"([^"]*)"\s*$', line)
        if m:
            var, rhs = m.groups()
            env[var] = _expand_nsis_text(rhs, env)
            continue
        m = re.match(r'^MessageBox\s+\S+\s+"([^"]*)"\s*$', line)
        if m:
            messages.append(_expand_nsis_text(m.group(1), env))
            continue
    return env

_len_result = _length_analysis(template_text)
for _var in ('AtriumErrorText', 'AtriumRollbackErrorText', 'AtriumErrorNotesText',
             'AtriumRollbackDiagText', 'AtriumDialogText'):
    _long_env[_var] = _len_result['env'].get(_var, '')

_all_file_writes = _re.findall(r'FileWriteUTF16LE\s+\$[A-Za-z0-9_]+\s+"([^"]*)"', template_text)
assert len(_all_file_writes) >= 5
_expanded_write_max = _len_result['max_write']
for _write in _all_file_writes:
    _expanded = _expand_nsis_text(_write, _long_env)
    _expanded_write_max = max(_expanded_write_max, _u16_len(_expanded))
    assert _u16_len(_expanded) < _NSIS_MAX_STRLEN, (
        f'escrita NSIS excede NSIS_MAX_STRLEN com caminhos longos ({_u16_len(_expanded)}): {_expanded[:80]!r}...'
    )
assert _u16_len(_expand_nsis_text(_log_writes[-1], _long_env)) < _NSIS_MAX_STRLEN
# Contrato de leitura do log: campos no fim da linha (CRLF real do NSIS e LF)
# aceitam delimitador de espaço/fim e rejeitam prefixos como 10; o padrão
# antigo com espaço rígido não casa com o CRLF real.
def _log_sample(eol, rollback_failed, runtime_tmp_failed):
    vals = dict(_long_env)
    vals['AtriumRollbackFailed'] = str(rollback_failed)
    vals['AtriumRuntimeTmpCleanupFailed'] = str(runtime_tmp_failed)
    text = ''.join(_expand_nsis_text(_w, vals) for _w in _log_writes)
    return text.replace('\r\n', eol)
for _eol_name, _eol in (('CRLF', '\r\n'), ('LF', '\n')):
    for _field in ('rollback_failed', 'runtime_tmp_cleanup_failed'):
        for _val in (0, 1):
            _rollback = _val if _field == 'rollback_failed' else 0
            _runtime = _val if _field == 'runtime_tmp_cleanup_failed' else 0
            _sample = _log_sample(_eol, _rollback, _runtime)
            _pattern = _field + '=' + str(_val) + r'(?:\s|$)'
            assert _re.search(_pattern, _sample), (
                f'{_field}={_val} não casou com delimitador em {_eol_name}'
            )
            assert not _re.search(_field + '=' + str(_val) + ' ', _sample), (
                f'delimitador rígido de espaço deveria falhar em {_eol_name}'
            )
            _divergent = _log_sample(_eol, 1 - _val, 1 - _val)
            assert not _re.search(_pattern, _divergent), (
                f'{_field}={_val} aceitou valor divergente em {_eol_name}'
            )
            _prefixed = _sample.replace(
                _field + '=' + str(_val),
                _field + '=' + str(_val) + '0',
                1,
            )
            assert not _re.search(_pattern, _prefixed), (
                f'{_field}={_val} aceitou prefixo numérico em {_eol_name}'
            )
assert not _re.search(
    r'rollback_failed=1(?:\s|$)',
    _log_sample('\r\n', 1, 0).replace('rollback_failed=1', 'rollback_failed=10'),
)

# Diálogo final: mede a composição pós-log com as mesmas expansões longas nos
# cenários runtime tmp/backup ausente (6B.33), styles.css/backup ausente etc.
_fail_body_len = extract_function(template_text, 'AtriumFailInstall')
assert _fail_body_len.count('Call AtriumWriteFailureLog') == 1
_post_log_body = _fail_body_len.split('Call AtriumWriteFailureLog', 1)[1]
_post_log_nodes, _, _, _ = parse_block(_post_log_body.splitlines(), 0, set())

def _error_literal(text, needle):
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('StrCpy $AtriumErrorText') and needle in stripped:
            m = re.search(r'"(.*)"', stripped)
            assert m, stripped
            return m.group(1)
    raise AssertionError(f'mensagem inicial não encontrada: {needle!r}')

def _dialog_scenario(name, inst, temp, error_literal, overrides):
    env = dict(_long_env)
    backup = temp + '\\atrium-rust-backup-1234-1234567-0'
    env.update({
        'INSTDIR': inst,
        'TEMP': temp,
        'AtriumBackupDir': backup,
        'AtriumStageDir': inst + '\\.atrium-rust-stage-1234-1234567-0',
        'AtriumRuntimeTmpDir': inst + '\\bin\\.atrium-rust-rt-1234-1234567-0',
        'AtriumRollbackFailedPath': _long_file,
        'AtriumErrorText': _expand_nsis_text(error_literal, env),
        'AtriumRollbackErrorText': '',
        'AtriumErrorNotesText': '',
        'AtriumDialogText': '',
        'AtriumRollbackFailed': '0',
        'AtriumExitCode': '2',
        # O rollback já zerou Started. Observed preserva o estado anterior.
        'AtriumModificationStarted': '0',
        'AtriumModificationObserved': '1',
        'AtriumCollisionFile': '',
        'AtriumRollbackReason': 'copy_failed',
        'AtriumDiagnosticFailed': '0',
        'AtriumStageCleanupFailed': '0',
        'AtriumBackupCleanupFailed': '0',
        'AtriumRuntimeTmpCleanupFailed': '0',
    })
    env.update(overrides)
    messages = []
    _run_dialog_nodes(_post_log_nodes, env, messages)
    assert len(messages) == 1, f'{name}: janela deveria ser única, obtido {len(messages)}'
    msg = messages[0]
    assert _u16_len(msg) < _NSIS_MAX_STRLEN, (
        f'{name}: janela final excede NSIS_MAX_STRLEN ({_u16_len(msg)}): {msg[:120]!r}...'
    )
    assert msg.startswith('Falha na instalação'), f'{name}: janela deve começar pelo resultado: {msg[:60]!r}'
    log_path = temp + '\\atrium-rust-install-failure.log'
    assert log_path in msg, f'{name}: janela deve indicar o log'
    assert inst not in msg, f'{name}: janela não deve concatenar INSTDIR'
    assert env['AtriumBackupDir'] not in msg, f'{name}: janela não deve concatenar o backup'
    if env['AtriumRollbackFailedPath'] != _long_file or '_long_file' in name:
        assert env['AtriumRollbackFailedPath'] not in msg, f'{name}: janela não deve concatenar o arquivo'
    else:
        assert _long_file not in msg, f'{name}: janela não deve concatenar o arquivo'
    return msg

_runtime_err = _error_literal(template_text, 'Não foi possível instalar o runtime')
_styles_err = _error_literal(template_text, 'Não foi possível substituir')
_scenarios = [
    ('6B.33 runtime tmp backup ausente', _long_inst, _long_temp, _runtime_err, {
        'AtriumRollbackFailed': '1', 'AtriumExitCode': '3',
        'AtriumRollbackReason': 'backup_absent', 'AtriumDiagnosticFailed': '1',
        'AtriumRollbackFailedPath': _long_file,
    }, ['diretório de backup está ausente', 'versões misturadas', 'não foi relançado']),
    ('styles.css backup ausente', _long_inst, _long_temp, _styles_err, {
        'AtriumRollbackFailed': '1', 'AtriumExitCode': '3',
        'AtriumRollbackReason': 'backup_absent', 'AtriumDiagnosticFailed': '1',
        'AtriumRollbackFailedPath': _long_inst + '\\ui-dist\\styles.css',
    }, ['diretório de backup está ausente', 'versões misturadas', 'não foi relançado']),
    ('styles.css source_untrusted', _long_inst, _long_temp, _styles_err, {
        'AtriumRollbackFailed': '1', 'AtriumExitCode': '3',
        'AtriumRollbackReason': 'source_untrusted',
        'AtriumRollbackFailedPath': _long_inst + '\\ui-dist\\styles.css',
    }, ['conteúdo de backup não confiável', 'versões misturadas', 'não foi relançado']),
    ('runtime copy_failed com sobras', _long_inst, _long_temp, _runtime_err, {
        'AtriumRollbackFailed': '1', 'AtriumExitCode': '3',
        'AtriumRollbackReason': 'copy_failed',
        'AtriumStageCleanupFailed': '1', 'AtriumBackupCleanupFailed': '1',
        'AtriumRuntimeTmpCleanupFailed': '1',
    }, ['copiar o backup validado', 'versões misturadas', 'sobras temporárias', 'remova-as manualmente']),
    ('inventory_mismatch', _long_inst, _long_temp, _runtime_err, {
        'AtriumRollbackFailed': '1', 'AtriumExitCode': '3',
        'AtriumRollbackReason': 'inventory_mismatch',
    }, ['inventário de backup está inconsistente', 'versões misturadas']),
    ('remove_failed', _long_inst, _long_temp, _runtime_err, {
        'AtriumRollbackFailed': '1', 'AtriumExitCode': '3',
        'AtriumRollbackReason': 'remove_failed',
    }, ['rollback não concluiu a restauração', 'versões misturadas']),
    ('rollback confirmado', _long_inst, _long_temp, _runtime_err, {
        'AtriumRollbackFailed': '0', 'AtriumExitCode': '2',
    }, ['rollback confirmou a restauração dos arquivos ativos']),
    ('falha antes de alterar ativos', _long_inst, _long_temp, _runtime_err, {
        'AtriumRollbackFailed': '0', 'AtriumExitCode': '2',
        'AtriumModificationObserved': '0',
    }, ['antes de alterar os arquivos ativos']),
    ('colisão', _long_inst, _long_temp, _runtime_err, {
        'AtriumModificationObserved': '0', 'AtriumCollisionFile': _long_file,
    }, ['não reconhecidos como instalação do ATRIUM Rust', 'Escolha uma pasta vazia']),
    ('sobras após instalação preservada', _long_inst, _long_temp, _runtime_err, {
        'AtriumRollbackFailed': '0', 'AtriumExitCode': '4',
        'AtriumBackupCleanupFailed': '1',
    }, ['sobras temporárias', 'instalação anterior, se havia, foi preservada', 'remova-as manualmente']),
]
_max_dialog = 0
for _name, _inst, _temp, _err, _overrides, _expected in _scenarios:
    _msg = _dialog_scenario(_name, _inst, _temp, _err, _overrides)
    _max_dialog = max(_max_dialog, _u16_len(_msg))
    for _needle in _expected:
        assert _needle in _msg, f'{_name}: janela sem {_needle!r}: {_msg!r}'
    if _overrides.get('AtriumRollbackFailed') != '1':
        assert 'versões misturadas' not in _msg, f'{_name}: risco indevido de versões misturadas'

# Regressão obrigatória: concatenação encadeada antes do log estoura error=.
_concat_anchor = '  Call AtriumWriteFailureLog\n  ; A janela interativa usa'
assert _concat_anchor in template_text
_mutated_concat = template_text.replace(
    _concat_anchor,
    '  StrCpy $AtriumErrorText "$AtriumErrorText $AtriumRollbackErrorText $AtriumErrorNotesText"\n'
    + _concat_anchor,
    1,
)
assert _mutated_concat != template_text
try:
    _length_analysis(_mutated_concat)
except AssertionError as _exc:
    assert 'NSIS_MAX_STRLEN' in str(_exc), f'regressão de concatenação falhou por outro motivo: {_exc}'
else:
    raise AssertionError('mutação de concatenação antes do log deveria ser rejeitada')

print(
    f"NSIS failure log contract OK: 5 escritas originais + detalhes separados, delimitador CRLF/LF, prefixo rejeitado, "
    f"maior escrita expandida {_expanded_write_max} < 1024; janela final máxima {_max_dialog} < 1024; "
    f"concatenação encadeada antes do log rejeitada"
)

class Interp:
    def __init__(self, funcs, scen=None):
        self.funcs = funcs
        self.scen = scen or {}
        self.vars = {'TEMP': r'C:\Temp', 'SYSDIR': r'C:\Windows\System32'}
        self.stack = []
        self.errors = False
        self.events = []
        self.files = {}
        self.handles = {}
        self.call_depth = 0
        self.process_handle = ""
        self.token_handle = ""
        self.alloc_ptr = ""
        self.alloc_size = None
        self.alloc_live = False
        self.info_ready = False

    def expand(self, text):
        text = text.replace('$\\r', '\r').replace('$\\n', '\n').replace('$\\t', '\t')
        def repl(m):
            name = m.group(1)
            return str(self.vars.get(name, ''))
        return re.sub(r'\$([A-Za-z_][A-Za-z0-9_]*|[0-9])', repl, text)

    @staticmethod
    def tokens(line):
        out = []
        for tok in TOKEN_RE.findall(line):
            if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
                out.append(tok[1:-1])
            else:
                out.append(tok)
        return out

    def eval_condition(self, expr):
        expr = expr.strip()
        if expr == '${Errors}':
            return bool(self.errors)
        if expr == '${Silent}':
            return bool(self.scen.get('silent', False))
        m = re.match(r'^(\S+)\s*(==|!=|<>|>=|<=|=|>|<)\s*(.+)$', expr)
        assert m, f"condição não suportada: {expr!r}"
        left_raw, op, right_raw = m.group(1), m.group(2), m.group(3).strip()
        right_quoted = len(right_raw) >= 2 and right_raw[0] == right_raw[-1] and right_raw[0] in ('"', "'")
        if right_quoted:
            right_raw = right_raw[1:-1]
        left = self.expand(left_raw)
        right = self.expand(right_raw)
        if right_quoted:
            if op in ('==', '='):
                return left == right
            if op in ('!=', '<>'):
                return left != right
            raise AssertionError(f"operador inválido para string: {expr!r}")
        try:
            lv = int(left) if left.strip() != '' else 0
            rv = int(right) if right.strip() != '' else 0
        except ValueError:
            lv, rv = left, right
        return {
            '==': lv == rv, '=': lv == rv, '!=': lv != rv, '<>': lv != rv,
            '>=': lv >= rv, '<=': lv <= rv, '>': lv > rv, '<': lv < rv,
        }[op]

    def eval_conds(self, conds):
        result = None
        for op, neg, expr in conds:
            val = self.eval_condition(expr)
            if neg:
                val = not val
            if result is None:
                result = val
            elif op == 'and':
                result = result and val
            else:
                result = result or val
        return bool(result)

    def assert_handles_released(self, name):
        assert self.token_handle == '', (
            f"{name}: CloseHandle ausente ou handle de token não fechado"
        )
        assert not self.alloc_live, f"{name}: System::Free ausente ou buffer não liberado"

    def run_func(self, name):
        fn = self.funcs[name]
        ins = fn['ins']
        labels = fn['labels']
        pc = 0
        steps = 0
        while pc < len(ins):
            steps += 1
            assert steps < 200000, f"loop infinito em {name}"
            inst = ins[pc]
            kind = inst[0]
            if kind == 'condjump':
                if not self.eval_conds(inst[1]):
                    pc = inst[2]
                    continue
                pc += 1
                continue
            if kind == 'jmp':
                pc = inst[1]
                continue
            line = inst[1]
            if line.startswith('Return'):
                self.assert_handles_released(name)
                return
            if line.startswith('Goto '):
                target = line.split(None, 1)[1].strip()
                pc = labels[target]
                continue
            self.exec_line(line)
            pc += 1
        self.assert_handles_released(name)

    def exec_line(self, line):
        if line.startswith('Call '):
            self.run_func(line.split(None, 1)[1].strip())
            return
        if line.startswith('Goto '):
            raise AssertionError('Goto resolvido no laço')
        if line.startswith('nsExec::ExecToStack '):
            args = self.tokens(line)[1:]
            cmd = self.expand(args[0] if args else '')
            self.events.append(('nsExec', cmd))
            code, out = self.scen['nsexec'](cmd)
            self.stack.append(str(out))
            self.stack.append(str(code))
            return
        if line.startswith('nsis_tauri_utils::RunAsUser '):
            args = self.tokens(line)[1:]
            expanded = [self.expand(a) for a in args]
            self.events.append(('RunAsUser', expanded))
            result = self.scen.get('plugin_result', 0)
            if self.scen.get('plugin_errors', False):
                self.errors = True
            self.stack.append(str(result))
            return
        if line.startswith('Exec '):
            args = self.tokens(line)[1:]
            cmd = self.expand(args[0] if args else '')
            self.events.append(('Exec', cmd))
            self.errors = bool(self.scen.get('exec_fail', False))
            return
        if line.startswith('System::Call '):
            call = self.expand(self.tokens(line)[1])
            self.events.append(('SystemCall', call))
            if 'GetCurrentProcess' in call:
                regs = re.findall(r'\.r(\d+)', call)
                self.process_handle = '100'
                if regs:
                    self.vars[regs[0]] = '100'
            elif 'OpenProcessToken' in call:
                m = re.match(r'.*OpenProcessToken\(\s*p\s+r(\d+)\s*,\s*i\s+(\d+)\s*,\s*\*p\.r(\d+)\s*\)\s*i\s+\.r(\d+).*', call)
                assert m, f"contrato OpenProcessToken inválido: {call!r}"
                proc_reg, access_s, token_reg, ret_reg = m.groups()
                access = int(access_s)
                assert self.process_handle != '' and self.vars.get(proc_reg) == self.process_handle, (
                    f"OpenProcessToken sem o handle do processo atual: {call!r}"
                )
                assert access & 0x8 == 0x8, f"OpenProcessToken exige TOKEN_QUERY (8): {call!r}"
                assert self.token_handle == '', (
                    f"OpenProcessToken sem CloseHandle anterior: {call!r}"
                )
                ok = bool(self.scen.get('open_ok', False))
                self.token_handle = '200' if ok else ''
                self.info_ready = False
                self.vars[token_reg] = self.token_handle
                self.vars[ret_reg] = '1' if ok else '0'
            elif 'GetTokenInformation' in call:
                m = re.match(r'.*GetTokenInformation\(\s*p\s+r(\d+)\s*,\s*i\s+(\d+)\s*,\s*p\s+r(\d+)\s*,\s*i\s+(\d+)\s*,\s*\*i\.r(\d+)\s*\)\s*i\s+\.r(\d+).*', call)
                assert m, f"contrato GetTokenInformation inválido: {call!r}"
                tok_reg, cls_s, buf_reg, len_s, retlen_reg, ret_reg = m.groups()
                assert cls_s == '20', f"GetTokenInformation fora de TokenElevation: {call!r}"
                assert len_s == '4', f"GetTokenInformation com tamanho divergente: {call!r}"
                assert self.token_handle != '' and self.vars.get(tok_reg) == self.token_handle, (
                    f"GetTokenInformation sem o handle do token aberto: {call!r}"
                )
                assert self.alloc_live and self.alloc_size == 4 and self.alloc_ptr != '' and self.vars.get(buf_reg) == self.alloc_ptr, (
                    f"GetTokenInformation sem buffer de 4 bytes alocado: {call!r}"
                )
                info_ok = bool(self.scen.get('info_ok', False))
                self.info_ready = info_ok
                self.vars[retlen_reg] = str(self.scen.get('return_length', 4))
                self.vars[ret_reg] = '1' if info_ok else '0'
            elif call.startswith('*'):
                m = re.match(r'^\*([^\s(]+)\(\s*i\s+\.r(\d+)\s*\)$', call)
                assert m, f"contrato de leitura DWORD inválido: {call!r}"
                ptr, reg = m.groups()
                assert self.alloc_live and self.alloc_ptr != '' and ptr == self.alloc_ptr, (
                    f"leitura de token sem o buffer alocado: {call!r}"
                )
                assert self.info_ready, (
                    f"leitura de token antes de GetTokenInformation válido: {call!r}"
                )
                self.info_ready = False
                self.vars[reg] = str(self.scen.get('token_value', 0))
            elif 'CloseHandle' in call:
                m = re.match(r'.*CloseHandle\(\s*p\s+r(\d+)\s*\).*', call)
                assert m, f"contrato CloseHandle inválido: {call!r}"
                assert self.token_handle != '' and self.vars.get(m.group(1)) == self.token_handle, (
                    f"CloseHandle sem o token aberto: {call!r}"
                )
                assert not self.alloc_live, (
                    f"CloseHandle antes de System::Free do buffer: {call!r}"
                )
                self.token_handle = ''
                self.info_ready = False
            else:
                raise AssertionError(f"System::Call não modelado: {call!r}")
            return
        if line.startswith('System::Alloc '):
            toks = self.tokens(line)
            assert len(toks) == 2, f"System::Alloc sem tamanho explícito: {line!r}"
            size_text = self.expand(toks[1])
            assert size_text.isdigit() and int(size_text) == 4, (
                f"System::Alloc deve alocar 4 bytes para TokenElevation: {line!r}"
            )
            assert not self.alloc_live, f"System::Alloc sem System::Free anterior: {line!r}"
            self.alloc_size = int(size_text)
            self.info_ready = False
            if self.scen.get('alloc_ok', True):
                self.alloc_ptr = '0x1000'
                self.alloc_live = True
            else:
                self.alloc_ptr = ''
            self.stack.append(self.alloc_ptr if self.alloc_live else '0')
            return
        if line.startswith('System::Free '):
            toks = self.tokens(line)
            assert len(toks) == 2, f"System::Free sem ponteiro: {line!r}"
            operand_value = self.expand(toks[1])
            assert self.alloc_live and self.alloc_ptr != '' and operand_value == self.alloc_ptr, (
                f"System::Free sem o buffer alocado correspondente: {line!r}"
            )
            self.alloc_live = False
            self.alloc_ptr = ''
            self.info_ready = False
            return
        if line.startswith('FileOpen '):
            toks = self.tokens(line)
            handle, path, mode = toks[1], self.expand(toks[2]), toks[3] if len(toks) > 3 else 'r'
            if self.scen.get('fail_open', False):
                self.errors = True
                return
            self.errors = False
            self.vars[handle.lstrip('$')] = path
            self.handles[path] = mode
            if mode == 'w':
                self.files[path] = ''
            else:
                self.files.setdefault(path, self.scen.get('file_content', ''))
            return
        if line.startswith('FileWriteUTF16LE '):
            toks = self.tokens(line)
            handle = toks[1].lstrip('$')
            path = self.vars.get(handle, '')
            text = self.expand(toks[2])
            if self.scen.get('fail_write', False):
                self.errors = True
                return
            self.errors = False
            self.files[path] = self.files.get(path, '') + text
            return
        if line.startswith('FileClose '):
            self.errors = False
            return
        if line.startswith('StrCpy '):
            toks = self.tokens(line)
            dst = toks[1].lstrip('$')
            val = self.expand(toks[2] if len(toks) > 2 else '')
            if len(toks) > 4:
                off = int(self.expand(toks[4]) or 0)
                val = val[off:]
            if len(toks) > 3:
                maxlen = self.expand(toks[3])
                if maxlen != '':
                    val = val[:int(maxlen)]
            self.vars[dst] = val
            return
        if line.startswith('StrLen '):
            toks = self.tokens(line)
            dst = toks[1].lstrip('$')
            src = self.expand(toks[2] if len(toks) > 2 else '')
            self.vars[dst] = str(len(src))
            return
        if line.startswith('IntOp '):
            toks = self.tokens(line)
            dst = toks[1].lstrip('$')
            a = int(self.expand(toks[2]) or 0)
            op = toks[3]
            b = int(self.expand(toks[4]) or 0)
            self.vars[dst] = str(a + b if op == '+' else a - b)
            return
        if line.startswith('Push '):
            self.stack.append(self.expand(self.tokens(line)[1]))
            return
        if line.startswith('Pop '):
            dst = self.tokens(line)[1].lstrip('$')
            self.vars[dst] = self.stack.pop() if self.stack else ''
            return
        if line.startswith('ClearErrors'):
            self.errors = False
            return
        if line.startswith('SetErrors'):
            self.errors = True
            return
        if line.startswith('Return'):
            return
        raise AssertionError(f"instrução NSIS não modelada: {line!r}")

def run(name, funcs, scen=None, initial=None):
    it = Interp(funcs, scen)
    if initial:
        it.vars.update({k.lstrip('$'): v for k, v in initial.items()})
    it.run_func(name)
    return it

def hash_suite(funcs):
    cases = [
        ("valido", 0, "SHA256 hash of file C:\\x:\n" + VALID_HASH + "\nCertUtil: -hashfile command completed successfully.\n", VALID_HASH),
        ("produtor em erro com linha valida", 1, VALID_HASH + "\n", ""),
        ("mensagem localizada", 0, "Hash SHA256 do arquivo C:\\x:\n" + VALID_HASH.upper() + "\nCertUtil: -hashfile concluido\n", VALID_HASH.upper()),
        ("linha longa 65 hex", 0, "b" * 65 + "\n", ""),
        ("linha 64 hex com sufixo", 0, VALID_HASH + "f\n", ""),
        ("diagnostico CertUtil FAILED", 0, "CertUtil: -hashfile command FAILED: 0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)\n", ""),
        ("duas linhas candidatas", 0, VALID_HASH + "\n" + "b" * 64 + "\n", ""),
        ("diagnostico antes de hash valido", 0, "CertUtil: -hashfile command FAILED: 0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)\n" + VALID_HASH + "\n", VALID_HASH),
    ]
    for name, code, out, expected in cases:
        it = run('AtriumHashFile', funcs, {'nsexec': lambda cmd, c=code, o=out: (c, o)})
        assert it.vars.get('AtriumHashValue', '') == expected, (
            f"NSIS AtriumHashFile divergiu em {name!r}: {it.vars.get('AtriumHashValue')!r} != {expected!r}"
        )
    for value, expected in [
        (VALID_HASH, '1'),
        (VALID_HASH.upper(), '1'),
        ('a' * 63 + 'g', '0'),
        ('g' + 'a' * 63, '0'),
        ('a' * 65, '0'),
        ('a' * 63, '0'),
        ('', '0'),
    ]:
        it = run('AtriumHex64Check', funcs, initial={'AtriumHexValue': value})
        assert it.vars.get('AtriumHexOk') == expected, (
            f"NSIS AtriumHex64Check divergiu para {value[:8]!r}...: {it.vars.get('AtriumHexOk')!r} != {expected!r}"
        )

def elevation_suite(funcs):
    cases = [
        ({'open_ok': False, 'info_ok': True, 'return_length': 4, 'token_value': 1}, 'unknown'),
        ({'open_ok': True, 'info_ok': False, 'return_length': 4, 'token_value': 1}, 'unknown'),
        ({'open_ok': True, 'info_ok': True, 'return_length': 2, 'token_value': 1}, 'unknown'),
        ({'open_ok': True, 'info_ok': True, 'return_length': 4, 'token_value': 0}, '0'),
        ({'open_ok': True, 'info_ok': True, 'return_length': 4, 'token_value': 1}, '1'),
        ({'open_ok': True, 'info_ok': True, 'return_length': 4, 'token_value': 2}, 'unknown'),
        ({'open_ok': True, 'info_ok': True, 'return_length': 4, 'token_value': 1, 'alloc_ok': False}, 'unknown'),
    ]
    for scen, expected in cases:
        it = run('AtriumIsElevated', funcs, scen)
        got = it.vars.get('AtriumIsElevated')
        assert got == expected, f"NSIS AtriumIsElevated divergiu {scen}: {got!r} != {expected!r}"
        if expected == 'unknown':
            names = [e[0] for e in it.events]
            assert 'RunAsUser' not in names and 'Exec' not in names
    launch_cases = [
        ({'open_ok': True, 'info_ok': True, 'return_length': 4, 'token_value': 0, 'plugin_result': 0}, [('RunAsUser',)], '0', '0', '0'),
        ({'open_ok': True, 'info_ok': True, 'return_length': 4, 'token_value': 0, 'plugin_result': 1}, [('RunAsUser',), ('Exec',)], '0', '1', '1'),
        ({'open_ok': True, 'info_ok': True, 'return_length': 4, 'token_value': 1, 'plugin_result': 1}, [('RunAsUser',)], '1', '1', '0'),
        ({'open_ok': False, 'info_ok': True, 'return_length': 4, 'token_value': 1, 'plugin_result': 0}, [], 'unknown', 'unknown', '0'),
        ({'open_ok': True, 'info_ok': True, 'return_length': 4, 'token_value': 1, 'alloc_ok': False, 'plugin_result': 0}, [], 'unknown', 'unknown', '0'),
    ]
    exe = r'C:\App\atrium-rust-desktop.exe'
    args = '--x'
    for scen, expected_events, expected_elev, expected_result, expected_fallback in launch_cases:
        it = run('AtriumLaunch', funcs, scen, initial={
            'AtriumLaunchExe': exe, 'AtriumLaunchArgs': args})
        names = [e[0] for e in it.events if e[0] in ('RunAsUser', 'Exec')]
        assert names == [e[0] for e in expected_events], f"eventos divergiram {scen}: {names} != {expected_events}"
        for ev in it.events:
            if ev[0] == 'RunAsUser':
                assert ev[1] == [exe, args], f"RunAsUser sem argumentos esperados: {ev}"
            if ev[0] == 'Exec':
                assert ev[1] == f'"{exe}" {args}', f"Exec com comando divergente: {ev}"
        assert it.vars.get('AtriumIsElevated') == expected_elev
        assert it.vars.get('AtriumLaunchResult') == expected_result
        assert it.vars.get('AtriumLaunchFallbackUsed') == expected_fallback
        log_path = it.vars['TEMP'] + r'\atrium-rust-launch-failure.log'
        if names == ['RunAsUser'] and expected_result == '0' and expected_elev == '0':
            # plugin sucesso retorna antes do log
            assert log_path not in it.files
        else:
            assert log_path in it.files, f"log de falha ausente: {it.files}"
            text = it.files[log_path]
            assert f"elevated={expected_elev}" in text
            assert f"fallback_exec={expected_fallback}" in text
        if expected_elev == 'unknown':
            assert 'RunAsUser' not in names and 'Exec' not in names, "unknown não pode chamar plugin/Exec"

def nsis_suite(funcs):
    hash_suite(funcs)
    elevation_suite(funcs)

orig_funcs = funcs_from_text(template_text)
nsis_suite(orig_funcs)

def mutated(name, old, new):
    body = extract_function(template_text, name)
    assert old in body, f"trecho não encontrado em {name}: {old!r}"
    mbody = body.replace(old, new, 1)
    mfuncs = dict(orig_funcs)
    mfuncs[name] = compile_function(mbody)
    return mfuncs

muts = [
    ('hash Return->ClearErrors', 'AtriumHashFile', '  ${If} $AtriumHashCode != "0"\n    Return', '  ${If} $AtriumHashCode != "0"\n    ClearErrors'),
    ('hex Return->StrCpy HexOk 1', 'AtriumHex64Check', '    ${Else}\n      Return\n    ${EndIf}', '    ${Else}\n      StrCpy $AtriumHexOk 1\n    ${EndIf}'),
    ('elevacao inverter OpenProcessToken', 'AtriumIsElevated', '  ${If} $2 <> 0', '  ${If} $2 = 0'),
    ('OpenProcessToken i 8->i 0', 'AtriumIsElevated', 'OpenProcessToken(p r0, i 8, *p.r1)', 'OpenProcessToken(p r0, i 0, *p.r1)'),
    ('GetTokenInformation p r1->p r0', 'AtriumIsElevated', 'GetTokenInformation(p r1, i 20, p r3, i 4, *i.r4)', 'GetTokenInformation(p r0, i 20, p r3, i 4, *i.r4)'),
    ('alocacao <> 0->>= 0', 'AtriumIsElevated', '    ${If} $3 <> 0', '    ${If} $3 >= 0'),
    ('System::Alloc 4->1', 'AtriumIsElevated', 'System::Alloc 4', 'System::Alloc 1'),
    ('System::Free $3->$0', 'AtriumIsElevated', 'System::Free $3', 'System::Free $0'),
    ('CloseHandle->ClearErrors', 'AtriumIsElevated', "    System::Call 'kernel32::CloseHandle(p r1)'", '    ClearErrors'),
]
for label, name, old, new in muts:
    mf = mutated(name, old, new)
    rejected = False
    try:
        nsis_suite(mf)
    except AssertionError:
        rejected = True
    assert rejected, f'mutação NSIS não detectada: {label}'
# Regressão de checkout Windows (CRLF): normalização + parser/helpers e as
# três mutações precisam continuar funcionando com o template convertido.
_template_crlf = template_text.replace("\n", "\r\n")
assert "\r\n" in _template_crlf and _template_crlf != template_text
_crlf_normalized = _normalize_nsis_newlines(_template_crlf)
assert _crlf_normalized == template_text
_crlf_funcs = funcs_from_text(_crlf_normalized)
nsis_suite(_crlf_funcs)
for label, name, old, new in muts:
    _crlf_body = extract_function(_crlf_normalized, name)
    assert old in _crlf_body, f'trecho CRLF não encontrado em {name}: {old!r}'
    _mfuncs = dict(orig_funcs)
    _mfuncs[name] = compile_function(_crlf_body.replace(old, new, 1))
    _rejected = False
    try:
        nsis_suite(_mfuncs)
    except AssertionError:
        _rejected = True
    assert _rejected, f'mutação NSIS CRLF não detectada: {label}'
print(f"NSIS helper execution check OK: hash/elevação/launch executados do template e {len(muts)} mutações detectadas")
print("NSIS CRLF regression check OK: template convertido para CRLF normaliza e passa no interpretador/mutações")
print(f"Configuração desktop válida: {conf['productName']} {conf['version']} ({conf['identifier']})")
PY

echo "== Handlebars 6.3.0: renderização de installer.nsi =="
bash "${SCRIPT_DIR}/check-nsis-render.sh"
