; Adaptado do template NSIS do Tauri 2.13.1 (Apache-2.0 OR MIT) para incluir
; a página de opções do ATRIUM (autostart e bandeja). Ver desktop/NOTICE.md.
Target {{installer_target}}
Unicode {{unicode}}
ManifestDPIAware true
; Add in `dpiAwareness` `PerMonitorV2` to manifest for Windows 10 1607+ (note this should not affect lower versions since they should be able to ignore this and pick up `dpiAware` `true` set by `ManifestDPIAware true`)
; Currently undocumented on NSIS's website but is in the Docs folder of source tree, see
; https://github.com/kichik/nsis/blob/5fc0b87b819a9eec006df4967d08e522ddd651c9/Docs/src/attributes.but#L286-L300
; https://github.com/tauri-apps/tauri/pull/10106
ManifestDPIAwareness PerMonitorV2

!if "{{compression}}" == "none"
  SetCompress off
!else
  ; Set the compression algorithm. We default to LZMA.
  SetCompressor /SOLID "{{compression}}"
!endif

; Keep above !include to stay ahead of any plugin command
; see https://github.com/tauri-apps/tauri/pull/15422#discussion_r3289239624
{{#if signed_plugins_path}}
!addplugindir "{{signed_plugins_path}}"
{{else}}
{{#each additional_plugins_paths}}
!addplugindir "{{this}}"
{{/each}}
{{/if}}

!include MUI2.nsh
!include FileFunc.nsh
!include x64.nsh
!include WordFunc.nsh
!include "FileAssociation.nsh"
!include "Win\COM.nsh"
!include "Win\Propkey.nsh"
!include "Win\RestartManager.nsh"
!include "StrFunc.nsh"
!include "nsDialogs.nsh"
${StrCase}
${StrLoc}

; The tauri directory, i.e. the one holding `tauri.conf.json`. Defined here
; rather than with the other defines below because the installer hooks are
; included on the next line and a hook can only use what is already defined,
; and pointing at a file kept next to the config is what a hook needs it for:
;   !define MUI_UNICON "${TAURIDIR}\nsis\uninstall.ico"
{{#if tauri_dir}}
!define TAURIDIR "{{tauri_dir}}"
{{/if}}

{{#if installer_hooks}}
!include "{{installer_hooks}}"
{{/if}}

!define MANUFACTURER "{{manufacturer}}"
!define PRODUCTNAME "{{product_name}}"
!define VERSION "{{version}}"
!define VERSIONWITHBUILD "{{version_with_build}}"
!define HOMEPAGE "{{homepage}}"
!define INSTALLMODE "{{install_mode}}"
!define LICENSE "{{license}}"
!define INSTALLERICON "{{installer_icon}}"
!define SIDEBARIMAGE "{{sidebar_image}}"
!define HEADERIMAGE "{{header_image}}"
!define UNINSTALLERICON "{{uninstaller_icon}}"
!define UNINSTALLERHEADERIMAGE "{{uninstaller_header_image}}"
!define MAINBINARYNAME "{{main_binary_name}}"
!define MAINBINARYSRCPATH "{{main_binary_path}}"
!define BUNDLEID "{{bundle_id}}"
!define COPYRIGHT "{{copyright}}"
!define OUTFILE "{{out_file}}"
!define ARCH "{{arch}}"
!define ALLOWDOWNGRADES "{{allow_downgrades}}"
!define DISPLAYLANGUAGESELECTOR "{{display_language_selector}}"
!define INSTALLWEBVIEW2MODE "{{install_webview2_mode}}"
!define WEBVIEW2INSTALLERARGS "{{webview2_installer_args}}"
!define WEBVIEW2BOOTSTRAPPERPATH "{{webview2_bootstrapper_path}}"
!define WEBVIEW2INSTALLERPATH "{{webview2_installer_path}}"
!define MINIMUMWEBVIEW2VERSION "{{minimum_webview2_version}}"
!define WINDOWSUNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall"
!define UNINSTKEY "${WINDOWSUNINSTKEY}\${PRODUCTNAME}"
!define MANUKEY "Software\${MANUFACTURER}"
!define MANUPRODUCTKEY "${MANUKEY}\${PRODUCTNAME}"
!define UNINSTALLERSIGNCOMMAND "{{uninstaller_sign_cmd}}"
!define ESTIMATEDSIZE "{{estimated_size}}"
!define STARTMENUFOLDER "{{start_menu_folder}}"

# additional plugins
;
; Keep above the includes below, they use plugin commands
!addplugindir "${ADDITIONALPLUGINSPATH}"

; Command line arguments without the executable path
Var InstallerArgs

; Command line flags, set to 1 when the flag was passed to the installer
Var PassiveMode    ; /P
Var UpdateMode     ; /UPDATE
Var NoShortcutMode ; /NS

; Start menu folder picked in the start menu page,
; also used by the uninstaller to find the shortcut to delete
Var AppStartMenuFolder

; Uninstall registry key of a previous WiX installation,
; empty when we are not migrating away from WiX
Var WixUninstallKey

; Install directory of a previous installation, read from the registry
Var PreviousInstallDir

; Main binary name of a previous installation, read from the registry.
; We used to use the product name as main binary name,
; so this is not necessarily `${MAINBINARYNAME}.exe`
Var OldMainBinaryName

; Install directory passed with `/D=`, empty if there is none.
; Kept because `MULTIUSER_INIT` overwrites $INSTDIR when install mode is `both`
Var CmdLineInstallDir

; Version of a previous installation, empty if there is none
Var ExistingVersion

; How ${VERSION} compares to the version of a previous installation,
; 0 if equal, 1 if we are upgrading and -1 if we are downgrading
Var VersionCompareResult

; Opções do desktop atrium-rust gravadas em chave própria (mesmo caminho lido
; pelo shell em desktop_settings.rs). Não usa Software\ATRIUM\ATRIUM legado.
!define ATRIUM_SETTINGS_KEY "Software\br.adv.atrium.rust\Desktop"
Var AtriumAutostartCheckbox
Var AtriumTrayCheckbox
Var AtriumAutostartState
Var AtriumTrayState
Var AtriumOptionsInitialized
Var AtriumRunValue
Var AtriumPreviousInstallDir
Var AtriumOwnRunCurrent
Var AtriumOwnRunPrevious
Var AtriumRunOwn
Var AtriumCollisionFile
Var AtriumInstallRecognized
Var AtriumRegLocation
Var AtriumExpectedLocation
Var AtriumDllError
Var AtriumCurrentDll
Var AtriumErrorText
Var AtriumRollbackErrorText
Var AtriumErrorNotesText
Var AtriumDialogText
Var AtriumMarkerHandle
Var AtriumMarkerLine
Var AtriumMarkerExpected
Var AtriumMarkerExpectedAnsi
Var AtriumMarkerAnsiTmp
Var AtriumMarkerPrefix
Var AtriumMarkerRest
Var AtriumMarkerExtra
Var AtriumMarkerV1Match
Var AtriumMarkerOwn
Var AtriumRuntimeTmpDir
Var AtriumBackupDir
Var AtriumStageDir
Var AtriumUniqueTry
Var AtriumBackupSeq
Var AtriumRestoreSeq
Var AtriumBackupFailed
Var AtriumBackupActive
Var AtriumModificationStarted
Var AtriumRelaunchOld
Var AtriumRollbackFailed
Var AtriumRollbackFailedPath
Var AtriumRollbackReason
Var AtriumRollbackDiagText
Var AtriumDiagnosticFailed
Var AtriumStageCleanupFailed
Var AtriumBackupCleanupFailed
Var AtriumRuntimeTmpCleanupFailed
Var AtriumModificationObserved
Var AtriumExitCode
Var AtriumBackupLeaf
Var AtriumRestoreParent
Var AtriumRestoreLeaf
Var AtriumCompareA
Var AtriumCompareB
Var AtriumCompareOk
Var AtriumCompareCode
Var AtriumCompareOutput
Var AtriumPresence
Var AtriumPresenceLine
Var AtriumPresenceExtra
Var AtriumPresencePrefix
Var AtriumPresenceLen
Var AtriumPresenceMap
Var AtriumExpectedPresence
Var AtriumRestoreOffset
Var AtriumStoredHash
Var AtriumStoredHashLen
Var AtriumBackupState
Var AtriumMarkerValue
Var AtriumHashPath
Var AtriumHashValue
Var AtriumHashCode
Var AtriumHashOutput
Var AtriumHashLen
Var AtriumHashOutLen
Var AtriumHashIdx
Var AtriumHashChar
Var AtriumHashLine
Var AtriumHashCandidates
Var AtriumHashCheckIdx
Var AtriumHexValue
Var AtriumHexOk
Var AtriumShortcutTargetOwn
Var AtriumShortcutTargetCurrent
Var AtriumShortcutRefreshFailed
Var AtriumLaunchExe
Var AtriumLaunchArgs
Var AtriumLaunchResult
Var AtriumIsElevated
Var AtriumLaunchFallbackUsed
Var AtriumIsActiveInstall
Var AtriumActiveLocation
Var AtriumShortcutPath

; Macros and variables only, with no instructions and no dependency on installer
; state, so that they stay safe to include from anywhere in a template
!include "console.nsh"
!include "context.nsh"
!include "dpi.nsh"
!include "process.nsh"
!include "shell.nsh"

; Functions built on top of the macros above
!include "shortcuts.nsh"

Name "${PRODUCTNAME}"
BrandingText "${COPYRIGHT}"
OutFile "${OUTFILE}"

; We don't actually use this value as default install path,
; it's just for nsis to append the product name folder in the directory selector
; https://nsis.sourceforge.io/Reference/InstallDir
!define PLACEHOLDER_INSTALL_DIR "placeholder\${PRODUCTNAME}"
InstallDir "${PLACEHOLDER_INSTALL_DIR}"

VIProductVersion "${VERSIONWITHBUILD}"
VIAddVersionKey "ProductName" "${PRODUCTNAME}"
VIAddVersionKey "FileDescription" "${PRODUCTNAME}"
VIAddVersionKey "LegalCopyright" "${COPYRIGHT}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"

; Uninstaller signing command
!if "${UNINSTALLERSIGNCOMMAND}" != ""
  !uninstfinalize '${UNINSTALLERSIGNCOMMAND}'
!endif

; Handle install mode, `perUser`, `perMachine` or `both`
!if "${INSTALLMODE}" == "perMachine"
  RequestExecutionLevel admin
!endif

!if "${INSTALLMODE}" == "currentUser"
  RequestExecutionLevel user
!endif

!if "${INSTALLMODE}" == "both"
  !define MULTIUSER_MUI
  !define MULTIUSER_INSTALLMODE_INSTDIR "${PRODUCTNAME}"
  !define MULTIUSER_INSTALLMODE_COMMANDLINE
  !if "${ARCH}" == "x64"
    !define MULTIUSER_USE_PROGRAMFILES64
  !else if "${ARCH}" == "arm64"
    !define MULTIUSER_USE_PROGRAMFILES64
  !endif
  !define MULTIUSER_INSTALLMODE_DEFAULT_REGISTRY_KEY "${UNINSTKEY}"
  !define MULTIUSER_INSTALLMODE_DEFAULT_REGISTRY_VALUENAME "CurrentUser"
  !define MULTIUSER_INSTALLMODEPAGE_SHOWUSERNAME
  !define MULTIUSER_INSTALLMODE_FUNCTION SetMultiUserInstallLocation
  !define MULTIUSER_EXECUTIONLEVEL Highest
  !include MultiUser.nsh
!endif

; Installer icon, unless an installer hook already defined one
!if "${INSTALLERICON}" == ""
  !error "bundle.windows.nsis.installerIcon é obrigatório (ícone do setup.exe/wizard)"
!endif
!if "${INSTALLERICON}" != ""
  !ifndef MUI_ICON
    !define MUI_ICON "${INSTALLERICON}"
  !endif
!endif
!ifndef MUI_ICON
  !error "MUI_ICON não definido (ícone do setup.exe/wizard)"
!endif

; Installer sidebar image
!if "${SIDEBARIMAGE}" != ""
  !define MUI_WELCOMEFINISHPAGE_BITMAP "${SIDEBARIMAGE}"
!endif

; Enable header images for installer and uninstaller pages when either image is configured.
!if "${HEADERIMAGE}" != ""
  !define MUI_HEADERIMAGE
!else if "${UNINSTALLERHEADERIMAGE}" != ""
  !define MUI_HEADERIMAGE
!endif

; Installer header image
!if "${HEADERIMAGE}" != ""
  !define MUI_HEADERIMAGE_BITMAP "${HEADERIMAGE}"
!endif

; Uninstaller header image
!if "${UNINSTALLERHEADERIMAGE}" != ""
  !define MUI_HEADERIMAGE_UNBITMAP "${UNINSTALLERHEADERIMAGE}"
!endif

; Uninstaller icon, unless an installer hook already defined one
!if "${UNINSTALLERICON}" == ""
  !error "bundle.windows.nsis.uninstallerIcon é obrigatório (ícone do desinstalador)"
!endif
!if "${UNINSTALLERICON}" != ""
  !ifndef MUI_UNICON
    !define MUI_UNICON "${UNINSTALLERICON}"
  !endif
!endif
!ifndef MUI_UNICON
  !error "MUI_UNICON não definido (ícone do desinstalador)"
!endif

; Define registry key to store installer language
!define MUI_LANGDLL_REGISTRY_ROOT "HKCU"
!define MUI_LANGDLL_REGISTRY_KEY "${MANUPRODUCTKEY}"
!define MUI_LANGDLL_REGISTRY_VALUENAME "Installer Language"

; Installer pages, must be ordered as they appear
; 1. Welcome Page
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
!insertmacro MUI_PAGE_WELCOME

; 2. License Page (if defined)
!if "${LICENSE}" != ""
  !define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
  !insertmacro MUI_PAGE_LICENSE "${LICENSE}"
!endif

; 3. Install mode (if it is set to `both`)
!if "${INSTALLMODE}" == "both"
  !define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
  !insertmacro MULTIUSER_PAGE_INSTALLMODE
!endif

; 4. Custom page to ask user if he wants to reinstall/uninstall
;    only if a previous installation was detected
!include "pages\reinstall.nsh"
Page custom PageReinstall PageLeaveReinstall

; 5. Choose install directory page
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
!insertmacro MUI_PAGE_DIRECTORY

; 6. Start menu shortcut page
!if "${STARTMENUFOLDER}" != ""
  !define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
  !define MUI_STARTMENUPAGE_DEFAULTFOLDER "${STARTMENUFOLDER}"
!else
  !define MUI_PAGE_CUSTOMFUNCTION_PRE Skip
!endif
!insertmacro MUI_PAGE_STARTMENU Application $AppStartMenuFolder

; 6b. Opções do ATRIUM: iniciar com o Windows e manter na bandeja ao fechar
Page custom AtriumOptionsPage AtriumOptionsPageLeave

; 7. Installation page
!insertmacro MUI_PAGE_INSTFILES

; 8. Finish page
;
; Don't auto jump to finish page after installation page,
; because the installation page has useful info that can be used debug any issues with the installer.
!define MUI_FINISHPAGE_NOAUTOCLOSE
; Use show readme button in the finish page as a button create a desktop shortcut
!define MUI_FINISHPAGE_SHOWREADME
!define MUI_FINISHPAGE_SHOWREADME_TEXT "$(createDesktop)"
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION AtriumCreateDesktopShortcut
; Show run app after installation.
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION RunMainBinary
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
; Allow hooks to `!undef` or redefine the finish page defines above
!ifmacrodef NSIS_HOOK_PREFINISHPAGE
  !insertmacro NSIS_HOOK_PREFINISHPAGE
!endif
!insertmacro MUI_PAGE_FINISH

; TokenElevation (TokenElevation=20) do processo atual: "0" não elevado, "1"
; elevado e "unknown" quando OpenProcessToken/GetTokenInformation/leitura do
; DWORD falham. Consulta inconclusiva nunca autoriza executar com a identidade
; do instalador.
Function AtriumIsElevated
  StrCpy $AtriumIsElevated "unknown"
  Push $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  System::Call 'kernel32::GetCurrentProcess() p.r0'
  System::Call 'advapi32::OpenProcessToken(p r0, i 8, *p.r1) i .r2'
  ${If} $2 <> 0
    System::Alloc 4
    Pop $3
    ${If} $3 <> 0
      StrCpy $4 0
      StrCpy $5 0
      StrCpy $6 0
      ClearErrors
      System::Call 'advapi32::GetTokenInformation(p r1, i 20, p r3, i 4, *i.r4) i .r5'
      ${If} $5 <> 0
      ${AndIf} $4 >= 4
        System::Call '*$3(i .r6)'
        ${If} $6 == 0
          StrCpy $AtriumIsElevated "0"
        ${ElseIf} $6 == 1
          StrCpy $AtriumIsElevated "1"
        ${EndIf}
      ${EndIf}
      System::Free $3
    ${EndIf}
    System::Call 'kernel32::CloseHandle(p r1)'
  ${EndIf}
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
FunctionEnd

; Relança pelo plugin RunAsUser (caminho principal, que tenta o token do shell
; também quando elevado). O fallback Exec direto só é permitido após consulta
; completa do token com resultado "0" (não elevado); qualquer outro resultado
; (incluindo "unknown") registra o motivo em
; %TEMP%\atrium-rust-launch-failure.log sem Exec.
Function AtriumLaunch
  StrCpy $AtriumLaunchResult ""
  StrCpy $AtriumLaunchFallbackUsed 0
  ; Valida a elevação antes do plugin: o plugin também devolve is_elevated=false
  ; quando a consulta falha e poderia iniciar o app com a identidade do setup.
  Call AtriumIsElevated
  ${If} $AtriumIsElevated == "unknown"
    StrCpy $AtriumLaunchResult "unknown"
  ${Else}
    nsis_tauri_utils::RunAsUser "$AtriumLaunchExe" "$AtriumLaunchArgs"
    Pop $AtriumLaunchResult
    ${If} $AtriumLaunchResult == 0
      Return
    ${EndIf}
    ${If} $AtriumIsElevated == "0"
      ClearErrors
      Exec '"$AtriumLaunchExe" $AtriumLaunchArgs'
      StrCpy $AtriumLaunchFallbackUsed 1
      ${If} ${Errors}
        StrCpy $AtriumLaunchFallbackUsed 2
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ClearErrors
  FileOpen $AtriumMarkerHandle "$TEMP\atrium-rust-launch-failure.log" w
  ${IfNot} ${Errors}
    ClearErrors
    FileWriteUTF16LE $AtriumMarkerHandle "runasuser_falhou result=$AtriumLaunchResult elevated=$AtriumIsElevated fallback_exec=$AtriumLaunchFallbackUsed exe=$AtriumLaunchExe args=$AtriumLaunchArgs$\r$\n"
    FileClose $AtriumMarkerHandle
  ${EndIf}
FunctionEnd

Function RunMainBinary
  StrCpy $AtriumLaunchExe "$INSTDIR\${MAINBINARYNAME}.exe"
  StrCpy $AtriumLaunchArgs ""
  Call AtriumLaunch
FunctionEnd

; O comando de autostart próprio é sempre
;   "<pasta>\atrium-rust-desktop.exe" --autostart
; (o executável tem nome próprio do ATRIUM Rust). Reconhece-se o comando da
; pasta atual e o da pasta anterior registrada antes da reinstalação, sem tocar
; em comandos externos gravados por outros programas no mesmo valor de Run.
!macro AtriumDetectOwnRun
  StrCpy $AtriumRunOwn 0
  StrCpy $AtriumOwnRunCurrent "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" --autostart"
  ${If} $AtriumRunValue == $AtriumOwnRunCurrent
    StrCpy $AtriumRunOwn 1
  ${Else}
    ${If} $AtriumPreviousInstallDir != ""
      StrCpy $AtriumOwnRunPrevious "$\"$AtriumPreviousInstallDir\${MAINBINARYNAME}.exe$\" --autostart"
      ${If} $AtriumRunValue == $AtriumOwnRunPrevious
        StrCpy $AtriumRunOwn 1
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

; Lista explícita dos runtimes VC++ efetivamente trazidos por bundleVCRuntime
; no instalador do ATRIUM Rust. Nunca usar curingas em $INSTDIR\*.dll ou
; $INSTDIR\bin\*.dll: a pasta pode ser personalizada e conter arquivos alheios.
!macro AtriumDeleteRuntimeDll DLL
  Delete "$INSTDIR\bin\${DLL}"
!macroend

!macro AtriumCheckCollisionPath PATH
  ${If} $AtriumCollisionFile == ""
  ${AndIf} ${FileExists} "${PATH}"
    StrCpy $AtriumCollisionFile "${PATH}"
  ${EndIf}
!macroend

!macro AtriumCheckRuntimeCollision DLL
  !insertmacro AtriumCheckCollisionPath "$INSTDIR\${DLL}"
  !insertmacro AtriumCheckCollisionPath "$INSTDIR\bin\${DLL}"
!macroend

; Registra de forma verificada se o destino existia ("P", com hash SHA-256 da
; origem) ou não existia ("A") antes da transação. A presença original também
; fica em $AtriumPresenceMap (memória) para detectar troca do marcador.
!macro AtriumWritePresence PATH VALUE STATE
  ClearErrors
  FileOpen $AtriumMarkerHandle "$AtriumBackupDir\m-$AtriumBackupSeq" w
  ${If} ${Errors}
    StrCpy $AtriumBackupFailed "${PATH}"
  ${Else}
    ClearErrors
    FileWrite $AtriumMarkerHandle "${VALUE}"
    ${If} ${Errors}
      StrCpy $AtriumBackupFailed "${PATH}"
    ${EndIf}
    FileClose $AtriumMarkerHandle
    ${If} $AtriumBackupFailed == ""
      StrCpy $AtriumPresence ""
      ClearErrors
      FileOpen $AtriumMarkerHandle "$AtriumBackupDir\m-$AtriumBackupSeq" r
      ${If} ${Errors}
        StrCpy $AtriumBackupFailed "${PATH}"
      ${Else}
        FileRead $AtriumMarkerHandle $AtriumPresence
        FileClose $AtriumMarkerHandle
        ${If} $AtriumPresence != "${VALUE}"
          StrCpy $AtriumBackupFailed "${PATH}"
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ${If} $AtriumBackupFailed == ""
    StrCpy $AtriumPresenceMap "$AtriumPresenceMap${STATE}"
  ${EndIf}
!macroend

!macro AtriumBackupPath PATH
  IntOp $AtriumBackupSeq $AtriumBackupSeq + 1
  ${If} $AtriumBackupFailed == ""
    ${If} ${FileExists} "${PATH}"
      ${GetFileName} "${PATH}" $AtriumBackupLeaf
      CreateDirectory "$AtriumBackupDir\b-$AtriumBackupSeq"
      ClearErrors
      CopyFiles /SILENT "${PATH}" "$AtriumBackupDir\b-$AtriumBackupSeq"
      ${If} ${Errors}
        StrCpy $AtriumBackupFailed "${PATH}"
      ${Else}
        ${IfNot} ${FileExists} "$AtriumBackupDir\b-$AtriumBackupSeq\$AtriumBackupLeaf"
          StrCpy $AtriumBackupFailed "${PATH}"
        ${Else}
          StrCpy $AtriumCompareA "${PATH}"
          StrCpy $AtriumCompareB "$AtriumBackupDir\b-$AtriumBackupSeq\$AtriumBackupLeaf"
          Call AtriumCompareFiles
          ${If} $AtriumCompareOk <> 1
            StrCpy $AtriumBackupFailed "${PATH}"
          ${EndIf}
        ${EndIf}
      ${EndIf}
      ${If} $AtriumBackupFailed == ""
        StrCpy $AtriumHashPath "${PATH}"
        Call AtriumHashFile
        ${If} $AtriumHashValue == ""
          StrCpy $AtriumBackupFailed "${PATH}"
        ${Else}
          StrCpy $AtriumBackupState "P"
          StrCpy $AtriumMarkerValue "P|$AtriumHashValue"
          !insertmacro AtriumWritePresence "${PATH}" "$AtriumMarkerValue" "P"
        ${EndIf}
      ${EndIf}
    ${Else}
      !insertmacro AtriumWritePresence "${PATH}" "A" "A"
    ${EndIf}
  ${EndIf}
!macroend

!macro AtriumMarkRollbackFailed PATH REASON
  ${If} $AtriumRollbackFailed = 0
    StrCpy $AtriumRollbackFailedPath "${PATH}"
    StrCpy $AtriumRollbackReason "${REASON}"
  ${EndIf}
  StrCpy $AtriumRollbackFailed 1
!macroend

!macro AtriumRestorePath PATH
  IntOp $AtriumRestoreSeq $AtriumRestoreSeq + 1
  StrCpy $AtriumPresence ""
  StrCpy $AtriumPresenceLine ""
  StrCpy $AtriumExpectedPresence ""
  ${If} $AtriumBackupDir == ""
    ; Sem diretório/inventário de backup não há como saber se o destino
    ; existia: preserva o ativo e o que restar do backup.
    !insertmacro AtriumMarkRollbackFailed "${PATH}" "backup_absent"
  ${Else}
    ${IfNot} ${FileExists} "$AtriumBackupDir"
      !insertmacro AtriumMarkRollbackFailed "${PATH}" "backup_absent"
    ${Else}
      ${IfNot} ${FileExists} "$AtriumBackupDir\m-$AtriumRestoreSeq"
        !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
      ${Else}
        ClearErrors
        FileOpen $AtriumMarkerHandle "$AtriumBackupDir\m-$AtriumRestoreSeq" r
        ${If} ${Errors}
          !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
        ${Else}
          StrCpy $AtriumPresenceExtra ""
          FileRead $AtriumMarkerHandle $AtriumPresenceLine
          ; Qualquer conteúdo além da primeira linha invalida o marcador.
          FileRead $AtriumMarkerHandle $AtriumPresenceExtra
          FileClose $AtriumMarkerHandle
          StrLen $AtriumPresenceLen "$AtriumPresenceLine"
          StrCpy $AtriumPresence $AtriumPresenceLine 1
          StrCpy $AtriumPresencePrefix $AtriumPresenceLine 2
          IntOp $AtriumRestoreOffset $AtriumRestoreSeq - 1
          StrCpy $AtriumExpectedPresence $AtriumPresenceMap 1 $AtriumRestoreOffset
          ${If} $AtriumPresenceExtra != ""
            ; Conteúdo extra após a linha do marcador não é aceito.
            !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
          ${ElseIf} $AtriumExpectedPresence == ""
            ; Inventário em memória ausente/incompleto.
            !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
          ${ElseIf} $AtriumPresence != $AtriumExpectedPresence
            ; Marcador contradiz a presença original conservada em memória.
            !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
          ${ElseIf} $AtriumPresence == "P"
            ${If} $AtriumPresenceLen != 66
            ${OrIf} $AtriumPresencePrefix != "P|"
              !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
            ${Else}
              StrCpy $AtriumStoredHash $AtriumPresenceLine "" 2
              StrCpy $AtriumHexValue "$AtriumStoredHash"
              Call AtriumHex64Check
              StrLen $AtriumStoredHashLen "$AtriumStoredHash"
              ${GetFileName} "${PATH}" $AtriumRestoreLeaf
              ${GetParent} "${PATH}" $AtriumRestoreParent
              ${If} $AtriumHexOk != 1
              ${OrIf} $AtriumStoredHashLen != 64
              ${OrIfNot} ${FileExists} "$AtriumBackupDir\b-$AtriumRestoreSeq\$AtriumRestoreLeaf"
                !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
              ${Else}
                StrCpy $AtriumHashPath "$AtriumBackupDir\b-$AtriumRestoreSeq\$AtriumRestoreLeaf"
                Call AtriumHashFile
                ${If} $AtriumHashValue == ""
                ${OrIf} $AtriumHashValue != $AtriumStoredHash
                  ; Cópia de backup ausente/truncada/adulterada: não toca no ativo.
                  !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
                ${Else}
                  ClearErrors
                  CopyFiles /SILENT "$AtriumBackupDir\b-$AtriumRestoreSeq\$AtriumRestoreLeaf" "$AtriumRestoreParent"
                  ${If} ${Errors}
                    !insertmacro AtriumMarkRollbackFailed "${PATH}" "copy_failed"
                  ${EndIf}
                  ${IfNot} ${FileExists} "${PATH}"
                    !insertmacro AtriumMarkRollbackFailed "${PATH}" "copy_failed"
                  ${Else}
                    StrCpy $AtriumCompareA "${PATH}"
                    StrCpy $AtriumCompareB "$AtriumBackupDir\b-$AtriumRestoreSeq\$AtriumRestoreLeaf"
                    Call AtriumCompareFiles
                    ${If} $AtriumCompareOk <> 1
                      !insertmacro AtriumMarkRollbackFailed "${PATH}" "copy_failed"
                    ${EndIf}
                  ${EndIf}
                ${EndIf}
              ${EndIf}
            ${EndIf}
          ${ElseIf} $AtriumPresence == "A"
            ${If} $AtriumPresenceLine != "A"
              !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
            ${Else}
              ; Destino comprovadamente ausente antes da transação: remove só o
              ; arquivo novo criado pela promoção.
              Delete "${PATH}"
              ${If} ${FileExists} "${PATH}"
                !insertmacro AtriumMarkRollbackFailed "${PATH}" "remove_failed"
              ${EndIf}
            ${EndIf}
          ${Else}
            ; Marcador vazio/desconhecido: informação de presença perdida.
            !insertmacro AtriumMarkRollbackFailed "${PATH}" "source_untrusted"
          ${EndIf}
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

!macro AtriumPromotePath SRC DEST
  ClearErrors
  Delete "${DEST}"
  ${If} ${FileExists} "${DEST}"
    StrCpy $AtriumErrorText "Não foi possível substituir ${DEST} (arquivo em uso ou sem permissão). A instalação foi interrompida; o rollback será executado."
    Call AtriumFailInstall
  ${EndIf}
  ClearErrors
  Rename "${SRC}" "${DEST}"
  ${If} ${Errors}
    StrCpy $AtriumErrorText "Não foi possível promover ${DEST}. A instalação foi interrompida; o rollback será executado."
    Call AtriumFailInstall
  ${EndIf}
  ${IfNot} ${FileExists} "${DEST}"
    StrCpy $AtriumErrorText "Não foi possível confirmar ${DEST} após a promoção. A instalação foi interrompida; o rollback será executado."
    Call AtriumFailInstall
  ${EndIf}
!macroend

!macro AtriumInstallOneRuntimeDll DLL
  StrCpy $AtriumCurrentDll "${DLL}"
  ${IfNot} ${FileExists} "$INSTDIR\${DLL}"
    StrCpy $AtriumDllError "${DLL} (ausente na raiz)"
    Return
  ${EndIf}
  Delete "$AtriumRuntimeTmpDir\old-${DLL}"
  ClearErrors
  CopyFiles /SILENT "$INSTDIR\${DLL}" "$AtriumRuntimeTmpDir"
  ${If} ${Errors}
    StrCpy $AtriumDllError "${DLL}"
    Return
  ${EndIf}
  ${IfNot} ${FileExists} "$AtriumRuntimeTmpDir\${DLL}"
    StrCpy $AtriumDllError "${DLL}"
    Return
  ${EndIf}
  StrCpy $AtriumCompareA "$INSTDIR\${DLL}"
  StrCpy $AtriumCompareB "$AtriumRuntimeTmpDir\${DLL}"
  Call AtriumCompareFiles
  ${If} $AtriumCompareOk <> 1
    StrCpy $AtriumDllError "${DLL} (conteúdo divergente na cópia)"
    Return
  ${EndIf}
  ${If} ${FileExists} "$INSTDIR\bin\${DLL}"
    ClearErrors
    Rename "$INSTDIR\bin\${DLL}" "$AtriumRuntimeTmpDir\old-${DLL}"
    ${If} ${Errors}
      StrCpy $AtriumDllError "${DLL} (arquivo em uso; o anterior foi mantido)"
      Return
    ${EndIf}
  ${EndIf}
  ClearErrors
  Rename "$AtriumRuntimeTmpDir\${DLL}" "$INSTDIR\bin\${DLL}"
  ${If} ${Errors}
    ${If} ${FileExists} "$AtriumRuntimeTmpDir\old-${DLL}"
      Rename "$AtriumRuntimeTmpDir\old-${DLL}" "$INSTDIR\bin\${DLL}"
    ${EndIf}
    StrCpy $AtriumDllError "${DLL} (falha ao promover)"
    Return
  ${EndIf}
  StrCpy $AtriumCompareA "$INSTDIR\${DLL}"
  StrCpy $AtriumCompareB "$INSTDIR\bin\${DLL}"
  Call AtriumCompareFiles
  ${If} $AtriumCompareOk <> 1
    Delete "$INSTDIR\bin\${DLL}"
    ${If} ${FileExists} "$AtriumRuntimeTmpDir\old-${DLL}"
      Rename "$AtriumRuntimeTmpDir\old-${DLL}" "$INSTDIR\bin\${DLL}"
    ${EndIf}
    StrCpy $AtriumDllError "${DLL} (conteúdo divergente após promover)"
    Return
  ${EndIf}
  Delete "$AtriumRuntimeTmpDir\old-${DLL}"
!macroend

Function AtriumHex64Check
  ; Entrada $AtriumHexValue; $AtriumHexOk=1 apenas se a string inteira tiver
  ; exatamente 64 dígitos hexadecimais. Não corta nem aceita sufixo.
  StrCpy $AtriumHexOk 0
  StrLen $AtriumHashLen "$AtriumHexValue"
  ${If} $AtriumHashLen != 64
    Return
  ${EndIf}
  StrCpy $AtriumHashCheckIdx 0
  atrium_hex_check_loop:
    StrCpy $AtriumHashChar "$AtriumHexValue" 1 $AtriumHashCheckIdx
    IntOp $AtriumHashCheckIdx $AtriumHashCheckIdx + 1
    ${If} $AtriumHashChar == "0"
    ${OrIf} $AtriumHashChar == "1"
    ${OrIf} $AtriumHashChar == "2"
    ${OrIf} $AtriumHashChar == "3"
    ${OrIf} $AtriumHashChar == "4"
    ${OrIf} $AtriumHashChar == "5"
    ${OrIf} $AtriumHashChar == "6"
    ${OrIf} $AtriumHashChar == "7"
    ${OrIf} $AtriumHashChar == "8"
    ${OrIf} $AtriumHashChar == "9"
    ${OrIf} $AtriumHashChar == "a"
    ${OrIf} $AtriumHashChar == "b"
    ${OrIf} $AtriumHashChar == "c"
    ${OrIf} $AtriumHashChar == "d"
    ${OrIf} $AtriumHashChar == "e"
    ${OrIf} $AtriumHashChar == "f"
    ${OrIf} $AtriumHashChar == "A"
    ${OrIf} $AtriumHashChar == "B"
    ${OrIf} $AtriumHashChar == "C"
    ${OrIf} $AtriumHashChar == "D"
    ${OrIf} $AtriumHashChar == "E"
    ${OrIf} $AtriumHashChar == "F"
    ${Else}
      Return
    ${EndIf}
    ${If} $AtriumHashCheckIdx < 64
      Goto atrium_hex_check_loop
    ${EndIf}
  StrCpy $AtriumHexOk 1
FunctionEnd

Function AtriumHashLineCheck
  ; Conta linhas candidatas em $AtriumHashLine e guarda só a primeira; o
  ; chamador exige exatamente um candidato ao final.
  StrCpy $AtriumHexValue "$AtriumHashLine"
  Call AtriumHex64Check
  ${If} $AtriumHexOk == 1
    IntOp $AtriumHashCandidates $AtriumHashCandidates + 1
    ${If} $AtriumHashCandidates == 1
      StrCpy $AtriumHashValue "$AtriumHexValue"
    ${EndIf}
  ${EndIf}
FunctionEnd

Function AtriumHashFile
  ; SHA-256 (64 hex) do arquivo em $AtriumHashPath via certutil direto no
  ; nsExec (sem shell intermediário: caminho com %VAR% literal não é
  ; expandido). Vazio em qualquer falha: exige código 0 do produtor e
  ; exatamente uma linha integral de 64 hex, sem cortar a saída antes de validar.
  StrCpy $AtriumHashValue ""
  StrCpy $AtriumHashCode ""
  StrCpy $AtriumHashOutput ""
  ClearErrors
  nsExec::ExecToStack '"$SYSDIR\certutil.exe" -hashfile "$AtriumHashPath" SHA256'
  Pop $AtriumHashCode
  Pop $AtriumHashOutput
  ${If} $AtriumHashCode != "0"
    Return
  ${EndIf}
  StrCpy $AtriumHashCandidates 0
  StrCpy $AtriumHashLine ""
  StrLen $AtriumHashOutLen "$AtriumHashOutput"
  StrCpy $AtriumHashIdx 0
  atrium_hash_scan_loop:
    ${If} $AtriumHashIdx >= $AtriumHashOutLen
      Goto atrium_hash_scan_end
    ${EndIf}
    StrCpy $AtriumHashChar "$AtriumHashOutput" 1 $AtriumHashIdx
    IntOp $AtriumHashIdx $AtriumHashIdx + 1
    ${If} $AtriumHashChar == "$\r"
    ${OrIf} $AtriumHashChar == "$\n"
      Call AtriumHashLineCheck
      StrCpy $AtriumHashLine ""
      ${If} $AtriumHashCandidates > 1
        StrCpy $AtriumHashValue ""
        Return
      ${EndIf}
      Goto atrium_hash_scan_loop
    ${EndIf}
    StrCpy $AtriumHashLine "$AtriumHashLine$AtriumHashChar"
    Goto atrium_hash_scan_loop
  atrium_hash_scan_end:
  Call AtriumHashLineCheck
  ${If} $AtriumHashCandidates != 1
    StrCpy $AtriumHashValue ""
  ${EndIf}
FunctionEnd

Function AtriumCompareFiles
  ; Compara conteúdo byte a byte (fc /b) sem janela; usado para validar backup,
  ; cópia dos runtimes e restauração.
  StrCpy $AtriumCompareOk 0
  nsExec::ExecToStack '"$SYSDIR\fc.exe" /b "$AtriumCompareA" "$AtriumCompareB"'
  Pop $AtriumCompareCode
  Pop $AtriumCompareOutput
  ${If} $AtriumCompareCode == "0"
    StrCpy $AtriumCompareOk 1
  ${EndIf}
FunctionEnd

Function AtriumMarkerV1ExpectedAnsi
  ; Reproduz exatamente a conversão ANSI de FileWrite/FileRead usada pelos
  ; marcadores V1 antigos para restringir a compatibilidade à conversão
  ; esperada do caminho (e nunca a qualquer sufixo arbitrário).
  StrCpy $AtriumMarkerExpectedAnsi ""
  Push $0
  Push $1
  System::Call 'kernel32::GetCurrentProcessId() i .r0'
  System::Call 'kernel32::GetTickCount() i .r1'
  StrCpy $AtriumMarkerAnsiTmp "$TEMP\atrium-rust-marker-ansi-$0-$1.tmp"
  Pop $1
  Pop $0
  ClearErrors
  FileOpen $AtriumMarkerHandle "$AtriumMarkerAnsiTmp" w
  ${If} ${Errors}
    Return
  ${EndIf}
  ClearErrors
  FileWrite $AtriumMarkerHandle "ATRIUM_RUST_INSTALL_V1|${BUNDLEID}|$INSTDIR"
  ${If} ${Errors}
    FileClose $AtriumMarkerHandle
    Delete "$AtriumMarkerAnsiTmp"
    Return
  ${EndIf}
  FileClose $AtriumMarkerHandle
  ClearErrors
  FileOpen $AtriumMarkerHandle "$AtriumMarkerAnsiTmp" r
  ${If} ${Errors}
    Delete "$AtriumMarkerAnsiTmp"
    Return
  ${EndIf}
  FileRead $AtriumMarkerHandle $AtriumMarkerExpectedAnsi
  FileClose $AtriumMarkerHandle
  Delete "$AtriumMarkerAnsiTmp"
FunctionEnd

Function AtriumMarkerIsOwn
  ; Valida posse do marcador pela identidade do produto e caminho da instalação;
  ; marcador vazio/adulterado não é aceito. O marcador atual (V2) usa UTF-16LE
  ; explícito para preservar caminhos Unicode; V1/legado ANSI são aceitos para
  ; migração, com exigência de registro coincidente quando o caminho não puder
  ; ser confirmado byte a byte.
  StrCpy $AtriumMarkerOwn 0
  ${IfNot} ${FileExists} "$INSTDIR\.atrium-rust-install"
    Return
  ${EndIf}
  StrCpy $AtriumMarkerExpected "ATRIUM_RUST_INSTALL_V2|${BUNDLEID}|$INSTDIR"
  ClearErrors
  FileOpen $AtriumMarkerHandle "$INSTDIR\.atrium-rust-install" r
  ${IfNot} ${Errors}
    StrCpy $AtriumMarkerLine ""
    FileReadUTF16LE $AtriumMarkerHandle $AtriumMarkerLine
    FileClose $AtriumMarkerHandle
    ${If} $AtriumMarkerLine == $AtriumMarkerExpected
      StrCpy $AtriumMarkerOwn 1
      Return
    ${EndIf}
  ${EndIf}
  StrCpy $AtriumMarkerExpected "ATRIUM_RUST_INSTALL_V1|${BUNDLEID}|$INSTDIR"
  ClearErrors
  FileOpen $AtriumMarkerHandle "$INSTDIR\.atrium-rust-install" r
  ${If} ${Errors}
    Return
  ${EndIf}
  StrCpy $AtriumMarkerLine ""
  FileRead $AtriumMarkerHandle $AtriumMarkerLine
  StrCpy $AtriumMarkerExtra ""
  FileRead $AtriumMarkerHandle $AtriumMarkerExtra
  FileClose $AtriumMarkerHandle
  StrCpy $AtriumMarkerPrefix $AtriumMarkerLine 11
  ${If} $AtriumMarkerPrefix == "${PRODUCTNAME}"
    ; Aceita só o marcador legado exato ("ATRIUM Rust"), removendo apenas
    ; CR/LF finais e sem segunda linha/conteúdo adicional.
    StrCpy $AtriumMarkerRest $AtriumMarkerLine "" 11
    ${If} $AtriumMarkerRest == ""
    ${OrIf} $AtriumMarkerRest == "$\r"
    ${OrIf} $AtriumMarkerRest == "$\n"
    ${OrIf} $AtriumMarkerRest == "$\r$\n"
      ${If} $AtriumMarkerExtra == ""
        ReadRegStr $AtriumRegLocation SHCTX "${UNINSTKEY}" "InstallLocation"
        StrCpy $AtriumExpectedLocation "$\"$INSTDIR$\""
        ${If} $AtriumRegLocation == $AtriumExpectedLocation
          StrCpy $AtriumMarkerOwn 1
          Return
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ; V1 antigo: tanto o texto exato quanto a conversão ANSI esperada exigem o
  ; mesmo registro coincidente (nunca basta o texto V1 sozinho).
  Call AtriumMarkerV1ExpectedAnsi
  StrCpy $AtriumMarkerV1Match 0
  ${If} $AtriumMarkerExtra == ""
    ${If} $AtriumMarkerLine == $AtriumMarkerExpected
      StrCpy $AtriumMarkerV1Match 1
    ${ElseIf} $AtriumMarkerExpectedAnsi != ""
    ${AndIf} $AtriumMarkerLine == $AtriumMarkerExpectedAnsi
      StrCpy $AtriumMarkerV1Match 1
    ${EndIf}
  ${EndIf}
  ${If} $AtriumMarkerV1Match = 1
    ReadRegStr $AtriumRegLocation SHCTX "${UNINSTKEY}" "InstallLocation"
    StrCpy $AtriumExpectedLocation "$\"$INSTDIR$\""
    ${If} $AtriumRegLocation == $AtriumExpectedLocation
      StrCpy $AtriumMarkerOwn 1
    ${EndIf}
  ${EndIf}
FunctionEnd

Function AtriumCapturePreviousInstall
  ; Captura a pasta da instalação anterior antes de qualquer reinstall/upgrade
  ; alterar o registro; usada para reconhecer o comando de autostart próprio
  ; antigo ao trocar de pasta (A -> B).
  StrCpy $AtriumPreviousInstallDir ""
  ReadRegStr $AtriumPreviousInstallDir HKCU "${MANUPRODUCTKEY}" ""
  ${If} $AtriumPreviousInstallDir == ""
    ReadRegStr $AtriumPreviousInstallDir HKCU "${UNINSTKEY}" "InstallLocation"
    ${If} $AtriumPreviousInstallDir != ""
      StrCpy $AtriumPreviousInstallDir $AtriumPreviousInstallDir -1 1
    ${EndIf}
  ${EndIf}
FunctionEnd

Function AtriumCheckInstallDir
  ; Detecta colisão com qualquer destino renderizado do bundle (recursos,
  ; binários, executáveis, runtimes e marcador) em pasta não reconhecida como
  ; instalação ATRIUM. Arquivos alheios fora desses destinos são preservados.
  StrCpy $AtriumCollisionFile ""
  StrCpy $AtriumInstallRecognized 0
  Call AtriumMarkerIsOwn
  ${If} $AtriumMarkerOwn = 1
    StrCpy $AtriumInstallRecognized 1
    Return
  ${EndIf}
  ${If} ${FileExists} "$INSTDIR\.atrium-rust-install"
    ; Marcador existe mas é vazio/estranho: não é nosso; não sobrescrever.
    StrCpy $AtriumCollisionFile "$INSTDIR\.atrium-rust-install"
    Return
  ${EndIf}
  ; Sem marcador, o registro sozinho não prova que a pasta ainda é a
  ; instalação ATRIUM: exige evidência dos arquivos próprios principais.
  ReadRegStr $AtriumRegLocation SHCTX "${UNINSTKEY}" "InstallLocation"
  StrCpy $AtriumExpectedLocation "$\"$INSTDIR$\""
  ${If} $AtriumRegLocation == $AtriumExpectedLocation
    ${AndIf} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
    ${AndIf} ${FileExists} "$INSTDIR\uninstall.exe"
    ${AndIf} ${FileExists} "$INSTDIR\bin\atrium-server.exe"
    ${AndIf} ${FileExists} "$INSTDIR\ui-dist\index.html"
      StrCpy $AtriumInstallRecognized 1
      Return
  ${EndIf}

  !insertmacro AtriumCheckCollisionPath "$INSTDIR\${MAINBINARYNAME}.exe"
  !insertmacro AtriumCheckCollisionPath "$INSTDIR\uninstall.exe"
  !insertmacro AtriumCheckCollisionPath "$INSTDIR\bin\atrium-server.exe"
  !insertmacro AtriumCheckCollisionPath "$INSTDIR\ui-dist\index.html"
  !insertmacro AtriumCheckRuntimeCollision "concrt140.dll"
  !insertmacro AtriumCheckRuntimeCollision "msvcp140.dll"
  !insertmacro AtriumCheckRuntimeCollision "msvcp140_1.dll"
  !insertmacro AtriumCheckRuntimeCollision "msvcp140_2.dll"
  !insertmacro AtriumCheckRuntimeCollision "msvcp140_atomic_wait.dll"
  !insertmacro AtriumCheckRuntimeCollision "msvcp140_codecvt_ids.dll"
  !insertmacro AtriumCheckRuntimeCollision "vccorlib140.dll"
  !insertmacro AtriumCheckRuntimeCollision "vcruntime140.dll"
  !insertmacro AtriumCheckRuntimeCollision "vcruntime140_1.dll"
  !insertmacro AtriumCheckRuntimeCollision "vcruntime140_threads.dll"
  {{#each resources}}
  !insertmacro AtriumCheckCollisionPath "$INSTDIR\\{{this.[1]}}"
  {{/each}}
  {{#each binaries}}
  !insertmacro AtriumCheckCollisionPath "$INSTDIR\\{{this}}"
  {{/each}}
FunctionEnd

Function AtriumInitTransaction
  Push $0
  Push $1
  System::Call 'kernel32::GetCurrentProcessId() i .r0'
  System::Call 'kernel32::GetTickCount() i .r1'
  StrCpy $AtriumBackupFailed ""
  StrCpy $AtriumModificationStarted 0
  StrCpy $AtriumBackupActive 0
  StrCpy $AtriumStageCleanupFailed 0
  StrCpy $AtriumDiagnosticFailed 0
  StrCpy $AtriumBackupCleanupFailed 0
  StrCpy $AtriumRuntimeTmpCleanupFailed 0
  StrCpy $AtriumUniqueTry 0
  atrium_unique_loop:
    StrCpy $AtriumRuntimeTmpDir "$INSTDIR\bin\.atrium-rust-rt-$0-$1-$AtriumUniqueTry"
    StrCpy $AtriumBackupDir "$TEMP\atrium-rust-backup-$0-$1-$AtriumUniqueTry"
    StrCpy $AtriumStageDir "$INSTDIR\.atrium-rust-stage-$0-$1-$AtriumUniqueTry"
    ${If} ${FileExists} "$AtriumRuntimeTmpDir"
    ${OrIf} ${FileExists} "$AtriumBackupDir"
    ${OrIf} ${FileExists} "$AtriumStageDir"
      IntOp $AtriumUniqueTry $AtriumUniqueTry + 1
      Goto atrium_unique_loop
    ${EndIf}
  Pop $1
  Pop $0
  StrCpy $AtriumBackupSeq 0
  StrCpy $AtriumRestoreSeq 0
  StrCpy $AtriumPresenceMap ""
  ClearErrors
  CreateDirectory "$AtriumBackupDir"
  ${IfNot} ${FileExists} "$AtriumBackupDir"
    StrCpy $AtriumBackupFailed "$AtriumBackupDir"
    StrCpy $AtriumBackupDir ""
    StrCpy $AtriumStageDir ""
    Return
  ${EndIf}
  StrCpy $AtriumBackupActive 1
FunctionEnd

Function AtriumBackupExisting
  Call AtriumInitTransaction
  ${If} $AtriumBackupFailed != ""
    Return
  ${EndIf}
  !insertmacro AtriumBackupPath "$INSTDIR\${MAINBINARYNAME}.exe"
  !insertmacro AtriumBackupPath "$INSTDIR\uninstall.exe"
  !insertmacro AtriumBackupPath "$INSTDIR\.atrium-rust-install"
  !insertmacro AtriumBackupPath "$INSTDIR\concrt140.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\msvcp140.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\msvcp140_1.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\msvcp140_2.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\msvcp140_atomic_wait.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\msvcp140_codecvt_ids.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\vccorlib140.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\vcruntime140.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\vcruntime140_1.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\vcruntime140_threads.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\concrt140.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\msvcp140.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\msvcp140_1.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\msvcp140_2.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\msvcp140_atomic_wait.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\msvcp140_codecvt_ids.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\vccorlib140.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\vcruntime140.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\vcruntime140_1.dll"
  !insertmacro AtriumBackupPath "$INSTDIR\bin\vcruntime140_threads.dll"
  {{#each resources}}
  !insertmacro AtriumBackupPath "$INSTDIR\\{{this.[1]}}"
  {{/each}}
  {{#each binaries}}
  !insertmacro AtriumBackupPath "$INSTDIR\\{{this}}"
  {{/each}}
FunctionEnd

Function AtriumCleanupRuntimeTmp
  ${If} $AtriumRuntimeTmpDir != ""
    RMDir /r "$AtriumRuntimeTmpDir"
    ${If} ${FileExists} "$AtriumRuntimeTmpDir"
      StrCpy $AtriumRuntimeTmpCleanupFailed 1
    ${Else}
      StrCpy $AtriumRuntimeTmpDir ""
      StrCpy $AtriumRuntimeTmpCleanupFailed 0
    ${EndIf}
  ${EndIf}
FunctionEnd

Function AtriumCleanupStage
  ${If} $AtriumStageDir != ""
    ; SetOutPath muda o diretório corrente; Windows bloqueia RMDir do próprio
    ; cwd, então sai para um diretório seguro antes de remover o staging.
    SetOutPath "$TEMP"
    RMDir /r "$AtriumStageDir"
    ${If} ${FileExists} "$AtriumStageDir"
      StrCpy $AtriumStageCleanupFailed 1
    ${Else}
      StrCpy $AtriumStageDir ""
      StrCpy $AtriumStageCleanupFailed 0
    ${EndIf}
  ${EndIf}
FunctionEnd

Function AtriumCleanupBackupDir
  ${If} $AtriumBackupDir != ""
    RMDir /r "$AtriumBackupDir"
    ${If} ${FileExists} "$AtriumBackupDir"
      StrCpy $AtriumBackupCleanupFailed 1
    ${Else}
      StrCpy $AtriumBackupDir ""
      StrCpy $AtriumBackupCleanupFailed 0
    ${EndIf}
  ${EndIf}
FunctionEnd

Function AtriumInstallRuntimeDlls
  StrCpy $AtriumDllError ""
  CreateDirectory "$INSTDIR\bin"
  ClearErrors
  CreateDirectory "$AtriumRuntimeTmpDir"
  ${IfNot} ${FileExists} "$AtriumRuntimeTmpDir"
    StrCpy $AtriumDllError "diretório temporário exclusivo $AtriumRuntimeTmpDir"
    Return
  ${EndIf}
  !insertmacro AtriumInstallOneRuntimeDll "concrt140.dll"
  !insertmacro AtriumInstallOneRuntimeDll "msvcp140.dll"
  !insertmacro AtriumInstallOneRuntimeDll "msvcp140_1.dll"
  !insertmacro AtriumInstallOneRuntimeDll "msvcp140_2.dll"
  !insertmacro AtriumInstallOneRuntimeDll "msvcp140_atomic_wait.dll"
  !insertmacro AtriumInstallOneRuntimeDll "msvcp140_codecvt_ids.dll"
  !insertmacro AtriumInstallOneRuntimeDll "vccorlib140.dll"
  !insertmacro AtriumInstallOneRuntimeDll "vcruntime140.dll"
  !insertmacro AtriumInstallOneRuntimeDll "vcruntime140_1.dll"
  !insertmacro AtriumInstallOneRuntimeDll "vcruntime140_threads.dll"
  Call AtriumCleanupRuntimeTmp
FunctionEnd

Function AtriumWriteMarker
  StrCpy $AtriumErrorText ""
  ClearErrors
  FileOpen $AtriumMarkerHandle "$INSTDIR\.atrium-rust-install" w
  ${If} ${Errors}
    StrCpy $AtriumErrorText "Não foi possível gravar o marcador de instalação em $INSTDIR."
    Return
  ${EndIf}
  ClearErrors
  FileWriteUTF16LE $AtriumMarkerHandle "ATRIUM_RUST_INSTALL_V2|${BUNDLEID}|$INSTDIR"
  ${If} ${Errors}
    FileClose $AtriumMarkerHandle
    StrCpy $AtriumErrorText "Não foi possível gravar o marcador de instalação em $INSTDIR."
    Return
  ${EndIf}
  FileClose $AtriumMarkerHandle
  Call AtriumMarkerIsOwn
  ${If} $AtriumMarkerOwn <> 1
    StrCpy $AtriumErrorText "Não foi possível confirmar o marcador de instalação em $INSTDIR."
  ${EndIf}
FunctionEnd

Function AtriumRollbackInstall
  ${If} $AtriumModificationStarted <> 1
    Return
  ${EndIf}
  StrCpy $AtriumRestoreSeq 0
  StrCpy $AtriumRollbackFailed 0
  StrCpy $AtriumRollbackFailedPath ""
  StrCpy $AtriumRollbackReason ""
  !insertmacro AtriumRestorePath "$INSTDIR\${MAINBINARYNAME}.exe"
  !insertmacro AtriumRestorePath "$INSTDIR\uninstall.exe"
  !insertmacro AtriumRestorePath "$INSTDIR\.atrium-rust-install"
  !insertmacro AtriumRestorePath "$INSTDIR\concrt140.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\msvcp140.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\msvcp140_1.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\msvcp140_2.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\msvcp140_atomic_wait.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\msvcp140_codecvt_ids.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\vccorlib140.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\vcruntime140.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\vcruntime140_1.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\vcruntime140_threads.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\concrt140.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\msvcp140.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\msvcp140_1.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\msvcp140_2.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\msvcp140_atomic_wait.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\msvcp140_codecvt_ids.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\vccorlib140.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\vcruntime140.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\vcruntime140_1.dll"
  !insertmacro AtriumRestorePath "$INSTDIR\bin\vcruntime140_threads.dll"
  {{#each resources}}
  !insertmacro AtriumRestorePath "$INSTDIR\\{{this.[1]}}"
  {{/each}}
  {{#each binaries}}
  !insertmacro AtriumRestorePath "$INSTDIR\\{{this}}"
  {{/each}}
  ${If} $AtriumBackupSeq <> $AtriumRestoreSeq
    ${If} $AtriumRollbackFailed = 0
      StrCpy $AtriumRollbackFailedPath "inventário de backup inconsistente ($AtriumBackupSeq destinos no backup, $AtriumRestoreSeq na restauração)"
      StrCpy $AtriumRollbackReason "inventory_mismatch"
    ${EndIf}
    StrCpy $AtriumRollbackFailed 1
  ${EndIf}
  Call AtriumCleanupRuntimeTmp
  Call AtriumCleanupStage
  ${If} $AtriumRollbackFailed = 0
    Call AtriumCleanupBackupDir
    {{#each resources_dirs}}
    {{#if this}}
    RMDir "$INSTDIR\\{{this}}"
    {{/if}}
    {{/each}}
  ${Else}
    ; Preserva o que restou do backup e tenta escrever um diagnóstico fiel ao
    ; motivo; em disco cheio/diretório ausente a escrita pode falhar e isso é
    ; registrado sem apagar o backup nem prometer cópia íntegra.
    ${If} $AtriumBackupDir == ""
      StrCpy $AtriumDiagnosticFailed 1
    ${Else}
      ${If} $AtriumRollbackReason == "backup_absent"
        StrCpy $AtriumRollbackDiagText "Falha ao restaurar arquivo: $AtriumRollbackFailedPath$\r$\nMotivo: diretório de backup ausente ($AtriumBackupDir); não há cópia conferida para restaurar.$\r$\nPasta de instalação: $INSTDIR$\r$\nO rollback não restaurou este arquivo; a pasta pode conter versões misturadas."
      ${ElseIf} $AtriumRollbackReason == "source_untrusted"
        StrCpy $AtriumRollbackDiagText "Falha ao restaurar arquivo: $AtriumRollbackFailedPath$\r$\nMotivo: marcador ou cópia de backup ausente, divergente ou não confiável; a cópia rejeitada não foi aplicada e a pasta pode conter versões misturadas.$\r$\nPasta de instalação: $INSTDIR$\r$\nBackup restante em $AtriumBackupDir; não restaure sem conferir marcador e hash."
      ${ElseIf} $AtriumRollbackReason == "copy_failed"
        StrCpy $AtriumRollbackDiagText "Falha ao restaurar arquivo: $AtriumRollbackFailedPath$\r$\nMotivo: a cópia de origem foi validada pelo marcador/hash, mas a cópia para o destino falhou; a pasta pode conter versões misturadas.$\r$\nPasta de instalação: $INSTDIR$\r$\nBackup conferido em $AtriumBackupDir; feche programas que usem o arquivo e refaça a cópia manualmente a partir dessa cópia conferida."
      ${ElseIf} $AtriumRollbackReason == "inventory_mismatch"
        StrCpy $AtriumRollbackDiagText "Falha ao restaurar: $AtriumRollbackFailedPath$\r$\nMotivo: inventário de backup inconsistente; confira os marcadores antes de usar qualquer cópia.$\r$\nPasta de instalação: $INSTDIR$\r$\nBackup restante em $AtriumBackupDir."
      ${Else}
        StrCpy $AtriumRollbackDiagText "Falha ao restaurar arquivo: $AtriumRollbackFailedPath$\r$\nMotivo: a remoção do arquivo novo de destino ausente falhou após marcador validado.$\r$\nPasta de instalação: $INSTDIR$\r$\nBackup restante em $AtriumBackupDir; feche programas que usem o arquivo e conclua a restauração manualmente."
      ${EndIf}
      ClearErrors
      FileOpen $AtriumMarkerHandle "$AtriumBackupDir\rollback-failed.txt" w
      ${If} ${Errors}
        StrCpy $AtriumDiagnosticFailed 1
      ${Else}
        ClearErrors
        FileWriteUTF16LE $AtriumMarkerHandle "$AtriumRollbackDiagText"
        ${If} ${Errors}
          StrCpy $AtriumDiagnosticFailed 1
        ${EndIf}
        FileClose $AtriumMarkerHandle
        ${If} $AtriumDiagnosticFailed = 1
          Delete "$AtriumBackupDir\rollback-failed.txt"
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}
  StrCpy $AtriumModificationStarted 0
  StrCpy $AtriumBackupActive 0
FunctionEnd

Function AtriumCommitInstall
  StrCpy $AtriumModificationObserved $AtriumModificationStarted
  StrCpy $AtriumRollbackErrorText ""
  StrCpy $AtriumErrorNotesText ""
  Call AtriumCleanupRuntimeTmp
  Call AtriumCleanupStage
  Call AtriumCleanupBackupDir
  ${If} $AtriumStageCleanupFailed = 1
  ${OrIf} $AtriumBackupCleanupFailed = 1
  ${OrIf} $AtriumRuntimeTmpCleanupFailed = 1
    StrCpy $AtriumExitCode 4
    ClearErrors
    FileOpen $AtriumMarkerHandle "$TEMP\atrium-rust-commit-leftover.log" w
    ${IfNot} ${Errors}
      ClearErrors
      FileWriteUTF16LE $AtriumMarkerHandle "instalacao_confirmada_com_sobras code=4 stage=$AtriumStageDir backup=$AtriumBackupDir runtime_tmp=$AtriumRuntimeTmpDir stage_failed=$AtriumStageCleanupFailed backup_failed=$AtriumBackupCleanupFailed runtime_tmp_failed=$AtriumRuntimeTmpCleanupFailed$\r$\n"
      FileClose $AtriumMarkerHandle
    ${EndIf}
    StrCpy $AtriumErrorText "Instalação concluída, mas sobras temporárias não puderam ser removidas; remova-as manualmente (caminhos no log de falha). A instalação ativa foi preservada."
    Call AtriumWriteFailureLog
    SetErrorLevel 4
  ${EndIf}
  StrCpy $AtriumModificationStarted 0
  StrCpy $AtriumBackupActive 0
FunctionEnd

Function AtriumWriteFailureLog
  ; Em modo silencioso a MessageBox não aparece; registra motivo/caminhos no
  ; TEMP quando possível (falha de disco/permissão é simplesmente ignorada).
  ClearErrors
  ; Modo w trunca o log a cada falha (mantém só o último erro, sem misturar
  ; cauda antiga); o campo modification usa o valor observado antes do rollback.
  FileOpen $AtriumMarkerHandle "$TEMP\atrium-rust-install-failure.log" w
  ${If} ${Errors}
    Return
  ${EndIf}
  ClearErrors
  ; Escritas separadas para nenhuma string chegar perto do limite do NSIS.
  FileWriteUTF16LE $AtriumMarkerHandle "code=$AtriumExitCode modification=$AtriumModificationObserved rollback_failed=$AtriumRollbackFailed$\r$\n"
  FileWriteUTF16LE $AtriumMarkerHandle "rollback_reason=$AtriumRollbackReason rollback_file=$AtriumRollbackFailedPath$\r$\n"
  FileWriteUTF16LE $AtriumMarkerHandle "diagnostic_failed=$AtriumDiagnosticFailed stage_cleanup_failed=$AtriumStageCleanupFailed backup_cleanup_failed=$AtriumBackupCleanupFailed runtime_tmp_cleanup_failed=$AtriumRuntimeTmpCleanupFailed$\r$\n"
  FileWriteUTF16LE $AtriumMarkerHandle "backup=$AtriumBackupDir stage=$AtriumStageDir runtime_tmp=$AtriumRuntimeTmpDir$\r$\n"
  FileWriteUTF16LE $AtriumMarkerHandle "error=$AtriumErrorText$\r$\n"
  FileWriteUTF16LE $AtriumMarkerHandle "rollback_error=$AtriumRollbackErrorText$\r$\n"
  FileWriteUTF16LE $AtriumMarkerHandle "error_notes=$AtriumErrorNotesText$\r$\n"
  FileClose $AtriumMarkerHandle
FunctionEnd

Function AtriumFailInstall
  ; Falha fechada. Até a primeira promoção (ModificationStarted=0) os ativos
  ; não foram tocados: sai do staging, remove temporários/backup redundante e
  ; reabre a versão anterior sem Copiar sobre os ativos. Após a promoção,
  ; restaura o backup e relança apenas se a restauração for confirmada.
  StrCpy $AtriumRollbackFailed 0
  StrCpy $AtriumRollbackFailedPath ""
  StrCpy $AtriumRollbackReason ""
  StrCpy $AtriumDiagnosticFailed 0
  StrCpy $AtriumRollbackErrorText ""
  StrCpy $AtriumErrorNotesText ""
  StrCpy $AtriumModificationObserved $AtriumModificationStarted
  ${If} $AtriumModificationStarted = 1
    Call AtriumRollbackInstall
    ${If} $AtriumRollbackFailed = 0
      ${If} $AtriumRelaunchOld = 1
      ${AndIf} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
        StrCpy $AtriumLaunchExe "$INSTDIR\${MAINBINARYNAME}.exe"
        StrCpy $AtriumLaunchArgs ""
        Call AtriumLaunch
      ${EndIf}
    ${Else}
      ${If} $AtriumRollbackReason == "backup_absent"
        StrCpy $AtriumRollbackErrorText "Não foi possível restaurar ($AtriumRollbackFailedPath): diretório de backup $AtriumBackupDir ausente; não há cópia conferida para restaurar. O rollback não restaurou o arquivo e a pasta pode conter versões misturadas. O aplicativo não foi relançado."
      ${ElseIf} $AtriumRollbackReason == "source_untrusted"
        StrCpy $AtriumRollbackErrorText "Não foi possível restaurar ($AtriumRollbackFailedPath): conteúdo de backup rejeitado (marcador/cópia ausente, divergente ou truncado); não restaure cópia sem conferir marcador e hash; a pasta pode conter versões misturadas. Backup restante em $AtriumBackupDir. O aplicativo não foi relançado."
      ${ElseIf} $AtriumRollbackReason == "copy_failed"
        StrCpy $AtriumRollbackErrorText "Não foi possível restaurar ($AtriumRollbackFailedPath): fonte validada pelo marcador/hash, mas a cópia ao destino falhou; a pasta pode conter versões misturadas. Backup conferido em $AtriumBackupDir; feche programas que usem o arquivo e refaça a cópia manualmente só a partir dessa cópia conferida. O aplicativo não foi relançado."
      ${ElseIf} $AtriumRollbackReason == "inventory_mismatch"
        StrCpy $AtriumRollbackErrorText "Não foi possível restaurar ($AtriumRollbackFailedPath): inventário de backup inconsistente. Backup em $AtriumBackupDir; confira marcadores/hashes antes de qualquer restauração manual e não aplique cópia não conferida. O aplicativo não foi relançado."
      ${Else}
        StrCpy $AtriumRollbackErrorText "Não foi possível restaurar ($AtriumRollbackFailedPath): remoção do destino novo falhou após marcador validado. Backup em $AtriumBackupDir; feche programas que usem o arquivo e conclua a restauração manualmente. O aplicativo não foi relançado."
      ${EndIf}
      ${If} $AtriumDiagnosticFailed = 1
        StrCpy $AtriumErrorNotesText "rollback-failed.txt não pôde ser gravado (ausente/espaço/permissão); diagnóstico no log de falha."
      ${EndIf}
    ${EndIf}
  ${Else}
    ; Preparação/extração em staging: nenhum arquivo ativo foi alterado.
    Call AtriumCleanupRuntimeTmp
    Call AtriumCleanupStage
    Call AtriumCleanupBackupDir
    ${If} $AtriumRelaunchOld = 1
    ${AndIf} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
      StrCpy $AtriumLaunchExe "$INSTDIR\${MAINBINARYNAME}.exe"
      StrCpy $AtriumLaunchArgs ""
      Call AtriumLaunch
    ${EndIf}
  ${EndIf}
  ${If} $AtriumStageCleanupFailed = 1
    StrCpy $AtriumErrorNotesText "$AtriumErrorNotesText A área temporária do staging não pôde ser removida; remova-a manualmente."
  ${EndIf}
  ${If} $AtriumBackupCleanupFailed = 1
    StrCpy $AtriumErrorNotesText "$AtriumErrorNotesText O backup temporário não pôde ser removido; remova-o manualmente."
  ${EndIf}
  ${If} $AtriumRuntimeTmpCleanupFailed = 1
    StrCpy $AtriumErrorNotesText "$AtriumErrorNotesText O temporário de runtime não pôde ser removido; remova-o manualmente."
  ${EndIf}
  StrCpy $AtriumExitCode 2
  ${If} $AtriumRollbackFailed = 1
    StrCpy $AtriumExitCode 3
  ${ElseIf} $AtriumStageCleanupFailed = 1
  ${OrIf} $AtriumBackupCleanupFailed = 1
  ${OrIf} $AtriumRuntimeTmpCleanupFailed = 1
    StrCpy $AtriumExitCode 4
  ${EndIf}
  Call AtriumWriteFailureLog
  ; A janela interativa usa só o resultado curto, o risco e o log; os
  ; caminhos completos ficam nos campos estruturados gravados acima.
  ${If} $AtriumRollbackFailed = 1
    ${If} $AtriumRollbackReason == "backup_absent"
      StrCpy $AtriumDialogText "Falha na instalação: o rollback não restaurou os arquivos porque o diretório de backup está ausente; a pasta pode conter versões misturadas. O aplicativo não foi relançado. Detalhes e caminhos no log: $TEMP\atrium-rust-install-failure.log (quando possível)."
    ${ElseIf} $AtriumRollbackReason == "source_untrusted"
      StrCpy $AtriumDialogText "Falha na instalação: o rollback rejeitou conteúdo de backup não confiável e a pasta pode conter versões misturadas. O aplicativo não foi relançado. Detalhes e caminhos no log: $TEMP\atrium-rust-install-failure.log (quando possível)."
    ${ElseIf} $AtriumRollbackReason == "copy_failed"
      StrCpy $AtriumDialogText "Falha na instalação: o rollback não conseguiu copiar o backup validado e a pasta pode conter versões misturadas. O aplicativo não foi relançado. Detalhes e caminhos no log: $TEMP\atrium-rust-install-failure.log (quando possível)."
    ${ElseIf} $AtriumRollbackReason == "inventory_mismatch"
      StrCpy $AtriumDialogText "Falha na instalação: o inventário de backup está inconsistente e a pasta pode conter versões misturadas. O aplicativo não foi relançado. Detalhes e caminhos no log: $TEMP\atrium-rust-install-failure.log (quando possível)."
    ${Else}
      StrCpy $AtriumDialogText "Falha na instalação: o rollback não concluiu a restauração e a pasta pode conter versões misturadas. O aplicativo não foi relançado. Detalhes e caminhos no log: $TEMP\atrium-rust-install-failure.log (quando possível)."
    ${EndIf}
  ${ElseIf} $AtriumExitCode = 4
    StrCpy $AtriumDialogText "Falha na instalação com sobras temporárias: a instalação anterior, se havia, foi preservada. Detalhes e caminhos no log: $TEMP\atrium-rust-install-failure.log (quando possível)."
  ${ElseIf} $AtriumModificationObserved = 1
    StrCpy $AtriumDialogText "Falha na instalação: o rollback confirmou a restauração dos arquivos ativos. Detalhes e caminhos no log: $TEMP\atrium-rust-install-failure.log (quando possível)."
  ${ElseIf} $AtriumCollisionFile != ""
    StrCpy $AtriumDialogText "Falha na instalação: a pasta contém arquivos não reconhecidos como instalação do ATRIUM Rust. Escolha uma pasta vazia ou a pasta própria do ATRIUM Rust. Detalhes e caminhos no log: $TEMP\atrium-rust-install-failure.log (quando possível)."
  ${Else}
    StrCpy $AtriumDialogText "Falha na instalação antes de alterar os arquivos ativos. Detalhes e caminhos no log: $TEMP\atrium-rust-install-failure.log (quando possível)."
  ${EndIf}
  ${If} $AtriumStageCleanupFailed = 1
  ${OrIf} $AtriumBackupCleanupFailed = 1
  ${OrIf} $AtriumRuntimeTmpCleanupFailed = 1
    StrCpy $AtriumDialogText "$AtriumDialogText Há sobras temporárias que não puderam ser removidas; remova-as manualmente (caminhos no log)."
  ${EndIf}
  ${IfNot} ${Silent}
    MessageBox MB_ICONSTOP "$AtriumDialogText"
  ${EndIf}
  SetErrorLevel $AtriumExitCode
  Quit
FunctionEnd

Function AtriumReadOptions
  ${If} $AtriumOptionsInitialized = 1
    Return
  ${EndIf}
  StrCpy $AtriumOptionsInitialized 1
  ClearErrors
  ReadRegDWORD $AtriumAutostartState HKCU "${ATRIUM_SETTINGS_KEY}" "Autostart"
  ${If} ${Errors}
    StrCpy $AtriumAutostartState 1
  ${EndIf}
  ClearErrors
  ReadRegDWORD $AtriumTrayState HKCU "${ATRIUM_SETTINGS_KEY}" "MinimizeToTray"
  ${If} ${Errors}
    StrCpy $AtriumTrayState 1
  ${EndIf}
FunctionEnd

Function AtriumOptionsPage
  ${If} $PassiveMode = 1
  ${OrIf} ${Silent}
    Abort
  ${EndIf}
  Call AtriumReadOptions
  !insertmacro MUI_HEADER_TEXT "Opções do ATRIUM" "Escolha como o ATRIUM deve iniciar e se comportar."
  nsDialogs::Create 1018
  Pop $0
  ${If} $0 == error
    Abort
  ${EndIf}
  ${NSD_CreateCheckbox} 0 0u 100% 12u "Iniciar com o Windows (abrir na bandeja ao entrar)"
  Pop $AtriumAutostartCheckbox
  ${If} $AtriumAutostartState = 1
    ${NSD_Check} $AtriumAutostartCheckbox
  ${EndIf}
  ${NSD_CreateCheckbox} 0 18u 100% 12u "Manter na bandeja ao fechar a janela"
  Pop $AtriumTrayCheckbox
  ${If} $AtriumTrayState = 1
    ${NSD_Check} $AtriumTrayCheckbox
  ${EndIf}
  nsDialogs::Show
FunctionEnd

Function AtriumOptionsPageLeave
  ${NSD_GetState} $AtriumAutostartCheckbox $AtriumAutostartState
  ${NSD_GetState} $AtriumTrayCheckbox $AtriumTrayState
FunctionEnd

Function AtriumApplyOptions
  Call AtriumReadOptions
  WriteRegDWORD HKCU "${ATRIUM_SETTINGS_KEY}" "Autostart" $AtriumAutostartState
  WriteRegDWORD HKCU "${ATRIUM_SETTINGS_KEY}" "MinimizeToTray" $AtriumTrayState
  ReadRegStr $AtriumRunValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${PRODUCTNAME}"
  !insertmacro AtriumDetectOwnRun
  ${If} $AtriumAutostartState = 1
    ; Vazio ou comando próprio (da pasta atual ou da pasta anterior A) => grava
    ; o comando da pasta atual B. Comando externo é preservado.
    ${If} $AtriumRunValue == ""
    ${OrIf} $AtriumRunOwn = 1
      WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${PRODUCTNAME}" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" --autostart"
    ${EndIf}
  ${Else}
    ; Desmarcado remove o comando próprio (inclusive de A), mas nunca comando
    ; externo de outro programa.
    ${If} $AtriumRunOwn = 1
      DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${PRODUCTNAME}"
    ${EndIf}
  ${EndIf}
FunctionEnd

; Uninstaller Pages
; 1. Confirm uninstall page
!include "pages\uninstall-confirm.nsh"
!define MUI_PAGE_CUSTOMFUNCTION_SHOW un.ConfirmShow
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE un.ConfirmLeave
!define MUI_PAGE_CUSTOMFUNCTION_PRE un.SkipIfPassive
!insertmacro MUI_UNPAGE_CONFIRM

; 2. Uninstalling Page
!insertmacro MUI_UNPAGE_INSTFILES

;Languages
; PageReinstall reads the misspelled `choowHowToInstall` as a fallback, and makensis warns
; about a language string that is read but never set, so default it to an empty string for
; every language. This runs before the language files are included, so a custom language
; file that only defines the old spelling overrides the default and the fallback shows its
; text. `0` as the language id means the language inserted right above.
; TODO: remove the `choowHowToInstall` fallback in a future major version
{{#each languages}}
!insertmacro MUI_LANGUAGE "{{this}}"
LangString choowHowToInstall 0 ""
{{/each}}
!insertmacro MUI_RESERVEFILE_LANGDLL
{{#each language_files}}
  !include "{{this}}"
{{/each}}

Function .onInit
  ; Captura as preferências antes de qualquer desinstalação do fluxo de
  ; reinstall/upgrade interativo (o desinstalador antigo pode removê-las).
  Call AtriumReadOptions
  Call AtriumCapturePreviousInstall
  ${GetParameters} $InstallerArgs
  ${GetOptions} $InstallerArgs "/P" $PassiveMode
  ${IfNot} ${Errors}
    StrCpy $PassiveMode 1
  ${EndIf}

  ${GetOptions} $InstallerArgs "/NS" $NoShortcutMode
  ${IfNot} ${Errors}
    StrCpy $NoShortcutMode 1
  ${EndIf}

  ${GetOptions} $InstallerArgs "/UPDATE" $UpdateMode
  ${IfNot} ${Errors}
    StrCpy $UpdateMode 1
  ${EndIf}

  !if "${DISPLAYLANGUAGESELECTOR}" == "true"
    !insertmacro MUI_LANGDLL_DISPLAY
  !endif

  !insertmacro SetContext

  ${If} $INSTDIR != "${PLACEHOLDER_INSTALL_DIR}"
    ; Remember the install dir passed with `/D=`,
    ; `MULTIUSER_INIT` overwrites $INSTDIR when install mode is `both`
    StrCpy $CmdLineInstallDir $INSTDIR
  ${Else}
    ; Set default install location
    !if "${INSTALLMODE}" == "perMachine"
      ${If} ${RunningX64}
        !if "${ARCH}" == "x64"
          StrCpy $INSTDIR "$PROGRAMFILES64\${PRODUCTNAME}"
        !else if "${ARCH}" == "arm64"
          StrCpy $INSTDIR "$PROGRAMFILES64\${PRODUCTNAME}"
        !else
          StrCpy $INSTDIR "$PROGRAMFILES32\${PRODUCTNAME}"
        !endif
      ${Else}
        StrCpy $INSTDIR "$PROGRAMFILES\${PRODUCTNAME}"
      ${EndIf}
    !else if "${INSTALLMODE}" == "currentUser"
      StrCpy $INSTDIR "$LOCALAPPDATA\${PRODUCTNAME}"
    !endif

    Call RestorePreviousInstallLocation
  ${EndIf}


  !if "${INSTALLMODE}" == "both"
    !insertmacro MULTIUSER_INIT
  !endif

  ; Abort downgrades if they are disabled, in the modes that skip the reinstall page choice:
  ; silent, passive and update
  !if "${ALLOWDOWNGRADES}" == "false"
  ${If} ${Silent}
  ${OrIf} $PassiveMode = 1
  ${OrIf} $UpdateMode = 1
    ; Compare with the same installation the reinstall page would: a WiX one first
    Call FindWixInstall
    ${If} $WixSearchResult != ""
      ReadRegStr $ExistingVersion HKLM "$WixSearchResult" "DisplayVersion"
    ${Else}
      ReadRegStr $ExistingVersion SHCTX "${UNINSTKEY}" "DisplayVersion"
    ${EndIf}
    nsis_tauri_utils::SemverCompare "${VERSION}" $ExistingVersion
    Pop $VersionCompareResult
    ; If downgrading
    ${If} $VersionCompareResult = -1
      ${If} ${Silent}
        !insertmacro WriteErrorToConsole "$(silentDowngrades)"
      ${Else}
        MessageBox MB_ICONSTOP "$(silentDowngrades)"
      ${EndIf}
      Abort
    ${EndIf}
  ${EndIf}
  !endif
FunctionEnd

; Sections run in the order they are declared,
; so this has to stay above `Section Install`
!include "webview2.nsh"

; Size of the installation in KB and the amount of files and directories
; it contains, only the size is used but `${GetSize}` needs all three
Var InstalledSize
Var InstalledFileCount
Var InstalledDirCount

; Verifica se o .lnk aponta para o nosso exe atual ou para o nome legado
; reconhecido na mesma pasta. Atalhos de outro programa/pasta nunca são
; alterados nem removidos.
Function AtriumCheckShortcutTarget
  StrCpy $AtriumShortcutTargetOwn 0
  StrCpy $AtriumShortcutTargetCurrent 0
  !insertmacro IsShortcutTarget "$AtriumShortcutPath" "$INSTDIR\${MAINBINARYNAME}.exe"
  Pop $ShortcutTargetMatches
  ${If} $ShortcutTargetMatches = 1
    StrCpy $AtriumShortcutTargetOwn 1
    StrCpy $AtriumShortcutTargetCurrent 1
    Return
  ${EndIf}
  ${If} $OldMainBinaryName != ""
  ${AndIf} $AtriumPreviousInstallDir == $INSTDIR
    !insertmacro IsShortcutTarget "$AtriumShortcutPath" "$INSTDIR\$OldMainBinaryName"
    Pop $ShortcutTargetMatches
    ${If} $ShortcutTargetMatches = 1
      StrCpy $AtriumShortcutTargetOwn 1
    ${EndIf}
  ${EndIf}
FunctionEnd

; Define apenas IconFile/IconIndex (próprio exe, índice 0) em atalho próprio já
; existente, via IShellLink::SetIconLocation + IPersistFile::Save, preservando
; alvo, argumentos e AppUserModelID; só salva se Load/SetIconLocation derem 0.
Function AtriumRefreshShortcutIcon
  ${IfNot} ${FileExists} "$AtriumShortcutPath"
    Return
  ${EndIf}
  Call AtriumCheckShortcutTarget
  ${If} $AtriumShortcutTargetOwn <> 1
    Return
  ${EndIf}
  StrCpy $AtriumShortcutRefreshFailed 0
  StrCpy $2 0
  StrCpy $3 0
  StrCpy $4 0
  !insertmacro ComHlpr_CreateInProcInstance ${CLSID_ShellLink} ${IID_IShellLink} r0 ""
  ${If} $0 P<> 0
    ${IUnknown::QueryInterface} $0 '("${IID_IPersistFile}", .r1)'
    ${If} $1 P<> 0
      Push "$AtriumShortcutPath"
      ${IPersistFile::Load} $1 '(s, ${STGM_READWRITE}).r2'
      ${If} $2 = 0
        Push "$INSTDIR\${MAINBINARYNAME}.exe"
        ${IShellLink::SetIconLocation} $0 '(s, 0).r3'
        ${If} $3 = 0
          Push "$AtriumShortcutPath"
          ${IPersistFile::Save} $1 '(s, 1).r4'
          ${If} $4 <> 0
            StrCpy $AtriumShortcutRefreshFailed 1
          ${EndIf}
        ${Else}
          StrCpy $AtriumShortcutRefreshFailed 1
        ${EndIf}
      ${Else}
        StrCpy $AtriumShortcutRefreshFailed 1
      ${EndIf}
      ${IUnknown::Release} $1 ""
    ${Else}
      StrCpy $AtriumShortcutRefreshFailed 1
    ${EndIf}
    ${IUnknown::Release} $0 ""
  ${Else}
    StrCpy $AtriumShortcutRefreshFailed 1
  ${EndIf}
  ${If} $AtriumShortcutRefreshFailed = 1
    ClearErrors
    FileOpen $AtriumMarkerHandle "$TEMP\atrium-rust-shortcut-refresh.log" w
    ${IfNot} ${Errors}
      ClearErrors
      FileWriteUTF16LE $AtriumMarkerHandle "falha ao atualizar icone: $AtriumShortcutPath (load=$2 seticon=$3 save=$4)$\r$\n"
      FileClose $AtriumMarkerHandle
    ${EndIf}
  ${EndIf}
FunctionEnd

Function AtriumCreateOrUpdateStartMenuShortcutOwn
  ; /UPDATE e /NS não criam, migram nem alteram atalhos.
  ${If} $UpdateMode = 1
  ${OrIf} $NoShortcutMode = 1
    Return
  ${EndIf}
  !if "${STARTMENUFOLDER}" != ""
    StrCpy $AtriumShortcutPath "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
  !else
    StrCpy $AtriumShortcutPath "$SMPROGRAMS\${PRODUCTNAME}.lnk"
  !endif
  ${If} ${FileExists} "$AtriumShortcutPath"
    Call AtriumCheckShortcutTarget
    ${If} $AtriumShortcutTargetOwn = 0
      Return
    ${EndIf}
    ${If} $AtriumShortcutTargetCurrent = 1
      ; Já é nosso e aponta para o exe atual: preserva argumentos e só ajusta ícone.
      Call AtriumRefreshShortcutIcon
      Return
    ${EndIf}
  ${EndIf}
  Call CreateOrUpdateStartMenuShortcut
  !if "${STARTMENUFOLDER}" != ""
    StrCpy $AtriumShortcutPath "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
  !else
    StrCpy $AtriumShortcutPath "$SMPROGRAMS\${PRODUCTNAME}.lnk"
  !endif
  Call AtriumRefreshShortcutIcon
FunctionEnd

Function AtriumCreateDesktopShortcut
  ; Usada pela seção (silencioso/passivo) e pela tela final (opção marcada);
  ; respeita /UPDATE, /NS e preserva .lnk homônimo de outro programa/pasta.
  ${If} $UpdateMode = 1
  ${OrIf} $NoShortcutMode = 1
    Return
  ${EndIf}
  StrCpy $AtriumShortcutPath "$DESKTOP\${PRODUCTNAME}.lnk"
  ${If} ${FileExists} "$AtriumShortcutPath"
    Call AtriumCheckShortcutTarget
    ${If} $AtriumShortcutTargetOwn = 0
      Return
    ${EndIf}
    ${If} $AtriumShortcutTargetCurrent = 1
      Call AtriumRefreshShortcutIcon
      Return
    ${EndIf}
  ${EndIf}
  Call CreateOrUpdateDesktopShortcut
  StrCpy $AtriumShortcutPath "$DESKTOP\${PRODUCTNAME}.lnk"
  Call AtriumRefreshShortcutIcon
FunctionEnd

Section Install
  Call AtriumReadOptions
  StrCpy $AtriumRelaunchOld 0
  StrCpy $AtriumModificationStarted 0
  StrCpy $AtriumStageCleanupFailed 0
  StrCpy $AtriumDiagnosticFailed 0
  StrCpy $AtriumBackupCleanupFailed 0
  StrCpy $AtriumRuntimeTmpCleanupFailed 0
  StrCpy $AtriumModificationObserved 0
  Call AtriumCheckInstallDir
  ${If} $AtriumCollisionFile != ""
    StrCpy $AtriumErrorText "A pasta de instalação escolhida já contém arquivos não reconhecidos como instalação do ATRIUM Rust ($AtriumCollisionFile). Para não sobrescrever nem remover arquivos alheios, escolha uma pasta vazia ou a pasta própria do ATRIUM Rust. Nada foi alterado."
    Call AtriumFailInstall
  ${EndIf}
  SetOutPath $INSTDIR

  !ifmacrodef NSIS_HOOK_PREINSTALL
    !insertmacro NSIS_HOOK_PREINSTALL
  !endif

  ; Salva o sinalizador antes do backup: em atualização silenciosa o app já foi
  ; fechado e uma falha de preparação do backup precisa reabrir a versão atual.
  StrCpy $AtriumRelaunchOld $AtriumInstallRecognized
  StrCpy $AtriumRollbackFailed 0
  StrCpy $AtriumRollbackFailedPath ""

  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"

  ; Prepara backup transacional de todos os destinos antes de alterar qualquer
  ; arquivo; falha aqui não modifica a instalação existente.
  Call AtriumBackupExisting
  ${If} $AtriumBackupFailed != ""
    Call AtriumCleanupBackupDir
    StrCpy $AtriumStageDir ""
    StrCpy $AtriumErrorText "Não foi possível preparar o backup seguro dos arquivos atuais ($AtriumBackupFailed). A instalação foi interrompida antes de alterar qualquer arquivo."
    Call AtriumFailInstall
  ${EndIf}
  ; Ainda não há alteração ativa: a extração ocorre no staging e uma falha aqui
  ; apenas limpa temporários/backup e reabre a versão anterior.

  ; Extrai tudo para uma área temporária no mesmo volume antes de tocar nos
  ; arquivos ativos. Falha de escrita durante a extração (ex.: disco cheio) não
  ; trunca a instalação ativa; só a promoção por Rename substitui destinos.
  ClearErrors
  CreateDirectory "$AtriumStageDir"
  ${IfNot} ${FileExists} "$AtriumStageDir"
    StrCpy $AtriumErrorText "Não foi possível criar a área temporária de extração em $INSTDIR."
    Call AtriumFailInstall
  ${EndIf}
  SetOutPath "$AtriumStageDir"
  {{#each resources_dirs}}
    {{#if this}}
    CreateDirectory "$AtriumStageDir\\{{this}}"
    {{/if}}
  {{/each}}

  ; Em modo try, falha de abertura ao sobrescrever arquivo apenas marca o error
  ; flag; cada File confere em seguida e aciona o rollback/limpeza.
  SetOverwrite try

  ; Copy main executable
  ClearErrors
  File /oname=${MAINBINARYNAME}.exe "${MAINBINARYSRCPATH}"
  ${If} ${Errors}
    StrCpy $AtriumErrorText "Não foi possível copiar ${MAINBINARYNAME}.exe para a área temporária de $INSTDIR. A instalação foi interrompida e os arquivos ativos não foram alterados."
    Call AtriumFailInstall
  ${EndIf}

  ; Copy resources
  {{#each resources}}
    ClearErrors
    File /a "/oname={{this.[1]}}" "{{no-escape @key}}"
    ${If} ${Errors}
      StrCpy $AtriumErrorText "Não foi possível copiar os recursos para a área temporária de $INSTDIR. A instalação foi interrompida e os arquivos ativos não foram alterados."
      Call AtriumFailInstall
    ${EndIf}
  {{/each}}

  ; Copy external binaries
  {{#each binaries}}
    ClearErrors
    File /a "/oname={{this}}" "{{no-escape @key}}"
    ${If} ${Errors}
      StrCpy $AtriumErrorText "Não foi possível copiar os binários para a área temporária de $INSTDIR. A instalação foi interrompida e os arquivos ativos não foram alterados."
      Call AtriumFailInstall
    ${EndIf}
  {{/each}}

  SetOverwrite on

  ; Sai do diretório temporário e prepara diretórios de destino antes de armar o
  ; rollback; nenhum arquivo ativo foi escrito até aqui.
  SetOutPath "$INSTDIR"
  CreateDirectory "$INSTDIR"
  {{#each resources_dirs}}
    {{#if this}}
    ClearErrors
    CreateDirectory "$INSTDIR\\{{this}}"
    ${IfNot} ${FileExists} "$INSTDIR\\{{this}}"
      StrCpy $AtriumErrorText "Não foi possível preparar a pasta de destino $INSTDIR\\{{this}}. A instalação foi interrompida antes de alterar arquivos ativos."
      Call AtriumFailInstall
    ${EndIf}
    {{/if}}
  {{/each}}

  ; Arma o rollback imediatamente antes do primeiro Delete da promoção.
  StrCpy $AtriumModificationStarted 1
  !insertmacro AtriumPromotePath "$AtriumStageDir\${MAINBINARYNAME}.exe" "$INSTDIR\${MAINBINARYNAME}.exe"
  {{#each resources}}
  !insertmacro AtriumPromotePath "$AtriumStageDir\\{{this.[1]}}" "$INSTDIR\\{{this.[1]}}"
  {{/each}}
  {{#each binaries}}
  !insertmacro AtriumPromotePath "$AtriumStageDir\\{{this}}" "$INSTDIR\\{{this}}"
  {{/each}}
  Call AtriumCleanupStage
  ${If} $AtriumStageCleanupFailed = 1
    StrCpy $AtriumErrorText "Não foi possível remover a área temporária $AtriumStageDir após a promoção."
    Call AtriumFailInstall
  ${EndIf}
  SetOutPath "$INSTDIR"

  ; O atrium-server.exe fica em bin\; exige o conjunto obrigatório dos runtimes
  ; VC++ do bundle na raiz, copia para temp exclusivo, compara conteúdo, preserva
  ; o anterior até a promoção confirmada e aborta com rollback em qualquer falha.
  Call AtriumInstallRuntimeDlls
  ${If} $AtriumDllError != ""
    StrCpy $AtriumErrorText "Não foi possível instalar o runtime $AtriumDllError em $INSTDIR\bin. A instalação foi interrompida; o rollback será executado; verifique permissões, antivírus ou arquivos em uso e tente de novo."
    Call AtriumFailInstall
  ${EndIf}

  ; Marcador próprio com identidade/caminho validados; falha restaura o backup.
  Call AtriumWriteMarker
  ${If} $AtriumErrorText != ""
    Call AtriumFailInstall
  ${EndIf}

  ; Create file associations
  {{#each file_associations as |association| ~}}
    {{#each association.ext as |ext| ~}}
      {{#with (association-description association.description ext) as |description| ~}}
         !insertmacro APP_ASSOCIATE "{{ext}}" "{{or association.name ext}}" "{{description}}" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\",0" "Open with ${PRODUCTNAME}" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
      {{/with}}
    {{/each}}
  {{/each}}

  ; Register deep links
  {{#each deep_link_protocols as |protocol| ~}}
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}" "URL Protocol" ""
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}" "" "URL:${BUNDLEID} protocol"
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}\DefaultIcon" "" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\",0"
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}\shell\open\command" "" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
  {{/each}}

  ; Create uninstaller
  SetOverwrite try
  ClearErrors
  WriteUninstaller "$INSTDIR\uninstall.exe"
  ${If} ${Errors}
    StrCpy $AtriumErrorText "Não foi possível gravar uninstall.exe em $INSTDIR. A instalação foi interrompida; o rollback será executado."
    Call AtriumFailInstall
  ${EndIf}
  SetOverwrite on

  ; Save $INSTDIR in registry for future installations
  WriteRegStr SHCTX "${MANUPRODUCTKEY}" "" $INSTDIR

  !if "${INSTALLMODE}" == "both"
    ; Save install mode to be selected by default for the next installation such as updating
    ; or when uninstalling
    WriteRegStr SHCTX "${UNINSTKEY}" $MultiUser.InstallMode 1
  !endif

  ; Remove o executável legado conhecido apenas quando a instalação atual é a
  ; mesma pasta reconhecida da instalação anterior (nunca apaga nome alheio em
  ; pasta nova/reutilizada).
  ReadRegStr $OldMainBinaryName SHCTX "${UNINSTKEY}" "MainBinaryName"
  ; Só nomes próprios conhecidos podem migrar/limpar atalhos; valor arbitrário
  ; do registro (ex.: terceiro.exe) nunca autoriza redirecionar .lnk alheio.
  ${If} $OldMainBinaryName != "${PRODUCTNAME}.exe"
    StrCpy $OldMainBinaryName ""
  ${EndIf}
  ${If} $AtriumInstallRecognized = 1
  ${AndIf} $AtriumPreviousInstallDir == $INSTDIR
  ${AndIf} $OldMainBinaryName == "${PRODUCTNAME}.exe"
    Delete "$INSTDIR\$OldMainBinaryName"
  ${EndIf}

  ; Save current MAINBINARYNAME for future updates
  WriteRegStr SHCTX "${UNINSTKEY}" "MainBinaryName" "${MAINBINARYNAME}.exe"

  ; Registry information for add/remove programs
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayName" "${PRODUCTNAME}"
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayIcon" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\""
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr SHCTX "${UNINSTKEY}" "Publisher" "${MANUFACTURER}"
  WriteRegStr SHCTX "${UNINSTKEY}" "InstallLocation" "$\"$INSTDIR$\""
  WriteRegStr SHCTX "${UNINSTKEY}" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
  WriteRegDWORD SHCTX "${UNINSTKEY}" "NoModify" "1"
  WriteRegDWORD SHCTX "${UNINSTKEY}" "NoRepair" "1"

  ${GetSize} "$INSTDIR" "/M=uninstall.exe /S=0K /G=0" $InstalledSize $InstalledFileCount $InstalledDirCount
  IntOp $InstalledSize $InstalledSize + ${ESTIMATEDSIZE}
  IntFmt $InstalledSize "0x%08X" $InstalledSize
  WriteRegDWORD SHCTX "${UNINSTKEY}" "EstimatedSize" "$InstalledSize"

  !if "${HOMEPAGE}" != ""
    WriteRegStr SHCTX "${UNINSTKEY}" "URLInfoAbout" "${HOMEPAGE}"
    WriteRegStr SHCTX "${UNINSTKEY}" "URLUpdateInfo" "${HOMEPAGE}"
    WriteRegStr SHCTX "${UNINSTKEY}" "HelpLink" "${HOMEPAGE}"
  !endif

  ; Create start menu shortcut (somente atalho próprio; cria/ migra ou ajusta ícone)
  !insertmacro MUI_STARTMENU_WRITE_BEGIN Application
    Call AtriumCreateOrUpdateStartMenuShortcutOwn
  !insertmacro MUI_STARTMENU_WRITE_END

  ; Create desktop shortcut for silent and passive installers
  ; because finish page will be skipped
  ${If} $PassiveMode = 1
  ${OrIf} ${Silent}
    Call AtriumCreateDesktopShortcut
  ${EndIf}

  !ifmacrodef NSIS_HOOK_POSTINSTALL
    !insertmacro NSIS_HOOK_POSTINSTALL
  !endif

  Call AtriumApplyOptions
  Call AtriumCommitInstall

  ; Auto close this page for passive mode
  ${If} $PassiveMode = 1
    SetAutoClose true
  ${EndIf}
SectionEnd

; Arguments passed with the `/ARGS` flag,
; forwarded to the app when it is started by the installer
Var LaunchArgs

Function .onInstSuccess
  ; Check for `/R` flag only in silent and passive installers because
  ; GUI installer has a toggle for the user to (re)start the app
  ${If} $PassiveMode = 1
  ${OrIf} ${Silent}
    ${GetParameters} $InstallerArgs
    ${GetOptions} $InstallerArgs "/R" $LaunchArgs
    ${IfNot} ${Errors}
      ${GetOptions} $InstallerArgs "/ARGS" $LaunchArgs
      StrCpy $AtriumLaunchExe "$INSTDIR\${MAINBINARYNAME}.exe"
      StrCpy $AtriumLaunchArgs "$LaunchArgs"
      Call AtriumLaunch
    ${EndIf}
  ${EndIf}
FunctionEnd

Function .onInstFailed
  ; Aborto nativo (ex.: erro de escrita/extração do NSIS): antes da promoção
  ; apenas limpa staging/backup e reabre o app; depois restaura o backup.
  ${If} $AtriumModificationStarted = 1
    StrCpy $AtriumErrorText "A instalação foi interrompida por um erro nativo durante a cópia dos arquivos. O rollback será executado."
  ${Else}
    StrCpy $AtriumErrorText "A instalação foi interrompida por um erro nativo durante a preparação dos arquivos. Os arquivos ativos não foram alterados."
  ${EndIf}
  Call AtriumFailInstall
FunctionEnd

Function un.onInit
  !insertmacro SetContext

  !if "${INSTALLMODE}" == "both"
    !insertmacro MULTIUSER_UNINIT
  !endif

  !insertmacro MUI_UNGETLANGUAGE

  ${un.GetParameters} $InstallerArgs
  ${GetOptions} $InstallerArgs "/P" $PassiveMode
  ${IfNot} ${Errors}
    StrCpy $PassiveMode 1
  ${EndIf}

  ${GetOptions} $InstallerArgs "/UPDATE" $UpdateMode
  ${IfNot} ${Errors}
    StrCpy $UpdateMode 1
  ${EndIf}

  ; Delete app data without user interaction (e.g. in silent or passive mode),
  ; also pre-checks the `Delete app data` check box in interactive mode
  ${GetOptions} $InstallerArgs "/DELETEAPPDATA" $DeleteAppDataCheckboxState
  ${IfNot} ${Errors}
    StrCpy $DeleteAppDataCheckboxState 1
  ${EndIf}
FunctionEnd

{{#if deep_link_protocols}}
; Command a deep link protocol is registered to open,
; used to check whether the protocol belongs to this app
Var DeepLinkCommand
{{/if}}

Section Uninstall

  !ifmacrodef NSIS_HOOK_PREUNINSTALL
    !insertmacro NSIS_HOOK_PREUNINSTALL
  !endif

  ; Identifica se ESTE diretório é a instalação ativa registrada. Depois de uma
  ; migração A -> B, o uninstall.exe antigo de A pode ser executado com B ativa:
  ; nesse caso remove apenas os arquivos próprios de A e não desregistra B nem
  ; toca preferências/Run/cofre/associações compartilhadas.
  StrCpy $AtriumIsActiveInstall 0
  ReadRegStr $AtriumActiveLocation SHCTX "${UNINSTKEY}" "InstallLocation"
  StrCpy $AtriumExpectedLocation "$\"$INSTDIR$\""
  ${If} $AtriumActiveLocation == $AtriumExpectedLocation
    StrCpy $AtriumIsActiveInstall 1
  ${EndIf}

  ${If} $AtriumIsActiveInstall = 1
    !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  ${EndIf}

  ; Remove os arquivos próprios deste diretório (sempre, ativo ou migrado).
  Delete "$INSTDIR\${MAINBINARYNAME}.exe"
  Delete "$INSTDIR\.atrium-rust-install"

  ; Delete resources
  {{#each resources}}
    Delete "$INSTDIR\\{{this.[1]}}"
  {{/each}}
  ; DLLs do VC runtime copiadas para junto do atrium-server.exe: somente os
  ; nomes explícitos do bundle (preserva bin\terceiro.dll e outros arquivos
  ; alheios de pasta personalizada).
  !insertmacro AtriumDeleteRuntimeDll "concrt140.dll"
  !insertmacro AtriumDeleteRuntimeDll "msvcp140.dll"
  !insertmacro AtriumDeleteRuntimeDll "msvcp140_1.dll"
  !insertmacro AtriumDeleteRuntimeDll "msvcp140_2.dll"
  !insertmacro AtriumDeleteRuntimeDll "msvcp140_atomic_wait.dll"
  !insertmacro AtriumDeleteRuntimeDll "msvcp140_codecvt_ids.dll"
  !insertmacro AtriumDeleteRuntimeDll "vccorlib140.dll"
  !insertmacro AtriumDeleteRuntimeDll "vcruntime140.dll"
  !insertmacro AtriumDeleteRuntimeDll "vcruntime140_1.dll"
  !insertmacro AtriumDeleteRuntimeDll "vcruntime140_threads.dll"

  ; Delete external binaries
  {{#each binaries}}
    Delete "$INSTDIR\\{{this}}"
  {{/each}}

  ; Integrações compartilhadas de SO só são removidas pela instalação ativa.
  ${If} $AtriumIsActiveInstall = 1
    ; Delete app associations
    {{#each file_associations as |association| ~}}
      {{#each association.ext as |ext| ~}}
        !insertmacro APP_UNASSOCIATE "{{ext}}" "{{or association.name ext}}"
      {{/each}}
    {{/each}}

    ; Delete deep links
    {{#each deep_link_protocols as |protocol| ~}}
      ReadRegStr $DeepLinkCommand SHCTX "Software\Classes\\{{protocol}}\shell\open\command" ""
      ${If} $DeepLinkCommand == "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
        DeleteRegKey SHCTX "Software\Classes\\{{protocol}}"
      ${EndIf}
    {{/each}}
  ${EndIf}

  ; Delete uninstaller
  Delete "$INSTDIR\uninstall.exe"

  {{#each resources_ancestors}}
  {{#if this}}
  RMDir /REBOOTOK "$INSTDIR\\{{this}}"
  {{/if}}
  {{/each}}
  RMDir "$INSTDIR"

  ; Remove shortcuts if not updating
  ${If} $UpdateMode <> 1
  ${AndIf} $AtriumIsActiveInstall = 1
    !insertmacro DeleteAppUserModelId

    ; Remove start menu shortcut
    !insertmacro MUI_STARTMENU_GETFOLDER Application $AppStartMenuFolder
    !insertmacro IsShortcutTarget "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    Pop $ShortcutTargetMatches
    ${If} $ShortcutTargetMatches = 1
      !insertmacro UnpinShortcut "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
      Delete "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
      RMDir "$SMPROGRAMS\$AppStartMenuFolder"
    ${EndIf}
    !insertmacro IsShortcutTarget "$SMPROGRAMS\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    Pop $ShortcutTargetMatches
    ${If} $ShortcutTargetMatches = 1
      !insertmacro UnpinShortcut "$SMPROGRAMS\${PRODUCTNAME}.lnk"
      Delete "$SMPROGRAMS\${PRODUCTNAME}.lnk"
    ${EndIf}

    ; Remove desktop shortcuts
    !insertmacro IsShortcutTarget "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    Pop $ShortcutTargetMatches
    ${If} $ShortcutTargetMatches = 1
      !insertmacro UnpinShortcut "$DESKTOP\${PRODUCTNAME}.lnk"
      Delete "$DESKTOP\${PRODUCTNAME}.lnk"
    ${EndIf}
  ${EndIf}

  ; Remove registry information for add/remove programs only when this is the
  ; active installation registered.
  ${If} $AtriumIsActiveInstall = 1
    !if "${INSTALLMODE}" == "both"
      DeleteRegKey SHCTX "${UNINSTKEY}"
    !else if "${INSTALLMODE}" == "perMachine"
      DeleteRegKey HKLM "${UNINSTKEY}"
    !else
      DeleteRegKey HKCU "${UNINSTKEY}"
    !endif
  ${EndIf}

  ; Removes the Autostart entry for ${PRODUCTNAME} from the HKCU Run key if it
  ; exists. Comando externo no mesmo valor é preservado. Só a instalação ativa
  ; mexe nas preferências/Run compartilhados.
  ${If} $UpdateMode <> 1
  ${AndIf} $AtriumIsActiveInstall = 1
    ReadRegStr $AtriumRunValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${PRODUCTNAME}"
    !insertmacro AtriumDetectOwnRun
    ${If} $AtriumRunOwn = 1
      DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${PRODUCTNAME}"
    ${EndIf}
    DeleteRegValue HKCU "${ATRIUM_SETTINGS_KEY}" "Autostart"
    DeleteRegValue HKCU "${ATRIUM_SETTINGS_KEY}" "MinimizeToTray"
    DeleteRegValue HKCU "${ATRIUM_SETTINGS_KEY}" "CheckUpdatesOnStartup"
    DeleteRegKey /ifempty HKCU "${ATRIUM_SETTINGS_KEY}"
    DeleteRegKey /ifempty HKCU "Software\br.adv.atrium.rust"
  ${EndIf}

  ; Delete app data if the checkbox is selected, only for the active install
  ; and not updating.
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
  ${AndIf} $AtriumIsActiveInstall = 1
    ; Clear the install location $INSTDIR from registry
    DeleteRegKey SHCTX "${MANUPRODUCTKEY}"
    DeleteRegKey /ifempty SHCTX "${MANUKEY}"

    ; Clear the install language from registry
    DeleteRegValue HKCU "${MANUPRODUCTKEY}" "Installer Language"
    DeleteRegKey /ifempty HKCU "${MANUPRODUCTKEY}"
    DeleteRegKey /ifempty HKCU "${MANUKEY}"

    SetShellVarContext current
    RmDir /r "$APPDATA\${BUNDLEID}"
    RmDir /r "$LOCALAPPDATA\${BUNDLEID}"
    ; Cofre/arquivos próprios do desktop atrium-rust (não toca
    ; $LOCALAPPDATA\atrium-rust do instalador CLI).
    RmDir /r "$APPDATA\atrium-rust"
  ${EndIf}

  !ifmacrodef NSIS_HOOK_POSTUNINSTALL
    !insertmacro NSIS_HOOK_POSTUNINSTALL
  !endif

  ; Auto close if passive mode or updating
  ${If} $PassiveMode = 1
  ${OrIf} $UpdateMode = 1
    SetAutoClose true
  ${EndIf}
SectionEnd

!if "${INSTALLMODE}" == "both"
Function SetMultiUserInstallLocation
  ; MultiUser defaults to the installer's Program Files folder. Use the app's
  ; architecture when a native x64 installer contains a 32-bit application.
  !if "${ARCH}" == "x86"
    ${If} $MultiUser.InstallMode == "AllUsers"
      StrCpy $INSTDIR "$PROGRAMFILES32\${PRODUCTNAME}"
    ${EndIf}
  !endif

  Call RestorePreviousInstallLocation
FunctionEnd
!endif

Function RestorePreviousInstallLocation
  ; Install dir passed with `/D=` takes precedence
  ${If} $CmdLineInstallDir != ""
    StrCpy $INSTDIR $CmdLineInstallDir
    Return
  ${EndIf}

  Call GetPreviousInstallLocation
  StrCmp $PreviousInstallDir "" +2 0
    StrCpy $INSTDIR $PreviousInstallDir
FunctionEnd

Function GetPreviousInstallLocation
  ; The registered uninstaller path does not depend on the publisher, which may
  ; have changed since the previous installation. Strip its surrounding quotes.
  ReadRegStr $PreviousInstallDir SHCTX "${UNINSTKEY}" "UninstallString"
  StrCpy $PreviousInstallDir $PreviousInstallDir -1 1
  ${GetParent} $PreviousInstallDir $PreviousInstallDir
FunctionEnd

Function Skip
  Abort
FunctionEnd

Function SkipIfPassive
  ${IfThen} $PassiveMode = 1  ${|} Abort ${|}
FunctionEnd
Function un.SkipIfPassive
  ${IfThen} $PassiveMode = 1  ${|} Abort ${|}
FunctionEnd
