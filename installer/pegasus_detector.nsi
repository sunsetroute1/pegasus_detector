; ═══════════════════════════════════════════════════════════════
; Pegasus Detector — Windows Installer Script
; Built with NSIS (Nullsoft Scriptable Install System)
;
; HOW TO BUILD THIS INSTALLER:
;   1. Install NSIS from https://nsis.sourceforge.io/Download
;   2. Run the build script: build_installer.bat
;   3. Or right-click this .nsi file → "Compile NSIS Script"
; ═══════════════════════════════════════════════════════════════

!define APP_NAME        "Pegasus Detector"
!define APP_VERSION     "1.0.0"
!define APP_PUBLISHER   "Open Forensics Project"
!define APP_URL         "https://github.com/open-forensics/pegasus-detector"
!define APP_EXE         "PegasusDetector.exe"
!define INSTALL_DIR     "$PROGRAMFILES64\PegasusDetector"
!define UNINSTALL_KEY   "Software\Microsoft\Windows\CurrentVersion\Uninstall\PegasusDetector"

; ── Installer metadata ──────────────────────────────────────────
Name                    "${APP_NAME} ${APP_VERSION}"
OutFile                 "PegasusDetector_Setup_${APP_VERSION}.exe"
InstallDir              "${INSTALL_DIR}"
InstallDirRegKey        HKLM "Software\PegasusDetector" "InstallDir"
RequestExecutionLevel   admin
SetCompressor           lzma
SetCompressorDictSize   32

; ── Modern UI ───────────────────────────────────────────────────
!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"
!include "StrFunc.nsh"
; StrFunc: declare for install and uninstall sections
${UsingStrFunc} StrStr
${UsingStrFunc} StrRep
${UsingStrFunc} UnStrStr
${UsingStrFunc} UnStrRep

!define MUI_ABORTWARNING
!define MUI_ICON                        "assets\icon.ico"
!define MUI_UNICON                      "assets\icon.ico"
!define MUI_WELCOMEFINISHPAGE_BITMAP    "assets\installer_banner.bmp"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP          "assets\installer_header.bmp"
!define MUI_HEADERIMAGE_RIGHT

; Welcome page
!define MUI_WELCOMEPAGE_TITLE           "Welcome to Pegasus Detector ${APP_VERSION}"
!define MUI_WELCOMEPAGE_TEXT            "This wizard will install Pegasus Detector on your computer.$\r$\n$\r$\nPegasus Detector is an ADB-based forensic tool for detecting Pegasus spyware on Android devices. Designed for journalists, activists, and human rights defenders.$\r$\n$\r$\nClick Next to continue."

; Finish page
!define MUI_FINISHPAGE_RUN              "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT         "Launch Pegasus Detector"
!define MUI_FINISHPAGE_SHOWREADME       "$INSTDIR\README.md"
!define MUI_FINISHPAGE_SHOWREADME_TEXT  "View README"
!define MUI_FINISHPAGE_LINK             "Visit project page"
!define MUI_FINISHPAGE_LINK_LOCATION    "${APP_URL}"

; Pages
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE           "dist\README.md"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

; Uninstaller pages
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

; Language
!insertmacro MUI_LANGUAGE "English"

; ── Version info ─────────────────────────────────────────────────
VIProductVersion                        "1.0.0.0"
VIAddVersionKey "ProductName"           "${APP_NAME}"
VIAddVersionKey "ProductVersion"        "${APP_VERSION}"
VIAddVersionKey "CompanyName"           "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription"       "Pegasus Spyware Forensic Detector"
VIAddVersionKey "FileVersion"           "${APP_VERSION}"
VIAddVersionKey "LegalCopyright"        "© 2024 Open Forensics Project — MIT License"

; ═══════════════════════════════════════════════════════════════
; SECTIONS
; ═══════════════════════════════════════════════════════════════

Section "Pegasus Detector (required)" SecMain
    SectionIn RO  ; Cannot be deselected

    SetOutPath "$INSTDIR"

    ; Main application executable (PyInstaller bundle)
    File "dist\${APP_EXE}"
    File "dist\README.md"

    ; App data directories
    CreateDirectory "$INSTDIR\data"
    CreateDirectory "$INSTDIR\reports"

    ; Write install dir to registry
    WriteRegStr HKLM "Software\PegasusDetector" "InstallDir" "$INSTDIR"
    WriteRegStr HKLM "Software\PegasusDetector" "Version" "${APP_VERSION}"

    ; Add/Remove Programs entry
    WriteRegStr   HKLM "${UNINSTALL_KEY}" "DisplayName"      "${APP_NAME}"
    WriteRegStr   HKLM "${UNINSTALL_KEY}" "DisplayVersion"   "${APP_VERSION}"
    WriteRegStr   HKLM "${UNINSTALL_KEY}" "Publisher"        "${APP_PUBLISHER}"
    WriteRegStr   HKLM "${UNINSTALL_KEY}" "URLInfoAbout"     "${APP_URL}"
    WriteRegStr   HKLM "${UNINSTALL_KEY}" "InstallLocation"  "$INSTDIR"
    WriteRegStr   HKLM "${UNINSTALL_KEY}" "UninstallString"  "$INSTDIR\Uninstall.exe"
    WriteRegStr   HKLM "${UNINSTALL_KEY}" "DisplayIcon"      "$INSTDIR\${APP_EXE}"
    WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify"         1
    WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair"         1

    ; Estimated install size
    ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
    IntFmt $0 "0x%08X" $0
    WriteRegDWORD HKLM "${UNINSTALL_KEY}" "EstimatedSize" "$0"

    ; Write uninstaller
    WriteUninstaller "$INSTDIR\Uninstall.exe"

SectionEnd

Section "Android Platform Tools (ADB)" SecADB
    SetOutPath "$INSTDIR\platform-tools"
    File /r "dist\platform-tools\*.*"

    ; Add platform-tools to system PATH
    DetailPrint "Adding ADB to system PATH..."
    ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path"
    ${StrStr} $1 "$0" "$INSTDIR\platform-tools"
    ${If} $1 == ""
        WriteRegExpandStr HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" \
            "Path" "$0;$INSTDIR\platform-tools"
        ; Notify running processes of PATH change
        SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
        DetailPrint "ADB added to PATH."
    ${Else}
        DetailPrint "ADB already in PATH — skipped."
    ${EndIf}
SectionEnd

Section "Desktop Shortcut" SecDesktop
    CreateShortcut "$DESKTOP\Pegasus Detector.lnk" \
        "$INSTDIR\${APP_EXE}" "" \
        "$INSTDIR\${APP_EXE}" 0 \
        SW_SHOWNORMAL "" "Pegasus Detector — Android Forensic Tool"
SectionEnd

Section "Start Menu Shortcut" SecStartMenu
    CreateDirectory "$SMPROGRAMS\Pegasus Detector"
    CreateShortcut "$SMPROGRAMS\Pegasus Detector\Pegasus Detector.lnk" \
        "$INSTDIR\${APP_EXE}" "" \
        "$INSTDIR\${APP_EXE}" 0
    CreateShortcut "$SMPROGRAMS\Pegasus Detector\Uninstall.lnk" \
        "$INSTDIR\Uninstall.exe"
    CreateShortcut "$SMPROGRAMS\Pegasus Detector\README.lnk" \
        "$INSTDIR\README.md"
SectionEnd

; ── Section descriptions ─────────────────────────────────────────
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
    !insertmacro MUI_DESCRIPTION_TEXT ${SecMain}        "Core application files (required)."
    !insertmacro MUI_DESCRIPTION_TEXT ${SecADB}         "Android Debug Bridge tools needed to connect to devices. Adds adb.exe to your system PATH."
    !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop}     "Add a shortcut to your Desktop."
    !insertmacro MUI_DESCRIPTION_TEXT ${SecStartMenu}   "Add shortcuts to the Start Menu."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ═══════════════════════════════════════════════════════════════
; INSTALLER FUNCTIONS
; ═══════════════════════════════════════════════════════════════

Function .onInit
    ; Check for existing installation
    ReadRegStr $0 HKLM "Software\PegasusDetector" "InstallDir"
    ${If} $0 != ""
        MessageBox MB_YESNO|MB_ICONQUESTION \
            "Pegasus Detector is already installed in '$0'.$\r$\nWould you like to reinstall / upgrade?" \
            IDYES continue IDNO abort
        abort:
            Abort
        continue:
    ${EndIf}

    ; Check Windows version (require Windows 10+)
    ${If} ${AtLeastWin10}
        ; OK
    ${Else}
        MessageBox MB_OK|MB_ICONSTOP \
            "Pegasus Detector requires Windows 10 or later."
        Abort
    ${EndIf}
FunctionEnd

Function .onInstSuccess
    ; Flush PATH changes
    SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
FunctionEnd

; ═══════════════════════════════════════════════════════════════
; UNINSTALLER
; ═══════════════════════════════════════════════════════════════

Section "Uninstall"
    ; Remove app files
    Delete "$INSTDIR\${APP_EXE}"
    Delete "$INSTDIR\README.md"
    Delete "$INSTDIR\Uninstall.exe"

    ; Remove platform tools
    RMDir /r "$INSTDIR\platform-tools"

    ; Ask about user data
    MessageBox MB_YESNO|MB_ICONQUESTION \
        "Remove saved scan reports and IoC cache data?" \
        IDYES removedata IDNO keepdata
    removedata:
        RMDir /r "$INSTDIR\data"
        RMDir /r "$INSTDIR\reports"
    keepdata:

    RMDir "$INSTDIR"

    ; Remove shortcuts
    Delete "$DESKTOP\Pegasus Detector.lnk"
    RMDir /r "$SMPROGRAMS\Pegasus Detector"

    ; Remove registry entries
    DeleteRegKey HKLM "${UNINSTALL_KEY}"
    DeleteRegKey HKLM "Software\PegasusDetector"

    ; Remove ADB from PATH
    ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path"
    ${UnStrStr} $1 "$0" ";$INSTDIR\platform-tools"
    ${If} $1 != ""
        ${UnStrRep} $2 "$0" ";$INSTDIR\platform-tools" ""
        WriteRegExpandStr HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path" "$2"
        SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
    ${EndIf}

SectionEnd
