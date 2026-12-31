; DPing Windows Installer (NSIS MUI2 / Wizard97 style)
Unicode True

!ifndef VERSION
  !define VERSION "0.2.2"
!endif
!ifndef BIN_PATH
  !define BIN_PATH "..\..\target\release\dping.exe"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "..\..\dist\DPing-v${VERSION}-x64-Setup.exe"
!endif
!ifndef LICENSE_PATH
  !define LICENSE_PATH "..\..\LICENSE"
!endif
!ifndef ICON_PATH
  !define ICON_PATH "..\..\assets\dping.ico"
!endif

!define APP_NAME "DPing"
!define APP_PUBLISHER "Diimsx"
!define APP_URL "https://github.com/Diimsx/DPing"
!define APP_EXE "dping.exe"
!define REG_APP_KEY "Software\Diimsx\DPing"
!define REG_UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\DPing"

Name "${APP_NAME} ${VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\DPing"
InstallDirRegKey HKLM "${REG_APP_KEY}" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUnInstDetails show

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "DPing Setup Wizard"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 Diimsx"

!include "MUI2.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"

!define MUI_ABORTWARNING
!define MUI_ICON "${ICON_PATH}"
!define MUI_UNICON "${ICON_PATH}"

; Welcome page copy (Indonesian)
!define MUI_WELCOMEPAGE_TITLE "Selamat Datang di Installer DPing"
!define MUI_WELCOMEPAGE_TEXT "Wizard ini akan memasang DPing ${VERSION} di komputer Anda.$\r$\n$\r$\nDPing adalah pendamping latensi game Windows yang ringan, aman untuk anti-cheat, dan tanpa driver kernel.$\r$\n$\r$\nKlik Next untuk melanjutkan."

; License page with mandatory checkbox before Next enables
!define MUI_LICENSEPAGE_TEXT_TOP "Mohon baca lisensi MIT berikut sebelum melanjutkan pemasangan:"
!define MUI_LICENSEPAGE_CHECKBOX
!define MUI_LICENSEPAGE_CHECKBOX_TEXT "Saya menyetujui ketentuan lisensi di atas"

; Components page
!define MUI_COMPONENTSPAGE_SMALLDESC

; Directory page
!define MUI_DIRECTORYPAGE_TEXT_TOP "Pilih folder tujuan pemasangan DPing. Anda dapat menekan Browse... untuk memindahkan ke drive lain (misalnya D:\Apps\DPing)."

; Finish page with Run checkbox
!define MUI_FINISHPAGE_TITLE "Pemasangan DPing Selesai"
!define MUI_FINISHPAGE_TEXT "DPing ${VERSION} berhasil dipasang di komputer Anda.$\r$\n$\r$\nKlik Finish untuk menutup wizard."
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_PARAMETERS "--ui"
!define MUI_FINISHPAGE_RUN_TEXT "Jalankan DPing sekarang"

; Wizard pages (classic Wizard97 flow)
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${LICENSE_PATH}"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

; Uninstaller pages
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP|MB_OK "DPing membutuhkan Windows 10/11 64-bit (x64)."
    Abort
  ${EndIf}

  SetShellVarContext all

  ; Gently ask the user to close any running DPing daemon so rollback runs cleanly.
  FindWindow $0 "DPingDaemonHiddenWindow" ""
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OKCANCEL "DPing sedang berjalan di system tray.$\r$\n$\r$\nSilakan tutup DPing dari system tray (klik kanan -> Keluar) agar setelan sistem dipulihkan dengan aman sebelum melanjutkan." IDOK continue_install
    Abort
    continue_install:
  ${EndIf}
FunctionEnd

Section "DPing (Wajib)" SecCore
  SectionIn RO
  SetOutPath "$INSTDIR"

  File "/oname=${APP_EXE}" "${BIN_PATH}"
  File "/oname=LICENSE.txt" "${LICENSE_PATH}"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Remember chosen directory for future upgrades
  WriteRegStr HKLM "${REG_APP_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${REG_APP_KEY}" "Version" "${VERSION}"

  ; Register in Windows Installed Apps / Programs and Features
  WriteRegStr HKLM "${REG_UNINSTALL_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${REG_UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${REG_UNINSTALL_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${REG_UNINSTALL_KEY}" "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKLM "${REG_UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${REG_UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE}"
  WriteRegStr HKLM "${REG_UNINSTALL_KEY}" "UninstallString" "$\"$INSTDIR\Uninstall.exe$\""
  WriteRegStr HKLM "${REG_UNINSTALL_KEY}" "QuietUninstallString" "$\"$INSTDIR\Uninstall.exe$\" /S"
  WriteRegDWORD HKLM "${REG_UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${REG_UNINSTALL_KEY}" "NoRepair" 1

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${REG_UNINSTALL_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "Shortcut Start Menu" SecStartMenu
  CreateDirectory "$SMPROGRAMS\DPing"
  CreateShortcut "$SMPROGRAMS\DPing\DPing.lnk" "$INSTDIR\${APP_EXE}" "--ui" "$INSTDIR\${APP_EXE}" 0
  CreateShortcut "$SMPROGRAMS\DPing\Uninstall DPing.lnk" "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Shortcut Desktop" SecDesktop
  CreateShortcut "$DESKTOP\DPing.lnk" "$INSTDIR\${APP_EXE}" "--ui" "$INSTDIR\${APP_EXE}" 0
SectionEnd

LangString DESC_SecCore ${LANG_ENGLISH} "File utama DPing (daemon tray & antarmuka) dan uninstaller."
LangString DESC_SecStartMenu ${LANG_ENGLISH} "Membuat shortcut DPing di Start Menu."
LangString DESC_SecDesktop ${LANG_ENGLISH} "Membuat shortcut DPing di Desktop."

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} $(DESC_SecCore)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecStartMenu} $(DESC_SecStartMenu)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} $(DESC_SecDesktop)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  SetShellVarContext all

  Delete "$DESKTOP\DPing.lnk"
  Delete "$SMPROGRAMS\DPing\DPing.lnk"
  Delete "$SMPROGRAMS\DPing\Uninstall DPing.lnk"
  RMDir "$SMPROGRAMS\DPing"

  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${REG_UNINSTALL_KEY}"
  DeleteRegKey HKLM "${REG_APP_KEY}"
SectionEnd
