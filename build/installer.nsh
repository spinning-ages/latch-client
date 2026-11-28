!macro customUnInstall
  ; Upgrades keep the optional service. Explicit uninstall removes it first.
  ${IfNot} ${isUpdated}
    nsExec::ExecToStack '"$SYSDIR\sc.exe" query LatchTunnel'
    Pop $0
    Pop $1
    ${If} $0 == 0
      ClearErrors
      ExecShellWait "runas" "$INSTDIR\Latch.exe" "--uninstall-service" SW_HIDE
      ${If} ${Errors}
        MessageBox MB_ICONSTOP "The Latch service could not be removed. Allow administrator access or remove the service in Latch Settings first."
        Abort
      ${EndIf}
      nsExec::ExecToStack '"$SYSDIR\sc.exe" query LatchTunnel'
      Pop $0
      Pop $1
      ${If} $0 == 0
        MessageBox MB_ICONSTOP "The Latch service is still installed. Remove it in Latch Settings, then uninstall again."
        Abort
      ${EndIf}
    ${EndIf}
    ; Remove only an autostart entry that points at this installed copy.
    ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "latch"
    StrLen $1 '"$INSTDIR\Latch.exe"'
    StrCpy $2 $0 $1
    ${If} $2 == '"$INSTDIR\Latch.exe"'
      DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "latch"
    ${EndIf}
  ${EndIf}
!macroend
