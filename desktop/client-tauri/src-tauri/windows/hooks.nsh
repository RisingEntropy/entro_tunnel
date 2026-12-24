; Remove the TUN background service along with the app, while the app's own
; executable (which knows how to) is still there. One UAC prompt, and only if
; the service was ever enabled.
;
; Not during an upgrade: there the installer runs this uninstaller in place
; ($EXEDIR == $INSTDIR) or with /UPDATE, whereas a real uninstall runs from a
; temporary copy.
!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode <> 1
  ${AndIf} $EXEDIR != $INSTDIR
    et_remove_service:
    ${If} ${FileExists} "$PROGRAMFILES64\EntroTunnel Service\entrotunnel-service.exe"
      ExecShellWait "runas" "$INSTDIR\${MAINBINARYNAME}.exe" "--service-uninstall" SW_HIDE
      ${If} ${FileExists} "$PROGRAMFILES64\EntroTunnel Service\entrotunnel-service.exe"
        MessageBox MB_ABORTRETRYIGNORE|MB_ICONEXCLAMATION "The EntroTunnel TUN service was not removed. Removing it needs administrator approval.$\n$\nChoose Ignore to uninstall the app and leave the service behind." /SD IDIGNORE IDRETRY et_remove_service IDIGNORE et_service_done
        Abort
      ${EndIf}
    ${EndIf}
    et_service_done:
  ${EndIf}
!macroend
