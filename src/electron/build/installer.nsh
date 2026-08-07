!include "LogicLib.nsh"
!include "x64.nsh"

!define PS_SERVICE_NAME "PersonalSafer"
!define PS_BROKER_SERVICE_NAME "PersonalSaferBroker"
!define PS_SERVICE_KEY "SYSTEM\CurrentControlSet\Services\PersonalSafer"
!define PS_INSTANCE_NAME "PersonalSafer Instance"
!define PS_ALTITUDE "379950"
!define PS_UNINSTALL_ROOT "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
!define PS_UPGRADE_RUNONCE "PersonalSaferUpgrade"

!macro PS_SET_NATIVE_SYSTEM_CONTEXT
  ${If} ${RunningX64}
    SetRegView 64
    ${DisableX64FSRedirection}
  ${EndIf}
!macroend

!macro PS_RESTORE_SYSTEM_CONTEXT
  ${If} ${RunningX64}
    ${EnableX64FSRedirection}
  ${EndIf}
!macroend

!macro PS_WRITE_DRIVER_REGISTRY
  DeleteRegKey HKLM "${PS_SERVICE_KEY}"
  ; A missing key is expected on first install; only track the writes below.
  ClearErrors
  WriteRegStr HKLM "${PS_SERVICE_KEY}" "DisplayName" "PersonalSafer Security Minifilter"
  WriteRegStr HKLM "${PS_SERVICE_KEY}" "Description" "PersonalSafer file and network security minifilter"
  WriteRegDWORD HKLM "${PS_SERVICE_KEY}" "Type" 0x00000002
  WriteRegDWORD HKLM "${PS_SERVICE_KEY}" "Start" 0x00000003
  WriteRegDWORD HKLM "${PS_SERVICE_KEY}" "ErrorControl" 0x00000001
  WriteRegExpandStr HKLM "${PS_SERVICE_KEY}" "ImagePath" "\SystemRoot\System32\drivers\PersonalSafer.sys"
  WriteRegStr HKLM "${PS_SERVICE_KEY}" "Group" "FSFilter Activity Monitor"
  ; UTF-16LE REG_MULTI_SZ for "FltMgr" followed by the required double NUL.
  WriteRegMultiStr /REGEDIT5 HKLM "${PS_SERVICE_KEY}" "DependOnService" "46006c0074004d006700720000000000"

  WriteRegDWORD HKLM "${PS_SERVICE_KEY}\Parameters" "SupportedFeatures" 0x00000003
  ; 1=error, 2=warning, 4=policy/info, 8=verbose per-event diagnostics.
  WriteRegDWORD HKLM "${PS_SERVICE_KEY}\Parameters" "DebugMask" 0x00000007
  WriteRegStr HKLM "${PS_SERVICE_KEY}\Parameters\Instances" "DefaultInstance" "${PS_INSTANCE_NAME}"
  WriteRegStr HKLM "${PS_SERVICE_KEY}\Parameters\Instances\${PS_INSTANCE_NAME}" "Altitude" "${PS_ALTITUDE}"
  WriteRegDWORD HKLM "${PS_SERVICE_KEY}\Parameters\Instances\${PS_INSTANCE_NAME}" "Flags" 0x00000000

  ; Keep the legacy location for Windows builds that still read Instances here.
  WriteRegStr HKLM "${PS_SERVICE_KEY}\Instances" "DefaultInstance" "${PS_INSTANCE_NAME}"
  WriteRegStr HKLM "${PS_SERVICE_KEY}\Instances\${PS_INSTANCE_NAME}" "Altitude" "${PS_ALTITUDE}"
  WriteRegDWORD HKLM "${PS_SERVICE_KEY}\Instances\${PS_INSTANCE_NAME}" "Flags" 0x00000000
!macroend

!macro customInit
  SetShellVarContext all
  SetRegView 64
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" "${PS_UPGRADE_RUNONCE}"
  InitPluginsDir
  File /oname=$PLUGINSDIR\PersonalSaferMaintenance.exe "${PROJECT_DIR}\broker\PersonalSaferBroker.exe"
  StrCpy $R6 "$PLUGINSDIR\PersonalSaferMaintenance.exe"

  ; Resolve the existing install and its registered uninstaller before changing files.
  StrCpy $R0 "$INSTDIR"
  StrCpy $R1 ""
  IfFileExists "$R0\Uninstall PersonalSafer.exe" 0 ps_find_registered_install
  StrCpy $R1 '$\"$R0\Uninstall PersonalSafer.exe$\"'
  Goto ps_run_native_maintenance

ps_find_registered_install:
  SetRegView 64
  StrCpy $R2 0
ps_enum_uninstall_keys:
  EnumRegKey $R3 HKLM "${PS_UNINSTALL_ROOT}" $R2
  StrCmp $R3 "" ps_run_native_maintenance
  ReadRegStr $R4 HKLM "${PS_UNINSTALL_ROOT}\$R3" "DisplayName"
  StrCmp $R4 "PersonalSafer" ps_existing_install_found
  IntOp $R2 $R2 + 1
  Goto ps_enum_uninstall_keys

ps_existing_install_found:
  ReadRegStr $R4 HKLM "${PS_UNINSTALL_ROOT}\$R3" "InstallLocation"
  StrCmp $R4 "" +2
  StrCpy $R0 $R4
  ReadRegStr $R1 HKLM "${PS_UNINSTALL_ROOT}\$R3" "QuietUninstallString"
  StrCmp $R1 "" 0 ps_run_native_maintenance
  ReadRegStr $R1 HKLM "${PS_UNINSTALL_ROOT}\$R3" "UninstallString"
  StrCmp $R1 "" 0 ps_run_native_maintenance
  IfFileExists "$R0\Uninstall PersonalSafer.exe" 0 ps_run_native_maintenance
  StrCpy $R1 '$\"$R0\Uninstall PersonalSafer.exe$\"'

ps_run_native_maintenance:
  ; The installed broker and loaded driver share one maintenance protocol version.
  ; Prefer that broker during upgrades; the embedded current broker is only the
  ; first-install/corrupt-install fallback.
  IfFileExists "$R0\resources\broker\PersonalSaferBroker.exe" 0 +2
  StrCpy $R6 "$R0\resources\broker\PersonalSaferBroker.exe"
  nsExec::ExecToStack /TIMEOUT=90000 '"$R6" --maintenance-stop --install-dir="$R0"'
  Pop $0
  Pop $1
  StrCmp $0 "0" ps_native_maintenance_complete
  StrCmp $0 "3010" ps_schedule_reboot_upgrade
  MessageBox MB_ICONSTOP|MB_OK "The existing PersonalSafer processes or driver could not be stopped.$\r$\n$\r$\nExit code: $0$\r$\n$1$\r$\n$\r$\nDetails: C:\ProgramData\PersonalSafer\log\broker-service.log"
  Abort

ps_schedule_reboot_upgrade:
  CreateDirectory "$APPDATA\PersonalSafer"
  CreateDirectory "$APPDATA\PersonalSafer\maintenance"
  ClearErrors
  CopyFiles /SILENT "$EXEPATH" "$APPDATA\PersonalSafer\maintenance\PersonalSaferUpgrade.exe"
  IfErrors ps_schedule_reboot_failed
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" "${PS_UPGRADE_RUNONCE}" '$\"$APPDATA\PersonalSafer\maintenance\PersonalSaferUpgrade.exe$\"'
  IfErrors ps_schedule_reboot_failed
  MessageBox MB_ICONEXCLAMATION|MB_YESNO "The installed driver is waiting for an incomplete unload to finish. Windows must restart once before the upgrade can continue.$\r$\n$\r$\nThe installer will resume automatically after sign-in. Restart now?" IDYES ps_reboot_now IDNO ps_reboot_later

ps_reboot_now:
  SetRebootFlag true
  Reboot
  Abort

ps_reboot_later:
  MessageBox MB_ICONINFORMATION|MB_OK "The upgrade has been scheduled and will continue automatically after the next Windows restart."
  Abort

ps_schedule_reboot_failed:
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" "${PS_UPGRADE_RUNONCE}"
  MessageBox MB_ICONSTOP|MB_OK "The old driver requires a Windows restart, but the installer could not schedule the upgrade to resume.$\r$\n$\r$\nRestart Windows, then run this installer again."
  Abort

ps_native_maintenance_complete:

  ; A registered installation is removed completely before the new payload is written.
  StrCmp $R1 "" ps_no_existing_install
  ; NSIS uninstallers normally relaunch from a temporary child. _?= keeps the
  ; real uninstall in this process so ExecWait cannot race the new broker setup.
  ExecWait '$R1 /S _?=$R0' $R5
  StrCmp $R5 "0" ps_old_uninstall_complete
  MessageBox MB_ICONSTOP|MB_OK "The existing PersonalSafer installation could not be removed.$\r$\n$\r$\nUninstaller exit code: $R5"
  Abort

ps_old_uninstall_complete:
  Sleep 500
ps_no_existing_install:
  StrCpy $INSTDIR $R0
!macroend

!macro customInstall
  IfFileExists "$INSTDIR\resources\driver\PersonalSafer.sys" 0 ps_driver_source_missing

  !insertmacro PS_SET_NATIVE_SYSTEM_CONTEXT
  ClearErrors
  CreateDirectory "$SYSDIR\drivers"
  CopyFiles /SILENT "$INSTDIR\resources\driver\PersonalSafer.sys" "$SYSDIR\drivers\PersonalSafer.sys"
  IfErrors ps_driver_copy_failed

  ClearErrors
  !insertmacro PS_WRITE_DRIVER_REGISTRY
  IfErrors ps_driver_registry_failed

  ReadRegDWORD $0 HKLM "${PS_SERVICE_KEY}" "Type"
  StrCmp $0 "2" ps_driver_install_complete ps_driver_registry_failed

ps_driver_source_missing:
  MessageBox MB_ICONSTOP|MB_OK "The packaged driver is missing. Installation cannot continue."
  Abort

ps_driver_copy_failed:
  !insertmacro PS_RESTORE_SYSTEM_CONTEXT
  MessageBox MB_ICONSTOP|MB_OK "PersonalSafer.sys could not be copied to the Windows drivers directory."
  Abort

ps_driver_registry_failed:
  DeleteRegKey HKLM "${PS_SERVICE_KEY}"
  Delete /REBOOTOK "$SYSDIR\drivers\PersonalSafer.sys"
  !insertmacro PS_RESTORE_SYSTEM_CONTEXT
  MessageBox MB_ICONSTOP|MB_OK "The PersonalSafer driver service registry could not be created."
  Abort

ps_driver_install_complete:
  IfFileExists "$INSTDIR\resources\broker\PersonalSaferBroker.exe" 0 ps_broker_source_missing
  IfFileExists "$INSTDIR\resources\installer\install-broker-service.ps1" 0 ps_broker_installer_missing
  ; The broker loads and unloads the minifilter itself. Do not declare an SCM
  ; dependency on the driver or SCM can reject a maintenance unload.
  ; Service registration uses New-Service so a quoted executable path is passed
  ; through the SCM API instead of being reconstructed by sc.exe argument parsing.
  nsExec::ExecToStack /TIMEOUT=60000 '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\resources\installer\install-broker-service.ps1" -ExecutablePath "$INSTDIR\resources\broker\PersonalSaferBroker.exe" -LogPath "$TEMP\PersonalSafer-install-error.log"'
  Pop $0
  Pop $1
  StrCmp $0 "0" ps_broker_ready
  StrCpy $2 "Broker service registration failed (exit $0): $1"
  Goto ps_broker_failed

ps_broker_source_missing:
  StrCpy $2 "The packaged broker executable is missing: $INSTDIR\resources\broker\PersonalSaferBroker.exe"
  Goto ps_broker_failed

ps_broker_installer_missing:
  StrCpy $2 "The packaged broker service installer is missing: $INSTDIR\resources\installer\install-broker-service.ps1"
  Goto ps_broker_failed

ps_broker_failed:
  !insertmacro PS_RESTORE_SYSTEM_CONTEXT
  ClearErrors
  FileOpen $3 "$TEMP\PersonalSafer-install-error.log" a
  IfErrors +3
  FileWrite $3 "$2$\r$\n"
  FileClose $3
  MessageBox MB_ICONSTOP|MB_OK "The PersonalSafer SYSTEM broker service could not be installed or started.$\r$\n$\r$\n$2$\r$\n$\r$\nDetails: $TEMP\PersonalSafer-install-error.log"
  Abort

ps_broker_ready:
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" "${PS_UPGRADE_RUNONCE}"
  Delete /REBOOTOK "$APPDATA\PersonalSafer\maintenance\PersonalSaferUpgrade.exe"
  !insertmacro PS_RESTORE_SYSTEM_CONTEXT
!macroend

!macro customUnInit
  InitPluginsDir
  File /oname=$PLUGINSDIR\PersonalSaferMaintenance.exe "${PROJECT_DIR}\broker\PersonalSaferBroker.exe"
  nsExec::ExecToStack /TIMEOUT=90000 '"$PLUGINSDIR\PersonalSaferMaintenance.exe" --maintenance-stop --install-dir="$INSTDIR"'
  Pop $0
  Pop $1
  StrCmp $0 "0" +3
  MessageBox MB_ICONSTOP|MB_OK "PersonalSafer could not be stopped for removal.$\r$\n$\r$\nExit code: $0$\r$\n$1$\r$\n$\r$\nDetails: C:\ProgramData\PersonalSafer\log\broker-service.log"
  Abort
!macroend

!macro customUnInstall
  !insertmacro PS_SET_NATIVE_SYSTEM_CONTEXT
  DeleteRegKey HKLM "${PS_SERVICE_KEY}"
  Delete /REBOOTOK "$SYSDIR\drivers\PersonalSafer.sys"
  !insertmacro PS_RESTORE_SYSTEM_CONTEXT
!macroend
