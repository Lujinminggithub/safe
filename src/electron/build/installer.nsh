!include "LogicLib.nsh"
!include "x64.nsh"
!include "nsDialogs.nsh"
!include "FileFunc.nsh"

; electron-builder compiles this include once to generate the uninstaller and
; again for the final installer. Variables used by only one pass otherwise
; trigger warning 6001, which electron-builder promotes to a build error.
!pragma warning disable 6001

!define PS_SERVICE_NAME "PersonalSafer"
!define PS_BROKER_SERVICE_NAME "PersonalSaferBroker"
!define PS_SERVICE_KEY "SYSTEM\CurrentControlSet\Services\PersonalSafer"
!define PS_INSTANCE_NAME "PersonalSafer Instance"
!define PS_ALTITUDE "379950"
!define PS_UNINSTALL_ROOT "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
!define PS_UPGRADE_RUNONCE "PersonalSaferUpgrade"
!define PS_ENROLLMENT_BOOTSTRAP "$COMMONAPPDATA\PersonalSafer\agent\enrollment-bootstrap.json"

Var UninstallAuthorizationOnlineRadio
Var UninstallAuthorizationOfflineRadio
Var UninstallAuthorizationInput
Var UninstallAuthorizationBrowse
Var UninstallAuthorizationMode
Var UninstallAuthorizationInputFile
Var UninstallAuthorizationTemporaryInput
Var UninstallAuthorizationCompleted
Var TrustedUpgradeSession

!ifdef BUILD_UNINSTALLER
PageEx un.custom
  PageCallbacks un.UninstallAuthorizationPageCreate un.UninstallAuthorizationPageLeave
PageExEnd

Function un.UninstallAuthorizationPageCreate
  IfSilent 0 +2
  Abort
  nsDialogs::Create 1018
  Pop $0
  ${If} $0 == error
    Abort
  ${EndIf}
  ${NSD_CreateLabel} 0 0 100% 24u "卸载 PersonalSafer 需要管理授权。请选择在线验证码或离线恢复令牌。"
  Pop $0
  ${NSD_CreateRadioButton} 0 30u 100% 12u "在线 8 位一次性验证码"
  Pop $UninstallAuthorizationOnlineRadio
  ${NSD_Check} $UninstallAuthorizationOnlineRadio
  ${NSD_CreateRadioButton} 0 50u 100% 12u "离线恢复令牌（粘贴内容或选择 .psua 文件）"
  Pop $UninstallAuthorizationOfflineRadio
  ${NSD_CreateText} 0 72u 75% 14u ""
  Pop $UninstallAuthorizationInput
  ${NSD_CreateButton} 78% 71u 22% 16u "选择 .psua"
  Pop $UninstallAuthorizationBrowse
  ${NSD_OnClick} $UninstallAuthorizationBrowse un.SelectOfflineAuthorizationFile
  ${NSD_CreateLabel} 0 94u 100% 30u "在线验证码有效期为 10 分钟；离线恢复令牌由超级管理员签发。授权数据不会写入日志。"
  Pop $0
  nsDialogs::Show
FunctionEnd

Function un.SelectOfflineAuthorizationFile
  nsDialogs::SelectFileDialog open "" "PersonalSafer 授权文件 (*.psua)|*.psua"
  Pop $0
  StrCmp $0 "" +3
  StrCpy $UninstallAuthorizationInputFile $0
  ${NSD_Check} $UninstallAuthorizationOfflineRadio
FunctionEnd

Function un.UninstallAuthorizationPageLeave
  StrCpy $UninstallAuthorizationCompleted ""
  StrCpy $UninstallAuthorizationTemporaryInput ""
  ${NSD_GetState} $UninstallAuthorizationOnlineRadio $0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $UninstallAuthorizationMode "online"
    ${NSD_GetText} $UninstallAuthorizationInput $1
    StrLen $2 $1
    StrCmp $2 "8" 0 ps_uninstall_authorization_invalid
    StrCpy $UninstallAuthorizationInputFile "$PLUGINSDIR\uninstall-authorization-input.txt"
    StrCpy $UninstallAuthorizationTemporaryInput $UninstallAuthorizationInputFile
    ClearErrors
    FileOpen $3 $UninstallAuthorizationInputFile w
    IfErrors ps_uninstall_authorization_input_failed
    FileWrite $3 $1
    FileClose $3
  ${Else}
    StrCpy $UninstallAuthorizationMode "offline"
    StrCmp $UninstallAuthorizationInputFile "" ps_uninstall_authorization_offline_paste
    IfFileExists $UninstallAuthorizationInputFile 0 ps_uninstall_authorization_input_failed
    GetTempFileName $UninstallAuthorizationTemporaryInput "$PLUGINSDIR"
    ClearErrors
    CopyFiles /SILENT "$UninstallAuthorizationInputFile" "$UninstallAuthorizationTemporaryInput"
    IfErrors ps_uninstall_authorization_input_failed
    StrCpy $UninstallAuthorizationInputFile $UninstallAuthorizationTemporaryInput
    Goto ps_uninstall_authorization_secure_input
ps_uninstall_authorization_offline_paste:
    ${NSD_GetText} $UninstallAuthorizationInput $1
    StrCmp $1 "" ps_uninstall_authorization_invalid
    StrCpy $UninstallAuthorizationInputFile "$PLUGINSDIR\uninstall-authorization-input.txt"
    StrCpy $UninstallAuthorizationTemporaryInput $UninstallAuthorizationInputFile
    ClearErrors
    FileOpen $3 $UninstallAuthorizationInputFile w
    IfErrors ps_uninstall_authorization_input_failed
    FileWrite $3 $1
    FileClose $3
  ${EndIf}

ps_uninstall_authorization_secure_input:
  ; Every bearer input is a private plugin-directory copy readable only by
  ; SYSTEM and read-only Administrators. The selected source remains untouched.
  StrCmp $UninstallAuthorizationTemporaryInput "" ps_uninstall_authorization_input_ready
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\icacls.exe" "$UninstallAuthorizationTemporaryInput" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:R"'
  Pop $0
  Pop $1
  StrCmp $0 "0" ps_uninstall_authorization_input_ready
  Delete "$UninstallAuthorizationTemporaryInput"
  MessageBox MB_ICONSTOP|MB_OK "无法保护卸载授权输入。卸载尚未开始。"
  Abort

ps_uninstall_authorization_input_ready:
  nsExec::ExecToStack /TIMEOUT=120000 '"$PLUGINSDIR\PersonalSaferMaintenance.exe" --authorize-uninstall --mode=$UninstallAuthorizationMode --input-file="$UninstallAuthorizationInputFile" --install-dir="$INSTDIR"'
  Pop $0
  Pop $1
  StrCmp $UninstallAuthorizationTemporaryInput "" +2
  Delete "$UninstallAuthorizationTemporaryInput"
  StrCpy $UninstallAuthorizationInputFile ""
  StrCpy $UninstallAuthorizationTemporaryInput ""
  StrCmp $0 "0" ps_uninstall_authorization_success
  MessageBox MB_ICONSTOP|MB_OK "Uninstall authorization failed. No client or driver changes were made. Error code: $0"
!if 0
  MessageBox MB_ICONSTOP|MB_OK "卸载授权失败，未对客户端或驱动执行任何操作。$$\n错误码：$0"
  Abort
!endif
  Abort

ps_uninstall_authorization_success:
  StrCpy $UninstallAuthorizationCompleted "1"
  Return

ps_uninstall_authorization_invalid:
  MessageBox MB_ICONSTOP|MB_OK "请输入 8 位在线验证码，或提供有效的离线恢复令牌。"
  Abort

ps_uninstall_authorization_input_failed:
  StrCmp $UninstallAuthorizationTemporaryInput "" +2
  Delete "$UninstallAuthorizationTemporaryInput"
  MessageBox MB_ICONSTOP|MB_OK "无法读取或创建卸载授权输入文件。"
  Abort
FunctionEnd
!endif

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

; NSIS estimates progress by instruction count. Native service operations can
; each take tens of seconds, so update the standard InstFiles controls at the
; boundaries of those operations to avoid an apparently frozen installer.
!macro PS_INSTALL_PROGRESS position message
  Push $0
  Push $1
  DetailPrint "${message}"
  FindWindow $0 "#32770" "" $HWNDPARENT
  GetDlgItem $1 $0 1004
  SendMessage $1 0x0402 ${position} 0
  GetDlgItem $1 $0 1006
  SendMessage $1 ${WM_SETTEXT} 0 "STR:${message}"
  Pop $1
  Pop $0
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
  System::Call 'kernel32::GetCurrentProcessId() i.r9'
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" "${PS_UPGRADE_RUNONCE}"
  InitPluginsDir
  File /oname=$PLUGINSDIR\PersonalSaferMaintenance.exe "${PROJECT_DIR}\upgrade-payload\resources\broker\PersonalSaferBroker.exe"
  File /oname=$PLUGINSDIR\upgrade-manifest.json "${PROJECT_DIR}\dist-electron\maintenance\upgrade-manifest.json"
  SetOutPath "$PLUGINSDIR\upgrade-payload"
  File /r "${PROJECT_DIR}\upgrade-payload\*.*"
  SetOutPath "$INSTDIR"
  StrCpy $R7 "$PLUGINSDIR\PersonalSaferMaintenance.exe"
  StrCpy $R6 $R7

  ; Managed installers are delivered inside a deployment ZIP. Validate the
  ; fixed sibling bootstrap before stopping or replacing an installed product.
  IfFileExists "$EXEDIR\PersonalSafer-bootstrap.json" ps_management_bootstrap_found 0
  MessageBox MB_ICONSTOP|MB_OK "PersonalSafer deployment configuration is required. Extract the complete deployment ZIP and run the installer again."
  Abort
ps_management_bootstrap_found:
  nsExec::ExecToStack /TIMEOUT=10000 '"$R7" --validate-enrollment-bootstrap --launcher-pid=$9'
  Pop $0
  Pop $1
  StrCmp $0 "0" ps_management_bootstrap_valid
  MessageBox MB_ICONSTOP|MB_OK "PersonalSafer deployment configuration is invalid or unsafe. Installation has not changed this computer. Error code: $0"
  Abort
ps_management_bootstrap_valid:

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
  ; First install has no prior uninstaller or installation identity to authorize.
  StrCmp $R1 "" ps_native_maintenance_complete
  IfFileExists "$R0\resources\broker\PersonalSaferBroker.exe" 0 ps_upgrade_baseline_required
  StrCpy $R6 "$R0\resources\broker\PersonalSaferBroker.exe"
  nsExec::ExecToStack /TIMEOUT=10000 '"$R6" --trusted-upgrade-capability-contract-test'
  Pop $0
  Pop $1
  StrCmp $0 "0" ps_upgrade_capability_ready
ps_upgrade_baseline_required:
  MessageBox MB_ICONSTOP|MB_OK "UPGRADE_BASELINE_REINSTALL_REQUIRED: The installed PersonalSafer version predates trusted upgrade support. Install the approved baseline package or apply the controlled compatibility patch first."
  Abort
ps_upgrade_capability_ready:
  ; The manifest is an immutable plugin-directory copy embedded by the signed
  ; installer. The old broker reads it once and binds the repair session to this PID.
  nsExec::ExecToStack /TIMEOUT=90000 '"$R6" --authorize-upgrade --manifest="$PLUGINSDIR\upgrade-manifest.json" --payload-root="$PLUGINSDIR\upgrade-payload" --launcher-pid=$9 --install-dir="$R0"'
  Pop $0
  Pop $TrustedUpgradeSession
  StrCpy $1 $TrustedUpgradeSession
  StrCmp $0 "0" ps_native_maintenance_complete
  StrCmp $0 "3010" ps_schedule_reboot_upgrade
  Goto ps_native_maintenance_failed

ps_native_maintenance_failed:
  MessageBox MB_ICONSTOP|MB_OK "The existing PersonalSafer processes or driver could not be stopped.$\r$\n$\r$\nExit code: $0$\r$\n$1$\r$\n$\r$\nDetails: C:\ProgramData\PersonalSafer\log\broker-service.log"
  Abort

ps_schedule_reboot_upgrade:
  CreateDirectory "$APPDATA\PersonalSafer"
  CreateDirectory "$APPDATA\PersonalSafer\maintenance"
  ClearErrors
  ${GetBaseName} "$EXEPATH" $R8
  CopyFiles /SILENT "$EXEPATH" "$APPDATA\PersonalSafer\maintenance\PersonalSaferUpgrade.exe"
  IfErrors ps_schedule_reboot_failed
  CopyFiles /SILENT "$EXEDIR\$R8.psup" "$APPDATA\PersonalSafer\maintenance\PersonalSaferUpgrade.psup"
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
  Delete "$APPDATA\PersonalSafer\maintenance\PersonalSaferUpgrade.psup"
  MessageBox MB_ICONSTOP|MB_OK "The old driver requires a Windows restart, but the installer could not schedule the upgrade to resume.$\r$\n$\r$\nRestart Windows, then run this installer again."
  Abort

ps_native_maintenance_complete:

  ; A registered installation is removed completely before the new payload is written.
  StrCmp $R1 "" ps_no_existing_install
  ; NSIS uninstallers normally relaunch from a temporary child. _?= keeps the
  ; real uninstall in this process so ExecWait cannot race the new broker setup.
  ExecWait '$R1 /S --trusted-upgrade-session="$TrustedUpgradeSession" --manifest="$PLUGINSDIR\upgrade-manifest.json" --launcher-pid=$9 _?=$R0' $R5
  StrCmp $R5 "0" ps_old_uninstall_complete
  MessageBox MB_ICONSTOP|MB_OK "The existing PersonalSafer installation could not be removed.$\r$\n$\r$\nUninstaller exit code: $R5"
  Abort

ps_old_uninstall_complete:
  Sleep 500
ps_no_existing_install:
  StrCpy $INSTDIR $R0
!macroend

!macro customInstall
  !insertmacro PS_INSTALL_PROGRESS 72 "Installing driver"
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
  !insertmacro PS_INSTALL_PROGRESS 80 "Securing deployment configuration"
  ; Stage the validated bearer document at a fixed ProgramData path. Only the
  ; SYSTEM broker can read it; no token value crosses a process command line.
  nsExec::ExecToStack /TIMEOUT=10000 '"$R7" --stage-enrollment-bootstrap --launcher-pid=$9'
  Pop $0
  Pop $1
  StrCmp $0 "0" ps_management_bootstrap_ready
  Goto ps_management_bootstrap_failed

ps_management_bootstrap_failed:
  ; Nothing may remain installed when the protected bootstrap staging fails.
  nsExec::ExecToStack /TIMEOUT=30000 '"$R7" --rollback-failed-install --launcher-pid=$9'
  Pop $3
  Pop $4
  DeleteRegKey HKLM "${PS_SERVICE_KEY}"
  Delete /REBOOTOK "$SYSDIR\drivers\PersonalSafer.sys"
  !insertmacro PS_RESTORE_SYSTEM_CONTEXT
  MessageBox MB_ICONSTOP|MB_OK "PersonalSafer 管理注册文件无法安全暂存。安装已停止，注册令牌尚未使用。错误码：$0"
  Abort

ps_management_bootstrap_ready:
  !insertmacro PS_INSTALL_PROGRESS 86 "Starting protection service"
  ; Signature and rule updates are broker-owned. Use well-known SIDs so this
  ; remains correct on localized Windows installations.
  CreateDirectory "$APPDATA\PersonalSafer"
  CreateDirectory "$APPDATA\PersonalSafer\edr"
  CreateDirectory "$APPDATA\PersonalSafer\edr\malware-signatures"
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\icacls.exe" "$APPDATA\PersonalSafer\edr\malware-signatures" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"'
  Pop $0
  Pop $1
  StrCmp $0 "0" ps_malware_storage_ready
  StrCpy $2 "The local malware signature directory could not be secured: $1"
  Goto ps_broker_failed

ps_malware_storage_ready:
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
  ; Every failure after bearer staging converges here. The signed native helper
  ; erases the bearer before removing autostart, broker and driver state.
  nsExec::ExecToStack /TIMEOUT=30000 '"$R7" --rollback-failed-install --launcher-pid=$9'
  Pop $3
  Pop $4
  DeleteRegKey HKLM "${PS_SERVICE_KEY}"
  Delete /REBOOTOK "$SYSDIR\drivers\PersonalSafer.sys"
  !insertmacro PS_RESTORE_SYSTEM_CONTEXT
  ClearErrors
  FileOpen $3 "$TEMP\PersonalSafer-install-error.log" a
  IfErrors +3
  FileWrite $3 "$2$\r$\n"
  FileClose $3
  MessageBox MB_ICONSTOP|MB_OK "The PersonalSafer SYSTEM broker service could not be installed or started.$\r$\n$\r$\n$2$\r$\n$\r$\nDetails: $TEMP\PersonalSafer-install-error.log"
  Abort

ps_broker_ready:
  !insertmacro PS_INSTALL_PROGRESS 94 "Registering client startup"
  nsExec::ExecToStack /TIMEOUT=30000 '"$INSTDIR\resources\broker\PersonalSaferBroker.exe" --register-client-autostart "--client-executable=$INSTDIR\PersonalSafer.exe" "--client-arguments=--ui-autostart"'
  Pop $0
  Pop $1
  StrCmp $0 "0" ps_client_autostart_ready
  StrCpy $2 "Interactive client autostart registration failed (exit $0): $1"
  Goto ps_broker_failed

ps_client_autostart_ready:
  nsExec::ExecToStack /TIMEOUT=30000 '"$INSTDIR\resources\broker\PersonalSaferBroker.exe" --launch-client-active-session "--client-executable=$INSTDIR\PersonalSafer.exe" "--client-arguments=--ui-autostart"'
  Pop $0
  Pop $1
  StrCmp $0 "0" ps_client_active_ready
  StrCpy $2 "Interactive client launch failed (exit $0): $1"
  Goto ps_broker_failed

ps_client_active_ready:
  !insertmacro PS_INSTALL_PROGRESS 100 "Installation complete"
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" "${PS_UPGRADE_RUNONCE}"
  Delete /REBOOTOK "$APPDATA\PersonalSafer\maintenance\PersonalSaferUpgrade.exe"
  Delete /REBOOTOK "$APPDATA\PersonalSafer\maintenance\PersonalSaferUpgrade.psup"
  !insertmacro PS_RESTORE_SYSTEM_CONTEXT
!macroend

!macro customUnInit
  InitPluginsDir
  File /oname=$PLUGINSDIR\PersonalSaferMaintenance.exe "${PROJECT_DIR}\upgrade-payload\resources\broker\PersonalSaferBroker.exe"
  StrCpy $UninstallAuthorizationCompleted ""
  ; A silent old-version uninstall during a trusted upgrade must consume the
  ; opaque SYSTEM receipt before the ordinary authorization page can be bypassed.
  ${GetParameters} $0
  ${GetOptions} $0 "--trusted-upgrade-session=" $TrustedUpgradeSession
  StrCmp $TrustedUpgradeSession "" +9
  ${GetOptions} $0 "--manifest=" $1
  ${GetOptions} $0 "--launcher-pid=" $2
  nsExec::ExecToStack /TIMEOUT=10000 '"$PLUGINSDIR\PersonalSaferMaintenance.exe" --consume-trusted-upgrade --trusted-upgrade-session="$TrustedUpgradeSession" --manifest="$1" --launcher-pid=$2'
  Pop $3
  Pop $4
  StrCmp $3 "0" 0 +2
  StrCpy $UninstallAuthorizationCompleted "1"
  StrCpy $UninstallAuthorizationInputFile ""
  StrCpy $UninstallAuthorizationTemporaryInput ""
!macroend

!macro customUnInstall
  StrCmp $UninstallAuthorizationCompleted "1" +3
  MessageBox MB_ICONSTOP|MB_OK "卸载授权尚未完成。"
  Abort
  nsExec::ExecToStack /TIMEOUT=30000 '"$PLUGINSDIR\PersonalSaferMaintenance.exe" --remove-client-autostart'
  Pop $0
  Pop $1
  StrCmp $0 "0" +3
  MessageBox MB_ICONSTOP|MB_OK "PersonalSafer client autostart could not be removed.$\r$\n$\r$\nExit code: $0$\r$\n$1"
  Abort
  !insertmacro PS_SET_NATIVE_SYSTEM_CONTEXT
  DeleteRegKey HKLM "${PS_SERVICE_KEY}"
  Delete /REBOOTOK "$SYSDIR\drivers\PersonalSafer.sys"
  !insertmacro PS_RESTORE_SYSTEM_CONTEXT
!macroend

; Do not leak the pass-specific suppression into electron-builder's template.
!pragma warning enable 6001
