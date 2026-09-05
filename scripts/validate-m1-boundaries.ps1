param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

function Assert-Contains([string]$Path, [string]$Pattern, [string]$Message) {
    $content = Get-Content -LiteralPath $Path -Raw
    if ($content -notmatch $Pattern) { throw $Message }
}

function Assert-NotContains([string]$Path, [string]$Pattern, [string]$Message) {
    $content = Get-Content -LiteralPath $Path -Raw
    if ($content -match $Pattern) { throw $Message }
}

Assert-Contains "$root\src\kernel\device.c" 'D:P\(A;;GA;;;SY\)\(A;;GR;;;BA\)\(A;;GR;;;AU\)' 'Device ACL is not SYSTEM-write/read-only-client.'
Assert-Contains "$root\src\kernel\device.c" 'KeSetEvent\(&gDeviceUnloadEvent[\s\S]*DeviceDeleteSymbolicLink\(\)[\s\S]*IoReleaseRemoveLockAndWait' 'Driver unload must wake waiting IOCTLs before deleting the control link and waiting for remove locks.'
Assert-Contains "$root\src\kernel\device.c" 'waitObjects\[2\] = &gDeviceUnloadEvent[\s\S]*KeWaitForMultipleObjects\([\s\S]*3,' 'Event wait IOCTL does not participate in driver-unload cancellation.'
Assert-Contains "$root\src\kernel\ioctls.h" 'PS_IOCTL_CONTROL\(0x815\)' 'File verdict IOCTL is not control-only.'
Assert-Contains "$root\src\kernel\ioctls.h" 'PS_IOCTL_CONTROL\(0x816\)' 'Content heartbeat IOCTL is not control-only.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'PersonalSaferBroker.exe' 'Installer does not register the broker service host.'
Assert-Contains "$root\src\electron\build\install-broker-service.ps1" 'restart/5000/restart/15000/restart/60000' 'Broker recovery policy is missing.'
Assert-Contains "$root\src\electron\build\install-broker-service.ps1" 'installer-health' 'Installer does not validate the broker health protocol.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'install-broker-service\.ps1' 'Installer does not use the SCM-safe broker registration helper.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'PersonalSafer-install-error\.log' 'Broker installation failures do not preserve diagnostics.'
Assert-NotContains "$root\src\electron\build\installer.nsh" 'sc\.exe" (create|config) .*PersonalSaferBroker' 'Installer still reconstructs the broker binary path through sc.exe.'
Assert-NotContains "$root\src\electron\build\installer.nsh" 'create .*PersonalSaferBroker.*depend= PersonalSafer' 'Broker must not depend on the driver service or maintenance unload can be blocked.'
Assert-Contains "$root\src\electron\build\install-broker-service.ps1" 'New-Service' 'Broker registration helper does not call the SCM API.'
Assert-Contains "$root\src\electron\build\install-broker-service.ps1" 'DelayedAutoStart[^\r\n]*Value 0' 'SYSTEM broker must start before the interactive client, not as delayed auto-start.'
Assert-Contains "$root\src\electron\electron-builder.yml" 'installer/install-broker-service\.ps1' 'Broker registration helper is not packaged.'
Assert-Contains "$root\src\electron\electron-builder.yml" 'broker-runtime' 'Standalone Node broker runtime is not packaged.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'ELECTRON_RUN_AS_NODE' 'SCM wrapper still launches the Chromium runtime in Session 0.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'broker_entry\.js' 'SCM wrapper does not launch the standalone broker entry.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'PersonalSaferMaintenance\.exe' 'Installer does not embed the native maintenance helper.'
Assert-Contains "$root\src\electron\build\installer.nsh" '--maintenance-stop' 'Installer does not invoke native maintenance before replacing files.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'StrCmp \$0 "3010" ps_schedule_reboot_upgrade' 'Installer does not handle a reboot-required maintenance result.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'CurrentVersion\\RunOnce' 'Installer does not schedule upgrade continuation after reboot recovery.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'QuietUninstallString' 'Installer does not detect the registered existing installation.'
Assert-Contains "$root\src\electron\build\installer.nsh" "ExecWait '\`$R1 /S _\?=\`$R0'" 'Installer does not synchronously wait for the real NSIS uninstall process.'
Assert-NotContains "$root\src\electron\build\installer.nsh" 'stop-existing-product\.ps1|fltmc\.exe|taskkill\.exe' 'Installer still uses the legacy command-line stop flow.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'RunMaintenanceStop' 'Native broker host has no maintenance-stop entry.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'ERROR_SUCCESS_REBOOT_REQUIRED' 'Native maintenance does not report the half-unloaded driver recovery state.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'RegSetValueExW[\s\S]*PendingFileRenameOperations|PendingFileRenameOperations[\s\S]*RegSetValueExW' 'Reboot recovery cannot bypass a protected driver file that rejects MoveFileEx.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'RunMaintenanceThroughScm' 'Native maintenance is not elevated through an SCM LocalSystem worker.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'kMaintenanceServiceName' 'One-shot maintenance service registration is missing.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'IsRunningAsLocalSystem' 'Maintenance worker does not verify its LocalSystem identity.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'SendDirectMaintenanceUnlock' 'Maintenance worker has no direct legacy-driver unlock path.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'StopInteractiveClients' 'Native maintenance does not stop the interactive client first.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'FilterUnload' 'Native maintenance does not unload the minifilter through FltLib.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'DeleteService' 'Native maintenance does not remove the old broker service.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'if \(!StopInteractiveClients\(\)\)[\s\S]*StopServiceNative\(kServiceName, true\)[\s\S]*FilterUnload\(kDriverServiceName\)' 'Native maintenance order must stop the client, then the broker, then the driver.'
Assert-NotContains "$root\src\native\src\dlp\driver_loader.cpp" 'ChangeServiceConfigW' 'Runtime driver load must not rewrite an installer-owned service configuration.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'SendDirectMaintenanceUnlock\(installDirectory\)[\s\S]*RunInstalledMaintenanceUnlock\(installDirectory\)[\s\S]*RequestMaintenanceUnlock\(\)' 'Self-uninstall must try native LocalSystem unlock before client and broker fallbacks.'
Assert-Contains "$root\src\electron\build\installer.nsh" '--maintenance-stop[\s\S]*ExecWait.*\$R1 /S' 'Installer must stop the existing product before invoking its uninstaller.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'IfFileExists "\$R0\\resources\\broker\\PersonalSaferBroker\.exe"[\s\S]*StrCpy \$R6 "\$R0\\resources\\broker\\PersonalSaferBroker\.exe"[\s\S]*nsExec::ExecToStack[^\r\n]*"\$R6" --maintenance-stop' 'Upgrade maintenance must use the installed broker that matches the loaded driver before replacing files.'
Assert-Contains "$root\src\electron\main\modules\protection_maintenance.ts" "transport = 'direct'" 'Maintenance mode has no direct native fallback.'
Assert-Contains "$root\src\electron\renderer\src\stores\dlp.ts" 'JSON\.parse\(JSON\.stringify\(policyDto\)\)' 'Policy IPC still sends nested Vue proxies across contextBridge.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" 'SYSTEM_BROKER_REQUIRES_LOCAL_SYSTEM' 'Packaged broker does not enforce LocalSystem identity.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" "socket\.once\('error'" 'Broker client sockets can crash the service on pipe reset.'
Assert-NotContains "$root\src\electron\main\modules\system_broker.ts" 'kernel\.waitForEvents' 'SYSTEM broker still uses the unstable native AsyncWorker event wait.'
Assert-NotContains "$root\src\electron\main\modules\system_broker.ts" 'readFileEventsBatch|readNetEventsBatch' 'SYSTEM broker still uses unstable native batch conversion.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" 'readFileEventRaw' 'SYSTEM broker does not use raw file-event transport.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" 'readNetEventRaw' 'SYSTEM broker does not use raw network-event transport.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'WaitForBrokerReady' 'SCM wrapper reports running before broker pipe readiness.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'broker-service.log' 'SCM wrapper startup diagnostics are missing.'
Assert-Contains "$root\src\kernel\policy\policy_engine.c" 'VerdictCacheBrokerAvailable' 'Kernel fail-open/fail-closed heartbeat gate is missing.'
Assert-Contains "$root\src\kernel\common\shared_events.h" 'extern ULONG gDlpDebugMask' 'Release driver diagnostics are not runtime-gated.'
Assert-NotContains "$root\src\kernel\common\shared_events.h" 'defined\(_DEBUG\).*DLP_LOG' 'Release driver still compiles all DebugView diagnostics out.'
Assert-Contains "$root\src\kernel\policy\policy_engine.c" 'Protocol == PS_IPPROTO_UDP && RemotePort == 443[\s\S]*BlockedDomainCount > 0' 'Blocked-domain policy can still be bypassed with QUIC/HTTP3.'
Assert-Contains "$root\src\kernel\policy\policy_engine.c" 'action == ActionBlocked && !explicitRuleMatch' 'Explicit blocked-domain and URL rules can still be downgraded to audit-only.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'AppData\\\\Local\\\\Temp\\\\vmware' 'VMware user-temp inbound staging coverage is incomplete.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'Windows\\\\Temp\\\\vmware' 'VMware system-temp inbound staging coverage is incomplete.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" 'listen\(BROKER_PIPE_PATH\)[\s\S]*scheduleBrokerRuntimeInitialization\(packaged\)' 'Broker runtime initialization is not scheduled after control-pipe creation.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" 'async function initializeBrokerRuntime[\s\S]*initializeCoreStorage\(brokerQuarantineRoot\(\)\)[\s\S]*loadAndRestore\(true' 'Deferred broker startup does not initialize core storage before driver policy restore.'
Assert-NotContains "$root\src\electron\main\index.ts" 'installSystemProxy:\s*true' 'EDR interactive startup must not enable the legacy DLP system proxy.'
Assert-Contains "$root\src\electron\main\modules\local_proxy.ts" 'system-proxy-backup\.json' 'System proxy activation does not preserve the previous user configuration.'
Assert-Contains "$root\src\electron\main\modules\local_proxy.ts" 'HTTP/1\.1 403 Forbidden' 'HTTPS CONNECT requests are not rejected before MITM setup.'
Assert-Contains "$root\src\kernel\common\shared_events.h" '\[PS\]\[" module "\]' 'Kernel DebugView logs do not include module names.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'DLP_LOG_MODULE\(level, "fltmgr"' 'File-filter diagnostics are missing the fltmgr module tag.'
Assert-Contains "$root\src\kernel\policy\policy_engine.c" 'DLP_LOG_MODULE\(DLP_DEBUG_WARN, "netmgr"' 'Network block diagnostics are missing the netmgr module tag.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" '\[fileaudit\] scan verdict' 'Application content verdict logs are missing the fileaudit module tag.'
Assert-Contains "$root\src\electron\main\modules\local_proxy.ts" '\[netproxy\]' 'Application proxy logs are missing the netproxy module tag.'
Assert-Contains "$root\src\native\src\native_entry.cpp" 'OutputDebugStringW' 'Unicode application-layer DebugView output is missing.'
Assert-Contains "$root\src\electron\main\modules\dlp_events.ts" 'showDlpTip' 'Blocked events are not sent to the desktop tip UI.'
Assert-Contains "$root\src\electron\main\modules\dlp_tip.ts" 'durationSeconds: 30|durationSeconds\) \|\| 30' 'The desktop DLP tip does not provide a 30-second timeout.'
Assert-Contains "$root\src\electron\main\modules\dlp_tip.ts" 'showInactive\(\)' 'The desktop DLP tip can steal focus from the active application.'

$artifacts = @(
    "$root\build\kernel\x64\Release\PersonalSafer.sys",
    "$root\src\native\build\Release\personal_safer.node",
    "$root\src\native\build\Release\PersonalSaferBroker.exe"
)
foreach ($artifact in $artifacts) {
    if (-not (Test-Path -LiteralPath $artifact -PathType Leaf)) {
        throw "Required M1 artifact is missing: $artifact"
    }
}

Write-Host 'M1 boundary validation passed.' -ForegroundColor Green
