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
Assert-Contains "$root\src\kernel\ioctls.h" 'PS_IOCTL_CONTROL\(0x815\)' 'File verdict IOCTL is not control-only.'
Assert-Contains "$root\src\kernel\ioctls.h" 'PS_IOCTL_CONTROL\(0x816\)' 'Content heartbeat IOCTL is not control-only.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'PersonalSaferBroker.exe' 'Installer does not register the broker service host.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'actions= restart/5000/restart/15000/restart/60000' 'Broker recovery policy is missing.'
Assert-Contains "$root\src\electron\build\installer.nsh" 'NamedPipeClientStream' 'Installer does not validate broker pipe readiness.'
Assert-NotContains "$root\src\electron\build\installer.nsh" 'create .*PersonalSaferBroker.*depend= PersonalSafer' 'Broker must not depend on the driver service or maintenance unload can be blocked.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" 'SYSTEM_BROKER_REQUIRES_LOCAL_SYSTEM' 'Packaged broker does not enforce LocalSystem identity.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'WaitForBrokerReady' 'SCM wrapper reports running before broker pipe readiness.'
Assert-Contains "$root\src\native\src\broker\service_main.cpp" 'broker-service.log' 'SCM wrapper startup diagnostics are missing.'
Assert-Contains "$root\src\kernel\policy\policy_engine.c" 'VerdictCacheBrokerAvailable' 'Kernel fail-open/fail-closed heartbeat gate is missing.'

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
