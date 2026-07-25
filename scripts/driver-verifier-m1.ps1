param(
    [ValidateSet('Query', 'Enable', 'Disable')]
    [string]$Mode = 'Query',
    [switch]$AcknowledgeRebootAndCrashRisk,
    [switch]$AcknowledgeGlobalReset
)

$ErrorActionPreference = 'Stop'
$verifier = Join-Path $env:SystemRoot 'System32\verifier.exe'
if (-not (Test-Path -LiteralPath $verifier)) { throw 'verifier.exe is unavailable' }

if ($Mode -eq 'Query') {
    & $verifier /querysettings
    exit $LASTEXITCODE
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Driver Verifier changes require an elevated PowerShell session.'
}

if ($Mode -eq 'Enable') {
    if (-not $AcknowledgeRebootAndCrashRisk) {
        throw 'Pass -AcknowledgeRebootAndCrashRisk only inside a snapshot-enabled test VM.'
    }
    & $verifier /standard /driver PersonalSafer.sys
    if ($LASTEXITCODE -ne 0) { throw "verifier enable failed: $LASTEXITCODE" }
    Write-Host 'Driver Verifier configured for PersonalSafer.sys. Reboot the test VM.' -ForegroundColor Yellow
    exit 0
}

if (-not $AcknowledgeGlobalReset) {
    throw 'Disable uses verifier /reset for all drivers. Pass -AcknowledgeGlobalReset in the test VM.'
}
& $verifier /reset
if ($LASTEXITCODE -ne 0) { throw "verifier reset failed: $LASTEXITCODE" }
Write-Host 'Driver Verifier settings reset. Reboot the test VM.' -ForegroundColor Yellow
