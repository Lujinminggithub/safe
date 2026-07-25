param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

function Assert-Contains([string]$Path, [string]$Pattern, [string]$Message) {
    $content = Get-Content -LiteralPath $Path -Raw
    if ($content -notmatch $Pattern) { throw $Message }
}

Assert-Contains "$root\src\kernel\common\shared_types.h" 'EventFileOutboundReady' 'Outbound-ready ABI event is missing.'
Assert-Contains "$root\src\native\src\dlp\ps_shared.h" 'EventFileOutboundReady' 'Native ABI mirror is missing outbound-ready.'
Assert-Contains "$root\src\kernel\driver.c" 'IRP_MJ_CLEANUP' 'Cleanup callback is not registered.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'STATUS_REPARSE' 'Cross-volume staging reparse is missing.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'EventFileOutboundReady' 'Cleanup does not emit outbound-ready.'
Assert-Contains "$root\src\kernel\filter\file_event.c" 'FILE_EVENT_OUTBOUND_RESERVE_SLOTS' 'Outbound event queue reservation is missing.'
Assert-Contains "$root\src\kernel\policy\policy_engine.c" 'PolicyEngineShouldStageOutbound' 'Outbound staging policy gate is missing.'
Assert-Contains "$root\src\native\src\dlp\outbound_delivery.cpp" 'WTSQueryUserToken' 'User-session SMB impersonation is missing.'
Assert-Contains "$root\src\native\src\dlp\outbound_delivery.cpp" 'MOVEFILE_REPLACE_EXISTING' 'Atomic target commit is missing.'
Assert-Contains "$root\src\electron\main\modules\outbound_delivery.ts" "state = 'scanning'" 'Transaction scan state is missing.'
Assert-Contains "$root\src\electron\main\modules\outbound_delivery.ts" 'recoverOutboundTransactions' 'Crash recovery is missing.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'PersistOutboundStagingMetadata' 'Durable staging metadata is missing.'
Assert-Contains "$root\src\electron\main\modules\outbound_delivery.ts" 'PersonalSafer.Outbound' 'Orphan ADS recovery is missing.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" "event\?\.type === 'file_outbound_ready'" 'Broker does not consume completed staging events.'
Assert-Contains "$root\src\electron\electron-builder.yml" '1\.0\.0\.1' 'Product build version changed unexpectedly.'

Write-Host 'Outbound staging validation passed.' -ForegroundColor Green
