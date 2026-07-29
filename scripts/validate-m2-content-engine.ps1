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

Assert-Contains "$root\src\electron\main\modules\content_scanner.ts" 'new Worker' 'Content parsing is not isolated in a Worker.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'ARCHIVE_RATIO_LIMIT' 'Archive compression-ratio gate is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'pdfjs-dist' 'PDF decoder is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'createWorker' 'OCR engine is missing.'
Assert-Contains "$root\src\electron\main\modules\file_content_adjudicator.ts" 'runtimeResourcesPath: isPackagedRuntime\(\) \? runtimeResourcesPath\(\)' 'SYSTEM broker does not pass the packaged OCR resource root.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'OCR_RUNTIME_MISSING' 'OCR runtime failures are not diagnosable.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'OCR_COMPLETED' 'Successful OCR execution is not recorded.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'Script=Han' 'Chinese OCR whitespace normalization is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'for \(const language of selectedLanguages\)' 'OCR languages are not recognized independently.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'PSM\.AUTO, PSM\.SINGLE_BLOCK' 'OCR does not cover both full-page and short-block layouts.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'White_Space.*Punctuation.*Symbol' 'OCR keyword matching does not tolerate layout punctuation and spacing.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" 'keywordMatches=' 'OCR keyword-match diagnostics are missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" "kind: 'edm'" 'EDM matcher is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" "kind: 'idm'" 'IDM matcher is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" "kind: 'label'" 'Classification matcher is missing.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" "inboundReady = event\?\.type === 'file_inbound_ready'[\s\S]*event\.channel !== 'vmware'[\s\S]*event\.type !== 'file_read'" 'Realtime content inspection does not cover VMware reads and completed inbound writes.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" 'GLOBALROOT[\s\S]*rawFileName \|\| event.fileName' 'VMware device paths are not converted for user-mode scanning.'
Assert-Contains "$root\src\kernel\policy\policy_engine.c" 'Channel != FileChannelVmware' 'VMware inbound and outbound reads do not share the content verdict path.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'FileChannelRemovable' 'Removable-volume outbound classification is missing.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'PolicyEngineWaitForFileVerdict' 'VMware first-read synchronous verdict is missing.'
Assert-Contains "$root\src\kernel\filter\file_event.c" 'isRequiredEvent' 'VMware verdict requests are not protected from audit suppression.'
Assert-NotContains "$root\src\kernel\filter\file_event.c" 'EventType == EventFileRead &&[\s\S]{0,100}Direction == FileDirectionOutbound' 'Inbound VMware verdict requests are not protected from audit suppression.'
Assert-Contains "$root\src\native\src\dlp\policy_manager.cpp" 'ContentScanTimeoutMs' 'Content scan timeout is not sent to the kernel.'
Assert-Contains "$root\src\kernel\policy\verdict_cache.c" 'LastWriteTimeHigh' 'Kernel verdict cache is not bound to file identity.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'SOURCE_CHANGED_DURING_SCAN' 'Content scan TOCTOU detection is missing.'
Assert-Contains "$root\src\kernel\common\shared_types.h" 'EventFileInboundReady' 'VMware direct-copy completion event is missing from kernel ABI.'
Assert-Contains "$root\src\kernel\common\shared_events.h" 'FileInboundReady' 'VMware direct-copy event-name mapping is missing.'
Assert-Contains "$root\src\native\src\dlp\ps_shared.h" 'EventFileInboundReady' 'VMware direct-copy completion event is missing from native ABI.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'Inbound file ready:' 'VMware direct writes are not queued for cleanup-time scanning.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" 'removeBlockedInboundFile' 'Blocked VMware direct-copy targets are not removed.'

$artifacts = @(
    "$root\src\electron\dist-electron\main\content_scan_worker.js",
    "$root\src\electron\dist-electron\main\pdf_worker.js",
    "$root\src\electron\ocr\eng.traineddata.gz",
    "$root\src\electron\ocr\chi_sim.traineddata.gz",
    "$root\src\electron\scan-runtime\tools\7za.exe",
    "$root\src\electron\scan-runtime\node_modules\tesseract.js\src\worker-script\node\index.js",
    "$root\src\electron\scan-runtime\node_modules\regenerator-runtime\runtime.js",
    "$root\src\electron\pdf-runtime\standard_fonts\LiberationSans-Regular.ttf"
)
foreach ($artifact in $artifacts) {
    if (-not (Test-Path -LiteralPath $artifact -PathType Leaf)) {
        throw "Required M2 artifact is missing: $artifact"
    }
}

Write-Host 'M2 content-engine validation passed.' -ForegroundColor Green
