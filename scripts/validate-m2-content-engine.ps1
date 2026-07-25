param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

function Assert-Contains([string]$Path, [string]$Pattern, [string]$Message) {
    $content = Get-Content -LiteralPath $Path -Raw
    if ($content -notmatch $Pattern) { throw $Message }
}

Assert-Contains "$root\src\electron\main\modules\content_scanner.ts" 'new Worker' 'Content parsing is not isolated in a Worker.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'ARCHIVE_RATIO_LIMIT' 'Archive compression-ratio gate is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'pdfjs-dist' 'PDF decoder is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'createWorker' 'OCR engine is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" "kind: 'edm'" 'EDM matcher is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" "kind: 'idm'" 'IDM matcher is missing.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" "kind: 'label'" 'Classification matcher is missing.'
Assert-Contains "$root\src\electron\main\modules\system_broker.ts" "event.direction !== 'outbound'" 'Local and inbound file events are still scheduled for content inspection.'
Assert-Contains "$root\src\kernel\policy\policy_engine.c" 'Direction == FileDirectionOutbound' 'Content verdicts are not restricted to outbound operations.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'FileChannelRemovable' 'Removable-volume outbound classification is missing.'
Assert-Contains "$root\src\kernel\filter\fltmgr.c" 'PolicyEngineWaitForFileVerdict' 'VMware first-read synchronous verdict is missing.'
Assert-Contains "$root\src\kernel\filter\file_event.c" 'isRequiredEvent' 'VMware verdict requests are not protected from audit suppression.'
Assert-Contains "$root\src\native\src\dlp\policy_manager.cpp" 'ContentScanTimeoutMs' 'Content scan timeout is not sent to the kernel.'
Assert-Contains "$root\src\kernel\policy\verdict_cache.c" 'LastWriteTimeHigh' 'Kernel verdict cache is not bound to file identity.'
Assert-Contains "$root\src\electron\main\workers\content_scan_worker.ts" 'SOURCE_CHANGED_DURING_SCAN' 'Content scan TOCTOU detection is missing.'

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
