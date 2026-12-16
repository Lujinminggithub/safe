$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'build-tools.ps1')

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$native = Join-Path $root 'src\native'
$msbuild = Resolve-MSBuildPath

& $msbuild (Join-Path $native 'PersonalSaferImHook.vcxproj') /t:Rebuild /p:Configuration=Release /p:Platform=Win32 /p:PsArch=x86 /p:TrackFileAccess=false /v:minimal
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $msbuild (Join-Path $native 'PersonalSaferImTestChat.vcxproj') /t:Rebuild /p:Configuration=Release /p:Platform=Win32 /p:TrackFileAccess=false /v:minimal
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $msbuild (Join-Path $native 'PersonalSaferImHook.vcxproj') /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:PsArch=x64 /p:TrackFileAccess=false /v:minimal
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $msbuild (Join-Path $native 'PersonalSaferImTestChat.vcxproj') /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:TrackFileAccess=false /v:minimal
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host 'IM Hook x86/x64 and synthetic chat built successfully.' -ForegroundColor Green
& $msbuild (Join-Path $native 'PersonalSaferImHookHost.vcxproj') /t:Rebuild /p:Configuration=Release /p:Platform=Win32 /p:TrackFileAccess=false /v:minimal
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
