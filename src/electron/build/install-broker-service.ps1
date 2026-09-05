param(
    [Parameter(Mandatory = $true)]
    [string]$ExecutablePath,
    [Parameter(Mandatory = $true)]
    [string]$LogPath,
    [switch]$ValidateOnly
)

$ErrorActionPreference = 'Stop'
$serviceName = 'PersonalSaferBroker'

function Write-Diagnostic([string]$Message) {
    $directory = Split-Path -Parent $LogPath
    if ($directory) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
    Add-Content -LiteralPath $LogPath -Value "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Message" -Encoding utf8
}

function Invoke-Sc([string[]]$Arguments) {
    $output = & "$env:SystemRoot\System32\sc.exe" @Arguments 2>&1 | Out-String
    $exitCode = $LASTEXITCODE
    Write-Diagnostic "sc.exe $($Arguments -join ' ') => $exitCode; $($output.Trim())"
    if ($exitCode -ne 0) {
        throw "sc.exe $($Arguments[0]) failed with exit code $exitCode`: $($output.Trim())"
    }
    return $output
}

function Capture-Sc([string[]]$Arguments) {
    $output = & "$env:SystemRoot\System32\sc.exe" @Arguments 2>&1 | Out-String
    Write-Diagnostic "sc.exe $($Arguments -join ' ') => $LASTEXITCODE; $($output.Trim())"
    return $output
}

function Write-BoundedFailureOutput([string]$Label, [string]$Value) {
    $maximumCharacters = 8192
    $bounded = if ($Value.Length -gt $maximumCharacters) {
        "...[truncated]...`r`n" + $Value.Substring($Value.Length - $maximumCharacters)
    } else {
        $Value
    }
    Write-Output "${Label}`r`n$($bounded.Trim())"
}

function Test-BrokerHealth {
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new(
        '.',
        'PersonalSafer\Control',
        [System.IO.Pipes.PipeDirection]::InOut,
        [System.IO.Pipes.PipeOptions]::None
    )
    $reader = $null
    $writer = $null
    try {
        $pipe.Connect(30000)
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $writer = [System.IO.StreamWriter]::new($pipe, $utf8, 4096, $true)
        $reader = [System.IO.StreamReader]::new($pipe, $utf8, $false, 4096, $true)
        $writer.AutoFlush = $true
        $writer.WriteLine('{"version":1,"id":"installer-health","method":"agent.summary"}')
        $readTask = $reader.ReadLineAsync()
        if (-not $readTask.Wait(15000)) {
            throw 'Timed out waiting for the broker health response.'
        }
        $line = $readTask.GetAwaiter().GetResult()
        if (-not $line) { throw 'Broker closed the control pipe without a health response.' }
        $response = $line | ConvertFrom-Json
        if ($response.version -ne 1 -or $response.id -ne 'installer-health' -or -not $response.success) {
            throw "Broker returned an invalid health response: $line"
        }
        Write-Diagnostic "Broker health response: $line"
    } finally {
        if ($reader) { $reader.Dispose() }
        if ($writer) { $writer.Dispose() }
        $pipe.Dispose()
    }
}

try {
    $resolvedExecutable = (Resolve-Path -LiteralPath $ExecutablePath).Path
    if (-not (Test-Path -LiteralPath $resolvedExecutable -PathType Leaf)) {
        throw "Broker executable is missing: $ExecutablePath"
    }
    $binaryPath = '"' + $resolvedExecutable + '"'
    Write-Diagnostic "Broker executable: $resolvedExecutable"
    Write-Diagnostic "SCM binary path: $binaryPath"

    if ($ValidateOnly) {
        Write-Output "Validated broker service path: $binaryPath"
        exit 0
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Broker service installation requires an elevated process.'
    }

    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Stop-Service -Name $serviceName -Force
            $existing.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
        }
        $existing.Dispose()
        Invoke-Sc @('delete', $serviceName)
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        do {
            Start-Sleep -Milliseconds 250
            $remaining = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($remaining) { $remaining.Dispose() }
        } while ($remaining -and [DateTime]::UtcNow -lt $deadline)
        if ($remaining) { throw 'Broker service is still marked for deletion.' }
    }

    $service = New-Service `
        -Name $serviceName `
        -BinaryPathName $binaryPath `
        -DisplayName 'PersonalSafer SYSTEM Broker' `
        -Description 'Privileged PersonalSafer driver control and policy broker' `
        -StartupType Automatic
    $service.Dispose()

    $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    # The desktop client can start immediately after sign-in. The privileged
    # broker must be available before that, so do not use delayed auto-start.
    Set-ItemProperty -LiteralPath $serviceKey -Name DelayedAutoStart -Type DWord -Value 0
    Invoke-Sc @('failure', $serviceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/restart/60000')
    Invoke-Sc @('failureflag', $serviceName, '1')
    Invoke-Sc @('qc', $serviceName)

    Invoke-Sc @('start', $serviceName)
    $service = Get-Service -Name $serviceName
    $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(35))
    Write-Diagnostic "Broker service state: $($service.Status)"
    $service.Dispose()
    Test-BrokerHealth
    Write-Output 'PersonalSafer broker service installed and started.'
    exit 0
} catch {
    $failure = $_
    Write-Diagnostic "ERROR: $($failure.Exception.Message)"
    Write-Diagnostic $failure.ScriptStackTrace
    $finalServiceQuery = Capture-Sc @('queryex', $serviceName)
    Write-BoundedFailureOutput 'Final broker service query:' $finalServiceQuery
    $programDataRoot = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
    $brokerServiceLog = Join-Path $programDataRoot 'PersonalSafer\log\broker-service.log'
    if (Test-Path -LiteralPath $brokerServiceLog -PathType Leaf) {
        try {
            $brokerServiceTail = Get-Content -LiteralPath $brokerServiceLog -Tail 40 -ErrorAction Stop | Out-String
            Write-BoundedFailureOutput 'Broker service log tail:' $brokerServiceTail
        } catch {
            Write-BoundedFailureOutput 'Broker service log tail:' "Unable to read $brokerServiceLog`: $($_.Exception.Message)"
        }
    } else {
        Write-BoundedFailureOutput 'Broker service log tail:' "Log file is missing: $brokerServiceLog"
    }
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName = 'System'
            ProviderName = 'Service Control Manager'
            StartTime = (Get-Date).AddMinutes(-5)
        } -ErrorAction Stop | Where-Object { $_.Message -match $serviceName } | Select-Object -First 10
        foreach ($event in $events) {
            Write-Diagnostic "SCM event $($event.Id): $($event.Message -replace '[\r\n]+', ' ')"
        }
    } catch {
        Write-Diagnostic "SCM event query failed: $($_.Exception.Message)"
    }
    Write-Error $failure -ErrorAction Continue
    exit 1
}
