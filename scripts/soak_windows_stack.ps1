param([switch]$ConcurrencySweep, [switch]$MeasureLatency)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "gateway_test_support.ps1")
$repoRoot = Split-Path -Parent $PSScriptRoot
$brokerExe = Join-Path $repoRoot "target\release\aegis-audit-broker.exe"
$gatewayExe = Join-Path $repoRoot "target\release\aegis-agentd.exe"
$soakScript = Join-Path $PSScriptRoot "soak_local_api.py"
$pythonCommand = Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$python = if ($pythonCommand) { $pythonCommand.Source } else { Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe" }
$port = 37652
$minutes = 3
$requestsPerAgent = 45
$burstArguments = ""
if ($ConcurrencySweep) {
    $minutes = 6
    $requestsPerAgent = 55
    $burstArguments = " --burst-sizes 1 5 10 10 5 1"
}
$expectedRequests = 10 * $minutes * $requestsPerAgent
$testRoot = $null
$originalLocalAppData = $env:LOCALAPPDATA
$brokerProcess = $null
$gatewayProcess = $null
$soakProcess = $null
$resourceSamples = [System.Collections.Generic.List[object]]::new()
$resourceCsv = Join-Path $repoRoot ("project-docs\SOAK_RESOURCE_{0}.csv" -f [Guid]::NewGuid().ToString("N"))

try {
    foreach ($path in @($brokerExe, $gatewayExe, $soakScript, $python)) {
        if (-not (Test-Path -LiteralPath $path)) { throw "Required soak file not found: $path" }
    }
    $testRoot = New-GatewayTestRoot -Port $port
    $env:LOCALAPPDATA = Join-Path $testRoot "Local"
    $auditDir = Join-Path $testRoot "Audit"
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $brokerLog = Join-Path $testRoot "broker.log"
    $brokerErrorLog = Join-Path $testRoot "broker-error.log"
    $gatewayLog = Join-Path $testRoot "gateway.log"
    $gatewayErrorLog = Join-Path $testRoot "gateway-error.log"
    $soakLog = Join-Path $testRoot "soak.log"
    $soakErrorLog = Join-Path $testRoot "soak-error.log"

    $brokerArgs = '--console --data-dir "{0}" --client-sid {1}' -f $auditDir, $sid
    $brokerProcess = Start-Process -FilePath $brokerExe -ArgumentList $brokerArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $brokerLog -RedirectStandardError $brokerErrorLog

    Wait-AegisTestAuditPipe $brokerProcess

    $gatewayProcess = Start-Process -FilePath $gatewayExe -ArgumentList "--port $port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $gatewayLog -RedirectStandardError $gatewayErrorLog
    Wait-AegisTestGateway $gatewayProcess $port
    Assert-GatewayTestListener $gatewayProcess $port
    $pythonArguments = '-E -s -B "{0}" --duration-seconds {1} --requests-per-agent-per-minute {2} --workers 16{3}' -f $soakScript, ($minutes * 60), $requestsPerAgent, $burstArguments
    $soakProcess = Invoke-AegisTestClient {
        Start-Process -FilePath $python -ArgumentList $pythonArguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $soakLog -RedirectStandardError $soakErrorLog
    }

    # Keep the process handle so Windows PowerShell 5.1 can read its exit code.
    $null = $soakProcess.Handle
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $soakProcess.Refresh()
        $brokerStat = Get-Process -Id $brokerProcess.Id -ErrorAction SilentlyContinue
        $gatewayStat = Get-Process -Id $gatewayProcess.Id -ErrorAction SilentlyContinue
        if ($brokerStat -and $gatewayStat) {
            $sample = New-AegisResourceSample $watch $brokerStat $gatewayStat $brokerStat.CPU $gatewayStat.CPU
            $resourceSamples.Add($sample)
        }
        if ($soakProcess.HasExited) { break }
        Start-Sleep -Seconds 5
    }
    $soakProcess.WaitForExit()
    $watch.Stop()
    if ($resourceSamples.Count -gt 0) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $resourceCsv) | Out-Null
        $resourceSamples | Export-Csv -NoClobber -LiteralPath $resourceCsv -NoTypeInformation -Encoding utf8
    }
    $soakSummary = Get-Content -LiteralPath $soakLog -Raw
    $brokerProcess.Refresh()
    Stop-Process -InputObject $gatewayProcess -Force
    Stop-Process -InputObject $brokerProcess -Force
    Start-Sleep -Milliseconds 300

    # Report numeric timings even if the client timed out. Preserve the
    # original client and archive checks as the authority on success.
    $timingExit = 0
    if ($MeasureLatency) {
        Get-Content -LiteralPath $brokerLog, $gatewayLog |
            Where-Object { $_ -cmatch '^soak_(store|pipe|route)_us=' } |
            & $python -I -B (Join-Path $PSScriptRoot "soak_timings.py") $expectedRequests
        $timingExit = $LASTEXITCODE
    }
    Assert-AegisSoakResult $soakProcess.ExitCode (Get-Item -LiteralPath $soakErrorLog).Length $soakSummary $expectedRequests
    Write-Host "soak_summary_validated=true expected_requests=$expectedRequests"

    $verification = & $brokerExe --verify --data-dir $auditDir 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Post-soak archive verification failed: $verification" }
    Assert-AegisSoakArchive $verification $expectedRequests
    if ($timingExit -ne 0) { throw "Missing or inconsistent soak timing data." }
    $verification | ForEach-Object { Write-Host $_ }

    Show-AegisTestResources $resourceSamples.ToArray() $resourceCsv
    Get-Content -LiteralPath $soakLog
    Write-Host "AegisOS $minutes-minute broker/gateway soak passed."
}
finally {
    if ($soakProcess -and -not $soakProcess.HasExited) { Stop-Process -InputObject $soakProcess -Force -ErrorAction SilentlyContinue }
    if ($gatewayProcess -and -not $gatewayProcess.HasExited) { Stop-Process -InputObject $gatewayProcess -Force -ErrorAction SilentlyContinue }
    if ($brokerProcess -and -not $brokerProcess.HasExited) { Stop-Process -InputObject $brokerProcess -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 200
    $env:LOCALAPPDATA = $originalLocalAppData
    if ($testRoot) { Remove-GatewayTestRoot $testRoot }
}
