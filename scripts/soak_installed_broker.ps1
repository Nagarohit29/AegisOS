[CmdletBinding()]
param(
    [ValidateRange(60,600)][ValidateScript({ $_ % 60 -eq 0 })][int]$DurationSeconds = 180,
    [ValidateRange(1,55)][int]$RequestsPerAgentPerMinute = 40
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "gateway_test_support.ps1")
$repoRoot = Split-Path -Parent $PSScriptRoot
$gatewayExe = Join-Path $repoRoot "target\release\aegis-agentd.exe"
$soakScript = Join-Path $PSScriptRoot "soak_local_api.py"
$pythonCommand = Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$python = if ($pythonCommand) { $pythonCommand.Source } else { Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe" }
$serviceName = "AegisAuditBroker"
$port = 37652
$testRoot = $null
$originalLocalAppData = $env:LOCALAPPDATA
$gatewayProcess = $null
$soakProcess = $null
$resourceSamples = [System.Collections.Generic.List[object]]::new()
$resourceCsv = Join-Path $repoRoot ("project-docs\INSTALLED_BROKER_SOAK_{0}.csv" -f [Guid]::NewGuid().ToString("N"))

try {
    foreach ($path in @($gatewayExe, $soakScript, $python)) {
        if (-not (Test-Path -LiteralPath $path)) { throw "Required soak file not found: $path" }
    }
    $serviceInfo = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if (-not $serviceInfo -or $serviceInfo.State -ne "Running") { throw "Installed audit broker must be running." }
    if ($serviceInfo.StartMode -ne "Manual" -or $serviceInfo.StartName -ne "NT SERVICE\$serviceName") {
        throw "Broker service identity/startup configuration differs from the approved configuration."
    }
    $testRoot = New-GatewayTestRoot -Port $port -InstalledBroker
    $env:LOCALAPPDATA = Join-Path $testRoot "Local"
    $gatewayLog = Join-Path $testRoot "gateway.log"
    $gatewayErrorLog = Join-Path $testRoot "gateway-error.log"
    $soakLog = Join-Path $testRoot "soak.log"
    $soakErrorLog = Join-Path $testRoot "soak-error.log"
    $gatewayProcess = Start-Process -FilePath $gatewayExe -ArgumentList "--port $port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $gatewayLog -RedirectStandardError $gatewayErrorLog
    Wait-AegisTestGateway $gatewayProcess $port
    Assert-GatewayTestListener $gatewayProcess $port
    $pythonArguments = '-E -s -B "{0}" --duration-seconds {1} --requests-per-agent-per-minute {2} --workers 16' -f $soakScript, $DurationSeconds, $RequestsPerAgentPerMinute
    $soakProcess = Invoke-AegisTestClient {
        Start-Process -FilePath $python -ArgumentList $pythonArguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $soakLog -RedirectStandardError $soakErrorLog
    }

    # Keep the process handle so Windows PowerShell 5.1 can read its exit code.
    $null = $soakProcess.Handle
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $soakProcess.Refresh()
        $serviceInfo = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if (-not $serviceInfo -or $serviceInfo.State -ne "Running") { throw "Audit broker service stopped during soak." }
        $brokerStat = Get-Process -Id $serviceInfo.ProcessId -ErrorAction SilentlyContinue
        $gatewayStat = Get-Process -Id $gatewayProcess.Id -ErrorAction SilentlyContinue
        $brokerWmi = Get-CimInstance Win32_Process -Filter "ProcessId=$($serviceInfo.ProcessId)"
        $gatewayWmi = Get-CimInstance Win32_Process -Filter "ProcessId=$($gatewayProcess.Id)"
        if ($brokerStat -and $gatewayStat -and $brokerWmi -and $gatewayWmi) {
            $brokerCpuSeconds = ([double]$brokerWmi.UserModeTime + [double]$brokerWmi.KernelModeTime) / 10000000
            $gatewayCpuSeconds = ([double]$gatewayWmi.UserModeTime + [double]$gatewayWmi.KernelModeTime) / 10000000
            $sample = New-AegisResourceSample $watch $brokerStat $gatewayStat $brokerCpuSeconds $gatewayCpuSeconds
            $resourceSamples.Add($sample)
        }
        if ($soakProcess.HasExited) { break }
        Start-Sleep -Seconds 5
    }
    $soakProcess.WaitForExit()
    $soakProcess.Refresh()
    $watch.Stop()
    if ($resourceSamples.Count -gt 0) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $resourceCsv) | Out-Null
        $resourceSamples | Export-Csv -NoClobber -LiteralPath $resourceCsv -NoTypeInformation -Encoding utf8
    }
    $soakSummary = Get-Content -LiteralPath $soakLog -Raw
    $expectedRequests = 10 * $RequestsPerAgentPerMinute * ($DurationSeconds / 60)
    Assert-AegisSoakResult $soakProcess.ExitCode (Get-Item -LiteralPath $soakErrorLog).Length $soakSummary $expectedRequests
    Write-Host "soak_summary_validated=true expected_requests=$expectedRequests"

    $gatewayProcess.Refresh()
    Stop-Process -InputObject $gatewayProcess -Force
    $gatewayProcess = $null

    $serviceInfo = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($serviceInfo.State -ne "Running" -or $serviceInfo.StartMode -ne "Manual") {
        throw "Broker did not remain Running with Manual startup through the soak."
    }

    Show-AegisTestResources $resourceSamples.ToArray() $resourceCsv
    Get-Content -LiteralPath $soakLog
    Write-Host ("Installed AegisOS broker + gateway {0}-second soak passed." -f $DurationSeconds)
}
finally {
    if ($soakProcess -and -not $soakProcess.HasExited) { Stop-Process -InputObject $soakProcess -Force -ErrorAction SilentlyContinue }
    if ($gatewayProcess -and -not $gatewayProcess.HasExited) { Stop-Process -InputObject $gatewayProcess -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 200
    $env:LOCALAPPDATA = $originalLocalAppData
    if ($testRoot) { Remove-GatewayTestRoot $testRoot }
}
