param([switch]$MeasureLatency)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "gateway_test_support.ps1")
$repoRoot = Split-Path -Parent $PSScriptRoot
$gatewayExe = Join-Path $repoRoot "target\release\aegis-agentd.exe"
if ($MeasureLatency) {
    $gatewayExe = Join-Path $repoRoot "target\diagnostic\release\aegis-agentd.exe"
}
$cliExe = Join-Path $repoRoot "target\release\aegisctl.exe"
$smokeScript = Join-Path $PSScriptRoot "smoke_local_api.py"
$pythonCommand = Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$python = if ($pythonCommand) { $pythonCommand.Source } else { Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe" }
$serviceName = "AegisAuditBroker"
$port = 37652
$testRoot = $null
$originalLocalAppData = $env:LOCALAPPDATA
$gatewayProcess = $null

try {
    foreach ($path in @($gatewayExe, $cliExe, $smokeScript, $python)) {
        if (-not (Test-Path -LiteralPath $path)) { throw "Required test file not found: $path" }
    }
    $service = Get-Service -Name $serviceName -ErrorAction Stop
    if ($service.Status -ne "Running") { throw "The installed audit broker must be running before this smoke test." }
    $serviceInfo = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($serviceInfo.StartMode -ne "Manual" -or $serviceInfo.StartName -ne "NT SERVICE\$serviceName") {
        throw "Broker service identity/startup configuration differs from the approved configuration."
    }
    $testRoot = New-GatewayTestRoot -Port $port -InstalledBroker
    $env:LOCALAPPDATA = Join-Path $testRoot "Local"
    $gatewayLog = Join-Path $testRoot "gateway.log"
    $gatewayErrorLog = Join-Path $testRoot "gateway-error.log"

    $gatewayProcess = Start-Process -FilePath $gatewayExe -ArgumentList "--port $port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $gatewayLog -RedirectStandardError $gatewayErrorLog
    Wait-AegisTestGateway $gatewayProcess $port
    $timingLog = if ($MeasureLatency) { $gatewayLog } else { $null }
    Invoke-AegisTestSmoke $gatewayProcess $port $python $smokeScript -TimingLog $timingLog

    Write-Host "Installed Windows service + gateway smoke test passed."
}
finally {
    if ($gatewayProcess -and -not $gatewayProcess.HasExited) {
        Stop-Process -InputObject $gatewayProcess -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 200
    $env:LOCALAPPDATA = $originalLocalAppData
    if ($testRoot) { Remove-GatewayTestRoot $testRoot }
}
