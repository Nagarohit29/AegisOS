$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "gateway_test_support.ps1")
$repoRoot = Split-Path -Parent $PSScriptRoot
$brokerExe = Join-Path $repoRoot "target\release\aegis-audit-broker.exe"
$gatewayExe = Join-Path $repoRoot "target\release\aegis-agentd.exe"
$cliExe = Join-Path $repoRoot "target\release\aegisctl.exe"
$smokeScript = Join-Path $PSScriptRoot "smoke_local_api.py"
$pythonCommand = Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$python = if ($pythonCommand) { $pythonCommand.Source } else { Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe" }
if (-not (Test-Path -LiteralPath $python)) { throw "Python 3.13 was not found on PATH or in the standard per-user installation." }
$port = 37652
$testRoot = $null
$originalLocalAppData = $env:LOCALAPPDATA
$brokerProcess = $null
$gatewayProcess = $null

try {
    foreach ($path in @($brokerExe, $gatewayExe, $cliExe, $smokeScript, $python)) {
        if (-not (Test-Path -LiteralPath $path)) { throw "Required test file not found: $path" }
    }

    $testRoot = New-GatewayTestRoot -Port $port
    $env:LOCALAPPDATA = Join-Path $testRoot "Local"
    $auditDir = Join-Path $testRoot "Audit"
    $brokerLog = Join-Path $testRoot "broker.log"
    $brokerErrorLog = Join-Path $testRoot "broker-error.log"
    $gatewayLog = Join-Path $testRoot "gateway.log"
    $gatewayErrorLog = Join-Path $testRoot "gateway-error.log"
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

    $brokerArgs = '--console --data-dir "{0}" --client-sid {1}' -f $auditDir, $sid
    $brokerProcess = Start-Process -FilePath $brokerExe -ArgumentList $brokerArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $brokerLog -RedirectStandardError $brokerErrorLog

    Wait-AegisTestAuditPipe $brokerProcess

    $gatewayArgs = "--port $port"
    $gatewayProcess = Start-Process -FilePath $gatewayExe -ArgumentList $gatewayArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $gatewayLog -RedirectStandardError $gatewayErrorLog
    Wait-AegisTestGateway $gatewayProcess $port
    Invoke-AegisTestSmoke $gatewayProcess $port $python $smokeScript

    Write-Host "Broker + gateway end-to-end smoke test passed, including capability denial and granted process enumeration."
}
finally {
    if ($gatewayProcess -and -not $gatewayProcess.HasExited) {
        Stop-Process -InputObject $gatewayProcess -Force -ErrorAction SilentlyContinue
    }
    if ($brokerProcess -and -not $brokerProcess.HasExited) {
        Stop-Process -InputObject $brokerProcess -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 200
    $env:LOCALAPPDATA = $originalLocalAppData
    if ($testRoot) { Remove-GatewayTestRoot $testRoot }
}
