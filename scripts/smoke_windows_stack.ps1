param([switch]$CheckRecovery, [switch]$MeasureLatency)

$ErrorActionPreference = "Stop"
if ($CheckRecovery -and $MeasureLatency) { throw 'Recovery and timing use separate workloads.' }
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
$client = $null

function Wait-RecoveryStage {
    param([System.Diagnostics.Process]$Client, [string]$Stage)
    $line = $Client.StandardOutput.ReadLineAsync()
    if (-not $line.Wait(15000) -or $line.Result -cne $Stage) {
        throw "Recovery client did not reach $Stage."
    }
}

function Stop-TestBroker {
    param([System.Diagnostics.Process]$Broker)
    if ($Broker.HasExited) { throw "Console broker exited unexpectedly." }
    $Broker.Kill()
    if (-not $Broker.WaitForExit(5000)) { throw "Console broker did not stop." }
}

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
    if ($CheckRecovery) {
        Assert-GatewayTestListener $gatewayProcess $port
        $recovery = Join-Path $PSScriptRoot "test_gateway_recovery.py"
        $start = [System.Diagnostics.ProcessStartInfo]::new($python, ('-E -s -B "{0}"' -f $recovery))
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $client = Invoke-AegisTestClient { [System.Diagnostics.Process]::Start($start) }
        Wait-RecoveryStage $client 'admitted'
        Stop-TestBroker $brokerProcess
        $client.StandardInput.WriteLine('offline')
        Wait-RecoveryStage $client 'refused'

        $brokerProcess = Start-Process -FilePath $brokerExe -ArgumentList $brokerArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $brokerLog -RedirectStandardError $brokerErrorLog
        Wait-AegisTestAuditPipe $brokerProcess
        Assert-GatewayTestListener $gatewayProcess $port
        $client.StandardInput.WriteLine('online')
        if (-not $client.WaitForExit(15000) -or $client.ExitCode -ne 0) { throw "Gateway did not recover." }
        Stop-TestBroker $brokerProcess
        $verification = & $brokerExe --verify --data-dir $auditDir
        if ($LASTEXITCODE -ne 0) { throw "Recovery archive verification failed." }
        Assert-AegisSoakArchive $verification 2
        Write-Host "Recovery passed. Ten interrupted reads returned data-free 503 replies within three seconds. The same gateway resumed and four audit records verified."
        return
    }
    $timingLog = if ($MeasureLatency) { $gatewayLog } else { $null }
    Invoke-AegisTestSmoke $gatewayProcess $port $python $smokeScript -TimingLog $timingLog

    Write-Host "Broker + gateway end-to-end smoke test passed, including capability denial and granted process enumeration."
}
finally {
    if ($client -and -not $client.HasExited) { Stop-Process -InputObject $client -Force -ErrorAction SilentlyContinue }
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
