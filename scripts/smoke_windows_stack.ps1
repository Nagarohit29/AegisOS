$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$brokerExe = Join-Path $repoRoot "target\release\aegis-audit-broker.exe"
$gatewayExe = Join-Path $repoRoot "target\release\aegis-agentd.exe"
$cliExe = Join-Path $repoRoot "target\release\aegisctl.exe"
$smokeScript = Join-Path $PSScriptRoot "smoke_local_api.py"
$pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
$python = if ($pythonCommand) { $pythonCommand.Source } else { Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe" }
if (-not (Test-Path -LiteralPath $python)) { throw "Python 3.13 was not found on PATH or in the standard per-user installation." }
$port = 37652
$testRoot = Join-Path $env:TEMP "AegisOS-StackSmoke-$PID"
$originalLocalAppData = $env:LOCALAPPDATA
$brokerProcess = $null
$gatewayProcess = $null

function Invoke-TestEnrollment {
    param([string]$Name, [string]$Capabilities, [string]$OutputPath)
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $cliExe
    $psi.Arguments = "agent create"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($psi)
    $process.StandardInput.WriteLine($Name)
    $process.StandardInput.WriteLine($Capabilities)
    $process.StandardInput.WriteLine("ENROLL")
    $process.StandardInput.Close()
    $output = $process.StandardOutput.ReadToEnd()
    $errorText = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    $output | Set-Content -LiteralPath $OutputPath -Encoding utf8
    $exitCode = $process.ExitCode
    $process.Dispose()
    if ($exitCode -ne 0) { throw "Test agent enrollment failed: $errorText" }
}

function Invoke-LiveSmoke {
    param([string]$TokenPath, [string[]]$AdditionalArgs)
    $arguments = @(
        $smokeScript,
        "--token-output", $TokenPath,
        "--store-dir", $storeDir,
        "--cli", $cliExe,
        "--port", "$port"
    ) + $AdditionalArgs
    & $python @arguments
    if ($LASTEXITCODE -ne 0) { throw "Live Windows gateway smoke test failed." }
}

try {
    foreach ($path in @($brokerExe, $gatewayExe, $cliExe, $smokeScript, $python)) {
        if (-not (Test-Path -LiteralPath $path)) { throw "Required test file not found: $path" }
    }

    $listener = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($listener) { throw "Port $port is already in use; no test processes were started." }

    New-Item -ItemType Directory -Force -Path $testRoot | Out-Null
    $env:LOCALAPPDATA = Join-Path $testRoot "Local"
    $auditDir = Join-Path $testRoot "Audit"
    $storeDir = Join-Path $env:LOCALAPPDATA "AegisOS\agents"
    $tokenOutput = Join-Path $testRoot "enrollment.txt"
    $brokerLog = Join-Path $testRoot "broker.log"
    $brokerErrorLog = Join-Path $testRoot "broker-error.log"
    $gatewayLog = Join-Path $testRoot "gateway.log"
    $gatewayErrorLog = Join-Path $testRoot "gateway-error.log"
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

    $brokerArgs = '--console --data-dir "{0}" --client-sid {1}' -f $auditDir, $sid
    $brokerProcess = Start-Process -FilePath $brokerExe -ArgumentList $brokerArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $brokerLog -RedirectStandardError $brokerErrorLog

    $pipeReady = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        if ($brokerProcess.HasExited) {
            throw "Audit broker exited during startup. See $brokerLog"
        }
        $pipe = $null
        try {
            $pipe = [System.IO.Pipes.NamedPipeClientStream]::new(".", "AegisOS.Audit.v1", [System.IO.Pipes.PipeDirection]::InOut)
            $pipe.Connect(100)
            $pipeReady = $true
            break
        }
        catch {
            Start-Sleep -Milliseconds 50
        }
        finally {
            if ($pipe) { $pipe.Dispose() }
        }
    }
    if (-not $pipeReady) { throw "Audit broker named pipe did not become available." }

    $gatewayArgs = "--port $port"
    $gatewayProcess = Start-Process -FilePath $gatewayExe -ArgumentList $gatewayArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $gatewayLog -RedirectStandardError $gatewayErrorLog

    $gatewayReady = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        if ($gatewayProcess.HasExited) {
            throw "Gateway exited during startup. See $gatewayLog"
        }
        $tcp = [System.Net.Sockets.TcpClient]::new()
        try {
            $tcp.Connect("127.0.0.1", $port)
            $gatewayReady = $true
            break
        }
        catch {
            Start-Sleep -Milliseconds 50
        }
        finally {
            $tcp.Dispose()
        }
    }
    if (-not $gatewayReady) { throw "Gateway did not start listening on loopback port $port." }

    $restrictedTokenOutput = Join-Path $testRoot "restricted-enrollment.txt"
    Invoke-TestEnrollment "AegisOS Restricted Smoke" "system_info_read" $restrictedTokenOutput
    Invoke-LiveSmoke $restrictedTokenOutput @(
        "--expected-system-status", "200",
        "--check-connection-timeout",
        "--load-requests", "10",
        "--load-workers", "4"
    )

    $tokenOutput = Join-Path $testRoot "enrollment.txt"
    Invoke-TestEnrollment "AegisOS Full Read-Only Smoke" "system_info_read,process_list_read" $tokenOutput
    Invoke-LiveSmoke $tokenOutput @(
        "--expected-system-status", "200",
        "--expect-process-list",
        "--load-requests", "50",
        "--load-workers", "16"
    )

    Write-Host "Broker + gateway end-to-end smoke test passed, including capability denial and granted process enumeration."
}
finally {
    if ($gatewayProcess -and -not $gatewayProcess.HasExited) {
        Stop-Process -Id $gatewayProcess.Id -Force -ErrorAction SilentlyContinue
    }
    if ($brokerProcess -and -not $brokerProcess.HasExited) {
        Stop-Process -Id $brokerProcess.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 200
    $env:LOCALAPPDATA = $originalLocalAppData
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
