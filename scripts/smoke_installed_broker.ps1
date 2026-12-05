$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$gatewayExe = Join-Path $repoRoot "target\release\aegis-agentd.exe"
$cliExe = Join-Path $repoRoot "target\release\aegisctl.exe"
$smokeScript = Join-Path $PSScriptRoot "smoke_local_api.py"
$pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
$python = if ($pythonCommand) { $pythonCommand.Source } else { Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe" }
$serviceName = "AegisAuditBroker"
$port = 37652
$testRoot = Join-Path $env:TEMP "AegisOS-InstalledBrokerSmoke-$PID"
$originalLocalAppData = $env:LOCALAPPDATA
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
    $arguments = @("--token-output", $TokenPath, "--store-dir", $storeDir, "--cli", $cliExe, "--port", "$port") + $AdditionalArgs
    & $python $smokeScript @arguments
    if ($LASTEXITCODE -ne 0) { throw "Installed-broker gateway smoke test failed." }
}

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
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        throw "Port $port is already in use; no test gateway was started."
    }

    New-Item -ItemType Directory -Force -Path $testRoot | Out-Null
    $env:LOCALAPPDATA = Join-Path $testRoot "Local"
    $storeDir = Join-Path $env:LOCALAPPDATA "AegisOS\agents"
    New-Item -ItemType Directory -Force -Path $storeDir | Out-Null
    $restrictedToken = Join-Path $testRoot "restricted-enrollment.txt"
    $fullToken = Join-Path $testRoot "full-enrollment.txt"
    $gatewayLog = Join-Path $testRoot "gateway.log"
    $gatewayErrorLog = Join-Path $testRoot "gateway-error.log"

    $gatewayProcess = Start-Process -FilePath $gatewayExe -ArgumentList "--port $port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $gatewayLog -RedirectStandardError $gatewayErrorLog
    $ready = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        $gatewayProcess.Refresh()
        if ($gatewayProcess.HasExited) { throw "Gateway exited during startup. See $gatewayLog" }
        $tcp = [System.Net.Sockets.TcpClient]::new()
        try {
            $tcp.Connect("127.0.0.1", $port)
            $ready = $true
            break
        }
        catch { Start-Sleep -Milliseconds 50 }
        finally { $tcp.Dispose() }
    }
    if (-not $ready) { throw "Gateway did not start on loopback port $port." }

    Invoke-TestEnrollment "AegisOS Installed Broker Restricted" "system_info_read" $restrictedToken
    Invoke-LiveSmoke $restrictedToken @("--expected-system-status", "200", "--check-connection-timeout", "--load-requests", "10", "--load-workers", "4")

    Invoke-TestEnrollment "AegisOS Installed Broker Full" "system_info_read,process_list_read" $fullToken
    Invoke-LiveSmoke $fullToken @("--expected-system-status", "200", "--expect-process-list", "--load-requests", "50", "--load-workers", "16")

    Write-Host "Installed Windows service + gateway smoke test passed."
}
finally {
    if ($gatewayProcess -and -not $gatewayProcess.HasExited) {
        Stop-Process -Id $gatewayProcess.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 200
    $env:LOCALAPPDATA = $originalLocalAppData
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
