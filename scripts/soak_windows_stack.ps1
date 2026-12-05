$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$brokerExe = Join-Path $repoRoot "target\release\aegis-audit-broker.exe"
$gatewayExe = Join-Path $repoRoot "target\release\aegis-agentd.exe"
$cliExe = Join-Path $repoRoot "target\release\aegisctl.exe"
$soakScript = Join-Path $PSScriptRoot "soak_local_api.py"
$pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
$python = if ($pythonCommand) { $pythonCommand.Source } else { Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe" }
$port = 37652
$testRoot = Join-Path $env:TEMP "AegisOS-Soak-$PID"
$originalLocalAppData = $env:LOCALAPPDATA
$brokerProcess = $null
$gatewayProcess = $null
$soakProcess = $null
$resourceSamples = [System.Collections.Generic.List[object]]::new()
$resourceCsv = Join-Path $repoRoot "project-docs\SOAK_RESOURCE_2026-11-28.csv"

function New-SoakAgent {
    param([string]$Name, [string]$OutputPath)
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $cliExe
    $psi.Arguments = "agent create"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($psi)
    $process.StandardInput.WriteLine($Name)
    $process.StandardInput.WriteLine("system_info_read")
    $process.StandardInput.WriteLine("ENROLL")
    $process.StandardInput.Close()
    $output = $process.StandardOutput.ReadToEnd()
    $errorText = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    $output | Set-Content -LiteralPath $OutputPath -Encoding utf8
    $exitCode = $process.ExitCode
    $process.Dispose()
    if ($exitCode -ne 0) { throw "Soak agent enrollment failed: $errorText" }
}

try {
    foreach ($path in @($brokerExe, $gatewayExe, $cliExe, $soakScript, $python)) {
        if (-not (Test-Path -LiteralPath $path)) { throw "Required soak file not found: $path" }
    }
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        throw "Port $port is already in use."
    }

    New-Item -ItemType Directory -Force -Path $testRoot | Out-Null
    $env:LOCALAPPDATA = Join-Path $testRoot "Local"
    $auditDir = Join-Path $testRoot "Audit"
    $storeDir = Join-Path $env:LOCALAPPDATA "AegisOS\agents"
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $brokerLog = Join-Path $testRoot "broker.log"
    $brokerErrorLog = Join-Path $testRoot "broker-error.log"
    $gatewayLog = Join-Path $testRoot "gateway.log"
    $gatewayErrorLog = Join-Path $testRoot "gateway-error.log"
    $soakLog = Join-Path $testRoot "soak.log"
    $soakErrorLog = Join-Path $testRoot "soak-error.log"

    $brokerArgs = '--console --data-dir "{0}" --client-sid {1}' -f $auditDir, $sid
    $brokerProcess = Start-Process -FilePath $brokerExe -ArgumentList $brokerArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $brokerLog -RedirectStandardError $brokerErrorLog

    $pipeReady = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        if ($brokerProcess.HasExited) { throw "Audit broker exited during startup." }
        $pipe = $null
        try {
            $pipe = [System.IO.Pipes.NamedPipeClientStream]::new(".", "AegisOS.Audit.v1", [System.IO.Pipes.PipeDirection]::InOut)
            $pipe.Connect(100)
            $pipeReady = $true
            break
        }
        catch { Start-Sleep -Milliseconds 50 }
        finally { if ($pipe) { $pipe.Dispose() } }
    }
    if (-not $pipeReady) { throw "Audit broker named pipe did not become available." }

    $gatewayProcess = Start-Process -FilePath $gatewayExe -ArgumentList "--port $port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $gatewayLog -RedirectStandardError $gatewayErrorLog
    $gatewayReady = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        if ($gatewayProcess.HasExited) { throw "Gateway exited during startup." }
        $tcp = [System.Net.Sockets.TcpClient]::new()
        try {
            $tcp.Connect("127.0.0.1", $port)
            $gatewayReady = $true
            break
        }
        catch { Start-Sleep -Milliseconds 50 }
        finally { $tcp.Dispose() }
    }
    if (-not $gatewayReady) { throw "Gateway did not start on loopback port $port." }

    $tokenFiles = [System.Collections.Generic.List[string]]::new()
    for ($index = 1; $index -le 10; $index++) {
        $tokenPath = Join-Path $testRoot ("agent-{0:D2}.txt" -f $index)
        New-SoakAgent ("AegisOS Soak Agent {0:D2}" -f $index) $tokenPath
        $tokenFiles.Add($tokenPath)
    }

    $tokenArguments = ($tokenFiles | ForEach-Object { '"{0}"' -f $_ }) -join " "
    $pythonArguments = '"{0}" --token-files {1} --duration-seconds 180 --requests-per-agent-per-minute 45 --workers 16' -f $soakScript, $tokenArguments
    $soakProcess = Start-Process -FilePath $python -ArgumentList $pythonArguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $soakLog -RedirectStandardError $soakErrorLog

    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $soakProcess.Refresh()
        $brokerStat = Get-Process -Id $brokerProcess.Id -ErrorAction SilentlyContinue
        $gatewayStat = Get-Process -Id $gatewayProcess.Id -ErrorAction SilentlyContinue
        if ($brokerStat -and $gatewayStat) {
            $resourceSamples.Add([pscustomobject]@{
                Timestamp = (Get-Date).ToString("o")
                ElapsedSeconds = [math]::Round($watch.Elapsed.TotalSeconds, 1)
                BrokerCpuSeconds = [math]::Round($brokerStat.CPU, 3)
                GatewayCpuSeconds = [math]::Round($gatewayStat.CPU, 3)
                BrokerWorkingSetMB = [math]::Round($brokerStat.WorkingSet64 / 1MB, 2)
                GatewayWorkingSetMB = [math]::Round($gatewayStat.WorkingSet64 / 1MB, 2)
                BrokerPrivateMB = [math]::Round($brokerStat.PrivateMemorySize64 / 1MB, 2)
                GatewayPrivateMB = [math]::Round($gatewayStat.PrivateMemorySize64 / 1MB, 2)
                BrokerThreads = $brokerStat.Threads.Count
                GatewayThreads = $gatewayStat.Threads.Count
            })
        }
        if ($soakProcess.HasExited) { break }
        Start-Sleep -Seconds 5
    }
    $soakProcess.WaitForExit()
    $watch.Stop()
    if ($resourceSamples.Count -gt 0) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $resourceCsv) | Out-Null
        $resourceSamples | Export-Csv -LiteralPath $resourceCsv -NoTypeInformation -Encoding utf8
    }
    if ($soakProcess.ExitCode -ne 0) {
        throw "Soak test failed. Output: $soakLog Error: $soakErrorLog"
    }

    $brokerProcess.Refresh()
    Stop-Process -Id $gatewayProcess.Id -Force
    Stop-Process -Id $brokerProcess.Id -Force
    Start-Sleep -Milliseconds 300

    $verification = & $brokerExe --verify --data-dir $auditDir 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Post-soak archive verification failed: $verification" }
    $verification | ForEach-Object { Write-Host $_ }

    $brokerCpu = @($resourceSamples | ForEach-Object { $_.BrokerCpuSeconds })
    $gatewayCpu = @($resourceSamples | ForEach-Object { $_.GatewayCpuSeconds })
    $brokerMemory = @($resourceSamples | ForEach-Object { $_.BrokerWorkingSetMB })
    $gatewayMemory = @($resourceSamples | ForEach-Object { $_.GatewayWorkingSetMB })
    $cpuDelta = 0.0
    if ($resourceSamples.Count -gt 1) {
        $cpuDelta = ($brokerCpu[-1] - $brokerCpu[0]) + ($gatewayCpu[-1] - $gatewayCpu[0])
    }
    Write-Host ("resource_samples={0}" -f $resourceSamples.Count)
    Write-Host ("broker_peak_working_set_mb={0}" -f (($brokerMemory | Measure-Object -Maximum).Maximum))
    Write-Host ("gateway_peak_working_set_mb={0}" -f (($gatewayMemory | Measure-Object -Maximum).Maximum))
    Write-Host ("combined_cpu_seconds={0:N2}" -f $cpuDelta)
    Write-Host ("resource_csv={0}" -f $resourceCsv)
    Get-Content -LiteralPath $soakLog
    Write-Host "AegisOS 3-minute broker/gateway soak passed."
}
finally {
    if ($soakProcess -and -not $soakProcess.HasExited) { Stop-Process -Id $soakProcess.Id -Force -ErrorAction SilentlyContinue }
    if ($gatewayProcess -and -not $gatewayProcess.HasExited) { Stop-Process -Id $gatewayProcess.Id -Force -ErrorAction SilentlyContinue }
    if ($brokerProcess -and -not $brokerProcess.HasExited) { Stop-Process -Id $brokerProcess.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 200
    $env:LOCALAPPDATA = $originalLocalAppData
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
