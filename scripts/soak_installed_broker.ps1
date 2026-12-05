[CmdletBinding()]
param(
    [ValidateRange(60,600)][int]$DurationSeconds = 180,
    [ValidateRange(1,55)][int]$RequestsPerAgentPerMinute = 40
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$gatewayExe = Join-Path $repoRoot "target\release\aegis-agentd.exe"
$cliExe = Join-Path $repoRoot "target\release\aegisctl.exe"
$soakScript = Join-Path $PSScriptRoot "soak_local_api.py"
$pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
$python = if ($pythonCommand) { $pythonCommand.Source } else { Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe" }
$serviceName = "AegisAuditBroker"
$port = 37652
$testRoot = Join-Path $env:TEMP "AegisOS-InstalledBrokerSoak-$PID"
$originalLocalAppData = $env:LOCALAPPDATA
$gatewayProcess = $null
$soakProcess = $null
$testSucceeded = $false
$resourceSamples = [System.Collections.Generic.List[object]]::new()
$resourceCsv = Join-Path $repoRoot "project-docs\INSTALLED_BROKER_SOAK_2026-11-28.csv"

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
    foreach ($path in @($gatewayExe, $cliExe, $soakScript, $python)) {
        if (-not (Test-Path -LiteralPath $path)) { throw "Required soak file not found: $path" }
    }
    $serviceInfo = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if (-not $serviceInfo -or $serviceInfo.State -ne "Running") { throw "Installed audit broker must be running." }
    if ($serviceInfo.StartMode -ne "Manual" -or $serviceInfo.StartName -ne "NT SERVICE\$serviceName") {
        throw "Broker service identity/startup configuration differs from the approved configuration."
    }
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        throw "Port $port is already in use."
    }

    New-Item -ItemType Directory -Force -Path $testRoot | Out-Null
    $env:LOCALAPPDATA = Join-Path $testRoot "Local"
    $storeDir = Join-Path $env:LOCALAPPDATA "AegisOS\agents"
    New-Item -ItemType Directory -Force -Path $storeDir | Out-Null
    $tokenFiles = [System.Collections.Generic.List[string]]::new()
    for ($index = 1; $index -le 10; $index++) {
        $tokenPath = Join-Path $testRoot ("agent-{0:D2}.txt" -f $index)
        New-SoakAgent ("AegisOS Installed Soak Agent {0:D2}" -f $index) $tokenPath
        $tokenFiles.Add($tokenPath)
    }

    $gatewayLog = Join-Path $testRoot "gateway.log"
    $gatewayErrorLog = Join-Path $testRoot "gateway-error.log"
    $soakLog = Join-Path $testRoot "soak.log"
    $soakErrorLog = Join-Path $testRoot "soak-error.log"
    $gatewayProcess = Start-Process -FilePath $gatewayExe -ArgumentList "--port $port" -PassThru -WindowStyle Hidden -RedirectStandardOutput $gatewayLog -RedirectStandardError $gatewayErrorLog

    $gatewayReady = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        $gatewayProcess.Refresh()
        if ($gatewayProcess.HasExited) { throw "Gateway exited during startup. See $gatewayLog" }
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

    $tokenArguments = ($tokenFiles | ForEach-Object { '"{0}"' -f $_ }) -join " "
    $pythonArguments = '"{0}" --token-files {1} --duration-seconds {2} --requests-per-agent-per-minute {3} --workers 16' -f $soakScript, $tokenArguments, $DurationSeconds, $RequestsPerAgentPerMinute
    $soakProcess = Start-Process -FilePath $python -ArgumentList $pythonArguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $soakLog -RedirectStandardError $soakErrorLog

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
            $resourceSamples.Add([pscustomobject]@{
                Timestamp = (Get-Date).ToString("o")
                ElapsedSeconds = [math]::Round($watch.Elapsed.TotalSeconds, 1)
                BrokerCpuSeconds = [math]::Round($brokerCpuSeconds, 3)
                GatewayCpuSeconds = [math]::Round($gatewayCpuSeconds, 3)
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
    $soakProcess.Refresh()
    $watch.Stop()
    if ($resourceSamples.Count -gt 0) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $resourceCsv) | Out-Null
        $resourceSamples | Export-Csv -LiteralPath $resourceCsv -NoTypeInformation -Encoding utf8
    }
    $soakSummary = Get-Content -LiteralPath $soakLog -Raw
    $expectedRequests = 10 * $RequestsPerAgentPerMinute * ($DurationSeconds / 60)
    if ($soakSummary -notmatch ("requests_completed={0}(\r?\n|$)" -f $expectedRequests) -or
        $soakSummary -notmatch 'requests_failed=0(\r?\n|$)') {
        throw "Installed-broker soak summary did not confirm all expected requests completed. Output: $soakLog Error: $soakErrorLog"
    }
    if ((Get-Item -LiteralPath $soakErrorLog).Length -gt 0) {
        throw "Installed-broker soak wrote errors. Output: $soakLog Error: $soakErrorLog"
    }
    Write-Host ("soak_summary_validated=true expected_requests={0}" -f $expectedRequests)
    $gatewayProcess.Refresh()
    Stop-Process -Id $gatewayProcess.Id -Force
    $gatewayProcess = $null

    $serviceInfo = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($serviceInfo.State -ne "Running" -or $serviceInfo.StartMode -ne "Manual") {
        throw "Broker did not remain Running with Manual startup through the soak."
    }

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
    Write-Host ("Installed AegisOS broker + gateway {0}-second soak passed." -f $DurationSeconds)
    $testSucceeded = $true
}
finally {
    if ($soakProcess -and -not $soakProcess.HasExited) { Stop-Process -Id $soakProcess.Id -Force -ErrorAction SilentlyContinue }
    if ($gatewayProcess -and -not $gatewayProcess.HasExited) { Stop-Process -Id $gatewayProcess.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 200
    $env:LOCALAPPDATA = $originalLocalAppData
    if (Test-Path -LiteralPath $testRoot) {
        if ($testSucceeded) {
            Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            Write-Warning "Soak artifacts retained for diagnosis: $testRoot"
        }
    }
}
