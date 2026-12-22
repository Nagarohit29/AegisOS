# Shared by the four gateway runners. Only the runner that created a fresh
# directory receives a cleanup path. Never reuse a PID-based test store.
function New-GatewayTestRoot {
    param([int]$Port, [switch]$InstalledBroker)
    $listeners = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
    if ($listeners | Where-Object { $_.Port -eq $Port }) {
        throw "Port $Port is already in use."
    }
    $pipes = [IO.Directory]::GetFiles('\\.\pipe\')
    if ($pipes -contains '\\.\pipe\AegisOS.Control.v1' -or
        (-not $InstalledBroker -and $pipes -contains '\\.\pipe\AegisOS.Audit.v1')) {
        throw "Conflicting gateway or audit pipe."
    }
    $name = "AegisOS-GatewayTest-" + [Guid]::NewGuid().ToString("N")
    $root = Join-Path ([IO.Path]::GetTempPath()) $name
    return (New-Item -ItemType Directory -Path $root -ErrorAction Stop).FullName
}

function Assert-GatewayTestListener {
    param([System.Diagnostics.Process]$Gateway, [int]$Port)
    if ($Port -ne 37652) { throw "Expected the dedicated gateway test port." }
    $listener = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop)
    if ($Gateway.HasExited -or $listener.Count -ne 1 -or
        $listener[0].LocalAddress -ne "127.0.0.1" -or $listener[0].OwningProcess -ne $Gateway.Id) {
        throw "Cannot verify the gateway's loopback listener."
    }
    # The audit broker is required. The read-only gateway must start without
    # an activation endpoint or any approval state in the fresh test profile.
    $controlPipe = [IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\AegisOS.Control.v1'
    $approvalStore = Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'AegisOS\approvals') -ErrorAction Stop
    if ($controlPipe -or $approvalStore) {
        throw "Unexpected approval infrastructure. Control pipe=$controlPipe, approval store=$approvalStore."
    }
}

function Remove-GatewayTestRoot {
    param([Parameter(Mandatory=$true)][string]$Root)
    $directory = Get-Item -LiteralPath $Root -Force -ErrorAction Stop
    $temp = (Get-Item -LiteralPath ([IO.Path]::GetTempPath()) -Force).FullName.TrimEnd('\')
    if (-not $directory.PSIsContainer -or $directory.Parent.FullName -ne $temp -or
        $directory.Name -cnotmatch '^AegisOS-GatewayTest-[0-9a-f]{32}$' -or
        ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing to remove an unexpected test path."
    }
    # Check each directory before descending, including on Windows PowerShell 5.1.
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($directory.FullName)
    while ($pending.Count) {
        foreach ($item in (Get-ChildItem -LiteralPath $pending.Pop() -Force -ErrorAction Stop)) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing to clean up a test tree containing a reparse point."
            }
            if ($item.PSIsContainer) { $pending.Push($item.FullName) }
        }
    }
    Remove-Item -LiteralPath $directory.FullName -Recurse -Force -ErrorAction Stop
}

# Shared by the console and installed-broker runners. The caller retains its
# process handle so the original finally block owns cleanup even on failure.
function Wait-AegisTestGateway {
    param([System.Diagnostics.Process]$Gateway, [int]$Port)
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        $Gateway.Refresh()
        if ($Gateway.HasExited) { throw "Gateway exited during startup." }
        $tcp = [System.Net.Sockets.TcpClient]::new()
        try {
            $tcp.Connect("127.0.0.1", $Port)
            return
        }
        catch { Start-Sleep -Milliseconds 50 }
        finally { $tcp.Dispose() }
    }
    throw "Gateway did not start on loopback port $Port."
}

function Wait-AegisTestAuditPipe {
    param([System.Diagnostics.Process]$Broker)
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        $Broker.Refresh()
        if ($Broker.HasExited) { throw "Audit broker exited during startup." }
        $pipe = [System.IO.Pipes.NamedPipeClientStream]::new(".", "AegisOS.Audit.v1", [System.IO.Pipes.PipeDirection]::InOut)
        try {
            $pipe.Connect(100)
            return
        }
        catch { Start-Sleep -Milliseconds 50 }
        finally { $pipe.Dispose() }
    }
    throw "Audit broker named pipe did not become available."
}

# Windows can expand an 8.3 TEMP alias when creating the test root. Give
# Python the same parent, without deriving its trust boundary from LOCALAPPDATA.
function Invoke-AegisTestClient {
    param([Parameter(Mandatory=$true)][scriptblock]$Launch, [switch]$MeasureLatency)
    $previousTemp = $env:TMPDIR
    $previousTiming = $env:AEGIS_TEST_TIMINGS
    try {
        # Recovery uses a strict stdout handshake. The environment must not
        # accidentally enable per-request diagnostics in unrelated runs.
        $env:AEGIS_TEST_TIMINGS = if ($MeasureLatency) { '1' } else { $null }
        $env:TMPDIR = [IO.Path]::GetTempPath()
        & $Launch
    }
    finally {
        $env:TMPDIR = $previousTemp
        $env:AEGIS_TEST_TIMINGS = $previousTiming
    }
}

# Share one allowlist across the installed-service and isolated runs. Only
# numeric records enter the timing parser. Do not forward log text.
function Select-AegisTimingRecord {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline=$true)][AllowEmptyString()][string]$Line)
    process {
        if ($Line -cmatch '^(soak_(store|sync|pipe|route|wait|lookup|lookup_split|lookup_guard)|gateway_(client|connection))_us=') {
            if ($Line -cnotmatch '^[a-z_]+=[0-9]{1,12}( [0-9]{1,12}){1,6}$') {
                # Let the parser mark diagnostics incomplete without raising
                # from a finally block and replacing a prior service error.
                'soak_wait_us='
            }
            else { $Line }
        }
    }
}

function Invoke-AegisTestSmoke {
    param([System.Diagnostics.Process]$Gateway, [int]$Port, [string]$Python,
        [string]$SmokeScript, [string]$TimingLog)
    $rounds = @(
        @("--check-connection-timeout", "--load-requests", "10", "--load-workers", "4"),
        @("--expect-process-list", "--load-requests", "50", "--load-workers", "16")
    )
    $timings = [Collections.Generic.List[string]]::new()
    $measure = -not [string]::IsNullOrEmpty($TimingLog)
    try {
        foreach ($round in $rounds) {
            Assert-GatewayTestListener $Gateway $Port
            Invoke-AegisTestClient -MeasureLatency:$measure -Launch {
                & $Python -E -s -B $SmokeScript --expected-system-status 200 @round |
                    ForEach-Object {
                        if ($measure -and $_ -cmatch '^gateway_client_us=') { $timings.Add($_) }
                        else { Write-Host $_ }
                    }
                if ($LASTEXITCODE -ne 0) { throw "Live Windows gateway smoke test failed." }
            }
        }
    }
    finally {
        if ($measure) {
            # Diagnose a partial failure without masking the original assertion.
            Get-Content -LiteralPath $TimingLog |
                Select-AegisTimingRecord |
                ForEach-Object { $timings.Add($_) }
            $timings | & $Python -I -B (Join-Path $PSScriptRoot 'soak_timings.py') --connections
            $timingExit = $LASTEXITCODE
        }
    }
    if ($measure -and $timingExit -ne 0) { throw 'Smoke timing data incomplete.' }
}

function Get-AegisSoakCount {
    param($Records)
    if ($Records.Count -eq 1 -and $Records[0].Groups[1].Value.Length -le 5) {
        return $Records[0].Groups[1].Value
    }
    return 'unknown'
}

function Get-AegisFailedSoakArchive {
    param([scriptblock]$Inspect, [string]$Completed)
    $unavailable = 'soak_archive_read_only=unavailable'
    try {
        $report = @(& $Inspect)
        if ($report.Count -ne 2 -or $report[0] -cne 'audit_archive_verified=true' -or
            $report[1] -cnotmatch '\Acommitted_sequence=(0|[1-9][0-9]{0,19})\z') {
            return $unavailable
        }
        [uint64]$records = 0
        if (-not [uint64]::TryParse($Matches[1], [ref]$records)) { return $unavailable }
        # Counts alone cannot identify missing or unacknowledged requests.
        $relation = 'unknown'
        if ($Completed -cmatch '\A(0|[1-9][0-9]{0,4})\z') {
            $expected = 2 * [int]$Completed
            if ($records -lt $expected) { $relation = 'fewer' }
            elseif ($records -gt $expected) { $relation = 'more' }
            else { $relation = 'equal' }
        }
        return "soak_archive_read_only=verified committed_sequence=$records two_per_success=$relation"
    }
    catch {
        # Never expose raw logs or let an inspection error mask the client failure.
        return $unavailable
    }
}

function Assert-AegisSoakResult {
    param([int]$ExitCode, [long]$ErrorBytes, [string]$Summary, [int]$ExpectedRequests,
        [scriptblock]$InspectFailure)
    $completed = [regex]::Matches($Summary, '(?m)^requests_completed=([0-9]+)\r?$')
    $failed = [regex]::Matches($Summary, '(?m)^requests_failed=([0-9]+)\r?$')
    if ($ExitCode -ne 0 -or $ErrorBytes -ne 0 -or $ExpectedRequests -le 0 -or
        $completed.Count -ne 1 -or $completed[0].Groups[1].Value -ne [string]$ExpectedRequests -or
        $failed.Count -ne 1 -or $failed[0].Groups[1].Value -ne '0') {
        # Report only known markers and counts, never the raw logs or credentials.
        $stage = 'client startup'
        if ($Summary -cmatch '(?m)^soak_stage=requests\r?$') { $stage = 'requests' }
        elseif ($Summary -cmatch '(?m)^soak_stage=agents\r?$') { $stage = 'agent setup' }
        $done = Get-AegisSoakCount $completed
        $errors = Get-AegisSoakCount $failed
        $category = 'unknown'
        if ($Summary -cmatch '(?m)^failure=(TimeoutError|ConnectionResetError|ConnectionRefusedError|RemoteDisconnected|RuntimeError|JSONDecodeError|OSError|rate_limited|dispatch_busy|audit_unavailable|audit_completion_unavailable)\r?$') {
            $category = $Matches[1]
        }
        if ($InspectFailure) {
            Write-Host (Get-AegisFailedSoakArchive $InspectFailure $done)
            if ($Summary -cmatch '(?m)^dispatch_busy_count=') {
                $counts = [regex]::Matches($Summary, '(?m)^dispatch_busy_count=([^\r\n]*)')
                $busy = 'unknown'
                if ($counts.Count -eq 1 -and $counts[0].Groups[1].Value -cmatch '\A(0|[1-9][0-9]{0,4})\z' -and
                    $errors -ne 'unknown' -and [int]$counts[0].Groups[1].Value -le [int]$errors) {
                    $busy = $counts[0].Groups[1].Value
                }
                Write-Host "soak_dispatch_busy_count=$busy"
            }
        }
        throw "Soak failed to confirm all $ExpectedRequests requests without errors. Completed=$done, failed=$errors, category=$category. Stage=$stage, exit=$ExitCode, stderr bytes=$ErrorBytes."
    }
}

function Assert-AegisSoakArchive {
    param([string[]]$Verification, [int]$ExpectedRequests)
    # Only a fresh console archive has exactly two entries per successful
    # system_info request, one for authorization and one for execution.
    $verified = @($Verification -cmatch '^audit_archive_verified=')
    $committed = @($Verification -cmatch '^committed_sequence=')
    $expected = 2 * $ExpectedRequests
    if ($ExpectedRequests -le 0 -or $verified.Count -ne 1 -or $verified[0] -cne 'audit_archive_verified=true' -or
        $committed.Count -ne 1 -or $committed[0] -cne "committed_sequence=$expected") {
        throw "Expected a verified soak archive with $expected committed records."
    }
}

function New-AegisResourceSample {
    param(
        [System.Diagnostics.Stopwatch]$Watch,
        $BrokerStat,
        $GatewayStat,
        [double]$BrokerCpuSeconds,
        [double]$GatewayCpuSeconds
    )
    return [pscustomobject]@{
        Timestamp = (Get-Date).ToString("o")
        ElapsedSeconds = [math]::Round($watch.Elapsed.TotalSeconds, 1)
        BrokerCpuSeconds = [math]::Round($brokerCpuSeconds, 3)
        GatewayCpuSeconds = [math]::Round($gatewayCpuSeconds, 3)
        BrokerWorkingSetMB = [math]::Round($brokerStat.WorkingSet64 / 1MB, 2)
        GatewayWorkingSetMB = [math]::Round($gatewayStat.WorkingSet64 / 1MB, 2)
        BrokerPrivateMB = [math]::Round($brokerStat.PrivateMemorySize64 / 1MB, 2)
        GatewayPrivateMB = [math]::Round($gatewayStat.PrivateMemorySize64 / 1MB, 2)
        BrokerHandles = $brokerStat.HandleCount
        GatewayHandles = $gatewayStat.HandleCount
        BrokerThreads = $brokerStat.Threads.Count
        GatewayThreads = $gatewayStat.Threads.Count
    }
}

function Show-AegisTestResources {
    param([object[]]$Samples, [string]$CsvPath)
    if ($Samples.Count -eq 0) { throw "No gateway resource samples captured." }
    $cpuDelta = ($Samples[-1].BrokerCpuSeconds - $Samples[0].BrokerCpuSeconds) +
        ($Samples[-1].GatewayCpuSeconds - $Samples[0].GatewayCpuSeconds)
    Write-Host ("resource_samples={0}" -f $Samples.Count)
    Write-Host ("broker_peak_working_set_mb={0}" -f (($Samples.BrokerWorkingSetMB | Measure-Object -Maximum).Maximum))
    Write-Host ("gateway_peak_working_set_mb={0}" -f (($Samples.GatewayWorkingSetMB | Measure-Object -Maximum).Maximum))
    Write-Host ("broker_peak_private_mb={0}" -f (($Samples.BrokerPrivateMB | Measure-Object -Maximum).Maximum))
    Write-Host ("gateway_peak_private_mb={0}" -f (($Samples.GatewayPrivateMB | Measure-Object -Maximum).Maximum))
    Write-Host ("broker_peak_handles={0}" -f (($Samples.BrokerHandles | Measure-Object -Maximum).Maximum))
    Write-Host ("gateway_peak_handles={0}" -f (($Samples.GatewayHandles | Measure-Object -Maximum).Maximum))
    Write-Host ("combined_cpu_seconds={0:N2}" -f $cpuDelta)
    Write-Host ("resource_csv={0}" -f $CsvPath)
}
