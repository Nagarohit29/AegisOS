# Offline checks only. No installed broker, network listener or service control.
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "gateway_test_support.ps1")

# Exercise the exact reporting path with synthetic input. Private log text
# must be discarded and the bounded timing fields must reach Python.
$records = @(
    'irrelevant private message',
    'gateway_client_us=1234 100 200 30000 31000 200 0',
    'gateway_connection_us=1234 30000 1000 28500 200 0',
    'soak_store_us=1000 1000 1000 1000',
    'soak_sync_us=100 800 300 600 900 500 350',
    'soak_store_us=2000 1000 1000 1000',
    'soak_sync_us=200 900 400 450 950 300 600',
    'soak_pipe_us=1000 7000',
    'soak_pipe_us=1000 11000',
    'soak_wait_us=100 1600 50',
    'soak_lookup_us=30 40',
    'soak_lookup_split_us=21 2 7',
    'soak_lookup_guard_us=0 0 0 0',
    'soak_route_us=2000 21000'
) | Select-AegisTimingRecord
if ($records.Count -ne 13 -or ($records -match 'private')) { throw 'Timing filter mismatch.' }
if (('soak_lookup_guard_us=1 private 3 1' | Select-AegisTimingRecord) -cne 'soak_wait_us=') {
    throw 'Invalid guard timing was exposed.'
}
if (('soak_lookup_split_us=1 private 3' | Select-AegisTimingRecord) -cne 'soak_wait_us=') {
    throw 'Invalid lookup split was exposed.'
}
if (('soak_lookup_us=1 private' | Select-AegisTimingRecord) -cne 'soak_wait_us=') {
    throw 'Invalid lookup timing input was exposed.'
}
if (('soak_sync_us=1 private 3' | Select-AegisTimingRecord) -cne 'soak_wait_us=') {
    throw 'Invalid storage timing input was exposed.'
}
$invalid = 'soak_wait_us=1 private 3' | Select-AegisTimingRecord
if ($invalid -cne 'soak_wait_us=') { throw 'Invalid timing input was exposed.' }
$parser = Join-Path $PSScriptRoot 'soak_timings.py'
$serviceReport = $records | & python.exe -I -B $parser --connections
if ($LASTEXITCODE -ne 0 -or !($serviceReport -match '^soak_timing=dispatch_queue samples=1 p50_ms=1\.600 ') -or
    !($serviceReport -match '^soak_timing=lookup_wait samples=1 p50_ms=0\.030 ') -or
    !($serviceReport -match '^soak_timing=lookup_slot_wait samples=1 p50_ms=0\.021 ') -or
    !($serviceReport -match '^slowest_slot_us=21 .*unobserved_us=21$') -or
    !($serviceReport -match '^soak_timing=agent_lookup samples=1 p50_ms=0\.040 ') -or
    !($serviceReport -match '^soak_timing=pipe_exchange samples=2 ') -or !($serviceReport -match '^soak_timing=worker_wait samples=1 ')) {
    throw 'Missing installed service diagnostics.'
}
$soakReport = $records | & python.exe -I -B $parser --with-connections 1
if ($LASTEXITCODE -ne 0 -or !($soakReport -match '^soak_timing=dispatch_queue samples=1 ') -or
    !($soakReport -match '^soak_timing=before_queue samples=1 ') -or
    !($soakReport -match '^soak_timing=lookup_worker_start samples=1 p50_ms=0\.007 ') -or
    !($soakReport -match '^slowest_slot_us=21 .*unobserved_us=21$') -or
    !($soakReport -match '^soak_timing=segment_open samples=2 ') -or
    !($soakReport -match '^soak_timing=commit_publish samples=2 ')) {
    throw 'Missing isolated soak diagnostics.'
}

$priorTiming = $env:AEGIS_TEST_TIMINGS
try {
    $env:AEGIS_TEST_TIMINGS = 'previous'
    $enabled = Invoke-AegisTestClient -MeasureLatency -Launch { $env:AEGIS_TEST_TIMINGS }
    if ($enabled -ne '1' -or $env:AEGIS_TEST_TIMINGS -ne 'previous') { throw 'Timing setting leaked.' }
    Invoke-AegisTestClient { if ($env:AEGIS_TEST_TIMINGS) { throw 'Unexpected handshake output.' } }
    if ($env:AEGIS_TEST_TIMINGS -ne 'previous') { throw 'Missing previous timing setting.' }
}
finally { $env:AEGIS_TEST_TIMINGS = $priorTiming }

# Python normally prefers TMPDIR, while Windows may expand a short TMP path.
# Exercise the actual child and ensure even an exception restores the parent.
$savedTemp = $env:TMPDIR
try {
    $expectedParent = [IO.Path]::GetTempPath().TrimEnd('\')
    $env:TMPDIR = $PSScriptRoot
    $clientParent = Invoke-AegisTestClient {
        & python.exe -E -s -B -c 'import tempfile; print(tempfile.gettempdir())'
        if ($LASTEXITCODE -ne 0) { throw "Python temp directory check failed." }
    }
    if ($clientParent -ne $expectedParent -or $env:TMPDIR -cne $PSScriptRoot) {
        throw "Unexpected client or parent temporary directory."
    }
    $env:TMPDIR = $null
    try { Invoke-AegisTestClient { throw "launch failure" } }
    catch { if ($_.Exception.Message -cne "launch failure") { throw } }
    if ($null -ne $env:TMPDIR) { throw "Client failed to restore an unset TMPDIR." }
}
finally {
    $env:TMPDIR = $savedTemp
}

$valid = "requests_completed=1350`r`nrequests_failed=0`r`n"
Assert-AegisSoakResult 0 0 $valid 1350
Assert-AegisSoakResult 0 0 "requests_completed=400`nrequests_failed=0" 400
$cases = @(
    @(1, 0, $valid, 1350),
    @(0, 1, $valid, 1350),
    @(0, 0, $valid, 135),
    @(0, 0, "requests_completed=1350", 1350),
    @(0, 0, "requests_completed=1350`nrequests_failed=1", 1350),
    @(0, 0, ($valid + "requests_failed=1`n"), 1350)
)
foreach ($case in $cases) {
    try { Assert-AegisSoakResult @case }
    catch {
        if ($_.Exception.Message -notlike 'Soak failed to confirm*') { throw }
        continue
    }
    throw "Invalid soak summary accepted."
}

foreach ($stage in @('client startup', 'agent setup', 'requests')) {
    $summary = "private-log-text`n"
    if ($stage -ne 'client startup') { $summary += "soak_stage=agents`r`n" }
    if ($stage -eq 'requests') { $summary += "soak_stage=requests`n" }
    try { Assert-AegisSoakResult 1 42 $summary 1350 }
    catch {
        if ($_.Exception.Message -notlike "*Stage=$stage, exit=1, stderr bytes=42." -or
            $_.Exception.Message -like '*private-log-text*') { throw }
        continue
    }
    throw "Incomplete soak accepted."
}

$diagnostics = @(
    @("requests_completed=3277`nrequests_failed=23`nfailure=dispatch_busy", '3277', '23', 'dispatch_busy'),
    @("requests_completed=0`nrequests_failed=1`nfailure=audit_completion_unavailable", '0', '1', 'audit_completion_unavailable'),
    @("requests_completed=0`nrequests_failed=1`nfailure=dispatch_busy private-log-text", '0', '1', 'unknown'),
    @("requests_completed=1349`r`nrequests_failed=1`r`nfailure=TimeoutError`r`n", '1349', '1', 'TimeoutError'),
    @("requests_completed=123456789`nrequests_failed=1`nfailure=RuntimeError private-log-text", 'unknown', '1', 'unknown'),
    @(($valid + "requests_completed=12`nfailure=private-log-text"), 'unknown', '0', 'unknown')
)
foreach ($case in $diagnostics) {
    try { Assert-AegisSoakResult 1 0 $case[0] 1350 }
    catch {
        $expected = "Completed=$($case[1]), failed=$($case[2]), category=$($case[3])."
        if (-not $_.Exception.Message.Contains($expected) -or
            $_.Exception.Message -match 'private-log-text|123456789') { throw }
        continue
    }
    throw "Failed soak accepted."
}

$verified = 'audit_archive_verified=true'
# A failed console soak must remain failed even when its journal verifies.
# Only an exact response from the read-only command may supply a count.
$partial = "soak_stage=requests`nrequests_completed=9`nrequests_failed=1`nfailure=dispatch_busy"
$unavailable = 'soak_archive_read_only=unavailable'
$inspections = @(
    @({ $verified; 'committed_sequence=18' }, 'soak_archive_read_only=verified committed_sequence=18 two_per_success=equal'),
    @({ $verified; 'committed_sequence=17' }, 'soak_archive_read_only=verified committed_sequence=17 two_per_success=fewer'),
    @({ $verified; 'committed_sequence=20' }, 'soak_archive_read_only=verified committed_sequence=20 two_per_success=more'),
    @({ $verified; 'committed_sequence=018' }, $unavailable),
    @({ $verified; 'committed_sequence=18'; 'committed_sequence=18' }, $unavailable),
    @({ $verified; 'committed_sequence=18'; 'private-log-text' }, $unavailable),
    @({ $verified; 'committed_sequence=18446744073709551616' }, $unavailable),
    @({ 'audit_archive_verified=false'; 'committed_sequence=18' }, $unavailable),
    @({ $verified; 'committed_sequence=18'; throw 'private-log-text' }, $unavailable),
    @({ }, $unavailable)
)
foreach ($case in $inspections) {
    $lines = [Collections.Generic.List[string]]::new()
    try {
        Assert-AegisSoakResult 1 0 $partial 10 -InspectFailure $case[0] 6>&1 |
            ForEach-Object { $lines.Add([string]$_) }
    }
    catch {
        if ($_.Exception.Message -cne 'Soak failed to confirm all 10 requests without errors. Completed=9, failed=1, category=dispatch_busy. Stage=requests, exit=1, stderr bytes=0.') { throw }
        if ($lines.Count -ne 1 -or $lines[0] -cne $case[1]) { throw 'Incorrect failed-soak archive diagnostic.' }
        continue
    }
    throw 'Read-only evidence masked the failed client.'
}
$probe = [Collections.Generic.List[int]]::new()
Assert-AegisSoakResult 0 0 $valid 1350 -InspectFailure { $probe.Add(1) }
if ($probe.Count) { throw 'Unexpected failure inspection on success.' }
foreach ($case in @(
    @("dispatch_busy_count=1", '1'),
    @("dispatch_busy_count=0", '0'),
    @("dispatch_busy_count=2", 'unknown'),
    @("dispatch_busy_count=1`ndispatch_busy_count=1", 'unknown'),
    @("dispatch_busy_count=private-log-text", 'unknown')
)) {
    $lines = [Collections.Generic.List[string]]::new()
    try {
        Assert-AegisSoakResult 1 0 "$partial`n$($case[0])" 10 -InspectFailure { } 6>&1 |
            ForEach-Object { $lines.Add([string]$_) }
    }
    catch {
        if ($_.Exception.Message -notlike 'Soak failed to confirm*' -or $lines.Count -ne 2 -or
            $lines[1] -cne "soak_dispatch_busy_count=$($case[1])") { throw }
        continue
    }
    throw 'Failed soak accepted.'
}

Assert-AegisSoakArchive @($verified, 'committed_sequence=2700', 'active_segment=3') 1350
Assert-AegisSoakArchive @($verified, 'committed_sequence=6600', 'active_segment=7') 3300
Assert-AegisSoakArchive @($verified, 'committed_sequence=54000', 'active_segment=53') 27000
Assert-AegisSoakResult 0 0 "requests_completed=27000`nrequests_failed=0" 27000
$archiveCases = @(
    @($verified, 'committed_sequence=2699'),
    @($verified, 'committed_sequence=2701'),
    @($verified, 'active_segment=3'),
    @('audit_archive_verified=false', 'committed_sequence=2700'),
    @($verified, $verified, 'committed_sequence=2700'),
    @($verified, 'committed_sequence=2700', 'committed_sequence=2700')
)
foreach ($archive in $archiveCases) {
    try { Assert-AegisSoakArchive $archive 1350 }
    catch {
        if ($_.Exception.Message -notlike 'Expected a verified soak archive*') { throw }
        continue
    }
    throw "Invalid soak archive accepted."
}

# Inspect parameters without invoking either live test runner.
$isolated = Get-Command (Join-Path $PSScriptRoot 'soak_windows_stack.ps1')
$allowed = @($isolated.Parameters['Minutes'].Attributes |
    Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] })
if ($allowed.Count -ne 1 -or ($allowed[0].ValidValues -join ',') -ne '3,10,60') {
    throw 'Unexpected isolated soak duration validation.'
}
# The installed-service runner keeps its shorter limit.
$runner = Get-Command (Join-Path $PSScriptRoot 'soak_installed_broker.ps1')
$validator = @($runner.Parameters['DurationSeconds'].Attributes |
    Where-Object { $_ -is [System.Management.Automation.ValidateScriptAttribute] })
if ($validator.Count -ne 1) { throw "Missing soak duration validator." }
$accepted = @(60, 61, 119, 180, 600 | Where-Object $validator[0].ScriptBlock)
if (($accepted -join ',') -ne '60,180,600') { throw "Unexpected soak duration validation." }
$broker = [pscustomobject]@{ WorkingSet64 = 8MB; PrivateMemorySize64 = 3MB; Threads = @(1, 2); HandleCount = 19 }
$gateway = [pscustomobject]@{ WorkingSet64 = 9MB; PrivateMemorySize64 = 6MB; Threads = @(1); HandleCount = 24 }
$sample = New-AegisResourceSample ([Diagnostics.Stopwatch]::new()) $broker $gateway 1.25 3.75
if ($sample.BrokerWorkingSetMB -ne 8 -or $sample.GatewayWorkingSetMB -ne 9 -or
    $sample.BrokerPrivateMB -ne 3 -or $sample.GatewayPrivateMB -ne 6 -or
    $sample.BrokerHandles -ne 19 -or $sample.GatewayHandles -ne 24 -or
    $sample.BrokerThreads -ne 2 -or $sample.GatewayThreads -ne 1 -or
    $sample.BrokerCpuSeconds -ne 1.25 -or $sample.GatewayCpuSeconds -ne 3.75) {
    throw "Incorrect soak resource accounting."
}
Write-Host "Gateway runner checks passed."
