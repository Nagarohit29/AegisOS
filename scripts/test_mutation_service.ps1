# Test the default installed configuration only on a new disposable CI machine.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'Service recovery requires a disposable GitHub-hosted machine.'
}
. (Join-Path $PSScriptRoot 'audit_history_test_support.ps1')
$clientSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$identity = 'NT SERVICE\AegisMutationBroker'
$mutation = Join-Path $PSScriptRoot 'manage_mutation_broker.ps1'
$audit = Join-Path $PSScriptRoot 'manage_audit_broker.ps1'
$data = Join-Path $env:ProgramData 'AegisOS\AuditBroker\Audit'
$state = Join-Path $env:ProgramData 'AegisOS\MutationBroker\State'
$exe = Join-Path $env:ProgramFiles 'AegisOS\MutationBroker\aegis-mutation-broker.exe'
$release = Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\aegis-mutation-broker.exe'
$root = [IO.Directory]::CreateTempSubdirectory('AegisCanary-').FullName
$source = Join-Path $root 'source.txt'
$destination = Join-Path $root 'destination.txt'
[IO.File]::WriteAllText($source, [guid]::NewGuid().ToString('N'))
$original = (Get-FileHash -LiteralPath $source).Hash
$originalAcl = (Get-Acl -LiteralPath $source).Sddl
$expected = [Collections.Generic.List[string]]::new()

function Assert-Canary {
    if ((Test-Path -LiteralPath $destination) -or (Get-FileHash -LiteralPath $source).Hash -cne $original -or
        (Get-Acl -LiteralPath $source).Sddl -cne $originalAcl -or @(Get-ChildItem -Force -LiteralPath $root).Count -ne 1) {
        throw 'Disabled broker modified the canary directory or access rules.'
    }
}

function Assert-ServiceBoundary {
    $service = Get-CimInstance Win32_Service -Filter "Name='AegisMutationBroker'"
    if ($service.StartMode -ne 'Manual' -or $service.StartName -ine $identity -or
        $service.State -ne 'Running' -or $service.ProcessId -le 0 -or
        $service.PathName -match '--enable' -or
        (Get-FileHash -LiteralPath $exe).Hash -cne (Get-FileHash -LiteralPath $release).Hash -or
        (Get-Acl -LiteralPath $state).Sddl -cne $stateAcl -or (Get-Acl -LiteralPath $exe).Sddl -cne $exeAcl) {
        throw 'Unexpected installed mutation service configuration.'
    }
    if (Get-NetTCPConnection -State Listen | Where-Object OwningProcess -eq $service.ProcessId) {
        throw 'Mutation broker opened a TCP listener.'
    }
}

function Read-ReplyBytes($Pipe, [byte[]]$Buffer, $Cancellation) {
    $offset = 0
    while ($offset -lt $Buffer.Length) {
        $n = $Pipe.ReadAsync($Buffer, $offset, $Buffer.Length - $offset, $Cancellation.Token).GetAwaiter().GetResult()
        if ($n -eq 0) { throw 'Incomplete mutation broker response.' }
        $offset += $n
    }
}

function Invoke-TestFrame([string]$Json) {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'AegisOS.Mutation.v1', [IO.Pipes.PipeDirection]::InOut,
        [IO.Pipes.PipeOptions]::Asynchronous, [Security.Principal.TokenImpersonationLevel]::Identification)
    $cancel = [Threading.CancellationTokenSource]::new(15000)
    try {
        $pipe.Connect(5000)
        $utf8 = [Text.UTF8Encoding]::new($false, $true)
        $payload = $utf8.GetBytes($Json)
        [byte[]]$frame = [BitConverter]::GetBytes([uint32]$payload.Length) + $payload
        $pipe.Write($frame, 0, $frame.Length)
        $length = [byte[]]::new(4)
        Read-ReplyBytes $pipe $length $cancel
        $size = [BitConverter]::ToUInt32($length, 0)
        if ($size -lt 1 -or $size -gt 65536) { throw 'Invalid response length.' }
        $body = [byte[]]::new($size)
        Read-ReplyBytes $pipe $body $cancel
        $pipe.WriteByte(1)
        return ($utf8.GetString($body) | ConvertFrom-Json)
    }
    finally { $pipe.Dispose(); $cancel.Dispose() }
}

function Test-MoveRefusal([string]$Stage, [switch]$Offline) {
    $id = 'ci-' + $Stage
    $plan = [ordered]@{
        action = 'move'; approved_root = $root; source_path = $source; destination_path = $destination
        expected_source = $null; expected_destination = $null; staged_artifact_path = $null; quarantine_path = $null
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($plan | ConvertTo-Json -Compress))
    $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    $expires = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() + 60000
    $request = @{
        version = 1; request_id = $id; agent_id = 'ci-agent'; user_sid = $clientSid
        session_id = "$id-session"; approval_id = "$id-approval"; plan_hash = $digest; plan_digest = $digest
        audit_correlation_id = "$id-correlation"; audit_intent_id = "$id-intent"
        approval_expires_at_unix_ms = $expires; deadline_unix_ms = $expires; protected_os = $false; plan = $plan
    }
    $reply = Invoke-TestFrame ($request | ConvertTo-Json -Depth 5 -Compress)
    $status = if ($Offline) { 'unavailable' } else { 'disabled' }
    $code = if ($Offline) { 'audit_unavailable' } else { 'mutation_disabled' }
    if ($reply.request_id -cne $id -or $reply.status -cne $status -or $reply.code -cne $code) {
        throw "Unexpected response for $Stage ($($reply.status), $($reply.code))."
    }
    Assert-Canary
    if (!$Offline) { $expected.Add($id) }
    Write-Host "mutation_stage=$Stage outcome=$code canary=unchanged"
}

function Assert-DenialHistory($Snapshot) {
    $records = @($Snapshot.Journal -split "`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
    if ($Snapshot.Sequence -ne $expected.Count -or $records.Count -ne $expected.Count) { throw 'Unexpected audit count.' }
    for ($i = 0; $i -lt $expected.Count; $i++) {
        $entry = $records[$i].event
        if ($records[$i].sequence -ne ($i + 1) -or $entry.request_id -cne $expected[$i] -or
            $entry.agent_id -cne 'ci-agent' -or $entry.capability -cne 'file_mutation' -or
            $entry.phase -cne 'execution' -or $entry.decision.decision -cne 'deny' -or
            $entry.decision.reason -cne 'mutation_disabled' -or $entry.outcome -cne 'mutation_disabled') {
            throw 'Unexpected denial event.'
        }
    }
}

# Bind the two services to different virtual accounts. Only the mutation
# account receives audit pipe access for this isolated test installation.
& (Join-Path $PSScriptRoot 'install_mutation_broker.ps1') -ClientSid $clientSid
$mutationSid = ([Security.Principal.NTAccount]::new($identity)).Translate([Security.Principal.SecurityIdentifier]).Value
& (Join-Path $PSScriptRoot 'install_audit_broker.ps1') -ClientSid $mutationSid
try {
    $stateAcl = (Get-Acl -LiteralPath $state).Sddl
    $exeAcl = (Get-Acl -LiteralPath $exe).Sddl
    & $audit -Action Start
    & $mutation -Action Start
    Assert-ServiceBoundary
    $bad = Invoke-TestFrame '{}'
    if ($bad.status -cne 'rejected' -or $bad.code -cne 'mutation_request_invalid') { throw 'Malformed request accepted.' }
    Test-MoveRefusal 'initial'
    & $audit -Action Stop
    $before = Get-TestAuditHistory $data
    Assert-DenialHistory $before
    Test-MoveRefusal 'audit-outage' -Offline
    & $audit -Action Start
    Test-MoveRefusal 'audit-restart'
    & $mutation -Action Restart
    Assert-ServiceBoundary
    Test-MoveRefusal 'mutation-restart'
    & $mutation -Action Stop
    & $audit -Action Stop
    $after = Get-TestAuditHistory $data
    Assert-TestAuditContinuity $before $after
    Assert-DenialHistory $after
    # Reopen using the independent service and verify no journal change.
    & $audit -Action Start
    & $audit -Action Stop
    $reopened = Get-TestAuditHistory $data
    if ($reopened.Journal -cne $after.Journal -or $reopened.ProtectedKeyHash -cne $after.ProtectedKeyHash) {
        throw 'Audit state changed across final restart.'
    }
    Assert-Canary
    Write-Host "installed_mutation_recovery=passed denials=$($after.Sequence) live_writes=0"
}
finally {
    try { & $mutation -Action Stop } finally { & $audit -Action Stop }
}
