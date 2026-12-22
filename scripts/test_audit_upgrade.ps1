# Only for the disposable windows-audit-service job. Never use an existing
# service, a caller-provided binary, or the machine's existing audit data.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_ACTIONS -cne 'true') {
    throw 'Service installation requires a disposable GitHub-hosted machine.'
}
. (Join-Path $PSScriptRoot 'audit_history_test_support.ps1')
$target = Join-Path (Split-Path -Parent $PSScriptRoot) 'target'
$current = Join-Path $target 'release\aegis-audit-broker.exe'
$previous = Join-Path $target 'previous-build\release\aegis-audit-broker.exe'
$installed = Join-Path $env:ProgramFiles 'AegisOS\AuditBroker\aegis-audit-broker.exe'
$data = Join-Path $env:ProgramData 'AegisOS\AuditBroker\Audit'
$manage = Join-Path $PSScriptRoot 'manage_audit_broker.ps1'
$smoke = Join-Path $PSScriptRoot 'smoke_installed_broker.ps1'
$currentHash = (Get-FileHash -LiteralPath $current).Hash
$previousHash = (Get-FileHash -LiteralPath $previous).Hash
if ($currentHash -ceq $previousHash) { throw 'Expected two distinct broker builds.' }

# Installation refuses an existing service or data tree. Enter the lifecycle
# block only after we have successfully installed our own manual-start service.
& (Join-Path $PSScriptRoot 'install_audit_broker.ps1')
try {
    if ((Get-FileHash -LiteralPath $installed).Hash -cne $currentHash) {
        throw 'Installed broker differs from the release build.'
    }
    $programAcl = (Get-Acl -LiteralPath $installed).Sddl
    $dataAcl = (Get-Acl -LiteralPath $data).Sddl
    & $manage -Action Start
    & $smoke
    & $manage -Action Restart
    & $smoke
    & $manage -Action Stop
    $before = Get-TestAuditHistory $data

    # Stage on the program volume. Restore the actual saved executable on
    # the second swap and never roll back the journal or its checkpoint.
    $stage = "$installed.stage"
    $saved = "$installed.saved"
    [IO.File]::Copy($previous, $stage, $false)
    foreach ($version in @(
        @{ Stage = 'rollback'; Source = $stage; Hash = $previousHash; Backup = $saved; Prior = $currentHash },
        @{ Stage = 'upgrade'; Source = $saved; Hash = $currentHash; Backup = $stage; Prior = $previousHash }
    )) {
        if ((Get-Service -Name AegisAuditBroker).Status -ne 'Stopped') {
            throw 'Expected a stopped test broker.'
        }
        if ((Get-FileHash -LiteralPath $version.Source).Hash -cne $version.Hash -or
            (Get-FileHash -LiteralPath $installed).Hash -cne $version.Prior -or
            (Test-Path -LiteralPath $version.Backup)) {
            throw 'Unexpected executable before the test swap.'
        }
        [IO.File]::Replace($version.Source, $installed, $version.Backup)
        if ((Get-FileHash -LiteralPath $version.Backup).Hash -cne $version.Prior -or
            (Get-FileHash -LiteralPath $installed).Hash -cne $version.Hash -or
            (Get-Acl -LiteralPath $installed).Sddl -cne $programAcl -or
            (Get-Acl -LiteralPath $data).Sddl -cne $dataAcl) {
            throw 'Broker build or permissions changed unexpectedly.'
        }
        & $manage -Action Start
        Write-Host "audit_stage=$($version.Stage) mode=release starting_sequence=$($before.Sequence) order=forward"
        try {
            & $smoke
        }
        catch {
            # Preserve the original failure and deadline. A fresh read-only
            # diagnostic gateway can still show where time was spent.
            $originalFailure = $_
            Write-Host "audit_stage=$($version.Stage) mode=diagnostic_after_failure"
            try { & $smoke -MeasureLatency } catch { Write-Warning 'Diagnostic smoke also failed.' }
            throw $originalFailure
        }
        Write-Host "audit_stage=$($version.Stage) mode=diagnostic order=forward"
        & $smoke -MeasureLatency
        # Repeat in reverse on the same service. Both pairs must pass with
        # their original clients, timeouts and fresh gateway processes.
        Write-Host "audit_stage=$($version.Stage) mode=diagnostic order=reverse"
        & $smoke -MeasureLatency
        Write-Host "audit_stage=$($version.Stage) mode=release order=reverse"
        & $smoke
        & $manage -Action Stop
        $after = Get-TestAuditHistory $data
        Assert-TestAuditContinuity $before $after
        # Each complete two-round smoke makes 135 audited calls.
        if (($after.Sequence - $before.Sequence) -ne (4 * 135)) {
            throw 'Unexpected number of appends across the four service smoke runs.'
        }
        Write-Host "audit_stage=$($version.Stage) before=$($before.Sequence) after=$($after.Sequence) continuity=passed"
        $before = $after
    }
    # Reopen the final history under the service identity to authenticate
    # the bytes written by the last smoke run too.
    & $manage -Action Start
}
finally {
    & $manage -Action Stop
}
