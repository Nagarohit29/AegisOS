# Isolated Windows pilot. No service installation or gateway traffic.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The managed audit process test requires Windows.' }

Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    & cargo build --locked -p aegis-audit --features managed-journal --bin aegis-audit-broker --target-dir target/managed-pilot
    if ($LASTEXITCODE -ne 0) { throw 'Isolated audit build failed.' }

    $case = 'workspace::broker::tests::independent_audit_process_recovers_both_acknowledgement_windows'
    $result = & cargo test --locked -p aegis-mutation-broker --features managed-workspace --lib -- --exact $case --ignored --nocapture
    $code = $LASTEXITCODE
    $result | Write-Output
    if ($code -ne 0 -or !($result -match '^managed_pilot=passed versions=2 authenticated_events=4 interrupted_auditors=2$')) {
        throw 'The independent audit interruption and recovery test did not complete.'
    }
}
finally {
    Pop-Location
}
