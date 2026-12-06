[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$cargoExe = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"

if (-not (Test-Path -LiteralPath $cargoExe)) {
    throw "Rust Cargo was not found at $cargoExe"
}

$service = Get-Service -Name "AegisAuditBroker" -ErrorAction SilentlyContinue
if ($service) {
    Write-Host ("installed_service_status={0}" -f $service.Status)
}
else {
    Write-Host "installed_service_status=not-installed"
}

Push-Location $repoRoot
try {
    & $cargoExe test -p aegis-runtime mutation_ -- --nocapture
    if ($LASTEXITCODE -ne 0) {
        throw "Runtime mutation harness failed with exit code $LASTEXITCODE"
    }
    & $cargoExe test -p aegis-windows mutation::tests -- --nocapture
    if ($LASTEXITCODE -ne 0) {
        throw "Windows adapter mutation harness failed with exit code $LASTEXITCODE"
    }
    & $cargoExe test -p aegis-mutation-broker --all-targets -- --nocapture
    if ($LASTEXITCODE -ne 0) {
        throw "Mutation broker boundary harness failed with exit code $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}

Write-Host "isolated_mutation_harness=passed"
Write-Host "installed_service_mutation=not-run"
Write-Host "installed_service_replacement=not-run"
Write-Host "installed_mutation_gate=disabled-by-default"
