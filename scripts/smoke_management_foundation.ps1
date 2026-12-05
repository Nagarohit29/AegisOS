[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$cargo = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"

if (-not (Test-Path -LiteralPath $cargo)) {
    throw "Rust Cargo was not found at $cargo"
}

Push-Location $repoRoot
try {
    & $cargo test -p aegis-runtime package_management -- --nocapture
    if ($LASTEXITCODE -ne 0) {
        throw "Package-plan refusal tests failed with exit code $LASTEXITCODE"
    }
    & $cargo test -p aegis-runtime failed_install -- --nocapture
    if ($LASTEXITCODE -ne 0) {
        throw "Management rollback-state test failed with exit code $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}

Write-Host "Management foundation smoke passed; no installer was executed."
