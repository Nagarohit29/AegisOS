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
    & $cargo test --locked -p aegis-runtime --lib -- package_management management::tests:: --nocapture
    if ($LASTEXITCODE -ne 0) {
        throw "Package and management tests failed with exit code $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}

Write-Host "Management foundation smoke passed; no installer was executed."
