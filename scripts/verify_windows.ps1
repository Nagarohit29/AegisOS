[CmdletBinding()]
param(
    [switch]$SkipReleaseBuild
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$cargoExe = Join-Path $cargoBin "cargo.exe"
$programFilesX86 = [Environment]::GetFolderPath("ProgramFilesX86")
$vswhere = Join-Path $programFilesX86 "Microsoft Visual Studio\Installer\vswhere.exe"

if (-not (Test-Path -LiteralPath $cargoExe)) {
    throw "Rust Cargo was not found at $cargoExe"
}
if (-not (Test-Path -LiteralPath $vswhere)) {
    throw "Visual Studio vswhere.exe was not found at $vswhere"
}

$installationPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $installationPath) {
    throw "A Visual Studio installation with the MSVC x64 tools was not found."
}

$vcvars = Join-Path $installationPath "VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path -LiteralPath $vcvars)) {
    throw "The MSVC x64 environment script was not found at $vcvars"
}

$commands = @(
    'call "' + $vcvars + '"'
    'set "PATH=' + $cargoBin + ';%PATH%"'
    'cd /d "' + $repoRoot + '"'
    'cargo fmt --all -- --check'
    'cargo check --workspace --all-targets'
    'cargo test --workspace'
    'cargo clippy --workspace --all-targets -- -D warnings'
)

if (-not $SkipReleaseBuild) {
    $commands += 'cargo build --release --workspace --bins'
}

$commands += 'cargo metadata --no-deps --format-version 1 > NUL'
$commands += 'git diff --check'
$commands += 'git check-ignore -q project-docs/TESTING.md'

Write-Host "Running AegisOS native Windows verification..."
Write-Host "Repository: $repoRoot"
Write-Host "Visual Studio: $installationPath"

$commandLine = $commands -join " && "
& $env:ComSpec /d /c $commandLine
if ($LASTEXITCODE -ne 0) {
    throw "Native Windows verification failed with exit code $LASTEXITCODE"
}

$python = Get-Command python.exe -ErrorAction SilentlyContinue
$pythonExe = if ($python) { $python.Source } else {
    Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe"
}
if (Test-Path -LiteralPath $pythonExe) {
    & $pythonExe --version
    if ($LASTEXITCODE -ne 0) {
        throw "Python runtime could not be started."
    }
    & $pythonExe -m py_compile (Join-Path $repoRoot "scripts\smoke_local_api.py") (Join-Path $repoRoot "scripts\soak_local_api.py")
    if ($LASTEXITCODE -ne 0) {
        throw "Python smoke/soak script syntax check failed with exit code $LASTEXITCODE"
    }

    $scriptPaths = @(
        (Join-Path $repoRoot "scripts\install_audit_broker.ps1"),
        (Join-Path $repoRoot "scripts\manage_audit_broker.ps1"),
        (Join-Path $repoRoot "scripts\smoke_windows_stack.ps1"),
        (Join-Path $repoRoot "scripts\soak_windows_stack.ps1"),
        (Join-Path $repoRoot "scripts\smoke_installed_broker.ps1"),
        (Join-Path $repoRoot "scripts\soak_installed_broker.ps1"),
        (Join-Path $repoRoot "scripts\benchmark_windows.ps1"),
        (Join-Path $repoRoot "scripts\smoke_mutation_harness.ps1"),
        (Join-Path $repoRoot "scripts\smoke_management_foundation.ps1"),
        (Join-Path $repoRoot "scripts\install_mutation_broker.ps1"),
        (Join-Path $repoRoot "scripts\manage_mutation_broker.ps1"),
        (Join-Path $repoRoot "scripts\verify_ci_windows.ps1")
    )
    foreach ($scriptPath in $scriptPaths) {
        $tokens = $null
        $parseErrors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors) | Out-Null
        if ($parseErrors.Count -gt 0) {
            throw "PowerShell syntax validation failed for $scriptPath`: $($parseErrors[0].Message)"
        }
    }

    if (-not $SkipReleaseBuild) {
        $installedBroker = Get-Service -Name "AegisAuditBroker" -ErrorAction SilentlyContinue
        if ($installedBroker -and $installedBroker.Status -eq "Running") {
            & (Join-Path $repoRoot "scripts\smoke_installed_broker.ps1")
        }
        else {
            & (Join-Path $repoRoot "scripts\smoke_windows_stack.ps1")
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Broker/gateway end-to-end smoke failed with exit code $LASTEXITCODE"
        }
    }
}
else {
    Write-Warning "Python was not found; the Python API smoke script syntax check was skipped."
}

Write-Host "AegisOS native Windows verification passed."
