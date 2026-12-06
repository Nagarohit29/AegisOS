[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$cargo = Get-Command cargo.exe -ErrorAction SilentlyContinue
if (-not $cargo) {
    throw "Cargo is required for deterministic CI integration checks."
}

$scriptPaths = Get-ChildItem -LiteralPath (Join-Path $repoRoot "scripts") -Filter "*.ps1" -File |
    Sort-Object FullName |
    Select-Object -ExpandProperty FullName

foreach ($scriptPath in $scriptPaths) {
    $tokens = $null
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile(
        $scriptPath,
        [ref]$tokens,
        [ref]$parseErrors
    ) | Out-Null
    if ($parseErrors.Count -gt 0) {
        throw "PowerShell syntax validation failed for $scriptPath`: $($parseErrors[0].Message)"
    }
}

$python = Get-Command python.exe -ErrorAction SilentlyContinue
if ($python) {
    $pythonScripts = @(
        (Join-Path $repoRoot "scripts\smoke_local_api.py"),
        (Join-Path $repoRoot "scripts\soak_local_api.py")
    )
    & $python.Source -m py_compile @pythonScripts
    if ($LASTEXITCODE -ne 0) {
        throw "Python syntax validation failed with exit code $LASTEXITCODE"
    }
}
else {
    throw "Python is required for deterministic CI script validation."
}

function Invoke-CargoCheck {
    param(
        [Parameter(Mandatory=$true)]
        [string[]]$Arguments,
        [Parameter(Mandatory=$true)]
        [string]$FailureMessage
    )

    & $cargo.Source @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$FailureMessage (exit code $LASTEXITCODE)"
    }
}

Push-Location $repoRoot
$probeRoot = Join-Path $env:TEMP ("aegis-ci-mutation-probe-{0}" -f ([Guid]::NewGuid().ToString("N")))
try {
    # The CI image has no installed mutation service. Build the broker and use
    # its read-only verification mode to prove the gate is disabled by default.
    Invoke-CargoCheck @("build", "--release", "-p", "aegis-mutation-broker", "--bin", "aegis-mutation-broker") "Mutation broker release build failed"
    New-Item -ItemType Directory -Force -Path $probeRoot | Out-Null
    $brokerExe = Join-Path $repoRoot "target\release\aegis-mutation-broker.exe"
    $verification = @(& $brokerExe --verify --data-dir $probeRoot 2>&1)
    if ($LASTEXITCODE -ne 0 -or -not ($verification -contains "mutation_gate=disabled_by_default")) {
        throw "Mutation broker verification did not prove the disabled-by-default gate."
    }

    Invoke-CargoCheck @("test", "-p", "aegis-mutation-broker", "--all-targets") "Mutation broker boundary tests failed"
    Invoke-CargoCheck @("test", "-p", "aegis-runtime", "session_agent::tests::service_session_returns_explicit_unsupported_result_for_desktop_action", "--lib", "--", "--exact") "Service-session UI refusal test failed"
    Invoke-CargoCheck @("test", "-p", "aegis-runtime", "environment_manager::tests::user_scope_apply_reports_new_process_requirement_and_notifies", "--lib", "--", "--exact") "Environment scope reporting test failed"
    Invoke-CargoCheck @("test", "-p", "aegis-runtime", "process_execution::tests::output_redaction_removes_secret_values", "--lib", "--", "--exact") "Secret redaction test failed"

    if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
        $aegisRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match "Aegis" -or $_.DisplayName -match "Aegis"
        })
        if ($aegisRules.Count -gt 0) {
            throw "Aegis firewall rules were found in the CI host."
        }
    }
    else {
        throw "Get-NetFirewallRule is required for the no-firewall-rule integration check."
    }

    if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        $brokerProcesses = @(Get-Process -Name "aegis-mutation-broker" -ErrorAction SilentlyContinue)
        foreach ($process in $brokerProcesses) {
            $listeners = @(Get-NetTCPConnection -State Listen -OwningProcess $process.Id -ErrorAction SilentlyContinue)
            if ($listeners.Count -gt 0) {
                throw "The mutation broker unexpectedly has a TCP listener."
            }
        }
    }
    else {
        throw "Get-NetTCPConnection is required for the no-mutation-broker-listener check."
    }
}
finally {
    Pop-Location
    if (Test-Path -LiteralPath $probeRoot) {
        Remove-Item -LiteralPath $probeRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ("Validated {0} PowerShell scripts and {1} Python scripts." -f $scriptPaths.Count, $pythonScripts.Count)
Write-Host "Validated no Aegis firewall rules, no mutation-broker TCP listener, disabled mutation gate, service-session UI refusal, environment scope reporting, and secret redaction."
