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

& (Join-Path $PSScriptRoot "test_gateway_runners.ps1")
& (Join-Path $PSScriptRoot "test_broker_install.ps1")

$mutationInstaller = Get-Content -Raw (Join-Path $repoRoot "scripts\install_mutation_broker.ps1")
if ($mutationInstaller -match '& \$scExe config') {
    throw "Mutation broker installation must not reconfigure the service through sc.exe config."
}
if ($mutationInstaller -notmatch 'ChangeServiceConfigNative') {
    throw "Mutation broker installation must use the native ChangeServiceConfig API."
}
if ($mutationInstaller -notmatch 'StringToHGlobalUni' -or $mutationInstaller -notmatch 'FreeHGlobal') {
    throw "Mutation broker installation must pass the binary path through an explicitly allocated native string."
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
    & $python.Source -E -s -B (Join-Path $repoRoot "scripts\test_gateway_clients.py")
    if ($LASTEXITCODE -ne 0) {
        throw "Gateway client regression tests failed with exit code $LASTEXITCODE"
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

$knownAegisExecutableNames = @(
    "aegis-audit-broker.exe",
    "aegis-agentd.exe",
    "aegis-mutation-broker.exe",
    "aegisctl.exe"
)
$knownAegisExecutablePaths = @(
    [System.IO.Path]::GetFullPath((Join-Path $repoRoot "target\release\aegis-audit-broker.exe")),
    [System.IO.Path]::GetFullPath((Join-Path $repoRoot "target\release\aegis-agentd.exe")),
    [System.IO.Path]::GetFullPath((Join-Path $repoRoot "target\release\aegis-mutation-broker.exe")),
    [System.IO.Path]::GetFullPath((Join-Path $repoRoot "target\release\aegisctl.exe"))
)

function Test-AegisProgramPath {
    param([AllowNull()][string]$ProgramPath)

    if ([string]::IsNullOrWhiteSpace($ProgramPath)) {
        return $false
    }
    $trimmed = $ProgramPath.Trim().Trim('"')
    $leaf = [System.IO.Path]::GetFileName($trimmed)
    if ($knownAegisExecutableNames -contains $leaf) {
        return $true
    }
    try {
        return $knownAegisExecutablePaths -contains [System.IO.Path]::GetFullPath($trimmed)
    }
    catch {
        return $false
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
    $installedBrokerExe = Join-Path $env:ProgramFiles "AegisOS\MutationBroker\aegis-mutation-broker.exe"
    $allowedBrokerPaths = @($brokerExe, $installedBrokerExe) | ForEach-Object {
        [System.IO.Path]::GetFullPath($_)
    }
    $verification = @(& $brokerExe --verify --data-dir $probeRoot 2>&1)
    if ($LASTEXITCODE -ne 0 -or -not ($verification -contains "mutation_gate=disabled_by_default")) {
        throw "Mutation broker verification did not prove the disabled-by-default gate."
    }

    Invoke-CargoCheck @("test", "-p", "aegis-mutation-broker", "--all-targets") "Mutation broker boundary tests failed"
    Invoke-CargoCheck @("test", "-p", "aegis-runtime", "session_agent::tests::service_session_returns_explicit_unsupported_result_for_desktop_action", "--lib", "--", "--exact") "Service-session UI refusal test failed"
    Invoke-CargoCheck @("test", "-p", "aegis-runtime", "environment_manager::tests::user_scope_apply_reports_new_process_requirement_and_notifies", "--lib", "--", "--exact") "Environment scope reporting test failed"
    Invoke-CargoCheck @("test", "-p", "aegis-runtime", "process_execution::tests::output_redaction_removes_secret_values", "--lib", "--", "--exact") "Secret redaction test failed"

    $firewallRuleCommand = Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue
    $firewallApplicationCommand = Get-Command Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
    if (-not $firewallRuleCommand -or -not $firewallApplicationCommand) {
        throw "Firewall rule and application-filter cmdlets are required for the no-firewall-rule integration check."
    }
    try {
        $firewallRules = @(Get-NetFirewallRule -ErrorAction Stop)
        foreach ($rule in $firewallRules) {
            if ($rule.Name -match "Aegis" -or $rule.DisplayName -match "Aegis") {
                throw "Aegis firewall rules were found in the CI host."
            }
            $applicationFilters = @(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop)
            foreach ($filter in $applicationFilters) {
                if (Test-AegisProgramPath ([string]$filter.Program)) {
                    throw "A firewall application filter references an Aegis executable."
                }
            }
        }
    }
    catch {
        if ($_.Exception.Message -match "Aegis firewall rules|Aegis executable") {
            throw
        }
        throw "Firewall inspection failed closed: $($_.Exception.Message)"
    }

    $tcpCommand = Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue
    $processCommand = Get-Command Get-CimInstance -ErrorAction SilentlyContinue
    if (-not $tcpCommand -or -not $processCommand) {
        throw "Get-NetTCPConnection and Get-CimInstance are required for the no-listener integration check."
    }
    try {
        $mutationServices = @(Get-CimInstance Win32_Service -Filter "Name='AegisMutationBroker'" -ErrorAction Stop)
        foreach ($service in $mutationServices) {
            $matchesAllowedPath = $false
            foreach ($allowedPath in $allowedBrokerPaths) {
                if (-not [string]::IsNullOrWhiteSpace($service.PathName) -and $service.PathName -match [regex]::Escape($allowedPath)) {
                    $matchesAllowedPath = $true
                    break
                }
            }
            if (-not $matchesAllowedPath) {
                throw "The installed mutation service does not reference the expected release or protected installed broker binary."
            }
        }
        $brokerProcesses = @(Get-CimInstance Win32_Process -Filter "Name='aegis-mutation-broker.exe'" -ErrorAction Stop)
        foreach ($process in $brokerProcesses) {
            if ([string]::IsNullOrWhiteSpace($process.ExecutablePath)) {
                throw "The mutation broker executable path could not be verified."
            }
            if (-not (Test-AegisProgramPath ([string]$process.ExecutablePath))) {
                throw "A mutation broker process is running from an unexpected executable path."
            }
            $listeners = @(Get-NetTCPConnection -State Listen -OwningProcess ([int]$process.ProcessId) -ErrorAction Stop)
            if ($listeners.Count -gt 0) {
                throw "The mutation broker unexpectedly has a TCP listener."
            }
        }
    }
    catch {
        if ($_.Exception.Message -match "unexpectedly has a TCP listener|expected release or protected installed broker|unexpected executable path|executable path could not") {
            throw
        }
        throw "Process and TCP inspection failed closed: $($_.Exception.Message)"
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
