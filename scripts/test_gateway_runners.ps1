# Offline checks only. No installed broker, network listener or service control.
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "gateway_test_support.ps1")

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

# Read the duration validator without invoking the installed-service runner.
$runner = Get-Command (Join-Path $PSScriptRoot 'soak_installed_broker.ps1')
$validator = @($runner.Parameters['DurationSeconds'].Attributes |
    Where-Object { $_ -is [System.Management.Automation.ValidateScriptAttribute] })
if ($validator.Count -ne 1) { throw "Missing soak duration validator." }
$accepted = @(60, 61, 119, 180, 600 | Where-Object $validator[0].ScriptBlock)
if (($accepted -join ',') -ne '60,180,600') { throw "Unexpected soak duration validation." }
$broker = [pscustomobject]@{ WorkingSet64 = 8MB; PrivateMemorySize64 = 3MB; Threads = @(1, 2) }
$gateway = [pscustomobject]@{ WorkingSet64 = 9MB; PrivateMemorySize64 = 6MB; Threads = @(1) }
$sample = New-AegisResourceSample ([Diagnostics.Stopwatch]::new()) $broker $gateway 1.25 3.75
if ($sample.BrokerWorkingSetMB -ne 8 -or $sample.GatewayWorkingSetMB -ne 9 -or
    $sample.BrokerPrivateMB -ne 3 -or $sample.GatewayPrivateMB -ne 6 -or
    $sample.BrokerThreads -ne 2 -or $sample.GatewayThreads -ne 1 -or
    $sample.BrokerCpuSeconds -ne 1.25 -or $sample.GatewayCpuSeconds -ne 3.75) {
    throw "Incorrect soak resource accounting."
}
Write-Host "Gateway runner checks passed."
