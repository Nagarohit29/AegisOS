[CmdletBinding()]
param(
    [string]$OutputPath = "",
    [switch]$SkipReleaseBuild
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$cargoExe = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"

if (-not (Test-Path -LiteralPath $cargoExe)) {
    throw "Rust Cargo was not found at $cargoExe"
}
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $repoRoot "target\benchmarks\BENCHMARK_WINDOWS.txt"
}

if (-not $SkipReleaseBuild) {
    Push-Location $repoRoot
    try {
        & $cargoExe build --release --workspace --bins
        if ($LASTEXITCODE -ne 0) {
            throw "Release build failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
}

$results = [System.Collections.Generic.List[string]]::new()
$results.Add("AegisOS release benchmark")
$results.Add(("timestamp_utc={0}" -f [DateTime]::UtcNow.ToString("o")))
$results.Add("scope=isolated temporary benchmark directories; no installed service, OS files, or D: volume")
$results.Add("")

$benchmarks = @(
    @{
        Package = "aegis-audit"
        Test = "broker_active_segment_append_scaling_benchmark"
        MetricPattern = "active_segment_records_before_append=.*append_ms="
    },
    @{
        Package = "aegis-core"
        Test = "audit_journal_long_history_append_scaling_benchmark"
        MetricPattern = "records_before_append=.*append_ms="
    },
    @{
        Package = "aegis-runtime"
        Test = "mutation_dispatch_latency_benchmark"
        MetricPattern = "mutation_dispatch_p50_us="
    },
    @{
        Package = "aegis-runtime"
        Test = "mutation_permit_latency_benchmark"
        MetricPattern = "mutation_permit_p50_us="
    },
    @{
        Package = "aegis-runtime"
        Test = "approval_lookup_scaling_benchmark"
        MetricPattern = "approval_lookup_list_total_us="
    },
    @{
        Package = "aegis-mutation-broker"
        Test = "mutation_broker_authorization_latency_benchmark"
        MetricPattern = "mutation_broker_authorization_p50_us="
    }
)

Push-Location $repoRoot
try {
    foreach ($benchmark in $benchmarks) {
        $results.Add(("benchmark={0}::{1}" -f $benchmark.Package, $benchmark.Test))
        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $output = @(& $cargoExe test --release -p $benchmark.Package --lib $benchmark.Test -- --ignored --nocapture 2>&1)
        $exitCode = $LASTEXITCODE
        $ErrorActionPreference = $previousPreference
        if ($exitCode -ne 0) {
            throw "Benchmark $($benchmark.Package)::$($benchmark.Test) failed with exit code $exitCode"
        }
        $testPattern = "^\s*test\s+.*{0}\s+\.\.\.\s+ok\s*$" -f [regex]::Escape($benchmark.Test)
        if (-not (@($output | Where-Object { [string]$_ -match $testPattern }).Count -gt 0)) {
            throw "Benchmark $($benchmark.Package)::$($benchmark.Test) did not report an executed passing test."
        }
        $metricLines = @($output | Where-Object { [string]$_ -match $benchmark.MetricPattern })
        if ($metricLines.Count -eq 0) {
            throw "Benchmark $($benchmark.Package)::$($benchmark.Test) produced no expected metric output."
        }
        foreach ($line in $output) {
            $text = [string]$line
            if ($text -match "append_ms=|records_before_append=|mutation_dispatch_p|mutation_permit_p|approval_lookup_|mutation_broker_authorization_p") {
                $results.Add($text)
            }
        }
        $results.Add("")
    }
}
finally {
    Pop-Location
}

$parent = Split-Path -Parent $OutputPath
New-Item -ItemType Directory -Force -Path $parent | Out-Null
[System.IO.File]::WriteAllLines($OutputPath, $results)
$results | ForEach-Object { Write-Host $_ }
Write-Host ("benchmark_output={0}" -f $OutputPath)
