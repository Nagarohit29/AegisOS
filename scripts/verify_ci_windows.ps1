[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot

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

Write-Host ("Validated {0} PowerShell scripts and {1} Python scripts." -f $scriptPaths.Count, $pythonScripts.Count)
