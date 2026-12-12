[CmdletBinding()]
param(
    [string]$ClientSid
)

$ErrorActionPreference = "Stop"
$serviceName = "AegisAuditBroker"
$serviceAccount = "NT SERVICE\$serviceName"
$repoRoot = Split-Path -Parent $PSScriptRoot
$sourceExe = Join-Path $repoRoot "target\release\aegis-audit-broker.exe"
$programDir = Join-Path $env:ProgramFiles "AegisOS\AuditBroker"
$installedExe = Join-Path $programDir "aegis-audit-broker.exe"

. (Join-Path $PSScriptRoot "broker_install_support.ps1")
$ClientSid = Initialize-BrokerInstallation -SourceExe $sourceExe -ServiceName $serviceName `
    -ProgramDir $programDir -ClientSid $ClientSid -BuildCommand "cargo build --release -p aegis-audit --bin aegis-audit-broker"
$scm = Open-BrokerServiceManager
$service = [IntPtr]::Zero
$programDirCreated = $false
$data = $null
try {
    $data = New-BrokerDataTree -Broker "Audit"
    $dataDir = $data.Directory
    New-Item -ItemType Directory -Path $programDir | Out-Null
    $programDirCreated = $true
    Copy-Item -LiteralPath $sourceExe -Destination $installedExe -Force

    $binaryPath = '"{0}" --service --data-dir "{1}" --client-sid {2}' -f $installedExe, $dataDir, $ClientSid
    $service = New-BrokerService -Scm $scm -ServiceName $serviceName -ServiceAccount $serviceAccount `
        -DisplayName "AegisOS Audit Broker" -BinaryPath $binaryPath
    Enable-BrokerServiceSid -Service $service

    Protect-BrokerFiles -ProgramDir $programDir -InstalledExe $installedExe -DataRoot $data.Root `
        -DataDir $dataDir -ServiceAccount $serviceAccount
    $registration = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    Assert-BrokerRegistration -Registration $registration -ServiceName $serviceName -ServiceAccount $serviceAccount

    Write-Host "AegisOS Audit Broker installed."
    Write-Host "Service: $serviceName"
    Write-Host "Identity: $serviceAccount"
    Write-Host "Startup: Manual (not started)"
    Write-Host "Program: $installedExe"
    Write-Host "Protected data: $dataDir"
    Write-Host "Named pipe: \\.\pipe\AegisOS.Audit.v1"
    Write-Host "No firewall rule or remote ingress was configured."
}
catch {
    if ($service -ne [IntPtr]::Zero) {
        [void][AegisBrokerServiceNative]::DeleteService($service)
    }
    if ($programDirCreated -and (Test-Path -LiteralPath $programDir)) {
        Remove-Item -LiteralPath $programDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $data -and (Test-Path -LiteralPath $data.Root)) {
        Remove-Item -LiteralPath $data.Root -Recurse -Force -ErrorAction SilentlyContinue
    }
    throw
}
finally {
    if ($service -ne [IntPtr]::Zero) { [void][AegisBrokerServiceNative]::CloseServiceHandle($service) }
    [void][AegisBrokerServiceNative]::CloseServiceHandle($scm)
}
