[CmdletBinding()]
param(
    [string]$ClientSid
)

$ErrorActionPreference = "Stop"
$serviceName = "AegisMutationBroker"
$serviceAccount = "NT SERVICE\$serviceName"
$repoRoot = Split-Path -Parent $PSScriptRoot
$sourceExe = Join-Path $repoRoot "target\release\aegis-mutation-broker.exe"
$programDir = Join-Path $env:ProgramFiles "AegisOS\MutationBroker"
$installedExe = Join-Path $programDir "aegis-mutation-broker.exe"
$dataRoot = Join-Path $env:ProgramData "AegisOS\MutationBroker"
$dataDir = Join-Path $dataRoot "State"

. (Join-Path $PSScriptRoot "broker_install_support.ps1")
$ClientSid = Initialize-BrokerInstallation -SourceExe $sourceExe -ServiceName $serviceName `
    -ProgramDir $programDir -ClientSid $ClientSid -BuildCommand "cargo build --release -p aegis-mutation-broker --bin aegis-mutation-broker"
$scm = Open-BrokerServiceManager
$service = [IntPtr]::Zero
$programDirCreated = $false
$dataRootCreated = -not (Test-Path -LiteralPath $dataRoot)
$dataDirCreated = $false
try {
    New-Item -ItemType Directory -Force -Path $programDir | Out-Null
    $programDirCreated = $true
    if (-not (Test-Path -LiteralPath $dataDir)) { $dataDirCreated = $true }
    New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
    Copy-Item -LiteralPath $sourceExe -Destination $installedExe -Force

    # There is intentionally no --enable-mutation switch. Registration alone
    # never enables live-user mutation.
    # The service SID is obtained after registration and bound into the final
    # command line before the service can be started.
    $binaryPath = '"{0}" --service --data-dir "{1}" --client-sid {2} --service-sid S-1-5-80-0-0-0-0-0' -f $installedExe, $dataDir, $ClientSid
    $service = New-BrokerService -Scm $scm -ServiceName $serviceName -ServiceAccount $serviceAccount `
        -DisplayName "AegisOS Mutation Broker" -BinaryPath $binaryPath
    Enable-BrokerServiceSid -Service $service

    try {
        $serviceSid = ([Security.Principal.NTAccount]::new($serviceAccount)).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        throw "Could not resolve the registered mutation broker service SID: $($_.Exception.Message)"
    }
    if ($serviceSid -notmatch '^S-1-5-80-[0-9-]+$') {
        throw "Could not resolve the registered mutation broker service SID."
    }
    $binaryPath = '"{0}" --service --data-dir "{1}" --client-sid {2} --service-sid {3}' -f $installedExe, $dataDir, $ClientSid, $serviceSid
    $noChange = [uint32]::MaxValue
    $binaryPathPointer = [Runtime.InteropServices.Marshal]::StringToHGlobalUni($binaryPath)
    try {
        if (-not [AegisBrokerServiceNative]::ChangeServiceConfigNative(
            $service, $noChange, $noChange, $noChange, $binaryPathPointer,
            [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero,
            [IntPtr]::Zero, [IntPtr]::Zero)) {
            throw "Could not bind the registered service SID into the broker command line: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
        }
    }
    finally {
        [Runtime.InteropServices.Marshal]::FreeHGlobal($binaryPathPointer)
    }

    Protect-BrokerFiles -ProgramDir $programDir -InstalledExe $installedExe -DataRoot $dataRoot `
        -DataDir $dataDir -ServiceAccount $serviceAccount
    $registration = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    Assert-BrokerRegistration -Registration $registration -ServiceName $serviceName -ServiceAccount $serviceAccount -ServiceSid $serviceSid

    Write-Host "AegisOS Mutation Broker installed."
    Write-Host "Service: $serviceName"
    Write-Host "Identity: $serviceAccount"
    Write-Host "Startup: Manual (not started)"
    Write-Host "Program: $installedExe"
    Write-Host "Protected state: $dataDir"
    Write-Host "Named pipe: \\.\pipe\AegisOS.Mutation.v1"
    Write-Host "Mutation gate: Disabled by default; no live-user mutation enabled."
    Write-Host "No firewall rule or remote ingress was configured."
}
catch {
    if ($service -ne [IntPtr]::Zero) { [void][AegisBrokerServiceNative]::DeleteService($service) }
    if ($programDirCreated -and (Test-Path -LiteralPath $programDir)) { Remove-Item -LiteralPath $programDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($dataDirCreated -and (Test-Path -LiteralPath $dataDir)) { Remove-Item -LiteralPath $dataDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($dataRootCreated -and (Test-Path -LiteralPath $dataRoot)) { Remove-Item -LiteralPath $dataRoot -Recurse -Force -ErrorAction SilentlyContinue }
    throw
}
finally {
    if ($service -ne [IntPtr]::Zero) { [void][AegisBrokerServiceNative]::CloseServiceHandle($service) }
    [void][AegisBrokerServiceNative]::CloseServiceHandle($scm)
}
