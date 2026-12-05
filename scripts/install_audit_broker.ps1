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
$dataRoot = Join-Path $env:ProgramData "AegisOS\AuditBroker"
$dataDir = Join-Path $dataRoot "Audit"
$icacls = Join-Path $env:SystemRoot "System32\icacls.exe"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this installer from an elevated PowerShell window. No changes were made."
}
if (-not (Test-Path -LiteralPath $sourceExe)) {
    throw "Release broker binary not found. Build it first: cargo build --release -p aegis-audit --bin aegis-audit-broker"
}

if (-not $ClientSid) {
    $sessionId = (Get-Process -Id $PID).SessionId
    $explorer = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" |
        Where-Object { $_.SessionId -eq $sessionId } |
        Select-Object -First 1
    if (-not $explorer) {
        throw "Could not identify the interactive Windows user. Re-run with -ClientSid S-1-..."
    }
    $owner = Invoke-CimMethod -InputObject $explorer -MethodName GetOwnerSid
    if ($owner.ReturnValue -ne 0 -or -not $owner.Sid) {
        throw "Could not resolve the interactive user's SID. Re-run with -ClientSid S-1-..."
    }
    $ClientSid = $owner.Sid
}
if ($ClientSid -notmatch '^S-1-[0-9-]+$') {
    throw "ClientSid is not a valid Windows SID."
}

$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    throw "The $serviceName service already exists. Installer will not overwrite an existing service."
}
if (Test-Path -LiteralPath $programDir) {
    throw "The protected broker program directory already exists. Inspect it before reinstalling: $programDir"
}

$scmType = @'
using System;
using System.Runtime.InteropServices;
public static class AegisServiceNative {
    [DllImport("advapi32.dll", EntryPoint="OpenSCManagerW", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    public static extern IntPtr OpenSCManager(IntPtr machine, IntPtr database, uint access);
    [DllImport("advapi32.dll", EntryPoint="CreateServiceW", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    public static extern IntPtr CreateService(
        IntPtr scm, string name, string displayName, uint desiredAccess,
        uint serviceType, uint startType, uint errorControl, string binaryPath,
        string loadOrderGroup, IntPtr tagId, string dependencies,
        string serviceStartName, IntPtr password);
    [StructLayout(LayoutKind.Sequential)]
    public struct SERVICE_SID_INFO { public uint dwServiceSidType; }
    [DllImport("advapi32.dll", EntryPoint="ChangeServiceConfig2W", ExactSpelling=true, SetLastError=true)]
    public static extern bool ChangeServiceConfig2(IntPtr service, uint infoLevel, ref SERVICE_SID_INFO info);
    [DllImport("advapi32.dll", EntryPoint="DeleteService", ExactSpelling=true, SetLastError=true)]
    public static extern bool DeleteService(IntPtr service);
    [DllImport("advapi32.dll", EntryPoint="CloseServiceHandle", ExactSpelling=true, SetLastError=true)]
    public static extern bool CloseServiceHandle(IntPtr handle);
}
'@
Add-Type -TypeDefinition $scmType -ErrorAction Stop

$scm = [AegisServiceNative]::OpenSCManager([IntPtr]::Zero, [IntPtr]::Zero, 0x0002)
if ($scm -eq [IntPtr]::Zero) {
    throw "OpenSCManager failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
}

$service = [IntPtr]::Zero
$programDirCreated = $false
$dataRootCreated = -not (Test-Path -LiteralPath $dataRoot)
try {
    New-Item -ItemType Directory -Force -Path $programDir | Out-Null
    $programDirCreated = $true
    New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
    Copy-Item -LiteralPath $sourceExe -Destination $installedExe -Force

    $binaryPath = '"{0}" --service --data-dir "{1}" --client-sid {2}' -f $installedExe, $dataDir, $ClientSid
    $service = [AegisServiceNative]::CreateService(
        $scm, $serviceName, "AegisOS Audit Broker", 0xF01FF,
        0x10, 3, 1, $binaryPath, $null, [IntPtr]::Zero,
        $null, $serviceAccount, [IntPtr]::Zero
    )
    if ($service -eq [IntPtr]::Zero) {
        throw "CreateService failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }

    $serviceSidInfo = [AegisServiceNative+SERVICE_SID_INFO]::new()
    $serviceSidInfo.dwServiceSidType = 1
    if (-not [AegisServiceNative]::ChangeServiceConfig2($service, 5, [ref]$serviceSidInfo)) {
        throw "Could not enable the broker service SID: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }

    $programAcl = @(
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        ("{0}:(OI)(CI)RX" -f $serviceAccount)
    )
    & $icacls $programDir /inheritance:r /grant:r $programAcl /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not secure the broker program directory ACL." }

    $programFileAcl = @(
        "*S-1-5-18:F",
        "*S-1-5-32-544:F",
        ("{0}:RX" -f $serviceAccount)
    )
    & $icacls $installedExe /inheritance:r /grant:r $programFileAcl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not secure the broker executable ACL." }

    $dataAcl = @(
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        ("{0}:(OI)(CI)F" -f $serviceAccount)
    )
    & $icacls $dataRoot /inheritance:r /grant:r $dataAcl /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not secure the audit data root ACL." }
    & $icacls $dataDir /inheritance:r /grant:r $dataAcl /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not secure the audit data directory ACL." }

    $serviceInfo = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if (-not $serviceInfo -or $serviceInfo.StartMode -ne "Manual" -or $serviceInfo.StartName -ne $serviceAccount) {
        throw "Service registration did not retain the expected manual startup and virtual service identity."
    }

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
        [void][AegisServiceNative]::DeleteService($service)
    }
    if ($programDirCreated -and (Test-Path -LiteralPath $programDir)) {
        Remove-Item -LiteralPath $programDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($dataRootCreated -and (Test-Path -LiteralPath $dataRoot)) {
        Remove-Item -LiteralPath $dataRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    throw
}
finally {
    if ($service -ne [IntPtr]::Zero) { [void][AegisServiceNative]::CloseServiceHandle($service) }
    [void][AegisServiceNative]::CloseServiceHandle($scm)
}
