# Shared by the audit and mutation broker installers. Loading this file
# declares functions only. Neither service is installed or started here.
function Resolve-BrokerClientSid {
    param([string]$ClientSid)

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

    return $ClientSid
}

function Initialize-BrokerInstallation {
    param(
        [Parameter(Mandatory=$true)][string]$SourceExe,
        [Parameter(Mandatory=$true)][string]$BuildCommand,
        [Parameter(Mandatory=$true)][string]$ServiceName,
        [Parameter(Mandatory=$true)][string]$ProgramDir,
        [string]$ClientSid
    )

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this installer from an elevated PowerShell window. No changes were made."
    }
    if (-not (Test-Path -LiteralPath $SourceExe)) {
        throw "Release broker binary not found. Build it first: $BuildCommand"
    }
    $ClientSid = Resolve-BrokerClientSid -ClientSid $ClientSid
    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($existing) {
        throw "The $serviceName service already exists. Installer will not overwrite an existing service."
    }
    if (Test-Path -LiteralPath $programDir) {
        throw "The protected broker program directory already exists. Inspect it before reinstalling: $programDir"
    }

    return $ClientSid
}

function Open-BrokerServiceManager {
    $scmType = @'
using System;
using System.Runtime.InteropServices;
public static class AegisBrokerServiceNative {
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
    [DllImport("advapi32.dll", EntryPoint="ChangeServiceConfigW", ExactSpelling=true, SetLastError=true)]
    public static extern bool ChangeServiceConfigNative(
        IntPtr service, uint serviceType, uint startType, uint errorControl,
        IntPtr binaryPathName, IntPtr loadOrderGroup, IntPtr tagId,
        IntPtr dependencies, IntPtr serviceStartName, IntPtr password,
        IntPtr displayName);
    [DllImport("advapi32.dll", EntryPoint="DeleteService", ExactSpelling=true, SetLastError=true)]
    public static extern bool DeleteService(IntPtr service);
    [DllImport("advapi32.dll", EntryPoint="CloseServiceHandle", ExactSpelling=true, SetLastError=true)]
    public static extern bool CloseServiceHandle(IntPtr handle);
}
'@
    Add-Type -TypeDefinition $scmType -ErrorAction Stop
    $scm = [AegisBrokerServiceNative]::OpenSCManager([IntPtr]::Zero, [IntPtr]::Zero, 0x0002)
    if ($scm -eq [IntPtr]::Zero) {
        throw "OpenSCManager failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }

    return $scm
}

function New-BrokerService {
    param(
        [Parameter(Mandatory=$true)][IntPtr]$Scm,
        [Parameter(Mandatory=$true)][string]$ServiceName,
        [Parameter(Mandatory=$true)][string]$DisplayName,
        [Parameter(Mandatory=$true)][string]$BinaryPath,
        [Parameter(Mandatory=$true)][string]$ServiceAccount
    )

    $service = [AegisBrokerServiceNative]::CreateService(
        $scm, $serviceName, $DisplayName, 0xF01FF,
        0x10, 3, 1, $binaryPath, $null, [IntPtr]::Zero,
        $null, $serviceAccount, [IntPtr]::Zero
    )
    if ($service -eq [IntPtr]::Zero) {
        throw "CreateService failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }

    return $service
}

function Enable-BrokerServiceSid {
    param([Parameter(Mandatory=$true)][IntPtr]$Service)

    $serviceSidInfo = [AegisBrokerServiceNative+SERVICE_SID_INFO]::new()
    $serviceSidInfo.dwServiceSidType = 1
    if (-not [AegisBrokerServiceNative]::ChangeServiceConfig2($service, 5, [ref]$serviceSidInfo)) {
        throw "Could not enable the broker service SID: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
}

function Protect-BrokerFiles {
    param(
        [Parameter(Mandatory=$true)][string]$ProgramDir,
        [Parameter(Mandatory=$true)][string]$InstalledExe,
        [Parameter(Mandatory=$true)][string]$DataRoot,
        [Parameter(Mandatory=$true)][string]$DataDir,
        [Parameter(Mandatory=$true)][string]$ServiceAccount
    )

    $icacls = Join-Path $env:SystemRoot "System32\icacls.exe"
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
    if ($LASTEXITCODE -ne 0) { throw "Could not secure the broker data root ACL." }
    & $icacls $dataDir /inheritance:r /grant:r $dataAcl /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not secure the broker data directory ACL." }
}

function Assert-BrokerRegistration {
    param(
        [Parameter(Mandatory=$true)][string]$ServiceName,
        [Parameter(Mandatory=$true)][string]$ServiceAccount,
        [Parameter(Mandatory=$true)][AllowNull()][object]$Registration,
        [string]$ServiceSid
    )
    if (-not $Registration -or $Registration.StartMode -ne "Manual" -or $Registration.StartName -ne $serviceAccount) {
        throw "Service registration did not retain the expected manual startup and virtual service identity."
    }
    if ($ServiceName -eq "AegisMutationBroker" -and
        (-not $ServiceSid -or $Registration.PathName -notmatch ('(?:^|\s)' + [regex]::Escape("--service-sid $ServiceSid") + '(?:\s|$)'))) {
        throw "Service registration did not retain the mutation broker service SID."
    }
}
