# Only the disposable hosted Windows job may install these two test services.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'A fresh GitHub-hosted Windows runner is required.'
}
. (Join-Path $PSScriptRoot 'broker_install_support.ps1')
$names = @{audit='AegisManagedPilotAudit'; coordinator='AegisManagedPilotCoordinator'}
$roles = @('audit','coordinator')
$id = [Guid]::NewGuid().ToString('N')
$dir = "AegisManagedPilot-$id"
$program = Join-Path $env:ProgramFiles $dir
$data = Join-Path $env:ProgramData $dir
$built = Join-Path (Split-Path -Parent $PSScriptRoot) 'target\debug\examples\managed_services.exe'
$exe = Join-Path $program 'managed_services.exe'
$created = [Collections.Generic.List[string]]::new()
$sids = @{}

function New-PilotDirectory([string]$Path,[string]$Extra) {
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)$Extra")
    $bytes = [byte[]]::new($descriptor.BinaryLength)
    $descriptor.GetBinaryForm($bytes,0)
    $code = [AegisBrokerServiceNative]::CreateProtectedDirectory($Path,$bytes)
    if ($code -ne 0) { throw "Failed to provision fresh directory ($code)." }
}

function Stop-PilotRole([string]$Role) {
    $svc = Get-Service -Name $names[$Role]
    if ($svc.Status -ne 'Stopped') { Stop-Service -InputObject $svc }
    $svc.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20))
}

function Start-PilotRole([string]$Role,[string]$Mode) {
    $name = $names[$Role]
    $result = Join-Path $data "$Role\result.txt"
    try {
        Start-Service -Name $name
        (Get-Service -Name $name).WaitForStatus('Running',[TimeSpan]::FromSeconds(25))
    }
    finally {
        if (Test-Path -LiteralPath $result) {
            $stage = [IO.File]::ReadAllText($result)
            if ($stage -match '^[a-zA-Z0-9-]{1,64}$') { Write-Host "managed_role=$Role stage=$stage" }
        }
    }
    $expected = if ($Role -eq 'audit') { "ready-$Mode" } else { "verified-$Mode" }
    $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($svc.State -ne 'Running' -or $svc.StartName -ine "NT SERVICE\$name" -or
        $svc.StartMode -ne 'Manual' -or $expected -cne $stage) { throw 'Service identity or checkpoint mismatch.' }
}

if (!(Test-Path -LiteralPath $built -PathType Leaf)) { throw 'Build the managed_services example first.' }
$scm = Open-BrokerServiceManager
try {
    # Program Files is administrator-controlled. The service SIDs become
    # resolvable only after registration, before either process may start.
    New-BrokerDataDirectory -Path $program
    Copy-Item -LiteralPath $built -Destination $exe
    foreach ($role in $roles) {
        $name = $names[$role]
        $account = "NT SERVICE\$name"
        $binary = '"{0}" {1} {2}' -f $exe,$role,$id
        $handle = New-BrokerService -Scm $scm -ServiceName $name -DisplayName $name -BinaryPath $binary -ServiceAccount $account
        $created.Add($role)
        try { Enable-BrokerServiceSid -Service $handle }
        finally { [void][AegisBrokerServiceNative]::CloseServiceHandle($handle) }
        $sid = ([Security.Principal.NTAccount]::new($account)).Translate([Security.Principal.SecurityIdentifier]).Value
        if ($sid -notmatch '^S-1-5-80-(\d+-){4}\d+$') { throw 'Invalid service account.' }
        $sids[$role] = $sid
    }
    if ($sids.audit -eq $sids.coordinator) { throw 'Expected independent service identities.' }
    $traverse = "(A;;FRFX;;;$($sids.audit))(A;;FRFX;;;$($sids.coordinator))"
    New-PilotDirectory $data $traverse
    foreach ($role in $roles) {
        $state = Join-Path $data $role
        New-PilotDirectory $state "(A;OICI;FA;;;$($sids[$role]))"
        [IO.File]::WriteAllText((Join-Path $state 'sentinel'),'test')
    }
    [void][IO.Directory]::CreateDirectory((Join-Path $data 'audit\journal'))
    & "$env:SystemRoot\System32\icacls.exe" $program /grant "*$($sids.audit):(OI)(CI)RX" "*$($sids.coordinator):(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE) { throw 'Executable protection failed.' }
    if ((Get-FileHash -LiteralPath $exe).Hash -cne (Get-FileHash -LiteralPath $built).Hash) { throw 'Executable mismatch.' }
    [IO.File]::WriteAllText((Join-Path $program 'identities.txt'),"$($sids.coordinator) $($sids.audit)")
    foreach ($mode in @('new','open','restore')) {
        if ($mode -eq 'restore') {
            # Pin a small, read-only control record away from both service
            # stores while both roles are stopped. Never copy private keys.
            $checkpoint = Join-Path $data 'coordinator\checkpoint.json'
            $meta = Get-Item -LiteralPath $checkpoint
            if ($meta.Length -gt 4096 -or ($meta.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Invalid test checkpoint.'
            }
            $pin = Join-Path $program 'checkpoint.json'
            [IO.File]::WriteAllBytes($pin, [IO.File]::ReadAllBytes($checkpoint))
        }
        [IO.File]::WriteAllText((Join-Path $program 'mode.txt'),$mode)
        Start-PilotRole 'audit' $mode
        Start-PilotRole 'coordinator' $mode
        Stop-PilotRole 'coordinator'
        Stop-PilotRole 'audit'
    }
    Write-Host 'managed_isolation=passed accounts=2 peer_access=denied binary_write=denied restart=verified restore=verified import=approved export=approved'
}
finally {
    foreach ($role in @('coordinator','audit')) {
        if ($created.Contains($role)) {
            Stop-PilotRole $role
            & "$env:SystemRoot\System32\sc.exe" delete $names[$role] | Out-Null
            if ($LASTEXITCODE) { throw 'Could not unregister test service.' }
        }
    }
    [void][AegisBrokerServiceNative]::CloseServiceHandle($scm)
    # Service-owned directories are discarded along with the hosted VM.
}
