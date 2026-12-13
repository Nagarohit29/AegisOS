[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "broker_install_support.ps1")
. (Join-Path $PSScriptRoot "audit_history_test_support.ps1")

# Exercise validation without creating services, directories or permissions.
function Assert-InstallRejection {
    param([scriptblock]$Action, [string]$Expected)
    try {
        & $Action
    }
    catch {
        if ($_.Exception.Message -notlike $Expected) { throw }
        return
    }
    throw "Expected the installer to reject the fixture ($Expected)."
}

$clientSid = "S-1-5-21-123-456-789-1001"
if ((Resolve-BrokerClientSid -ClientSid $clientSid) -cne $clientSid) {
    throw "Explicit client identity changed."
}
Assert-InstallRejection { Resolve-BrokerClientSid -ClientSid "S-1-1-0 --service" } "ClientSid is not*"

$serviceSid = "S-1-5-80-1-2-3-4-5"
foreach ($name in @("AegisAuditBroker", "AegisMutationBroker")) {
    $account = "NT SERVICE\$name"
    $registration = [pscustomobject]@{
        StartMode = "Manual"
        StartName = $account
        PathName = "broker.exe --service --client-sid $clientSid"
    }
    $params = @{ ServiceName = $name; ServiceAccount = $account; Registration = $registration }
    if ($name -eq "AegisMutationBroker") {
        Assert-InstallRejection { Assert-BrokerRegistration @params } "*service SID*"
        $params.ServiceSid = $serviceSid
        $registration.PathName += " --service-sid $serviceSid"
        Assert-InstallRejection {
            Assert-BrokerRegistration -ServiceName $name -ServiceAccount $account -Registration $registration -ServiceSid "S-1-5-80-1"
        } "*service SID*"
    }
    Assert-BrokerRegistration @params
    $registration.StartMode = "Auto"
    Assert-InstallRejection { Assert-BrokerRegistration @params } "*manual startup*"
    $registration.StartMode = "Manual"
    $registration.StartName = "LocalSystem"
    Assert-InstallRejection { Assert-BrokerRegistration @params } "*virtual service identity*"
}
$directory = [IO.FileAttributes]::Directory
$valid = [Security.AccessControl.RawSecurityDescriptor]::new("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;;FX;;;SU)")
Assert-BrokerDataParent -Attributes $directory -Descriptor $valid
Assert-InstallRejection {
    Assert-BrokerDataParent -Attributes ($directory -bor [IO.FileAttributes]::ReparsePoint) -Descriptor $valid
} "*regular directory*"
Assert-InstallRejection {
    Assert-BrokerDataParent -Attributes ([IO.FileAttributes]::Normal) -Descriptor $valid
} "*regular directory*"
foreach ($sddl in @("O:BUD:P(A;;FA;;;BA)", "O:SY")) {
    $invalid = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    Assert-InstallRejection { Assert-BrokerDataParent -Attributes $directory -Descriptor $invalid } "*untrusted owner*"
}
foreach ($rights in @("FA", "WD", "WO", "0x40", "0x4", "FW")) {
    $invalid = [Security.AccessControl.RawSecurityDescriptor]::new("O:SYD:P(A;;FA;;;SY)(A;;$rights;;;BU)")
    Assert-InstallRejection { Assert-BrokerDataParent -Attributes $directory -Descriptor $invalid } "*untrusted changes*"
}

# Exercise the native directory operation only in an elevated CI runner's
# disposable workspace. Never open the service manager or a live broker.
if ($env:GITHUB_ACTIONS -eq "true" -and $env:RUNNER_TEMP) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Initialize-BrokerNativeApi
        $parent = Join-Path $env:RUNNER_TEMP ("aegis-parent-" + [guid]::NewGuid().ToString("N"))
        $child = Join-Path $parent "TestBroker"
        New-BrokerDataDirectory -Path $parent -SharedParent
        try {
            New-BrokerDataDirectory -Path $parent -SharedParent
            New-BrokerDataDirectory -Path $child
            try {
                Assert-InstallRejection { New-BrokerDataDirectory -Path $child } "*fresh protected broker directory*"
                $acl = Get-Acl -LiteralPath $child
                if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne "S-1-5-32-544") {
                    throw "Unexpected broker directory security."
                }
                Write-Output "Protected directory creation and existing path refusal passed."
            }
            finally { [IO.Directory]::Delete($child) }
        }
        finally { [IO.Directory]::Delete($parent) }
    }
}
$first = [pscustomobject]@{ Sequence = 1; Journal = 'A'; ProtectedKeyHash = 'same' }
$second = [pscustomobject]@{ Sequence = 2; Journal = 'AB'; ProtectedKeyHash = 'same' }
Assert-TestAuditContinuity $first $second
Assert-InstallRejection { Assert-TestAuditContinuity $first $first } 'Audit history*'
$second.Journal = 'aB'
Assert-InstallRejection { Assert-TestAuditContinuity $first $second } 'Audit history*'
$second.Journal = 'AB'
$second.ProtectedKeyHash = 'changed'
Assert-InstallRejection { Assert-TestAuditContinuity $first $second } 'Audit history*'
Write-Output "Broker installer validation passed."
