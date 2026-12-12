[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "broker_install_support.ps1")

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
Write-Output "Broker installer validation passed."
