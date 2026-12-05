[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("Status","Start","Stop","Restart")]
    [string]$Action
)

$ErrorActionPreference = "Stop"
$serviceName = "AegisAuditBroker"
$service = Get-Service -Name $serviceName -ErrorAction Stop

if ($Action -ne "Status") {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run service control from an elevated PowerShell window."
    }
}

switch ($Action) {
    "Status" {
        $service.Refresh()
        $details = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        [pscustomobject]@{
            Name = $service.Name
            State = $service.Status
            StartMode = $details.StartMode
            Identity = $details.StartName
            ProcessId = $details.ProcessId
        } | Format-List
    }
    "Start" {
        if ($service.Status -ne "Running") { Start-Service -Name $serviceName }
        (Get-Service -Name $serviceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
        Write-Host "AegisOS Audit Broker is running."
    }
    "Stop" {
        if ($service.Status -ne "Stopped") { Stop-Service -Name $serviceName -Force }
        (Get-Service -Name $serviceName).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
        Write-Host "AegisOS Audit Broker is stopped."
    }
    "Restart" {
        if ($service.Status -ne "Stopped") { Stop-Service -Name $serviceName -Force }
        (Get-Service -Name $serviceName).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
        Start-Service -Name $serviceName
        (Get-Service -Name $serviceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
        Write-Host "AegisOS Audit Broker restarted."
    }
}
