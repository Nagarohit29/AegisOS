[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("Status","Start","Stop","Restart","Rollback")]
    [string]$Action
)

$ErrorActionPreference = "Stop"
$serviceName = "AegisMutationBroker"
$programDir = Join-Path $env:ProgramFiles "AegisOS\MutationBroker"
$dataRoot = Join-Path $env:ProgramData "AegisOS\MutationBroker"
$scExe = Join-Path $env:SystemRoot "System32\sc.exe"

if ($Action -ne "Status") {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run mutation broker service control from an elevated PowerShell window."
    }
}

$service = Get-Service -Name $serviceName -ErrorAction Stop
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
            MutationGate = "DisabledByDefault"
            NetworkListener = "None"
        } | Format-List
    }
    "Start" {
        if ($service.Status -ne "Running") { Start-Service -Name $serviceName }
        (Get-Service -Name $serviceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
        Write-Host "AegisOS Mutation Broker is running with the mutation gate disabled."
    }
    "Stop" {
        if ($service.Status -ne "Stopped") { Stop-Service -Name $serviceName -Force }
        (Get-Service -Name $serviceName).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
        Write-Host "AegisOS Mutation Broker is stopped."
    }
    "Restart" {
        if ($service.Status -ne "Stopped") { Stop-Service -Name $serviceName -Force }
        (Get-Service -Name $serviceName).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
        Start-Service -Name $serviceName
        (Get-Service -Name $serviceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
        Write-Host "AegisOS Mutation Broker restarted with the mutation gate disabled."
    }
    "Rollback" {
        if ($service.Status -ne "Stopped") { Stop-Service -Name $serviceName -Force }
        (Get-Service -Name $serviceName).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
        & $scExe delete $serviceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not remove the $serviceName service registration." }
        Start-Sleep -Milliseconds 250
        if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
            throw "The $serviceName service registration still exists; protected files were not removed."
        }
        if (Test-Path -LiteralPath $programDir) { Remove-Item -LiteralPath $programDir -Recurse -Force }
        if (Test-Path -LiteralPath $dataRoot) { Remove-Item -LiteralPath $dataRoot -Recurse -Force }
        Write-Host "AegisOS Mutation Broker registration and protected data were rolled back."
    }
}
