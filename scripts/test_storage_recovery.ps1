# Only run on a fresh hosted VM. No path, drive letter or disk number is accepted.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'Storage recovery requires a disposable GitHub-hosted machine.'
}
$root = [IO.Directory]::CreateTempSubdirectory('AegisDisk-')
$staging = $root.FullName
if ($staging -cnotmatch '^[A-Z]:\\[a-zA-Z0-9_.\\ -]+$' -or
    ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Invalid virtual disk staging directory.'
}
$image = Join-Path $staging 'recovery.vhdx'
$commands = Join-Path $staging 'create.txt'
$label = 'AEGIS-' + [guid]::NewGuid().ToString('N').Substring(0, 24)

function Get-RecoveryDisk {
    $mounted = Get-DiskImage -ImagePath $image
    if (!$mounted.Attached -or $mounted.ImagePath -ine $image) { throw 'Unexpected disk image.' }
    $disks = @($mounted | Get-Disk)
    if ($disks.Count -ne 1) { throw 'Ambiguous virtual disk.' }
    $disk = $disks[0]
    if ($disk.IsBoot -ne $false -or $disk.IsSystem -ne $false -or
        $null -eq $disk.Number -or $disk.Size -ne 64MB -or
        [int]$disk.CimInstanceProperties['BusType'].Value -ne 15) {
        throw 'Expected a 64 MiB file-backed virtual disk.'
    }
    return $disk
}

$attached = $false
try {
    # DiskPart creates only an image. No selection or formatting by disk number.
    if (Test-Path -LiteralPath $image) { throw 'Image already exists.' }
    Set-Content -LiteralPath $commands -Encoding ascii -Value ('create vdisk file="{0}" maximum=64 type=fixed' -f $image)
    & "$env:SystemRoot\System32\diskpart.exe" /s $commands
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $image -PathType Leaf)) {
        throw 'Could not create the test image.'
    }
    Mount-DiskImage -ImagePath $image -StorageType VHDX -Access ReadWrite -NoDriveLetter
    $attached = $true
    $disk = Get-RecoveryDisk
    if ($disk.PartitionStyle -ne 'RAW' -or $disk.NumberOfPartitions -ne 0) { throw 'Disk is not empty.' }
    Initialize-Disk -InputObject $disk -PartitionStyle MBR
    $initialized = Get-RecoveryDisk
    if ($initialized.Number -ne $disk.Number -or $initialized.PartitionStyle -ne 'MBR') { throw 'Unexpected partition table.' }
    $part = $initialized | New-Partition -UseMaximumSize -AssignDriveLetter
    $drive = [string]$part.DriveLetter
    if ($drive -cnotmatch '^[D-Z]$' -or ($drive + ':') -eq $env:SystemDrive -or
        $part.DiskNumber -ne (Get-RecoveryDisk).Number -or $part.Size -gt 64MB -or $part.Size -lt 32MB) {
        throw 'Invalid test partition.'
    }
    $null = Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel $label -Confirm:$false
    $vol = Get-Volume -DriveLetter $drive
    if ((Get-Partition -DriveLetter $drive).DiskNumber -ne (Get-RecoveryDisk).Number -or
        $vol.FileSystemLabel -cne $label -or $vol.FileSystem -ne 'NTFS' -or $vol.Size -gt 64MB) {
        throw 'Invalid test volume.'
    }
    $env:AEGIS_TEST_VOLUME = $drive
    $env:AEGIS_TEST_LABEL = $label
    $result = & cargo test --locked --release -p aegis-audit --test disk_full -- --ignored --exact recovers_after_real_volume_write_failure --nocapture
    $rc = $LASTEXITCODE
    $result | Write-Output
    if ($rc -ne 0 -or !($result -match 'storage_recovery=passed')) { throw 'Storage recovery was not verified.' }
}
finally {
    $env:AEGIS_TEST_VOLUME = $null
    $env:AEGIS_TEST_LABEL = $null
    if ($attached) { Dismount-DiskImage -ImagePath $image }
    # Only these two literal files in the generated directory. Never walk the volume.
    if ((Get-Item -LiteralPath $staging).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Staging directory changed.'
    }
    [IO.File]::Delete($image)
    [IO.File]::Delete($commands)
    [IO.Directory]::Delete($staging, $false)
}
