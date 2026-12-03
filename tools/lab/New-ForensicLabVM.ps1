#Requires -Version 5.1
<#
.SYNOPSIS
    Create the isolated Hyper-V lab VM for wmforensics experiments (run on the HOST, as Administrator).

.DESCRIPTION
    Generation 2 VM with Secure Boot + virtual TPM (required by Windows 11), STATIC memory
    (so RAM dumps have a fixed, comparable size), automatic checkpoints disabled, and
    Standard checkpoints (they include memory, so a CLEAN checkpoint restores in seconds).

.EXAMPLE
    .\New-ForensicLabVM.ps1 -IsoPath C:\ISO\Win11_Enterprise_Eval.iso
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $IsoPath,
    [string] $Name = 'WMF-LAB',
    [string] $VmRoot = 'C:\wmf\vm',
    [ValidateRange(2048, 16384)] [int] $MemoryMB = 4096,
    [ValidateRange(40, 256)] [int] $DiskGB = 64,
    [ValidateRange(1, 8)] [int] $Cpu = 2,
    [string] $SwitchName = 'Default Switch'
)

$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated (Administrator) PowerShell window.'
}
if (-not (Test-Path -LiteralPath $IsoPath)) { throw "ISO not found: $IsoPath" }
if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "A VM named '$Name' already exists." }
if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    throw "Virtual switch '$SwitchName' not found. Available: $((Get-VMSwitch).Name -join ', ')"
}

$drive = (Split-Path -Qualifier ([IO.Path]::GetFullPath($VmRoot))).TrimEnd(':')
$freeGB = [math]::Round((Get-PSDrive -Name $drive).Free / 1GB)
if ($freeGB -lt 100) { throw "Only $freeGB GB free on ${drive}: - at least 100 GB recommended." }

New-Item -ItemType Directory -Force -Path $VmRoot | Out-Null
$vhd = Join-Path $VmRoot "$Name\$Name.vhdx"

Write-Host "Creating VM '$Name' ($MemoryMB MB RAM, $Cpu vCPU, $DiskGB GB dynamic disk) in $VmRoot ..."
New-VM -Name $Name -Generation 2 -MemoryStartupBytes ($MemoryMB * 1MB) -Path $VmRoot `
       -NewVHDPath $vhd -NewVHDSizeBytes ($DiskGB * 1GB) -SwitchName $SwitchName | Out-Null

Set-VMMemory    -VMName $Name -DynamicMemoryEnabled $false
Set-VMProcessor -VMName $Name -Count $Cpu
Add-VMDvdDrive  -VMName $Name -Path $IsoPath
$dvd = Get-VMDvdDrive -VMName $Name
Set-VMFirmware  -VMName $Name -FirstBootDevice $dvd -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
Set-VMKeyProtector -VMName $Name -NewLocalKeyProtector
Enable-VMTPM    -VMName $Name
Set-VM -Name $Name -AutomaticCheckpointsEnabled $false -CheckpointType Standard `
       -AutomaticStopAction ShutDown -AutomaticStartAction Nothing
Enable-VMIntegrationService -VMName $Name -Name 'Guest Service Interface'

Write-Host ''
Write-Host "VM '$Name' created." -ForegroundColor Green
Write-Host 'Next:'
Write-Host "  1. Start-VM -Name $Name ; vmconnect localhost $Name   (press a key to boot from DVD)"
Write-Host '  2. Install Windows 11 with a LOCAL account (see tools\lab\README.md).'
Write-Host '  3. Inside the VM: install browsers + WhatsApp Desktop, then run guest\Prepare-Guest.ps1.'
Write-Host "  4. On the host:   Checkpoint-VM -Name $Name -SnapshotName CLEAN"
