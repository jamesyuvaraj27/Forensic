#Requires -Version 5.1
<#
.SYNOPSIS
    Freeze and configure the lab VM before the CLEAN checkpoint (run INSIDE the VM, as Administrator).

.DESCRIPTION
    Run this AFTER Chrome, Brave, Firefox and WhatsApp Desktop are installed (Edge is built in).
    It refuses to run on a physical machine. It:
      * sets the time zone (default India Standard Time),
      * disables Windows Update, Microsoft Store auto-updates and all four browsers' auto-updates,
      * disables browser background modes / Edge startup boost (no browser process left running),
      * makes sure Prefetch (SysMain) is enabled,
      * enables process-creation auditing (Event ID 4688 + command line) and enlarges the Security log,
      * disables sleep/hibernation (stable runs, no hiberfil.sys),
      * records OS and browser versions to C:\wmf_tools\guest_baseline.json,
      * writes C:\wmf_tools\WMF_LAB_VM.marker, which Collect-Artifacts.ps1 requires.
    Every change is a lab-configuration choice and must be reported in the paper's experimental setup.
#>
[CmdletBinding()]
param(
    [string] $TimeZoneId = 'India Standard Time',
    [switch] $NoProcessAuditing
)

$ErrorActionPreference = 'Stop'

$cs = Get-CimInstance Win32_ComputerSystem
if (-not ($cs.Model -eq 'Virtual Machine' -and $cs.Manufacturer -eq 'Microsoft Corporation')) {
    throw "Refusing to run: this does not look like a Hyper-V VM (Model='$($cs.Model)'). Run it inside the lab VM only."
}
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated (Administrator) PowerShell window inside the VM.'
}

function Set-Policy([string] $Path, [string] $Name, [int] $Value) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

Write-Host '[1/7] Time zone'
Set-TimeZone -Id $TimeZoneId

Write-Host '[2/7] Windows Update + Store auto-update off'
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 1
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' 'AutoDownload' 2
Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
Set-Service  wuauserv -StartupType Disabled

Write-Host '[3/7] Browser auto-update + background modes off'
Set-Policy 'HKLM:\SOFTWARE\Policies\Google\Update' 'UpdateDefault' 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Google\Update' 'AutoUpdateCheckPeriodMinutes' 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' 'UpdateDefault' 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' 'AutoUpdateCheckPeriodMinutes' 0
Set-Policy 'HKLM:\SOFTWARE\Policies\BraveSoftware\Update' 'UpdateDefault' 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox' 'DisableAppUpdate' 1
Set-Policy 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'BackgroundModeEnabled' 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'BackgroundModeEnabled' 0
Set-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'StartupBoostEnabled' 0
Set-Policy 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave' 'BackgroundModeEnabled' 0

Write-Host '[4/7] Prefetch on'
Set-Policy 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' 'EnablePrefetcher' 3
Set-Service SysMain -StartupType Automatic
Start-Service SysMain -ErrorAction SilentlyContinue

Write-Host '[5/7] Event logging'
if (-not $NoProcessAuditing) {
    & auditpol.exe /set /subcategory:"Process Creation" /success:enable | Out-Null
    Set-Policy 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
}
& wevtutil.exe sl Security /ms:268435456

Write-Host '[6/7] Power: no sleep, no hibernation'
& powercfg.exe /change standby-timeout-ac 0
& powercfg.exe /change monitor-timeout-ac 0
& powercfg.exe /hibernate off

Write-Host '[7/7] Recording baseline versions'
$catalogPath = Join-Path $PSScriptRoot 'browser_paths.json'
$versions = [ordered]@{}
if (Test-Path $catalogPath) {
    $catalog = Get-Content $catalogPath -Raw | ConvertFrom-Json
    foreach ($b in $catalog.browsers) {
        if ($b.exe -and (Test-Path $b.exe)) { $versions[$b.id] = (Get-Item $b.exe).VersionInfo.ProductVersion }
    }
}
$wa = Get-AppxPackage -Name '*WhatsAppDesktop*' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($wa) { $versions['whatsapp_desktop'] = "$($wa.Version)" }
$os = Get-CimInstance Win32_OperatingSystem
$baseline = [ordered]@{
    recorded_at_utc    = (Get-Date).ToUniversalTime().ToString('o')
    os                 = $os.Caption
    os_build           = "$($os.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"
    time_zone          = (Get-TimeZone).Id
    process_auditing   = (-not $NoProcessAuditing)
    browser_versions   = $versions
}
New-Item -ItemType Directory -Force -Path 'C:\wmf_tools' | Out-Null
$json = $baseline | ConvertTo-Json -Depth 4
[IO.File]::WriteAllText('C:\wmf_tools\guest_baseline.json', $json, (New-Object Text.UTF8Encoding $false))
[IO.File]::WriteAllText('C:\wmf_tools\WMF_LAB_VM.marker', "wmforensics lab VM prepared $((Get-Date).ToUniversalTime().ToString('o'))", (New-Object Text.UTF8Encoding $false))
$json

Write-Host ''
Write-Host 'Guest prepared. Restart the VM once, log in, close all apps, then on the HOST run:' -ForegroundColor Green
Write-Host '  Checkpoint-VM -Name WMF-LAB -SnapshotName CLEAN'
