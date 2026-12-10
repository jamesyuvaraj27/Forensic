#Requires -Version 5.1
<#
.SYNOPSIS
    Collect browser and Windows artifacts for one run phase (runs INSIDE the lab VM).

.DESCRIPTION
    Copies (never modifies) browser data directories listed in browser_paths.json plus,
    unless -SkipOsArtifacts, Prefetch files, Jump Lists, exported event logs and SRUM.
    Then writes:
        collection.json  run metadata + OS/browser versions
        manifest.json    SHA-256 of every collected file (format read by wmforensics)
    Prints the output folder path as the last line.

    Safety: it runs against the real user profile ONLY inside the prepared lab VM
    (a Hyper-V VM that carries the marker file written by Prepare-Guest.ps1).
    Anywhere else it refuses unless -UserProfileRoot points at a synthetic test
    folder, so it can never copy a real user's browser data by accident.
    All browsers must be closed; the script aborts if any browser process is running.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9_-]{1,40}$')] [string] $RunId,
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9_-]{1,20}$')] [string] $Phase,
    [string] $Browser = '',
    [ValidateSet('normal', 'private', 'na')] [string] $Mode = 'na',
    [string] $Countermeasure = 'none',
    [string] $OutRoot = 'C:\wmf_out',
    [string] $CatalogPath = (Join-Path $PSScriptRoot 'browser_paths.json'),
    [string] $UserProfileRoot = '',
    [string] $LabMarker = 'C:\wmf_tools\WMF_LAB_VM.marker',
    [switch] $SkipOsArtifacts,
    [switch] $SkipProcessCheck
)

$ErrorActionPreference = 'Stop'
$CollectorVersion = '1.0.1'

# --- safety guard: must be first ---------------------------------------------------
$cs = if (Test-Path -LiteralPath $LabMarker) { Get-CimInstance Win32_ComputerSystem }
$isVm = ($cs.Model -eq 'Virtual Machine' -and $cs.Manufacturer -eq 'Microsoft Corporation')
$isLab = $isVm -and (Test-Path -LiteralPath $LabMarker)
# Write-Warning (not only stderr) so the reason also reaches the host through PowerShell Direct.
function Stop-Collection([int] $Code, [string] $Message) {
    Write-Warning $Message
    [Console]::Error.WriteLine($Message)
    exit $Code
}
if (-not $isLab -and -not $UserProfileRoot) {
    Stop-Collection 3 'Refusing to run outside the prepared lab VM without -UserProfileRoot (would copy real browser data).'
}
if (-not $isLab -and -not $SkipOsArtifacts) {
    Stop-Collection 3 'Refusing host OS collection outside the prepared lab VM.'
}
if (-not $UserProfileRoot) { $UserProfileRoot = $env:USERPROFILE }

$warnings = New-Object System.Collections.Generic.List[string]

if (-not $SkipProcessCheck) {
    $names = 'chrome', 'msedge', 'brave', 'firefox', 'WhatsApp*'
    $running = @(Get-Process -Name $names -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name -Unique)
    # Windows 11 always runs msedgewebview2 for Widgets/Search/Copilot; only WhatsApp's own WebView2 matters.
    $waWebView = Get-CimInstance Win32_Process -Filter "Name = 'msedgewebview2.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like '*WhatsApp*' } | Select-Object -First 1
    if ($waWebView) { $running += 'msedgewebview2 (WhatsApp)' }
    if ($running) {
        Stop-Collection 4 "Close these first (files would be locked/changing): $($running -join ', ')"
    }
}

$catalog = Get-Content -LiteralPath $CatalogPath -Raw | ConvertFrom-Json
$out = Join-Path $OutRoot ("{0}_{1}" -f $RunId, $Phase)
if (Test-Path -LiteralPath $out) {
    Stop-Collection 5 "Output folder already exists: $out (each run phase is collected once)"
}
New-Item -ItemType Directory -Force -Path $out | Out-Null
$collectedAt = (Get-Date).ToUniversalTime().ToString('o')

function Invoke-Robocopy([string] $Src, [string] $Dst, [string[]] $ExcludeDirs, [string[]] $Files) {
    $rcArgs = @($Src, $Dst) + $(if ($Files) { $Files } else { @() }) +
            @('/E', '/COPY:DAT', '/DCOPY:T', '/R:1', '/W:1', '/XJ', '/NFL', '/NDL', '/NP', '/NJH', '/NJS')
    if ($ExcludeDirs) { $rcArgs += '/XD'; $rcArgs += $ExcludeDirs }
    & robocopy.exe @rcArgs | Out-Null
    return $LASTEXITCODE   # 0-7 = success, >= 8 = failure
}

# --- browsers ------------------------------------------------------------------------
$appData = @{ LOCALAPPDATA = 'AppData\Local'; APPDATA = 'AppData\Roaming' }
$copied = [ordered]@{}
foreach ($b in $catalog.browsers) {
    $src = Join-Path (Join-Path $UserProfileRoot $appData[$b.base]) ($b.path -replace '/', '\')
    if (-not (Test-Path -LiteralPath $src)) { continue }
    $dst = Join-Path $out ("browsers\" + $b.id)
    $skip = @()
    if ($b.engine -in @('chromium', 'webview2')) { $skip = @($catalog.chromium_skip_dirs) }
    $rc = Invoke-Robocopy $src $dst $skip $null
    $copied[$b.id] = $rc
    if ($rc -ge 8) { $warnings.Add("robocopy failed for $($b.id) (exit $rc)") }
}

# --- Windows artifacts (needs Administrator) -----------------------------------------
if (-not $SkipOsArtifacts) {
    $osOut = Join-Path $out 'os'
    $rc = Invoke-Robocopy 'C:\Windows\Prefetch' (Join-Path $osOut 'prefetch') $null @('*.pf')
    if ($rc -ge 8) { $warnings.Add("Prefetch copy failed (exit $rc)") }
    $recent = Join-Path $UserProfileRoot 'AppData\Roaming\Microsoft\Windows\Recent'
    foreach ($jl in 'AutomaticDestinations', 'CustomDestinations') {
        $p = Join-Path $recent $jl
        if (Test-Path -LiteralPath $p) { [void](Invoke-Robocopy $p (Join-Path $osOut "jumplists\$jl") $null $null) }
    }
    $evtxOut = Join-Path $osOut 'evtx'
    New-Item -ItemType Directory -Force -Path $evtxOut | Out-Null
    foreach ($log in 'Security', 'System', 'Application') {
        & wevtutil.exe epl $log (Join-Path $evtxOut "$log.evtx") 2>$null
        if ($LASTEXITCODE -ne 0) { $warnings.Add("event log export failed: $log") }
    }
    $srumOut = Join-Path $osOut 'srum'
    New-Item -ItemType Directory -Force -Path $srumOut | Out-Null
    & esentutl.exe /y 'C:\Windows\System32\sru\SRUDB.dat' /vss /d (Join-Path $srumOut 'SRUDB.dat') | Out-Null
    if ($LASTEXITCODE -ne 0) { $warnings.Add('SRUM copy failed (needs Administrator + VSS)') }
}

# --- manifest (same format as wmforensics.core.hashing.Manifest) -------------------
# .NET SHA-256 on a read-only stream: no dependency on the Get-FileHash cmdlet, which
# fails in some environments (e.g. PowerShell 7 module paths leaking into 5.1).
function Get-Sha256Hex([string] $Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $bytes = $sha.ComputeHash($fs)
        return -join ($bytes | ForEach-Object { $_.ToString('x2') })
    } finally {
        $fs.Dispose()
        $sha.Dispose()
    }
}

$files = New-Object System.Collections.Generic.List[object]
$skipped = New-Object System.Collections.Generic.List[string]
$prefix = (Resolve-Path -LiteralPath $out).ProviderPath.TrimEnd('\') + '\'
foreach ($f in (Get-ChildItem -LiteralPath $out -Recurse -File -Force | Sort-Object FullName)) {
    $rel = $f.FullName.Substring($prefix.Length) -replace '\\', '/'
    try {
        $files.Add([ordered]@{
            path      = $rel
            size      = [long]$f.Length
            mtime_utc = $f.LastWriteTimeUtc.ToString('o')
            sha256    = (Get-Sha256Hex $f.FullName)
        })
    } catch {
        $skipped.Add($rel)
        $warnings.Add("hash failed for ${rel}: $($_.Exception.Message)")
    }
}
$manifest = [ordered]@{
    root           = $out
    created_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    algorithm      = 'sha256'
    version        = 1
    files          = $files.ToArray()
    skipped        = $skipped.ToArray()
}

# --- versions + metadata -------------------------------------------------------------
$versions = [ordered]@{}
foreach ($b in $catalog.browsers) {
    if ($b.exe -and (Test-Path -LiteralPath $b.exe)) {
        $versions[$b.id] = (Get-Item -LiteralPath $b.exe).VersionInfo.ProductVersion
    }
}
try {
    $wa = Get-AppxPackage -Name '*WhatsAppDesktop*' -ErrorAction Stop | Select-Object -First 1
    if ($wa) { $versions['whatsapp_desktop'] = "$($wa.Version)" }
} catch {
    $warnings.Add("could not query WhatsApp Desktop version: $($_.Exception.Message)")
}
$os = if ($isLab) {
    Get-CimInstance Win32_OperatingSystem
} else {
    [pscustomobject]@{ Caption = 'Windows (synthetic profile)'; BuildNumber = [Environment]::OSVersion.Version.Build }
}

$meta = [ordered]@{
    run_id            = $RunId
    phase             = $Phase
    browser           = $Browser
    mode              = $Mode
    countermeasure    = $Countermeasure
    collected_at_utc  = $collectedAt
    collector_version = $CollectorVersion
    is_vm             = $isVm
    is_lab_vm         = $isLab
    hostname          = $env:COMPUTERNAME
    user              = $env:USERNAME
    os                = $os.Caption
    os_build          = "$($os.BuildNumber)"
    time_zone         = [System.TimeZoneInfo]::Local.Id
    browser_versions  = $versions
    copied            = $copied
    os_artifacts      = (-not $SkipOsArtifacts)
    files_hashed      = $files.Count
    files_skipped     = $skipped.Count
    warnings          = $warnings.ToArray()
}

$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText((Join-Path $out 'manifest.json'), (ConvertTo-Json -InputObject $manifest -Depth 5), $utf8)
[IO.File]::WriteAllText((Join-Path $out 'collection.json'), (ConvertTo-Json -InputObject $meta -Depth 5), $utf8)

foreach ($w in $warnings) { Write-Warning $w }
Write-Output $out
