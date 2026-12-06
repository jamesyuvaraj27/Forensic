#Requires -Version 5.1
<#
.SYNOPSIS
    One-command evidence collection for a run phase (run on the HOST, as Administrator).

.DESCRIPTION
    Uses PowerShell Direct (VMBus, no network) to:
      1. copy Collect-Artifacts.ps1 + browser_paths.json into the VM,
      2. run the collection inside the VM (hashes every file there),
      3. pull the collection folder to the host evidence store,
      4. run `wmforensics ingest`, which re-hashes on the host, compares with the
         guest manifest and writes the chain-of-custody entry.
    Exit code 0 only if the host re-hash matches the guest manifest.

.EXAMPLE
    $cred = Get-Credential    # the VM's local administrator account (once per window)
    .\Invoke-Collection.ps1 -Credential $cred -RunId RUN-07 -Phase T0 -Browser chrome -Mode private -Countermeasure none -Actor "examiner"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [pscredential] $Credential,
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9_-]{1,40}$')] [string] $RunId,
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9_-]{1,20}$')] [string] $Phase,
    [Parameter(Mandatory)] [string] $Actor,
    [string] $Browser = '',
    [ValidateSet('normal', 'private', 'na')] [string] $Mode = 'na',
    [string] $Countermeasure = 'none',
    [string] $VMName = 'WMF-LAB',
    [string] $EvidenceRoot = 'C:\wmf\evidence',
    [string] $CaseDb = 'C:\wmf\case\wmf_case.db',
    [string] $CaseId = 'WMF-2026',
    [string] $Custody = 'C:\wmf\case\custody.jsonl',
    [string] $Python = (Join-Path $PSScriptRoot '..\..\.venv\Scripts\python.exe'),
    [switch] $SkipOsArtifacts
)

$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run in an elevated (Administrator) PowerShell window (PowerShell Direct needs it).'
}
if (-not (Test-Path -LiteralPath $Python)) { throw "Python not found: $Python (create the .venv first)" }
New-Item -ItemType Directory -Force -Path $EvidenceRoot, (Split-Path $CaseDb), (Split-Path $Custody) | Out-Null

$guestScript = Join-Path $PSScriptRoot 'guest\Collect-Artifacts.ps1'
$catalog = Join-Path $PSScriptRoot '..\..\src\wmforensics\discover\browser_paths.json'
$hostTarget = Join-Path $EvidenceRoot ("{0}_{1}" -f $RunId, $Phase)
if (Test-Path -LiteralPath $hostTarget) { throw "Already collected: $hostTarget" }

$session = New-PSSession -VMName $VMName -Credential $Credential
try {
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force -Path 'C:\wmf_tools' | Out-Null }
    Copy-Item -ToSession $session -Path $guestScript, $catalog -Destination 'C:\wmf_tools\' -Force

    Write-Host "[1/3] Collecting inside VM ($RunId / $Phase) ..."
    $guestOut = Invoke-Command -Session $session -ScriptBlock {
        param($r, $p, $b, $m, $c, $skipOs)
        # Windows client default policy is Restricted; allow scripts for this remote session only
        # (Process scope: nothing is written to the VM's registry, so the guest state is not changed).
        Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
        $a = @{ RunId = $r; Phase = $p; Browser = $b; Mode = $m; Countermeasure = $c }
        if ($skipOs) { $a.SkipOsArtifacts = $true }
        & 'C:\wmf_tools\Collect-Artifacts.ps1' @a
        if ($LASTEXITCODE) {
            $why = @{ 3 = 'not the prepared lab VM (run Prepare-Guest.ps1 first)'
                      4 = 'a browser or WhatsApp is still running in the VM: close it (see WARNING above)'
                      5 = 'this RunId/Phase was already collected inside the VM' }[[int]$LASTEXITCODE]
            throw "guest collection failed (exit $LASTEXITCODE): $why"
        }
    } -ArgumentList $RunId, $Phase, $Browser, $Mode, $Countermeasure, $SkipOsArtifacts.IsPresent |
        Select-Object -Last 1

    Write-Host "[2/3] Pulling $guestOut -> $hostTarget ..."
    Copy-Item -FromSession $session -Path $guestOut -Destination $EvidenceRoot -Recurse -Force
    Invoke-Command -Session $session { param($d) Remove-Item -LiteralPath $d -Recurse -Force } -ArgumentList $guestOut
}
finally {
    Remove-PSSession $session
}

Write-Host '[3/3] Verifying on host + custody log ...'
& $Python -m wmforensics ingest $hostTarget --case-db $CaseDb --case-id $CaseId --custody $Custody --actor $Actor
exit $LASTEXITCODE
