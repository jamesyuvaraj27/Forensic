# Lab setup and evidence collection

Reproducible, isolated Windows 11 lab for the wmforensics experiments. All experiments run **inside a Hyper-V VM**, never on a personal machine, and use **dedicated test accounts with dummy conversations only**.

| Script | Runs on | Purpose |
|---|---|---|
| `New-ForensicLabVM.ps1` | Host (Administrator) | Creates the VM (Gen 2, Secure Boot, vTPM, static RAM, Standard checkpoints) |
| `guest/Prepare-Guest.ps1` | Inside the VM (Administrator) | Freezes updates, disables browser background modes, enables Prefetch and process auditing, records versions |
| `guest/Collect-Artifacts.ps1` | Inside the VM (started by the host script) | Copies browser data + Windows artifacts and hashes every file |
| `Invoke-Collection.ps1` | Host (Administrator) | One command: collect in the VM → pull over PowerShell Direct → re-hash on the host → chain-of-custody entry |

Requirements: Windows 10/11 **Pro/Enterprise** host with Hyper-V enabled, ≥16 GB RAM, ≥100 GB free on the VM drive, Python 3.11+ with this project installed in `.venv`.

---

## 1. Get the Windows 11 installation ISO
Prefer **Windows 11 Enterprise Evaluation** (free, 90 days, local accounts allowed) from the Microsoft Evaluation Center. The standard Windows 11 ISO from microsoft.com also works. Record the exact build for the paper.

## 2. Create the VM (host, Administrator PowerShell)
```powershell
cd <repo>
Set-ExecutionPolicy -Scope Process Bypass
.\tools\lab\New-ForensicLabVM.ps1 -IsoPath C:\ISO\<windows11>.iso      # defaults: WMF-LAB, 4 GB RAM, 2 vCPU, 64 GB disk, C:\wmf\vm
Start-VM -Name WMF-LAB ; vmconnect localhost WMF-LAB                    # press a key to boot from DVD
```

## 3. Install Windows inside the VM
- Create a **local administrator account** (for example `labadmin`). Do **not** sign in with a personal Microsoft account.
- If setup insists on a Microsoft account, temporarily disconnect the VM's network (Hyper-V Manager → VM Settings → Network Adapter → *Not connected*), finish setup, then reconnect it to *Default Switch*.
- Decline optional telemetry and suggestions. Do not sign in to any browser or messenger yet.

## 4. Install the browsers and WhatsApp Desktop inside the VM
- Chrome, Brave and Firefox from their **official** websites. Edge is built in.
- WhatsApp from the Microsoft Store.
- Start each browser once to finish its first-run screens, then close it. Do **not** sign in to browser sync.

## 5. Freeze the VM configuration
Copy the guest scripts and the path catalogue into the VM (host, Administrator):
```powershell
foreach ($f in 'tools\lab\guest\Prepare-Guest.ps1','tools\lab\guest\Collect-Artifacts.ps1','src\wmforensics\discover\browser_paths.json') {
  Copy-VMFile -Name WMF-LAB -SourcePath (Resolve-Path $f) -DestinationPath "C:\wmf_tools\$(Split-Path $f -Leaf)" -CreateFullPath -FileSource Host
}
```
Inside the VM, in an Administrator PowerShell:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
C:\wmf_tools\Prepare-Guest.ps1        # prints the baseline (OS build, browser versions)
```
Restart the VM, log in, close every window.

## 6. Take the CLEAN checkpoint (host)
```powershell
Checkpoint-VM -Name WMF-LAB -SnapshotName CLEAN
```

## 7. Dry-run the collection (host, Administrator)
```powershell
$cred = Get-Credential        # the VM's local admin account, once per PowerShell window
.\tools\lab\Invoke-Collection.ps1 -Credential $cred -RunId DRY-00 -Phase T0 -Actor "<examiner name>"
```
Expected last line: `OK: DRY-00:T0 verified (... files, ... bytes)`.
Then restore the clean state:
```powershell
Restore-VMSnapshot -VMName WMF-LAB -Name CLEAN2 -Confirm:$false ; Start-VM -Name WMF-LAB
```

## Before every run: contamination check (host, Administrator)
On 2026-12-08 the original `CLEAN` checkpoint was found to contain a personal WhatsApp Web
session. It was replaced by `CLEAN2`: all browser data and the WhatsApp Desktop WebView2 data
were wiped, and each browser was opened once. Restoring a checkpoint does **not** remove
anything that was already in it, so check the restored VM before linking a test account:
```powershell
Invoke-Command -VMName WMF-LAB -Credential $cred -ScriptBlock {
  Get-ChildItem C:\Users -Recurse -Force -Directory -ErrorAction SilentlyContinue -Filter "*web.whatsapp*" | ForEach-Object FullName
}
```
Expected: no output. After a collection, also check that no file in a browser's WhatsApp
storage is older than the run.

---

## Evidence handling rules
- **Collect before any countermeasure**, and never reopen a collected profile in a browser.
- All browsers (and WhatsApp Desktop) must be **closed** before collecting; the collector aborts otherwise.
- Each `RunId` + `Phase` can be collected once. The host re-hash must match the guest manifest, or ingest fails and the failure is logged.
- Evidence (`C:\wmf\evidence`), the case DB and the custody log (`C:\wmf\case`) stay **outside the repository**. Never commit them.
- The collector refuses to run on a non-VM machine unless pointed at a synthetic test profile, so it cannot copy a host user's real browser data.

## Lab configuration choices to report in the paper
Static VM memory; Windows Update, Store and browser auto-updates disabled; browser background modes and Edge startup boost disabled; Prefetch enabled; process-creation auditing (Event ID 4688 with command line) enabled; Security log enlarged to 256 MB; sleep and hibernation disabled; time zone fixed.
