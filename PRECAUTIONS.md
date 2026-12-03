# Precautions Checklist: Testing & Implementation

Project: Digital Forensic Framework for Web-Based Messaging Applications
Read this **before every implementation phase and before every experiment run.**

---

## 0. Scope rule
- [ ] Work is **offline only**: analyse artifacts already on our own lab machines.
- [ ] No component connects to WhatsApp or Telegram live servers. The base paper's server-dependent Salt retrieval is cited as prior work, not implemented.
- [ ] Where offline decryption is not possible, report "encrypted record present, metadata recovered".

## 1. Legal and ethical
- [ ] Use **only our own test accounts and devices** (dedicated test SIMs). Never use anyone else's account.
- [ ] Use **only scripted dummy conversations** and stock images. No real personal content.
- [ ] Get written consent from anyone outside the team who takes part.
- [ ] Ask the guide whether institutional ethics approval or an NOC is required.
- [ ] Never run the tool on a real case or a third-party device. It is a research prototype.
- [ ] The paper includes an "Ethics & Legal Scope" section.

## 2. Lab isolation
- [ ] All experiments run inside **VMs** (Hyper-V/VirtualBox), never on the host or a personal machine.
- [ ] Restore a **clean snapshot** before every run.
- [ ] Turn off browser and OS auto-updates in the VM, and record browser, app and Windows build versions for each run.
- [ ] Install anti-forensic cleaners (CCleaner, BleachBit) **only in the VM** and decline bundled offers.

## 3. Evidence integrity
- [ ] **Never reopen a collected profile in a browser** (doing so rewrites LevelDB/SQLite and destroys deleted records).
- [ ] Order: close the browser, copy or image the profile, compute SHA-256, analyse a **working copy** only.
- [ ] Hash before and after analysis to prove the tool changes nothing. Open sources read-only.
- [ ] Keep the chain-of-custody log (who, what, when, which snapshot, hash).
- [ ] Record the VM time zone and clock offset, and normalise all timestamps to UTC.

## 4. Data handling and the repository
- [ ] Treat RAM dumps, profile copies and extracted key material as sensitive.
- [ ] `.gitignore` excludes `evidence/`, `dumps/`, `*.raw`, `*.E01`, `*.mem` and profile folders. **Never commit real profiles or dumps.**
- [ ] Redact phone numbers, account IDs and faces from screenshots in the paper and slides.
- [ ] Store large evidence files on an encrypted drive outside the repository.

## 5. Tool safety and licences
- [ ] Add antivirus exclusions for forensic tools **only inside the VM**.
- [ ] Download tools only from official sources and record their hashes.
- [ ] Check licences before reusing code (e.g. dissect is AGPL; KAPE and CCleaner have commercial-use terms). Release our code under MIT or Apache-2.0.

## 6. Validity of the experiments
- [ ] Record the **ground truth** (every message and file, with exact send time) **before** each run.
- [ ] Run each configuration **at least 3 times** and report the mean and variation.
- [ ] Change one factor at a time and keep the same procedure order every time.
- [ ] Record negative results too ("nothing survived" is a finding).
- [ ] Collect at fixed delays (T+0, T+1h, T+24h), because LevelDB compaction removes deleted records over time.

## 7. Academic and publication integrity
- [ ] Every author makes a real contribution; the students run and understand the experiments and the writing.
- [ ] Cite the base paper and every tool. Paraphrase everything and keep the similarity score low.
- [ ] Don't overclaim: say "integrity-preserving", not "admissible", and "tested on versions X–Y".
- [ ] Don't submit to more than one conference at a time. Confirm the venue is IEEE Xplore-indexed.

---

### Per-run quick checklist (copy into each experiment log)
```
Run ID:            Date/Time (UTC):          Operator:
VM snapshot:       Windows build:            Browser + version:
App + version:     Mode (normal/private):    Countermeasure:
Ground-truth file: Collection delay (T+?):   Source SHA-256:
Post-analysis SHA-256 matches source? [ ]    Notes:
```
