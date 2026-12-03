# Implementation Plan
## Digital Forensic Framework for Automated Artifact Recovery and Anti-Forensic Resistance Testing of Web-Based Messaging Applications

> Before any phase: read [PRECAUTIONS.md](PRECAUTIONS.md). Track status in [PROGRESS.md](PROGRESS.md).
> Scope rule: **offline analysis of our own lab artifacts only.** No component connects to messaging platforms' live servers.

---

## 1. Decisions (and why)

### 1.1 "Model": no machine-learning model
This project needs **no ML model and no training.** Forensic tools must be deterministic, explainable and repeatable (NIST SP 800-86, ISO/IEC 27037), and reviewers and courts both prefer that. The "models" this project uses are a **process model** and an **experimental model**:

| Model type | Selected | Why |
|---|---|---|
| Forensic process model | **NIST SP 800-86**: Collection → Examination → Analysis → Reporting | Widely cited standard; it maps 1:1 onto the framework's modules |
| Evidence-handling model | **ISO/IEC 27037**: identification, collection, acquisition, preservation | Backs the SHA-256 and chain-of-custody claims |
| Experimental model | **Full-factorial controlled experiment** (browser × app × mode × countermeasure × delay), 3 repetitions | Gives defensible, quantitative results, which the base paper lacks |
| Timeline model | **Super-timeline** (all sources normalised to UTC, then merged and correlated) | Standard practice (plaso/Timesketch style) |
| Data model | **Unified Evidence Record** (section 4.3) | The "normalise" requirement from the abstract |

### 1.2 Methodology
1. **Differential (black-box) artifact analysis.** Take a clean snapshot, run a scripted activity, then acquire and diff against the clean state. Everything that changed belongs to the app. This is how the storage map is built per browser and app without any network interference.
2. **Ground-truth comparison.** Every experiment has a known list of messages and files with exact times, and recovered evidence is scored against it.
3. **Countermeasure injection.** Apply one anti-forensic action per run, then measure survival.
4. **Temporal decay.** Acquire at T+0, T+1h and T+24h to measure LevelDB compaction and overwrite effects.
5. **Cross-source correlation.** Validate messenger timestamps against OS artifacts (Prefetch, Jump Lists, browser History, SRUM, EVTX).

### 1.3 Datasets
No public dataset covers web messengers × browsers × anti-forensics, so **we build one, and that dataset is itself a contribution.**

| Dataset | Source | Use |
|---|---|---|
| **DS-1 Ground-Truth Corpus** (primary) | Self-generated in the lab with our own test accounts and scripted dummy conversations | All ARR/ESR metrics |
| **DS-2 Clean Baselines** | Snapshot images of each browser with no messenger activity | False-positive control |
| **DS-3 Parser Validation** | NIST CFReDS images (cfreds.nist.gov) and our own known-answer fixtures | Prove the parsers are correct |
| **DS-4 Release Set** | Sanitised, synthetic-only subset of DS-1 (no keys, no real identifiers) | Reproducibility; publish on Zenodo/GitHub after review |

**DS-1 content per run (fixed script):** 50 text messages (short, long, emoji, Unicode/Telugu), 10 images, 3 videos, 3 PDFs/DOCX, 3 voice notes, 2 deleted-for-everyone messages, 1 group chat (3 members), 1 forwarded message, 1 reply/quote. Each item is logged with its UTC send time in `ground_truth/<run_id>.csv`.

### 1.4 Tech stack (final)
| Layer | Choice |
|---|---|
| Language | Python 3.11+ |
| Chromium storage | `ccl_chromium_reader` (primary), `dfindexeddb` (cross-validation) |
| Firefox storage | `sqlite3` + `python-snappy` + `dfindexeddb --format firefox` (only a subset of types is supported; verify and extend) |
| Cache / Service Worker | `ccl_chromium_reader` cache + Cache Storage modules; Firefox `cache2` parser |
| Windows artifacts | `libscca-python` (Prefetch), `python-evtx` (EVTX), `LnkParse3` + `olefile` (Jump Lists), SRUM via `dissect.esedb` or `pyesedb`. Eric Zimmerman tools for cross-validation |
| Memory (private mode) | Volatility 3, WinPmem / Magnet RAM Capture (acquisition in VM), YARA string/pattern search |
| Carving | bulk_extractor, PhotoRec |
| Hashing | `hashlib` SHA-256 (+ optional SHA-1 for legacy compatibility) |
| CLI | `typer` |
| Storage | SQLite (case DB) + CSV/JSONL exports |
| Report | Jinja2 → HTML; WeasyPrint → PDF; plaso-compatible CSV for Timesketch |
| Dashboard (optional, for the viva) | Streamlit |
| Tests | `pytest`, `pytest-cov`, known-answer fixtures |
| Lab | Hyper-V or VirtualBox; Windows 11 23H2/24H2 + Windows 10 22H2 VMs; snapshots |
| Baselines for comparison | Hindsight, Autopsy, manual DevTools inspection |

### 1.5 Targets
| Dimension | Minimum (MVP) | Full |
|---|---|---|
| Browsers | Chrome, Edge, Firefox | + Brave, + WhatsApp Desktop (WebView2) |
| Apps | WhatsApp Web | + Telegram Web (K and A) |
| Modes | Normal, Private | same |
| Countermeasures | none, browser clear-cache, clear-all-site-data, logout, BleachBit | + CCleaner, profile deletion |
| Delays | T+0, T+24h | + T+1h |
| OS sources | Browser History, Prefetch, Jump Lists | + SRUM, EVTX |

> **New finding to exploit:** WhatsApp for Windows moved from the native UWP app to a **WebView2 (Chromium) wrapper of WhatsApp Web**, starting with beta 2.2569.0.0 (July 2025). The base paper's UWP analysis may therefore be outdated, and the new desktop app's storage should be browser-style (LevelDB/IndexedDB under an `EBWebView` folder). Verify this in Phase 1. If confirmed, it is a strong novelty point for the paper.

---

## 2. Architecture

```
          ┌──────────── wmforensics (CLI / Streamlit) ────────────┐
Source ──►│ 1 acquire   → hash ledger + custody log               │
(image,   │ 2 discover  → browser profiles per user               │
 folder,  │ 3 parse     → leveldb | idb_firefox | localstorage |  │
 RAM)     │               cache | service_worker | history | mem   │
          │ 4 apps      → plugins: whatsapp_web, telegram_web,     │
          │               whatsapp_desktop_webview2                │
          │ 5 crypto    → offline-only: identifies encrypted       │
          │               records, decrypts only where all key     │
          │               material is present in the evidence      │
          │ 6 os        → prefetch | jumplist | evtx | srum         │
          │ 7 normalise → Unified Evidence Record (SQLite)         │
          │ 8 timeline  → merge, UTC, correlation rules            │
          │ 9 report    → HTML/PDF, CSV, Timesketch, hash ledger   │
          └────────────────────────────────────────────────────────┘
```

### 2.1 Repository layout
```
DigitalForensic/
├─ PRECAUTIONS.md  IMPLEMENTATION_PLAN.md  PROGRESS.md  CLAUDE.md
├─ docs/                     # paper drafts, figures, storage maps
├─ lab/                      # VM setup notes, run procedure, per-run logs
├─ ground_truth/             # scripted conversation plans + per-run CSVs (dummy data only)
├─ src/wmforensics/
│  ├─ cli.py
│  ├─ core/        (hashing.py, custody.py, models.py, config.py, case_db.py)
│  ├─ acquire/     (folder.py, image.py)
│  ├─ discover/    (chromium.py, firefox.py, webview2.py)
│  ├─ parsers/     (leveldb_idb.py, firefox_idb.py, localstorage.py,
│  │                cache_chromium.py, cache_firefox.py, service_worker.py,
│  │                history.py, memory.py)
│  ├─ apps/        (base.py, whatsapp_web.py, telegram_web.py, schemas/*.yaml)
│  ├─ crypto/      (detect.py, offline_decrypt.py)
│  ├─ os_artifacts/(prefetch.py, jumplist.py, evtx.py, srum.py)
│  ├─ timeline/    (merge.py, correlate.py)
│  ├─ eval/        (metrics.py, score_run.py)
│  └─ report/      (html.py, templates/)
├─ tests/          (fixtures/ synthetic only, test_*.py)
├─ evidence/       ← gitignored
└─ dumps/          ← gitignored
```

### 2.2 Unified Evidence Record
```
artifact_id, case_id, run_id, source_path, source_sha256,
browser, browser_version, profile, app, app_version, private_mode,
artifact_type (message|media|contact|chat|session|cache|history|os_event),
record_state (live|deleted|carved|memory),
timestamp_utc, timestamp_source, sender, receiver, chat_id,
content_preview, media_path, media_sha256, encrypted (bool), decrypted (bool),
extractor, extractor_version, extracted_at_utc, record_sha256
```

---

## 3. Phased, step-wise plan

Effort assumes **1 lead developer + 4 students, part-time**. Each step lists its **Deliverable (D)** and **Done when (✓)**.

### PHASE 0: Foundation (Week 1)  · Precautions §0, §4, §5, §7
| # | Step | D / ✓ |
|---|---|---|
| 0.1 | Analyse base paper and abstract | D: analysis ✓ done |
| 0.2 | Write precautions and the project CLAUDE.md | D: PRECAUTIONS.md ✓ done |
| 0.3 | Write the implementation plan and progress tracker | D: this file ✓ done |
| 0.4 | Confirm team, deadlines, target conference, lab hardware | ✓ answers recorded in PROGRESS.md |
| 0.5 | Initialise git repo, `.gitignore`, `pyproject.toml`, layout from 2.1, CI with pytest | ✓ `pytest` runs green on an empty suite |
| 0.6 | Core: `hashing.py`, `custody.py`, `models.py` (Unified Evidence Record), `case_db.py` | ✓ unit tests pass; hash ledger written for a sample folder |
| 0.7 | Revise the abstract wording ("integrity-preserving", add History/SRUM, offline scope) | ✓ guide approves |

### PHASE 1: Lab and artifact mapping (Weeks 2–3)  · Precautions §0, §1, §2, §3
| # | Step | D / ✓ |
|---|---|---|
| 1.1 | Build Windows 11 VM; install Chrome, Edge, Brave, Firefox, WhatsApp Desktop; disable auto-updates; snapshot `CLEAN` | D: `lab/VM_SETUP.md` with versions |
| 1.2 | Get test SIMs/accounts (WhatsApp ×2, Telegram ×2), dummy data only | ✓ accounts logged in `lab/ACCOUNTS.md` (no secrets) |
| 1.3 | Write the conversation script for DS-1 (section 1.3) | D: `ground_truth/script_v1.csv` |
| 1.4 | **Differential mapping run** per browser × app: clean snapshot → login → script → close → acquire → diff | D: `docs/storage_map.md` (paths, DB/store names, key names per version) |
| 1.5 | Compare against the base paper's map (model-storage, wawc_db_enc, Local Storage keys) and note what changed in current versions | D: "version delta" table for the paper |
| 1.6 | Map the WebView2 WhatsApp Desktop storage location | D: section in storage_map.md |
| 1.7 | Private-mode pilot: what is on disk vs. in RAM after closing | D: pilot notes |

### PHASE 2: Parsers and normaliser (Weeks 3–6)  · Precautions §0, §3, §4, §5
| # | Step | D / ✓ |
|---|---|---|
| 2.1 | `discover/`: locate profiles for all 4 browsers + WebView2, per Windows user | ✓ finds all profiles on the lab image |
| 2.2 | `parsers/leveldb_idb.py` (Chromium IndexedDB, **including deleted records**) | ✓ matches dfindexeddb output on fixtures |
| 2.3 | `parsers/localstorage.py` (Chromium LevelDB + Firefox `ls`) | ✓ known-answer test |
| 2.4 | `parsers/firefox_idb.py` (SQLite + snappy + structured clone subset) | ✓ known-answer test |
| 2.5 | `parsers/cache_*.py` + `service_worker.py` (HTTP cache, Cache Storage, SW registrations) | ✓ recovers the test images from cache |
| 2.6 | `parsers/history.py` (Chromium History, Firefox places.sqlite) | ✓ web.whatsapp.com / web.telegram.org visits extracted |
| 2.7 | `apps/whatsapp_web.py` with a version-keyed `schemas/whatsapp_web.yaml` | ✓ chats, contacts, message metadata, media references extracted |
| 2.8 | `apps/telegram_web.py` (K + A clients) | ✓ dialogs and messages extracted |
| 2.9 | `crypto/detect.py`: flag encrypted records and report what key material is or isn't present offline | ✓ each record tagged encrypted/plain |
| 2.10 | Normalise everything to the Unified Evidence Record + CSV/JSONL export | ✓ one case DB per run |

### PHASE 3: OS artifacts and timeline (Weeks 6–8)  · Precautions §3, §5
| # | Step | D / ✓ |
|---|---|---|
| 3.1 | Prefetch parser (browser executables: run count, last 8 run times) | ✓ matches PECmd |
| 3.2 | Jump Lists (AutomaticDestinations for browsers) | ✓ matches JLECmd |
| 3.3 | EVTX (logon/logoff 4624/4634, system boot/shutdown; 4688 when auditing is enabled in the lab) | ✓ matches EvtxECmd |
| 3.4 | SRUM (per-application network usage) | ✓ matches SrumECmd |
| 3.5 | `timeline/merge.py`: UTC normalisation, super-timeline | ✓ sorted unified timeline |
| 3.6 | `timeline/correlate.py` rules: message time inside a browser-run window; History visit near the message; network bytes in the same SRUM interval | ✓ correlation precision computed on DS-1 |

### PHASE 4: Memory and carving (Weeks 7–9)  · Precautions §2, §3, §4
| # | Step | D / ✓ |
|---|---|---|
| 4.1 | RAM acquisition procedure for private-mode runs (inside the VM, before and after the browser closes) | D: `lab/MEMORY_PROCEDURE.md` |
| 4.2 | `parsers/memory.py`: Volatility 3 process listing + YARA/string search for ground-truth markers | ✓ recovery rate from RAM measured |
| 4.3 | Carving after cleaners (bulk_extractor/PhotoRec on the VM disk) | ✓ carved items scored against DS-1 |

### PHASE 5: Experiments (Weeks 9–12)  · Precautions §0, §1, §2, §3, §6
| # | Step | D / ✓ |
|---|---|---|
| 5.1 | Freeze tool version (`v0.9`) and all app/browser versions | ✓ versions table |
| 5.2 | Write `lab/RUN_PROCEDURE.md` (exact steps per run) + per-run log template | ✓ dry run by 2 people gives the same result |
| 5.3 | Run the matrix: MVP = 3 browsers × 1 app × 2 modes × 5 countermeasures × 2 delays × 3 reps = **180 acquisitions** (≈ 3 weeks across 4 people with snapshots) | D: `evidence/` + `lab/runs/*.md` |
| 5.4 | `eval/score_run.py`: compute ARR, ESR, DSR, timeline MAE, correlation precision, processing time | D: `results/*.csv` |
| 5.5 | Run the baselines (Hindsight, Autopsy) on the same images | D: comparison table |

### PHASE 6: Reporting, hardening and release (Weeks 12–13)  · Precautions §4, §5
| # | Step | D / ✓ |
|---|---|---|
| 6.1 | HTML/PDF report with hash ledger, custody log, timeline | ✓ report for one full case |
| 6.2 | Self-integrity test: hash sources before and after a full run | ✓ 100% match |
| 6.3 | Test coverage ≥ 70% on parsers; README; MIT/Apache licence | ✓ CI green |
| 6.4 | Prepare DS-4 sanitised release set | ✓ reviewed for secrets and identifiers |

### PHASE 7: Paper (Weeks 12–16)  · Precautions §1, §7
| # | Step | D / ✓ |
|---|---|---|
| 7.1 | Pick a venue (section 6) and fetch the IEEE conference template | ✓ venue + deadline in PROGRESS.md |
| 7.2 | Figures: architecture, storage-map table, **ESR heat map**, timeline example, baseline comparison | D: `docs/figures/` |
| 7.3 | Write: Abstract, Introduction, Related Work, Methodology, Framework, Experimental Setup, Results, Discussion & Limitations, Ethics, Conclusion | D: draft v1 |
| 7.4 | Internal review by the guide, plagiarism check, revise | ✓ similarity within the institution's limit |
| 7.5 | Submit | ✓ submission ID recorded |

---

## 4. Evaluation metrics
| Metric | Definition |
|---|---|
| **ARR** (Artifact Recovery Rate) | recovered ground-truth items ÷ total ground-truth items (per artifact type) |
| **ESR** (Evidence Survival Rate) | items recovered after a countermeasure ÷ items recovered in the no-countermeasure run |
| **DSR** (Decryption Success Rate) | encrypted items decrypted offline ÷ encrypted items found (report honestly; may be low) |
| **Timeline MAE** | mean absolute error (s) between reconstructed and ground-truth times |
| **Correlation precision** | correct cross-source links ÷ proposed links |
| **Integrity** | % of sources whose SHA-256 is unchanged after analysis (target 100%) |
| **Throughput** | seconds per profile / per GB |

Statistics: mean ± SD over 3 repetitions. Use the Wilcoxon signed-rank test to compare countermeasures and the comparison with baselines.

**Headline figure:** an ESR heat map (browser × countermeasure), faceted by mode and delay.

---

## 5. Risk register
| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| App schemas changed since the base paper | High | Medium | Differential mapping in Phase 1; version-keyed YAML schemas; publish the version delta |
| Offline decryption not achievable for current versions | High | Medium | DSR is reported honestly; the paper's contribution is recovery and survival, not decryption |
| Private mode leaves almost nothing | High | Low | Measure RAM; a negative result is still a finding |
| Firefox IDB parsing is incomplete in libraries | Medium | Medium | Extend the structured-clone decoder for the types we observe; cross-check in DevTools |
| Test accounts get restricted | Medium | Medium | Normal manual use only; no automation bots; spare SIM |
| Schedule slip | Medium | High | MVP first; Brave/Telegram/SRUM are add-ons |
| Conference deadline too close | High (ISDFS) | Medium | See section 6: two-track plan |

---

## 6. Venue strategy
- **IEEE ISDFS** (International Symposium on Digital Forensics and Security) is the best topical fit and IEEE Xplore-bound. Aggregator listings show a **2027 deadline around 31 Jan 2027** (unverified; check the official site). From 3 Dec 2026 that is about 8 weeks, which is feasible **only for a reduced paper** (Chrome + Firefox, WhatsApp Web, normal/private, 3 countermeasures, T+0).
- **Recommended:** two tracks. (A) If the team can commit full-time, submit the reduced paper to ISDFS 2027. (B) Otherwise, finish the full study and target an IEEE Xplore-indexed conference with a deadline in **Apr–Jul 2027**, verified on IEEE's conference search.
- Before choosing, check that the conference is IEEE technically co-sponsored with a conference record number, the page limit (usually 6), and the double-blind rules.

---

## 7. Week-by-week summary (full track, 16 weeks)
| Weeks | Phase |
|---|---|
| 1 | P0 Foundation |
| 2–3 | P1 Lab + artifact mapping |
| 3–6 | P2 Parsers + normaliser |
| 6–8 | P3 OS artifacts + timeline |
| 7–9 | P4 Memory + carving |
| 9–12 | P5 Experiments + scoring |
| 12–13 | P6 Report, hardening, release |
| 12–16 | P7 Paper |
