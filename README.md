# Forensic

**Digital Forensic Framework for Automated Artifact Recovery and Anti-Forensic Resistance Testing of Web-Based Messaging Applications**

An offline research framework for WhatsApp Web and WhatsApp Desktop on Windows. It reconstructs message metadata from Chromium and Firefox storage, correlates records with Windows process activity, and scores recovery against scripted ground truth.

Base paper: G. Kim, U. Hur, S. Kang, J. Kim, "Analyzing the Web and UWP versions of WhatsApp for digital forensics," *Forensic Science International: Digital Investigation*, vol. 52, 301861, 2025. doi:10.1016/j.fsidi.2024.301861

## Status
Version 0.1.0 (research prototype, December 2026). Implemented and tested: integrity core (hashing, chain of custody,
evidence model, case database); lab VM collection scripts; Chromium Local Storage / IndexedDB (incl. deleted and
overwritten versions) and History parsers; Firefox IndexedDB reader (live records plus deleted/superseded rows carved from SQLite free space); WhatsApp Web / WhatsApp Desktop
(WebView2) message-lifecycle plugin; Prefetch and Event Log parsers; read-only RAM / Hyper-V `.vmrs` memory marker scanner; UTC timeline with corroboration; scoring
against ground truth; one-command analysis with an HTML report. Not yet implemented: Telegram Web, cache /
Service Worker parsing, Jump Lists, SRUM, Firefox WAL-frame carving.

## Installation
Core layer: Python 3.11+. The artifact parsers need **Python 3.13** (their compiled
dependencies have no Windows wheels for 3.14+ yet; see [docs/RESOURCES.md](docs/RESOURCES.md)).
```
py -3.13 -m venv .venv
.venv\Scripts\activate          # Windows
python -m pip install -r requirements/analysis-py313.txt
python -m pip install --no-deps -r requirements/analysis-nodeps.txt
python -m pip install -e ".[dev]"
```

## Usage
```
wmforensics info                              # version, scope and modules
wmforensics hash <file>                       # SHA-256 of one file (read-only)
wmforensics hash <dir> -o manifest.json       # hash every file in a directory tree
wmforensics verify manifest.json [--root DIR] # re-hash and compare; exit 1 on any change
wmforensics --help
```

Analyse a lab collection in one step (output folder must be new and outside the collection):
```
wmforensics analyze <collection> --out <new folder> [--ground-truth seed.csv] [--custody custody.jsonl --actor NAME]
```
This re-hashes the collection against its manifest, copies only the needed stores to `<out>/work`, parses that copy
read-only, re-hashes it afterwards, and writes `records/*.jsonl`, `timeline.csv`, `correlation.csv`,
`scores.csv` (with ground truth), `summary.json` and `report.html`. Message bodies (encrypted at rest) and key
material are never exported.

To save a PDF case report, open the generated HTML offline and choose Print -> Save as PDF. The CLI writes HTML directly.

Individual steps:
```
wmforensics discover <collection>                               # list browser / WhatsApp Desktop profiles
wmforensics parse whatsapp|indexeddb|localstorage|history|prefetch|evtx|memory <path> --run-id ID -o out.jsonl
wmforensics timeline a.jsonl b.jsonl ... -o timeline.csv --correlation-out corr.csv
wmforensics score --ground-truth seed.csv chrome@T0=a.jsonl chrome@T1H=b.jsonl --baseline T0
```

### Paper figures (optional)

```
pip install -e ".[figures]"
python tools/paper/make_figures.py --out figs --recovery items.csv --recovery-phases T0     --survival items.csv --timeline-records <analyze out>/records     --timeline-start "YYYY-MM-DD HH:MM" --timeline-end "YYYY-MM-DD HH:MM" --tz +05:30
```
Reads only score item CSVs and record JSONL (ids, states, times); no message content is plotted.

## Core integrity features
- **Hashing:** streaming SHA-256 (validated against FIPS 180-2 test vectors). Directory manifests detect modified, missing and added files.
- **Chain of custody:** append-only JSONL log in which each entry's hash links to the previous one. Edits, deletions and reordering are detected; truncation is detected against a recorded head anchor.
- **Evidence model:** immutable `EvidenceRecord` objects with mandatory provenance (source path and hash, extractor version), timezone-aware UTC timestamps only, and a per-record SHA-256.
- **Case database:** SQLite storage with atomic inserts, case-ID binding, tamper detection on stored records, and JSONL/CSV export.

## Tests

### Synthetic release example

From a source checkout with the analysis and development dependencies installed,
generate a two-item ground truth and artificial Chrome and Firefox stores in a new folder:

```powershell
python tools/make_demo_collection.py cases/demo
wmforensics analyze cases/demo/R9-TEST_T0 --out cases/demo/report --ground-truth cases/demo/ground_truth.csv
```

Open `cases/demo/report/report.html`. Chrome should recover both items and
Firefox one. The malformed synthetic Prefetch and event-log files exercise error reporting.
The generator uses hand-built fixtures and needs no account, VM or lab collection.
```
python -m pytest
```

## Project layout
```
src/wmforensics/
  core/          hashing, chain of custody, evidence model, case DB
  acquire/       read-only evidence intake
  discover/      browser profile discovery
  parsers/       LevelDB/IndexedDB, Local Storage, history, memory
  apps/          WhatsApp Web and WebView2 lifecycle reconstruction
  crypto/        reserved for future standalone crypto analysis
  os_artifacts/  Prefetch and EVTX
  timeline/      super-timeline and correlation
  eval/          scoring against ground truth
  report/        HTML, CSV and JSON reporting
tests/
```

## Scope and ethics
Research use only. The framework analyses artifacts from the authors' own lab machines and test accounts. It does not interact with messaging platforms' servers. Do not use it on devices or accounts you are not authorised to examine.
