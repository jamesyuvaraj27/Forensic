# Forensic

**Digital Forensic Framework for Automated Artifact Recovery and Anti-Forensic Resistance Testing of Web-Based Messaging Applications**

An offline, research-oriented forensic framework that extracts and normalises browser-stored artifacts (IndexedDB, LevelDB, Local Storage, Cache Storage, Service Worker data) left by web-based messengers (WhatsApp Web, Telegram Web) across Chrome, Edge, Brave and Firefox. It measures how much evidence survives private browsing and anti-forensic countermeasures, and correlates findings with Windows artifacts (Prefetch, Jump Lists, Event Logs, SRUM, browser history) into a SHA-256-verified timeline.

Base paper: G. Kim, U. Hur, S. Kang, J. Kim, "Analyzing the Web and UWP versions of WhatsApp for digital forensics," *Forensic Science International: Digital Investigation*, vol. 52, 301861, 2025. doi:10.1016/j.fsidi.2024.301861

## Status
Version 0.1.0: project skeleton (no analysis features yet).

## Installation
Requires Python 3.11+.
```
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -e ".[dev]"
```

## Usage
```
wmforensics info        # version, scope and modules
wmforensics --help
```

## Tests
```
python -m pytest
```

## Project layout
```
src/wmforensics/
  core/          hashing, chain of custody, evidence model, case DB
  acquire/       read-only evidence intake
  discover/      browser profile discovery
  parsers/       LevelDB/IndexedDB, Local Storage, caches, history, memory
  apps/          WhatsApp Web / Telegram Web plugins
  crypto/        offline-only encrypted-record handling
  os_artifacts/  Prefetch, Jump Lists, EVTX, SRUM
  timeline/      super-timeline and correlation
  eval/          scoring against ground truth
  report/        HTML/PDF/CSV reporting
tests/
```

## Scope and ethics
Research use only. The framework analyses artifacts from the authors' own lab machines and test accounts. It does not interact with messaging platforms' servers. Do not use it on devices or accounts you are not authorised to examine.
