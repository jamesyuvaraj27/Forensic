# Forensic

**Digital Forensic Framework for Automated Artifact Recovery and Anti-Forensic Resistance Testing of Web-Based Messaging Applications**

An offline, research-oriented forensic framework that extracts and normalises browser-stored artifacts (IndexedDB, LevelDB, Local Storage, Cache Storage, Service Worker data) left by web-based messengers (WhatsApp Web, Telegram Web) across Chrome, Edge, Brave and Firefox. It measures how much evidence survives private browsing and anti-forensic countermeasures, and correlates findings with Windows artifacts (Prefetch, Jump Lists, Event Logs, SRUM, browser history) into a SHA-256-verified timeline.

Base paper: G. Kim, U. Hur, S. Kang, J. Kim, "Analyzing the Web and UWP versions of WhatsApp for digital forensics," *Forensic Science International: Digital Investigation*, vol. 52, 301861, 2025. doi:10.1016/j.fsidi.2024.301861

## Status
Phase 0 (foundation). See [PROGRESS.md](PROGRESS.md).

## Documents
- [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md): phases, methodology, metrics
- [WORKFLOW.md](WORKFLOW.md): development and Git phase-gate rules
- [PRECAUTIONS.md](PRECAUTIONS.md): legal, ethical, lab and evidence-handling precautions

## Scope and ethics
Research use only. The framework analyses artifacts from the authors' own lab machines and test accounts. It does not interact with messaging platforms' servers. Do not use it on devices or accounts you are not authorised to examine.
