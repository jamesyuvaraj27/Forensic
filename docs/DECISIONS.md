# Decision Log

| ID | Date | Decision | Reason / evidence | Alternatives rejected |
|---|---|---|---|---|
| D-001 | 2026-12-06 | Analysis environment uses **Python 3.13** (CI: 3.11–3.13) | Required parsers (`zstd`, `libscca-python`, `libesedb-python`) have no Windows wheels for 3.15; all of them have 3.13 wheels (PyPI metadata, see [RESOURCES.md](RESOURCES.md)) | Stay on 3.15 and compile from source (needs MSVC, fragile and hard to reproduce) |
| D-002 | 2026-12-06 | `ccl_chromium_reader` is the primary Chromium parser; `dfindexeddb` is used only to cross-validate | ccl covers IndexedDB incl. deleted records, Local Storage and Cache, is actively maintained and MIT; dfindexeddb pins outdated C dependencies | Writing our own LevelDB/IndexedDB parser (time); dfindexeddb as primary (dependency pins) |
| D-003 | 2026-12-06 | SRUM via `libesedb-python`; `dissect.esedb` only as a fallback | libyal is actively maintained; the standalone dissect.esedb repo is archived | — |
