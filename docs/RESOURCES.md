# External Resource Evaluation

Every library, tool or dataset is evaluated here **before** it is downloaded or integrated
(criteria: relevance, reliability, compatibility, documentation, dependencies, licence,
security, suitability). Facts below were taken from PyPI and GitHub metadata on 2026-12-06;
no package was downloaded to collect them.

Our code is released under a permissive licence (MIT/Apache-2.0). LGPL libraries are used
only as unmodified, separately installed dependencies (dynamic import, not bundled),
which keeps the release compatible.

## Summary

| # | Resource | Purpose (plan step) | Licence | Latest / activity | Win wheels | Decision |
|---|---|---|---|---|---|---|
| R1 | `ccl_chromium_reader` (cclgroupltd, GitHub only) | Chromium IndexedDB / LevelDB incl. deleted records, Local Storage, Cache, Cache Storage (2.2–2.4) | MIT | v0.4.0, pushed 2026-12-03, 266★, 11 open issues | pure Python; deps below | **Adopt** (primary), pinned to a commit |
| R1a | ↳ `ccl_simplesnappy` (GitHub only) | Snappy decompression for R1 | MIT | pushed 2024-07, 5★, same vendor | pure Python | Adopt with R1, pinned to a commit |
| R1b | ↳ `zstd` 1.5.7.2 | zstd for R1 | BSD | cp310–cp313 | **no cp314/cp315** | Adopt with R1 |
| R1c | ↳ `Brotli` 1.2.x | Brotli for R1 | MIT | 1.2.1 | cp310–cp314 | Adopt with R1 |
| R2 | `dfindexeddb` (Google) | Cross-validation of IndexedDB parsing; Firefox IDB subset (2.2, 2.5) | Apache-2.0 | v20260210, pushed 2026-09, 64★ | py3, **but pins `python-snappy==0.6.1` (wheels ≤ cp310) and `zstd==1.5.5.1` (≤ cp311)** | **Cross-validate only**: install with `--no-deps` + `python-snappy` 0.7.3 (cramjam) + `zstd` 1.5.7.2; verify on fixtures |
| R3 | `python-evtx` | EVTX: logon/logoff, boot, 4688 (3.3) | Apache-2.0 | 0.8.1, pushed 2026-12, 787★ | py3; dep `hexdump` (sdist, public domain, pure Python) | **Adopt** |
| R4 | `libscca-python` (libyal) | Prefetch incl. Win10+ compressed MAM format (3.1) | LGPL-3.0+ | 20260527, pushed 2026-12, 0 open issues | cp311–cp314, **no cp315** | **Adopt**; cross-validate with PECmd |
| R5 | `LnkParse3` + `olefile` | Jump Lists (LNK streams inside OLE container) (3.2) | MIT + BSD | 1.6.0 (2026-02) / 0.47 (2023-12, stable format) | py3; dep `pyyaml` (wheels to cp315) | **Adopt** |
| R6 | `libesedb-python` (libyal) | SRUM (ESE database) | LGPL-3.0+ | 20260704, pushed 2026-11, 382★ | cp311–cp314, **no cp315** | **Adopt** |
| R6b | `dissect.esedb` (Fox-IT) | Alternative SRUM reader | Apache-2.0 (PyPI metadata; older notes said AGPL) | 3.18, repo archived 2025-11 (moved into `fox-it/dissect` monorepo) | pure Python | **Fallback only**, if R6 fails on our files |
| R7 | Hindsight (obsidianforensics) | Baseline tool for comparison on Chrome runs (5.5) | Apache-2.0 | pushed 2026-12-06, 1574★ | separate tool | **Adopt as baseline** (run separately, never imported) |
| R8 | `Jinja2` | HTML report (6.x) | BSD | 3.1.6 | py3 | Adopt in phase 6 (evaluated again then) |
| R9 | MiKTeX (miktex.org) | Compile the IEEE paper locally (7.3); writing tool only, never part of the framework or its release | Open source (miktex.org/copying) | 25.12, released 2025-12-31 | Windows; per-user install via winget, installer SHA-256 verified by winget (14b42dd9…6c62); packages auto-installed from CTAN on first use | **Adopt** (2026-12-09) |
| R10 | `matplotlib` (matplotlib.org) | Paper figures (7.3), optional extra `figures`; not used by the analysis itself | Matplotlib License (PSF-based, BSD-compatible) | 3.11.2 | py3 wheels from PyPI | **Adopt** (2026-12-09) |

## Compatibility finding: Python version

The local venv runs **Python 3.15.2**. R1b, R4 and R6 publish **no Windows wheels for 3.15**
(R4 and R6 stop at cp314; zstd stops at cp313). Without a wheel, pip compiles C code, which
needs MSVC Build Tools and is fragile. **Every library above has Windows wheels for Python 3.13**,
except R2's outdated pins, which are handled with `--no-deps`.
CI already tests on 3.11, 3.12 and 3.13.
→ Decision D-001 (see [DECISIONS.md](DECISIONS.md)): the analysis environment uses **Python 3.13**.

## Security procedure at install time
1. Install only from PyPI or the vendor's official GitHub repo; pin exact versions
   (GitHub-only packages: pin to a full commit SHA).
2. Read `pyproject.toml` / `setup.py` of GitHub-only packages before installing (done for R1: plain setuptools, no custom build steps).
3. Run `pip-audit` after install and record the result here.
4. Record the installed versions (`pip freeze`) in the experiment setup.

## Install log
| Date | Python | Result | pip-audit |
|---|---|---|---|
| 2026-12-06 | 3.13.17 | All 13 modules import; 105 tests pass. Smoke test on a working copy of DRY-00 data: Prefetch (pyscca), System.evtx (755 records), SRUDB.dat (16 tables), Chrome Local Storage (5 origins) all read. `pip check` reports only the expected dfindexeddb pin mismatch (R2) | No known vulnerabilities (ccl packages are not on PyPI: reviewed by hand, pinned to commits) |

Cross-validation result (2026-12-06, working copy of the DRY-00 WhatsApp Web IndexedDB, Chrome 158):
dfindexeddb finds **3,890** object-store data entries, exactly the raw count our scanner finds
(1,945 unique records, each stored twice across `.ldb` files). It decodes **none** of their values
("Unsupported header": it does not support Chrome 158's value envelope yet); ccl + our layer decode
all 1,945. dfindexeddb therefore stays a record-count cross-check only.

Note for the parser code: libyal bindings (`pyscca`, `pyesedb`) reject paths with forward
slashes on Windows; always pass `os.path.normpath(...)` paths.
